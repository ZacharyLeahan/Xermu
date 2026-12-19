// Guest debug facility of the capture tool: EIP breakpoints and memory
// write watches that log and let execution go on.  A debug tool: silent
// and not installed unless its variables are set.
//
//   XERMU_BREAK=E,..        guest EIPs (hex).  At each, log the registers,
//                           the stack and XERMU_BREAK_MEM, then run on.
//   XERMU_BREAK_STACK=N     stack dwords logged per hit or store (default 8)
//   XERMU_BREAK_MEM=A:L,..  memory logged per hit, L bytes (hex) from A:
//                           a hex VA, or REG+O / REG-O (eax..edi, hex O);
//                           *A: from the address in the dword at A
//   XERMU_BREAK_LIMIT=N     hits logged per breakpoint (default 16); then
//                           it is removed
//   XERMU_WATCH=A:L,..      log stores into these ranges (hex): A a VA
//                           (watched from when it is first mapped) or pA a
//                           PA; at most 16 pages in all (with the HLE's own)
//   XERMU_WATCH_LIMIT=N     stores logged (default 64)
//
// Breakpoints are Executor hooks: a trace ends before a hooked EIP, and the
// run loop calls the hook there; without breakpoints nothing changes.
// Watches use the Executor's write watches (page protection): a store into a
// watched page faults once per trace and is reported with the storing EIP,
// the registers and the old bytes; the new ones follow at the trace boundary
// after it (later stores of the same trace to the page are not seen).
#pragma once
#include "cpu/executor.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <chrono>
#include <functional>
#include <thread>
#include <fstream>

class GuestDebug {
public:
    std::function<std::string()> threads;
    std::function<bool()> stopping;
    bool inject_null_key = false;
    bool inject_divide = false;
    uint32_t copy_entry = 0, copy_limit = 0, copy_max = 0;
    uint64_t copy_calls = 0, copy_unreadable = 0, copy_large = 0;
    struct CopySite {
        uint32_t ret = 0, max_bytes = 0;
        unsigned long long calls = 0, src_plus16 = 0, dst_plus16 = 0, bytes16 = 0, unaligned_size = 0;
        void observe(uint32_t dst, uint32_t src, uint32_t count) {
            ++calls;
            if (count > max_bytes) max_bytes = count;
            if (src > dst && src - dst == 16) ++src_plus16;
            if (dst > src && dst - src == 16) ++dst_plus16;
            if (count == 16) ++bytes16;
            if (count % 16) ++unaligned_size;
        }
    };
    CopySite copy_sites[2];
    // Reads the XERMU_BREAK* / XERMU_WATCH* variables.
    void configure_from_env() {
        auto env = [](const char* n) { const char* v = std::getenv(n); return v ? std::string(v) : std::string(); };
        auto num = [&](const char* n, uint32_t def) {
            const std::string v = env(n);
            return v.empty() ? def : uint32_t(std::strtoul(v.c_str(), nullptr, 0));
        };
        if (env("XERMU_CONTROL") == "1") control_ = "guest.cmd.txt";
        copy_entry = num("XERMU_COPY_ENTRY", 0);
        copy_limit = num("XERMU_COPY_LIMIT", 0);
        copy_sites[0].ret = num("XERMU_COPY_RETURN_A", 0);
        copy_sites[1].ret = num("XERMU_COPY_RETURN_B", 0);
        configure(env("XERMU_BREAK"), env("XERMU_BREAK_MEM"), env("XERMU_WATCH"), num("XERMU_BREAK_STACK", 8),
                  num("XERMU_BREAK_LIMIT", 16), num("XERMU_WATCH_LIMIT", 64));
    }

    void configure(const std::string& breaks, const std::string& mem, const std::string& watches,
                   uint32_t stack_dwords, uint32_t break_limit, uint32_t watch_limit) {
        stack_dwords_ = stack_dwords;
        break_limit_  = break_limit;
        watch_limit_  = watch_limit;
        for (const std::string& t : split(breaks)) breaks_.push_back({ uint32_t(std::strtoul(t.c_str(), nullptr, 16)), 0 });
        for (const std::string& t : split(mem)) {
            MemSpec m;
            const size_t colon = t.find(':');
            m.len = colon == std::string::npos ? 16 : uint32_t(std::strtoul(t.c_str() + colon + 1, nullptr, 16));
            m.deref = !t.empty() && t[0] == '*';
            const std::string a = t.substr(m.deref ? 1 : 0, colon == std::string::npos ? colon : colon - (m.deref ? 1 : 0));
            static const char* const names[8] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
            for (int r = 0; r < 8; ++r)
                if (a.compare(0, 3, names[r]) == 0) m.reg = r;
            if (m.reg >= 0) {
                const uint32_t off = a.size() > 4 ? uint32_t(std::strtoul(a.c_str() + 4, nullptr, 16)) : 0;
                m.addr = a.size() > 3 && a[3] == '-' ? 0u - off : off;
            } else {
                m.addr = uint32_t(std::strtoul(a.c_str(), nullptr, 16));
            }
            mem_.push_back(m);
        }
        for (const std::string& t : split(watches)) {
            const bool phys = !t.empty() && (t[0] == 'p' || t[0] == 'P');
            const size_t colon = t.find(':');
            const uint32_t a = uint32_t(std::strtoul(t.c_str() + (phys ? 1 : 0), nullptr, 16));
            const uint32_t len = colon == std::string::npos ? 4 : uint32_t(std::strtoul(t.c_str() + colon + 1, nullptr, 16));
            // One entry per page: a VA range's pages map separately.
            for (uint32_t p = a & ~0xFFFu; p < a + len && len; p += 0x1000) {
                const uint32_t lo = std::max(p, a);
                const uint32_t hi = uint32_t(std::min<uint64_t>(uint64_t(a) + len, uint64_t(p) + 0x1000));
                watches_.push_back({ lo, hi - lo, phys, UNMAPPED });
            }
        }
    }

    bool active() const { return !breaks_.empty() || !watches_.empty(); }

    // Install on a machine's executor (again after a relaunch: a new one).
    void attach(Executor& exec) {
        exec_ = &exec;
        exec.on_debug_exception = [](Executor& machine, uint32_t pc, void* ptr) {
            auto& dbg = *static_cast<GuestDebug*>(ptr);
            std::fprintf(stderr, "[fault] 0x%08X eflags=%08X\n", pc, machine.ctx.eflags);
            log_regs("fault", machine.ctx.gp);
            log_stack(machine, "fault", machine.ctx.gp[GP_ESP], 64);
            if (dbg.threads) std::fputs(dbg.threads().c_str(), stderr);
            std::fflush(stderr);
        };
        exec.debug_exception_user = this;
        if (!active()) return;
        for (Break& b : breaks_) b.hits = 0;
        for (Watch& w : watches_) w.pa = UNMAPPED;
        if (!breaks_.empty()) {
            exec.on_hook   = on_break;
            exec.hook_user = this;
            for (const Break& b : breaks_) exec.add_hook(b.eip);
        }
        if (!watches_.empty()) {
            prev_fn_   = exec.on_watched_write;
            prev_user_ = exec.watch_user;
            exec.on_watched_write = on_write;
            exec.on_watch_rearmed = on_rearm;
            exec.watch_user       = this;
        }
        poll();
    }

    // Between run slices: watch the VA ranges mapped since, remove the
    // breakpoints that reached their limit.
    void poll() {
        if (!exec_) return;
        poll_watches();
        for (Break& b : breaks_)
            if (b.hits == break_limit_ && exec_->remove_hook(b.eip)) ++b.hits;
    }

    uint32_t break_hits(size_t i) const { return breaks_[i].hits; }
    uint32_t watch_hits() const { return watch_hits_.load(); }

private:
    struct Break { uint32_t eip; uint32_t hits; };
    struct MemSpec { int reg = -1; uint32_t addr = 0, len = 16; bool deref = false; };
    struct Watch { uint32_t addr, len; bool phys; uint32_t pa; };   // pa: of addr (or UNMAPPED, DROPPED)
    static constexpr uint32_t UNMAPPED = ~0u, DROPPED = ~1u;
    struct Pending { uint32_t pa, len; uint8_t old[8]; };

    static std::vector<std::string> split(const std::string& s) {
        std::vector<std::string> out;
        for (size_t p = 0; p < s.size();) {
            const size_t q = std::min(s.find(',', p), s.size());
            if (q > p) out.push_back(s.substr(p, q - p));
            p = q + 1;
        }
        return out;
    }

    // Guest memory by VA without side effects (walk_va: no TLB fill, A/D
    // bits or CR2, so a debug run behaves as one without).
    static bool peek(Executor& exec, uint32_t va, uint32_t size, void* buf) {
        auto* dst = static_cast<uint8_t*>(buf);
        while (size) {
            const uint32_t pa = exec.paging_enabled() ? exec.walk_va(va, false) : unpaged_alias(exec.ctx, va);
            if (pa == ~0u || pa >= exec.ram_size) return false;
            const uint32_t n = std::min(size, 0x1000u - (va & 0xFFFu));
            std::memcpy(dst, exec.phys + pa, n);
            dst += n, va += n, size -= n;
        }
        return true;
    }

    static void log_stack(Executor& exec, const char* tag, uint32_t esp, uint32_t dwords) {
        if (!dwords) return;
        uint32_t st[64];
        const uint32_t n = std::min(dwords, 64u);
        std::fprintf(stderr, "[%s]   stack 0x%08X:", tag, esp);
        if (peek(exec, esp, n * 4, st))
            for (uint32_t i = 0; i < n; ++i) {
                if (i && i % 8 == 0) std::fprintf(stderr, "\n[%s]                    ", tag);
                std::fprintf(stderr, " %08X", st[i]);
            }
        else
            std::fprintf(stderr, " (unmapped)");
        std::fprintf(stderr, "\n");
    }

    static void log_regs(const char* tag, const uint32_t* gp) {
        std::fprintf(stderr, "[%s]   eax=%08X ecx=%08X edx=%08X ebx=%08X esp=%08X ebp=%08X esi=%08X edi=%08X\n", tag,
                     gp[0], gp[1], gp[2], gp[3], gp[4], gp[5], gp[6], gp[7]);
    }

    void log_mem(const char* what, uint32_t va, uint32_t len) {
        std::fprintf(stderr, "[break]   %s 0x%08X:", what, va);
        uint8_t buf[256];
        len = len < sizeof buf ? len : uint32_t(sizeof buf);
        if (!peek(*exec_, va, len, buf)) {
            std::fprintf(stderr, " (unmapped)\n");
            return;
        }
        for (uint32_t i = 0; i < len; ++i) {
            if (i && i % 16 == 0) std::fprintf(stderr, "\n[break]                  ");
            std::fprintf(stderr, " %02X", buf[i]);
        }
        std::fprintf(stderr, "\n");
    }

    std::string control_;
    bool stepping_ = false;

    // A private command file in the launch directory. Consume one complete
    // command at a time, always bounded so a dead client cannot hang shutdown.
    void wait_command(uint32_t eip) {
        if (control_.empty()) return;
        using Clock = std::chrono::steady_clock;
        const auto deadline = Clock::now() + std::chrono::minutes(2);
        log_mem("code", eip, 16);
        while (Clock::now() < deadline && !(stopping && stopping())) {
            std::fprintf(stderr, "[debug] paused %08X\n", eip);
            std::fflush(stderr);
            std::string cmd;
            while (Clock::now() < deadline && !(stopping && stopping())) {
                std::ifstream stream(control_);
                if (std::getline(stream, cmd)) {
                    stream.close();
                    if (std::remove(control_.c_str()) == 0) break;
                    cmd.clear();
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
            }
            if (cmd.empty() || cmd == "continue") return;
            if (cmd == "step") {
                stepping_ = exec_->debug_step = true;
                return;
            }
            if (cmd == "threads" && threads) std::fputs(threads().c_str(), stderr);
            else if (cmd.rfind("mem ", 0) == 0)
                log_mem("mem", uint32_t(std::strtoul(cmd.c_str()+4, nullptr, 16)), 64);
            else std::fputs("[debug] expected step, continue, threads or mem HEX\n", stderr);
        }
    }

    static void on_break(Executor& exec, uint32_t eip, void* user) {
        auto& d = *static_cast<GuestDebug*>(user);
        if (exec.is_hooked(eip)) exec.hook_bypass_ = eip;
        if (d.stepping_) {
            d.stepping_ = false;
            std::fprintf(stderr, "[break] 0x%08X step eflags=%08X\n", eip, exec.ctx.eflags);
            log_regs("break", exec.ctx.gp);
            log_stack(exec, "break", exec.ctx.gp[GP_ESP], d.stack_dwords_);
            d.wait_command(eip);
            return;
        }
        for (Break& b : d.breaks_) {
            if (b.eip != eip || b.hits >= d.break_limit_) continue;
            // Optional cdecl memcpy/memmove diagnostic. Ordinary calls must
            // not exhaust the trace budget. No register or RAM changes.
            if (eip == d.copy_entry && d.copy_limit) {
                ++d.copy_calls;
                uint32_t args[4] = {};
                if (!peek(exec, exec.ctx.gp[GP_ESP], sizeof args, args)) {
                    ++d.copy_unreadable;
                } else {
                    const uint32_t count = args[3];
                    for (auto& site : d.copy_sites)
                        if (site.ret && args[0] == site.ret) site.observe(args[1], args[2], count);
                    if (count > d.copy_max) d.copy_max = count;
                    if (count < d.copy_limit) continue;
                    ++d.copy_large;
                }
            }
            ++b.hits;
            const GuestContext& c = exec.ctx;
            std::fprintf(stderr, "[break] 0x%08X hit %u eflags=%08X\n", eip, b.hits, c.eflags);
            log_regs("break", c.gp);
            log_stack(exec, "break", c.gp[GP_ESP], d.stack_dwords_);
            for (const MemSpec& m : d.mem_) {
                uint32_t va = m.reg >= 0 ? c.gp[m.reg] + m.addr : m.addr;
                if (m.deref && !peek(exec, va, 4, &va)) { std::fprintf(stderr, "[break]   mem *0x%08X: (unmapped)\n", va); continue; }
                d.log_mem("mem", va, m.len);
            }
            d.wait_command(eip);
            if (d.inject_divide) {
                d.inject_divide = false;
                uint8_t op[2] = {};
                if (peek(exec, eip, 2, op) && op[0] == 0xF7 && op[1] == 0xF1 && c.gp[GP_ECX]) {
                    std::fprintf(stderr, "[debug] TEST zero divisor at %08X, old ECX=%08X\n", eip, c.gp[GP_ECX]);
                    exec.ctx.gp[GP_ECX] = 0;
                    std::fflush(stderr);
                }
            }
            if (d.inject_null_key) {
                d.inject_null_key = false;
                // Lab-only: replace the first thiscall argument in guest
                // stack memory, never modify the XBE or guest code pages.
                const uint32_t va = c.gp[GP_ESP] + 4;
                const uint32_t pa = exec.paging_enabled() ? exec.walk_va(va, true) : unpaged_alias(c, va);
                if ((va & 3) == 0 && va >= 0xD0000000 && va < 0xE0000000 &&
                    pa < exec.ram_size && exec.ram_size - pa >= 4) {
                    exec.prepare_host_write(pa, 4);
                    std::memset(exec.phys + pa, 0, 4);
                    std::fprintf(stderr, "[debug] TEST injected null key at PC %08X stack %08X\n", eip, va);
                } else std::fputs("[debug] TEST refused unexpected guest stack\n", stderr);
                std::fflush(stderr);
            }
        }
        d.poll_watches();
    }

    void poll_watches() {
        for (Watch& w : watches_) {
            if (w.pa != UNMAPPED) continue;
            const uint32_t pa = w.phys                    ? w.addr
                              : exec_->paging_enabled() ? exec_->walk_va(w.addr, false)
                                                        : unpaged_alias(exec_->ctx, w.addr);
            if (pa >= exec_->ram_size) continue;   // (a VA: not mapped yet)
            const bool ok = exec_->watch_page(pa);
            w.pa = ok ? pa : DROPPED;
            std::fprintf(stderr, "[watch] %s 0x%08X+0x%X %s pa 0x%08X\n", w.phys ? "pa" : "va", w.addr, w.len,
                         ok ? "watched at" : "cannot be watched at", pa);
        }
    }

    // Up to 8 bytes at `p` as a little-endian hex value.
    static std::string hex(const uint8_t* p, uint32_t n) {
        std::string s;
        char b[3];
        for (uint32_t i = n; i--;) { std::snprintf(b, sizeof b, "%02X", p[i]); s += b; }
        return s;
    }

    static void on_write(Executor& exec, uint32_t pa, const Executor::WatchSite& site, void* user) {
        auto& d = *static_cast<GuestDebug*>(user);
        const uint32_t size = site.size ? site.size : 4;
        bool ours = false;
        for (const Watch& w : d.watches_) {
            if (w.pa == UNMAPPED || w.pa == DROPPED || ((w.pa ^ pa) & ~0xFFFu)) continue;
            ours = true;
            if (pa + size <= w.pa || pa >= w.pa + w.len) continue;   // elsewhere on the page
            if (d.watch_hits_.fetch_add(1) >= d.watch_limit_) return;
            Pending p{ pa, std::min(size, 8u), {} };
            std::memcpy(p.old, exec.phys + pa, p.len);
            std::lock_guard<std::mutex> lock(d.mutex_);
            std::fprintf(stderr, "[watch] eip=0x%08X store pa=0x%08X (%s 0x%08X+0x%X) size=%u old=%s%s\n", site.eip, pa,
                         w.phys ? "pa" : "va", w.addr, pa - w.pa, site.size, hex(p.old, p.len).c_str(),
                         site.helper ? " (from a helper: registers as at its call)" : "");
            log_regs("watch", site.gp);
            log_stack(exec, "watch", site.gp[GP_ESP], d.stack_dwords_);
            d.pending_.push_back(p);
            return;
        }
        if (!ours && d.prev_fn_) d.prev_fn_(exec, pa, site, d.prev_user_);
    }

    static void on_rearm(Executor& exec, uint32_t page, void* user) {
        auto& d = *static_cast<GuestDebug*>(user);
        std::lock_guard<std::mutex> lock(d.mutex_);
        for (size_t i = 0; i < d.pending_.size();) {
            const Pending& p = d.pending_[i];
            if ((p.pa & ~0xFFFu) != page) { ++i; continue; }
            uint8_t now[8];
            std::memcpy(now, exec.phys + p.pa, p.len);
            std::fprintf(stderr, "[watch]   pa=0x%08X new=%s%s\n", p.pa, hex(now, p.len).c_str(),
                         std::memcmp(now, p.old, p.len) ? "" : " (unchanged)");
            d.pending_.erase(d.pending_.begin() + std::ptrdiff_t(i));
        }
    }

    Executor* exec_ = nullptr;
    std::vector<Break>   breaks_;
    std::vector<MemSpec> mem_;
    std::vector<Watch>   watches_;
    std::vector<Pending> pending_;   // reported stores, until their page is armed again (under mutex_)
    std::mutex           mutex_;
    uint32_t stack_dwords_ = 8, break_limit_ = 16, watch_limit_ = 64;
    std::atomic<uint32_t> watch_hits_{0};
    Executor::WatchFn prev_fn_   = nullptr;
    void*             prev_user_ = nullptr;
};
