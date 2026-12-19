// The capture tool's guest debug facility (tools/guest_debug.hpp) and the
// Executor parts it uses: a breakpoint in the middle of straight-line code
// is hit once and execution goes on; a write watch reports the storing
// instruction's EIP, size and registers before the store, and its page is
// armed again after it; a store elsewhere on the page is not logged.

#include "executor.hpp"
#include "test_executor.hpp"
#include "../tools/guest_debug.hpp"

#include <cstdio>
#include <cstring>

namespace {

constexpr uint32_t CODE = 0x1000, DATA = 0x3000;
constexpr uint32_t STORE_EIP = CODE + 10;   // the first store, after two MOVs

struct Seen {
    int writes = 0, rearms = 0;
    Executor::WatchSite site;
    uint32_t pa = 0, old = 0;
} g_seen;

void on_write(Executor& exec, uint32_t pa, const Executor::WatchSite& site, void*) {
    if (g_seen.writes++ == 0) {
        g_seen.site = site;
        g_seen.pa   = pa;
        std::memcpy(&g_seen.old, exec.phys + pa, 4);
    }
}
void on_rearm(Executor&, uint32_t, void*) { ++g_seen.rearms; }

bool check(bool ok, const char* what) {
    if (!ok) std::printf("    FAIL: %s\n", what);
    return ok;
}

}  // namespace

int main() {
    const uint8_t code[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,                                // mov eax, 1
        0xBB, 0x02, 0x00, 0x00, 0x00,                                // mov ebx, 2
        0xC7, 0x05, 0x00, 0x30, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12,  // mov dword [0x3000], 0x12345678
        0x40,                                                        // inc eax
        0xC7, 0x05, 0x10, 0x30, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,  // mov dword [0x3010], 5
        0xF4,                                                        // hlt
    };
    int failures = 0;
    for (MemoryMode mode : { MemoryMode::fastmem, MemoryMode::handlers }) {
        const char* name = mode == MemoryMode::fastmem ? "fastmem" : "handlers";
        bool ok = true;
        // The Executor's write watch report.
        {
            auto exec = make_test_executor();
            exec->memory_mode = mode;
            if (!exec->init()) { std::printf("init failed\n"); return 1; }
            exec->load_guest(CODE, code, sizeof code);
            const uint32_t before = 0xAAAAAAAAu;
            std::memcpy(exec->ram + DATA, &before, 4);
            g_seen = {};
            exec->on_watched_write = on_write;
            exec->on_watch_rearmed = on_rearm;
            ok &= check(exec->watch_page(DATA), "watch the data page");
            exec->ctx.gp[GP_ESP] = 0x80000;
            exec->run(CODE, 1000);
            exec->process_pending_code_writes();   // (HLT ended the run before the next trace boundary)
            uint32_t v = 0, w = 0;
            std::memcpy(&v, exec->ram + DATA, 4);
            std::memcpy(&w, exec->ram + DATA + 0x10, 4);
            ok &= check(v == 0x12345678u && w == 5 && exec->ctx.gp[GP_EAX] == 2, "the code ran");
            ok &= check(g_seen.writes >= 1 && g_seen.pa == DATA, "the store was reported");
            ok &= check(g_seen.site.eip == STORE_EIP, "the storing EIP");
            ok &= check(g_seen.site.helper || g_seen.site.size == 4, "the store's size");
            ok &= check(g_seen.site.gp[GP_EAX] == 1 && g_seen.site.gp[GP_EBX] == 2, "the registers at the store");
            ok &= check(g_seen.old == before, "reported before the store");
            ok &= check(g_seen.rearms >= 1, "the watch was armed again");
        }
        // Dispatch exactly one instruction at a breakpoint, then resume.
        {
            auto exec = make_test_executor();
            exec->memory_mode = mode;
            if (!exec->init()) return 1;
            exec->load_guest(CODE, code, sizeof code);
            exec->add_hook(CODE);
            bool stepped = false;
            exec->hook_user = &stepped;
            exec->on_hook = [](Executor& machine, uint32_t pc, void* user) {
                if (pc == CODE) {
                    machine.hook_bypass_ = pc;
                    machine.debug_step = true;
                } else {
                    *static_cast<bool*>(user) = pc == CODE + 5 && machine.ctx.gp[GP_EAX] == 1;
                }
            };
            exec->run(CODE, 1000);
            ok &= check(stepped && exec->ctx.halted && exec->ctx.gp[GP_EAX] == 2, "debug step and resume");
        }
        // The facility: a breakpoint mid-trace and a watch on 4 bytes.
        {
            auto exec = make_test_executor();
            exec->memory_mode = mode;
            if (!exec->init()) { std::printf("init failed\n"); return 1; }
            exec->load_guest(CODE, code, sizeof code);
            GuestDebug dbg;
            char brk[16], watch[24];
            std::snprintf(brk, sizeof brk, "%X", CODE + 5);
            std::snprintf(watch, sizeof watch, "p%X:4", DATA);
            dbg.configure(brk, "eax+0:8", watch, 4, 16, 64);
            dbg.attach(*exec);
            exec->ctx.gp[GP_ESP] = 0x80000;
            exec->run(CODE, 1000);
            exec->process_pending_code_writes();
            ok &= check(exec->ctx.halted && exec->ctx.gp[GP_EAX] == 2 && exec->ctx.gp[GP_EBX] == 2, "ran on past the breakpoint");
            ok &= check(dbg.break_hits(0) == 1, "breakpoint hit once");
            ok &= check(dbg.watch_hits() == 1, "one store logged (the other is outside the range)");
        }
        std::printf("%s: %s\n", name, ok ? "ok" : "FAILED");
        failures += !ok;
    }
    return failures ? 1 : 0;
}
