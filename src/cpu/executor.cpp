#include "executor.hpp"
#include "counter_loop.hpp"
#include "log.hpp"
#include "insn_dispatch.hpp"
#include "disasm.hpp"
#include "fault_handler.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <cassert>
#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#include <immintrin.h>
#endif

// ---------------------------------------------------------------------------
// dispatch_trace — naked asm trampoline (GCC / Clang, x86-64)
//
// System V AMD64 ABI entry:
//   RDI = GuestContext*
//   RSI = void* host_code
//
// Pinned registers inside a trace:
//   R12 = jit_base       (callee-saved — preserved across the call)
//   R13 = GuestContext*  (callee-saved)
//   R14 = EA scratch     (callee-saved — we push/pop it ourselves)
//   R15 = parks guest RAX while flags are saved (callee-saved: pushed here)
//
// Guest GP registers live in host EAX–EDI while a trace runs.
// ESP is NOT mapped to host RSP; it stays in ctx->gp[GP_ESP] and is
// accessed by the inline sequences emitted for PUSH/POP/CALL/RET.
//
// Windows x64 note:
//   Swap RDI↔RCX and RSI↔RDX in the prolog; also push/pop RDI and RSI
//   (they are callee-saved on Windows but not on SysV).
// ---------------------------------------------------------------------------

#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
__attribute__((naked))
void dispatch_trace([[maybe_unused]] GuestContext* ctx,
                    [[maybe_unused]] void*         host_code) {
    __asm__ volatile(
        // ---- Prolog: save callee-saved host registers --------------------
        "push %%rbx\n\t"
        "push %%rbp\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"
#ifdef _WIN32
        // RDI and RSI are callee-saved on Windows x64.
        "push %%rdi\n\t"
        "push %%rsi\n\t"
        // On Windows, args arrive in RCX (ctx) and RDX (code).
        "mov %%rcx, %%rdi\n\t"   // normalise: ctx → RDI
        "mov %%rdx, %%rsi\n\t"   // code → RSI
#endif
        // ---- Set up pinned executor registers ----------------------------
        "mov %%rdi, %%r13\n\t"              // R13 = ctx
        "movq " CTX_STR_(CTX_ASM_JIT_BASE) "(%%r13), %%r12\n\t"  // R12 = ctx->jit_base
        // Stash host_code (RSI) in R14 before we clobber RSI with guest ESI.
        "mov %%rsi, %%r14\n\t"

        // ---- Save host FPU/SSE state, load guest FPU/SSE state ----------
        // The x87 state is switched once per run() (Executor::FpuScope);
        // per dispatch only what the run loop's C++ code uses: MXCSR and
        // XMM0-7 (the guest can only name XMM0-7).
#ifdef _WIN32
        // XMM6-15 are callee-saved on Windows: keep the host's (160 bytes
        // keep RSP = 0 mod 16 inside the trace).  XMM8-15 too: a guest
        // FXRSTOR runs as the host's 64-bit form and loads them.
        "sub $160, %%rsp\n\t"
        "movups %%xmm6, (%%rsp)\n\t"
        "movups %%xmm7, 16(%%rsp)\n\t"
        "movups %%xmm8, 32(%%rsp)\n\t"
        "movups %%xmm9, 48(%%rsp)\n\t"
        "movups %%xmm10, 64(%%rsp)\n\t"
        "movups %%xmm11, 80(%%rsp)\n\t"
        "movups %%xmm12, 96(%%rsp)\n\t"
        "movups %%xmm13, 112(%%rsp)\n\t"
        "movups %%xmm14, 128(%%rsp)\n\t"
        "movups %%xmm15, 144(%%rsp)\n\t"
#endif
        "ldmxcsr " CTX_STR_(CTX_ASM_GUEST_MXCSR) "(%%r13)\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM0) "(%%r13), %%xmm0\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM1) "(%%r13), %%xmm1\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM2) "(%%r13), %%xmm2\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM3) "(%%r13), %%xmm3\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM4) "(%%r13), %%xmm4\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM5) "(%%r13), %%xmm5\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM6) "(%%r13), %%xmm6\n\t"
        "movups " CTX_STR_(CTX_ASM_GUEST_XMM7) "(%%r13), %%xmm7\n\t"

        // ---- Load guest GP registers into host registers -----------------
        // (ESP intentionally skipped — stays in ctx->gp[4])
        "movl " CTX_STR_(CTX_ASM_GP_EAX) "(%%r13), %%eax\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_ECX) "(%%r13), %%ecx\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_EDX) "(%%r13), %%edx\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_EBX) "(%%r13), %%ebx\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_EBP) "(%%r13), %%ebp\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_ESI) "(%%r13), %%esi\n\t"
        "movl " CTX_STR_(CTX_ASM_GP_EDI) "(%%r13), %%edi\n\t"

        // Restore guest EFLAGS into host RFLAGS.
        // R14 still holds host_code, so use the stack.
        "push %%r14\n\t"                      // save host_code
        "movl " CTX_STR_(CTX_ASM_EFLAGS) "(%%r13), %%r14d\n\t"  // R14D = ctx->eflags
        "push %%r14\n\t"
        "popfq\n\t"                            // load guest EFLAGS
        "pop %%r14\n\t"                        // restore host_code

        // ---- Dispatch into trace -----------------------------------------
        // The trace ends with RET, which returns here.
        "call *%%r14\n\t"

        // ---- Save guest EFLAGS from host RFLAGS -------------------------
        "pushfq\n\t"
        "pop %%r14\n\t"                        // R14 = guest EFLAGS
        "movl %%r14d, " CTX_STR_(CTX_ASM_EFLAGS) "(%%r13)\n\t"  // ctx->eflags
        "cld\n\t"                              // the C++ ABI requires DF = 0

        // ---- Save guest GP registers back --------------------------------
        "movl %%eax, " CTX_STR_(CTX_ASM_GP_EAX) "(%%r13)\n\t"
        "movl %%ecx, " CTX_STR_(CTX_ASM_GP_ECX) "(%%r13)\n\t"
        "movl %%edx, " CTX_STR_(CTX_ASM_GP_EDX) "(%%r13)\n\t"
        "movl %%ebx, " CTX_STR_(CTX_ASM_GP_EBX) "(%%r13)\n\t"
        "movl %%ebp, " CTX_STR_(CTX_ASM_GP_EBP) "(%%r13)\n\t"
        "movl %%esi, " CTX_STR_(CTX_ASM_GP_ESI) "(%%r13)\n\t"
        "movl %%edi, " CTX_STR_(CTX_ASM_GP_EDI) "(%%r13)\n\t"

        // ---- Save guest FPU/SSE state, restore host FPU/SSE state -------
        "movups %%xmm0, " CTX_STR_(CTX_ASM_GUEST_XMM0) "(%%r13)\n\t"
        "movups %%xmm1, " CTX_STR_(CTX_ASM_GUEST_XMM1) "(%%r13)\n\t"
        "movups %%xmm2, " CTX_STR_(CTX_ASM_GUEST_XMM2) "(%%r13)\n\t"
        "movups %%xmm3, " CTX_STR_(CTX_ASM_GUEST_XMM3) "(%%r13)\n\t"
        "movups %%xmm4, " CTX_STR_(CTX_ASM_GUEST_XMM4) "(%%r13)\n\t"
        "movups %%xmm5, " CTX_STR_(CTX_ASM_GUEST_XMM5) "(%%r13)\n\t"
        "movups %%xmm6, " CTX_STR_(CTX_ASM_GUEST_XMM6) "(%%r13)\n\t"
        "movups %%xmm7, " CTX_STR_(CTX_ASM_GUEST_XMM7) "(%%r13)\n\t"
        "stmxcsr " CTX_STR_(CTX_ASM_GUEST_MXCSR) "(%%r13)\n\t"
        "ldmxcsr " CTX_STR_(CTX_ASM_HOST_MXCSR) "(%%r13)\n\t"
#ifdef _WIN32
        "movups (%%rsp), %%xmm6\n\t"
        "movups 16(%%rsp), %%xmm7\n\t"
        "movups 32(%%rsp), %%xmm8\n\t"
        "movups 48(%%rsp), %%xmm9\n\t"
        "movups 64(%%rsp), %%xmm10\n\t"
        "movups 80(%%rsp), %%xmm11\n\t"
        "movups 96(%%rsp), %%xmm12\n\t"
        "movups 112(%%rsp), %%xmm13\n\t"
        "movups 128(%%rsp), %%xmm14\n\t"
        "movups 144(%%rsp), %%xmm15\n\t"
        "add $160, %%rsp\n\t"
#endif

        // ---- Epilog: restore host registers ------------------------------
#ifdef _WIN32
        "pop %%rsi\n\t"
        "pop %%rdi\n\t"
#endif
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%rbp\n\t"
        "pop %%rbx\n\t"
        "ret\n\t"
        ::: // no C-level inputs/outputs; all state is through memory (ctx)
    );
}
#elif !defined(_M_X64)
// Hosts other than x86-64 (doc/design/arm64-host.md): the JIT emits x86-64 code,
// so there is nothing to dispatch into.  The library still builds and links
// there for the devices, HLE and their tests; running guest code stops here.
extern "C" void dispatch_trace(GuestContext*, void*) {
    xlog::print(xlog::Level::error, "[cpu] no CPU backend for this host architecture "
                                    "(the JIT emits x86-64 code)\n");
    std::abort();
}
#endif // GCC/Clang x86-64 — MSVC x64 uses dispatch_trace.asm

// ---------------------------------------------------------------------------
// Executor
// ---------------------------------------------------------------------------

// Whether [va, va + size) can overlay part of an unpaged alias view onto
// RAM at ram_offset (see Executor::set_unpaged_overlay).
static bool valid_unpaged_overlay(uint32_t ram_size, uint32_t va, uint32_t size, uint32_t ram_offset) {
    constexpr uint32_t ALIGN = 0xFFFFu;  // fastmem views: 64 KB granularity
    if (!size || (va | size | ram_offset) & ALIGN) return false;
    if (ram_offset > ram_size || size > ram_size - ram_offset) return false;
    for (uint32_t base : { CONTIGUOUS_MEMORY_BASE, WRITE_COMBINED_BASE }) {
        const uint32_t view = base == WRITE_COMBINED_BASE ? write_combined_size(ram_size) : ram_size;
        if (va >= base && va - base < view && size <= view - (va - base)) return true;
    }
    return false;
}

// Whether [va, va + size) of the identity range can be remapped onto RAM at
// ram_offset (see Executor::set_identity_remap).
static bool valid_identity_remap(uint32_t ram_size, uint32_t va, uint32_t size, uint32_t ram_offset) {
    constexpr uint32_t ALIGN = 0xFFFFu;  // fastmem views: 64 KB granularity
    if (!size || (va | size | ram_offset) & ALIGN) return false;
    if (va > ram_size || size > ram_size - va) return false;
    if (ram_offset > ram_size || size > ram_size - ram_offset) return false;
    return ram_offset >= va + size || va >= ram_offset + size;   // disjoint
}

bool Executor::set_identity_remap(uint32_t va, uint32_t size, uint32_t ram_offset, bool paged) {
    const bool linear = valid_identity_remap(ram_size, va, size, ram_offset);
    const bool fits = size && !((va | size) & 0xFFFFu) && va <= ram_size && size <= ram_size - va;
    if (!linear && !(paged && ram_offset == NO_LINEAR_REMAP && fits)) return false;
    identity_remap_va    = va;
    identity_remap_size  = size;
    identity_remap_ram   = linear ? ram_offset : NO_LINEAR_REMAP;
    identity_remap_paged = paged;
    return true;
}

bool Executor::map_image_pages(uint32_t va, uint32_t pa, uint32_t len) {
    const uint32_t g = map_granule();
    if (!image_paged_ || ((va | pa | len) & (g - 1)) || va - identity_remap_va >= identity_remap_size ||
        len > identity_remap_va + identity_remap_size - va || pa > ram_size || len > ram_size - pa)
        return false;
    for (uint32_t o = 0; o < len; o += GUEST_PAGE_SIZE)
        image_map_[(va - identity_remap_va + o) >> 12] = (pa + o) | 1u;
    host_image_runs(va, va + len);
    return true;
}

void Executor::unmap_image_pages(uint32_t va, uint32_t len) {
    const uint32_t g = map_granule();
    if (!image_paged_ || ((va | len) & (g - 1)) || va - identity_remap_va >= identity_remap_size ||
        len > identity_remap_va + identity_remap_size - va)
        return;
    host_unmap_user(va, len);
    for (uint32_t o = 0; o < len; o += GUEST_PAGE_SIZE) {
        uint32_t& e = image_map_[(va - identity_remap_va + o) >> 12];
        if (e && is_code_page(e & ~0xFFFu)) code_page_written(e & ~0xFFFu);
        e = 0;
    }
}

void Executor::host_image_runs(uint32_t lo, uint32_t hi) {
    const uint32_t g = map_granule();
    if (!user_host_granule()) return;
    auto pa_of = [&](uint32_t v) { return image_map_[(v - identity_remap_va) >> 12]; };
    // A granule whose pages are one aligned run of RAM.
    auto whole = [&](uint32_t v) {
        const uint32_t e = pa_of(v);
        if (!e || ((e & ~0xFFFu) & (g - 1))) return false;
        for (uint32_t o = GUEST_PAGE_SIZE; o < g; o += GUEST_PAGE_SIZE)
            if (pa_of(v + o) != e + o) return false;
        return true;
    };
    for (uint32_t v = lo; v < hi;) {
        if (!whole(v)) { v += g; continue; }
        const uint32_t pa = pa_of(v) & ~0xFFFu;
        uint32_t n = g;
        // Windows unmaps a view whole: one granule each there.
        if (g == GUEST_PAGE_SIZE)
            while (v + n < hi && whole(v + n) && (pa_of(v + n) & ~0xFFFu) == pa + n) n += g;
        if (!host_map_user(v, pa, n) && !image_host_warned_) {
            image_host_warned_ = true;
            xlog::print(xlog::Level::info, "[mem] the window does not map XBE image pages at 0x%08X: "
                        "they take the slow path\n", v);
        }
        v += n;
    }
}

bool Executor::set_unpaged_overlay(uint32_t va, uint32_t size, uint32_t ram_offset) {
    if (!valid_unpaged_overlay(ram_size, va, size, ram_offset)) return false;
    unpaged_overlay_va   = va;
    unpaged_overlay_size = size;
    unpaged_overlay_ram  = ram_offset;
    return true;
}

// Fastmem window layout: guest RAM at PA 0, plus with the RAM aliases the RAM mirror
// at 0x0C000000 (two 64 MB aliases of the first 64 MB) with zero-filled
// memory between the end of RAM and the mirror.  With unpaged aliases, the
// contiguous and write-combined views follow, the one holding the overlay
// (if any) split around it.  An identity remap splits the RAM view at PA 0
// the same way.  Returns the range count.
static int fastmem_layout(uint32_t ram_size, bool ram_aliases, bool unpaged_aliases,
                          uint32_t ov_va, uint32_t ov_size, uint32_t ov_ram,
                          uint32_t rm_va, uint32_t rm_size, uint32_t rm_ram,
                          platform::WindowRange (&out)[platform::MAX_WINDOW_RANGES]) {
    constexpr uint32_t MIRROR_BASE = 0x0C000000u;
    constexpr uint32_t MIRROR_SIZE = 0x04000000u;  // 64 MB
    int n = 0;
    if (unpaged_aliases && rm_size) {
        if (rm_va) out[n++] = { 0, rm_va, 0, true };
        if (rm_ram != Executor::NO_LINEAR_REMAP) out[n++] = { rm_va, rm_size, rm_ram, true };   // else a gap (paged)
        if (rm_va + rm_size < ram_size)
            out[n++] = { uint64_t(rm_va) + rm_size, ram_size - (rm_va + rm_size), uint64_t(rm_va) + rm_size, true };
    } else {
        out[n++] = { 0, ram_size, 0, true };
    }
    if (ram_aliases && ram_size >= MIRROR_SIZE && ram_size <= MIRROR_BASE) {
        if (ram_size < MIRROR_BASE)
            out[n++] = { ram_size, MIRROR_BASE - ram_size, 0, false };
        out[n++] = { MIRROR_BASE,               MIRROR_SIZE, 0, true };
        out[n++] = { MIRROR_BASE + MIRROR_SIZE, MIRROR_SIZE, 0, true };
    }
    if (unpaged_aliases) {  // contiguous and write-combined views of RAM
        for (uint32_t base : { CONTIGUOUS_MEMORY_BASE, WRITE_COMBINED_BASE }) {
            const uint32_t view = base == WRITE_COMBINED_BASE ? write_combined_size(ram_size) : ram_size;
            if (!ov_size || ov_va < base || ov_va - base >= view) {
                out[n++] = { base, view, 0, true };
                continue;
            }
            const uint32_t at = ov_va - base, end = at + ov_size;
            if (at) out[n++] = { base, at, 0, true };
            out[n++] = { ov_va, ov_size, ov_ram, true };
            if (end < view) out[n++] = { uint64_t(base) + end, view - end, end, true };
        }
    }
    return n;
}

bool Executor::init(MmioMap* mmio) {
    if (ram_size == 0 || ram_size > MAX_GUEST_RAM_SIZE || ram_size % RAM_SIZE_GRANULE) {
        xlog::print(xlog::Level::error, "[mem] invalid RAM size 0x%X (multiple of 64 KB, at most 256 MB)\n",
                    ram_size);
        return false;
    }
    if (live_) destroy();  // re-initialisation releases the old state first
    if (unpaged_overlay_size &&
        !valid_unpaged_overlay(ram_size, unpaged_overlay_va, unpaged_overlay_size, unpaged_overlay_ram)) {
        xlog::print(xlog::Level::error, "[mem] invalid unpaged overlay 0x%08X+0x%X -> RAM 0x%08X: ignored\n",
                    unpaged_overlay_va, unpaged_overlay_size, unpaged_overlay_ram);
        unpaged_overlay_size = 0;
    }
    if (identity_remap_size && !(identity_remap_paged && identity_remap_ram == NO_LINEAR_REMAP) &&
        !valid_identity_remap(ram_size, identity_remap_va, identity_remap_size, identity_remap_ram)) {
        xlog::print(xlog::Level::error, "[mem] invalid identity remap 0x%08X+0x%X -> RAM 0x%08X: ignored\n",
                    identity_remap_va, identity_remap_size, identity_remap_ram);
        identity_remap_size = 0;
    }
    live_ = true;
    image_paged_ = identity_remap_paged;
    if (memory_mode == MemoryMode::fastmem) {
        platform::WindowRange ranges[platform::MAX_WINDOW_RANGES];
        // A paged remap starts as a gap of the window, its pages mapped one
        // run at a time; where the window cannot map pages, the remap is
        // linear (if it has RAM for that).
        auto build = [&] {
            int count = fastmem_layout(ram_size, ram_aliases, unpaged_aliases, unpaged_overlay_va,
                                       unpaged_overlay_size, unpaged_overlay_ram, identity_remap_va,
                                       identity_remap_size, image_paged_ ? NO_LINEAR_REMAP : identity_remap_ram,
                                       ranges);
            fastmem_window = platform::alloc_window(ram_size, ranges, count);
        };
        build();
        if (fastmem_window.base && image_paged_ && !platform::window_map_granule(fastmem_window) &&
            identity_remap_ram != NO_LINEAR_REMAP) {
            platform::free_window(fastmem_window);
            fastmem_window = {};
            image_paged_ = false;
            build();
        }
        if (!fastmem_window.base) {
            // Without the 4 GB window, fastmem accesses to MMIO would reach
            // host memory outside it.  Resolve every access through
            // handlers instead.
            xlog::print(xlog::Level::warning, "[mem] no fastmem window: using memory handlers\n");
            memory_mode = MemoryMode::handlers;
        }
    }
    if (fastmem_window.base)
        ram = static_cast<uint8_t*>(fastmem_window.base);
    else
        ram = static_cast<uint8_t*>(platform::alloc_ram(ram_size + RAM_TAIL_SLACK));
    // The physical view: the window's identity range is it, unless remapped.
    phys = ram;
    if (fastmem_window.base && unpaged_aliases && identity_remap_size) {
        phys = static_cast<uint8_t*>(platform::map_backing(fastmem_window));
        if (!phys) {
            xlog::print(xlog::Level::error, "[mem] cannot map the physical RAM view\n");
            phys = ram;
        }
    }
    if (!ram) return false;
    memset(phys, 0, ram_size); // zero-fill (matches Xbox kernel boot); the window may have gaps (paged remap)
    page_traces_.assign(ram_size / GUEST_PAGE_SIZE, {});
    page_dropped_code_.assign(ram_size / GUEST_PAGE_SIZE, {});
    page_next_deps_.assign(ram_size / GUEST_PAGE_SIZE, {});
    data_write_faults_.assign(ram_size / GUEST_PAGE_SIZE, 0);
    self_check_page_.assign(ram_size / GUEST_PAGE_SIZE, 0);
    self_check_pages_ = 0;
    pa_ro_.assign(ram_size / GUEST_PAGE_SIZE, 0);
    check_pool_.clear();
    watch_count_.store(0, std::memory_order_relaxed);  // fresh RAM: no watches
    pending_rearm_.clear();
    builder.hooks = &hooks_;
    builder.tlb_eips = &vwin_tlb_eips_;

    // The NV2A register range (0xFD000000-0xFDFFFFFF) stays unmapped in the
    // fastmem window so every access reaches the device model through the
    // fault handler.  Committing it as plain memory made register writes
    // bypass the device; on Windows that commit never took effect anyway
    // (placeholder ranges can only be replaced through VirtualAlloc2).

    // XERMU_CODE_CACHE_MB=n: a smaller (or larger) code cache, e.g. to test
    // that frequent flushes change no guest state.
    size_t cache_bytes = code_cache_bytes ? code_cache_bytes : CODE_CACHE_BYTES;
    if (const char* env = std::getenv("XERMU_CODE_CACHE_MB"); env && std::atoi(env) > 0)
        cache_bytes = size_t(std::atoi(env)) << 20;
    if (!cc.init(cache_bytes)) return false;

    // Pre-generate shared MMIO slow-path helpers into the helper page.
    // Cycle time (GuestContext::cycle_time): cycle_time_default, unless
    // XERMU_CYCLE_TIME is 1 (on) or 0 (off).
    const char* cycle_env = std::getenv("XERMU_CYCLE_TIME");
    const bool cycle_time = cycle_env && (*cycle_env == '1' || *cycle_env == '0') ? *cycle_env == '1'
                                                                                 : cycle_time_default;
    generate_shared_stubs(cc.helper_page, HELPER_PAGE_BYTES, stubs, cycle_time);
    ibtc_.resize(GuestContext::IBTC_SIZE);
    ibtc_clear();

    ctx = GuestContext{};
    ctx.cycle_time    = cycle_time;
    system_map_.clear();   // fresh machine: nothing in the system region
    user_map_.clear();     // nor in the paged user range
    user_host_maps_.clear();   // went with the old window
    user_host_va_.clear();
    ctx.owner         = this;
    ctx.ibtc          = ibtc_.data();
    ctx.indirect_exit = stubs.indirect_exit;
    ctx.fastmem_base = (uint64_t)(uintptr_t)ram;
    ctx.mmio         = mmio;
    ctx.ram_size     = ram_size;
    ctx.mem_handlers = memory_mode == MemoryMode::handlers;
    ctx.ram_aliases  = ram_aliases;
    ctx.unpaged_aliases = unpaged_aliases;
    ctx.overlay_va   = unpaged_overlay_va;
    ctx.overlay_size = unpaged_aliases ? unpaged_overlay_size : 0;
    ctx.overlay_ram  = unpaged_overlay_ram;
    ctx.remap_va     = identity_remap_va;
    ctx.remap_size   = unpaged_aliases ? identity_remap_size : 0;
    image_map_.assign(identity_remap_size >> 12, 0);
    if (!image_paged_)
        for (uint32_t o = 0; o < identity_remap_size; o += GUEST_PAGE_SIZE)
            image_map_[o >> 12] = (identity_remap_ram + o) | 1u;
    ctx.remap_map    = image_map_.empty() ? nullptr : image_map_.data();
    ctx.phys_base    = (uint64_t)(uintptr_t)phys;
    if (CpuStats::enabled()) {
        if (!stats) stats = std::make_unique<CpuStats>();
        MmioMap::count = true;
        report_cpu_stats(false);   // starts the run (nothing to report yet)
    }
    ctx.stats = stats.get();
    // Loops are linked through budget-checked slots: a loop still returns to
    // the run loop every LINK_BUDGET iterations (or sooner, for the next
    // device tick), with EIP at its start, so the spin heuristics still
    // see it repeat, in chunks instead of single iterations.
    ctx.link_back_edges = true;
    // XERMU_INLINE_IF=0: CLI/STI always as privileged stops (A/B checks).
    if (const char* env = std::getenv("XERMU_INLINE_IF")) inline_if = std::atoi(env) != 0;
    if (const char* env = std::getenv("XERMU_LINK")) link_traces = std::atoi(env) != 0;
    if (const char* env = std::getenv("XERMU_HOST_PAD")) ctx.host_pad = uint8_t(std::atoi(env));
    if (const char* env = std::getenv("XERMU_INSN_TRACE")) {
        if (!std::strcmp(env, "translate"))    insn_trace_ = InsnTrace::translate;
        else if (!std::strcmp(env, "execute")) insn_trace_ = InsnTrace::execute;
    }
    apply_insn_trace();
    ctx.soft_tlb     = &tlb;
    ctx.cr0          = 0x00000011;  // PE=1, ET=1 (protected mode, no paging)
    ctx.eflags       = 0x00000002;  // reserved bit always set
    ctx.virtual_if   = true;
    ctx.halted       = false;
    tlb.flush();

    // Initialize guest FPU state to clean defaults.
    static constexpr uint16_t FPU_CW_INIT  = 0x037F; // all exceptions masked, double precision, round-nearest
    static constexpr uint32_t SSE_MXCSR_INIT = 0x1F80; // all exceptions masked, round-nearest
    memcpy(ctx.guest_fpu + 0, &FPU_CW_INIT, 2);
    memcpy(ctx.guest_fpu + 24, &SSE_MXCSR_INIT, 4);

    // Route host faults from JIT code (MMIO, SMC, #DE, #UD) to this executor.
    if (!fault::attach(*this))
        xlog::print(xlog::Level::error, "[fault] could not install the host fault handler\n");

    return true;
}

void Executor::destroy() {
    if (!live_) return;
    live_ = false;
    if (stats) report_cpu_stats(true);
    fault::detach(*this);

    cc.destroy();
    if (phys && phys != ram) platform::unmap_backing(phys, ram_size);
    phys = nullptr;
    if (vwin_.base) platform::free_window(vwin_);
    vwin_page_.clear();
    vwin_alias_.clear();
    ctx.paged_fastmem = false;
    vwin_checked_ = false;
    if (fastmem_window.base)
        platform::free_window(fastmem_window);
    else if (ram)
        platform::free_ram(ram, ram_size + RAM_TAIL_SLACK);
    ram = nullptr;
}

void Executor::load_guest(uint32_t pa, const void* src, size_t size) {   // by physical address
    assert(pa + size <= ram_size);
    prepare_host_write(pa, uint32_t(size));
    memcpy(phys + pa, src, size);
}

void Executor::prepare_host_write(uint32_t pa, uint32_t size) {
    if (!size || pa >= ram_size) return;
    if (size > ram_size - pa) size = ram_size - pa;
    // Pending GPU work that reads these pages runs first, as a store from
    // JIT code would (gpu_flush): HLE (NtReadFile's buffer) and C helpers
    // write here.  A device thread's write has no CPU-thread point to run
    // the pusher at, and does not (write watches only note it).
    if (on_cpu_thread()) gpu_flush_before_store(pa, size);
    const uint32_t page_start = pa & GUEST_PAGE_MASK;
    const uint32_t page_end   = uint32_t(((uint64_t)pa + size + GUEST_PAGE_SIZE - 1) & GUEST_PAGE_MASK);
    // A page already queued by another thread is writable and needs no
    // second entry.
    const bool cpu_thread = on_cpu_thread();
    for (uint32_t p = page_start; p != page_end; p += GUEST_PAGE_SIZE) {
        ram_host_write(p);
        if (is_code_page(p) && (cpu_thread || !page_pending(p)))
            code_page_written(p);
    }
}

// An entry matches only an EIP whose low bits equal its index; these never do.
void Executor::ibtc_clear() {
    ++ff_epoch_;
    if (stats) stats->add(CpuStats::IBTC_CLEAR);
    for (uint32_t i = 0; i < ibtc_.size(); ++i)
        ibtc_[i] = { (i + 1) & (GuestContext::IBTC_SIZE - 1) ? i + 1 : GuestContext::IBTC_SIZE, 0, nullptr };
}

void Executor::add_hook(uint32_t eip) {
    hooks_.insert(eip);
    reset_translations();  // code may already continue into it
}

bool Executor::remove_hook(uint32_t eip) {
    if (!hooks_.erase(eip)) return false;
    reset_translations();
    return true;
}

void Executor::sync_nm() {
    constexpr uint32_t CR0_MP = 0x2u, CR0_TS = 0x8u;
    const bool ts = (ctx.cr0 & CR0_TS) != 0;
    ctx.nm_trap = ts;
    ctx.nm_wait = ts && (ctx.cr0 & CR0_MP);
    if (ts && !ctx.nm_checks) {
        ctx.nm_checks = true;
        reset_translations();
    }
}

void Executor::reset_translations() {
    if (stats) stats->add(CpuStats::TRANSLATION_RESET);
    // Keep where the traces' code was (page_dropped_code_), before the trace
    // cache and arena drop them: every trace on the page's list, as
    // code_overlaps counts them; merged, so repeated resets do not grow the
    // lists.
    for (size_t n = 0; n < page_traces_.size(); ++n) {
        auto& list = page_traces_[n];
        if (list.empty()) continue;
        auto& ranges = page_dropped_code_[n];
        for (const Trace* t : list) {
            uint32_t lo, hi;
            trace_code_on_page(t, uint32_t(n) << 12, lo, hi);
            ranges.emplace_back(lo, hi);
        }
        list.clear();
        std::sort(ranges.begin(), ranges.end());
        size_t k = 0;
        for (size_t i = 0; i < ranges.size(); ++i) {
            if (k && ranges[i].first <= ranges[k - 1].second)
                ranges[k - 1].second = std::max(ranges[k - 1].second, ranges[i].second);
            else
                ranges[k++] = ranges[i];
        }
        ranges.resize(k);
    }
    for (auto& deps : page_next_deps_) deps.clear();
    ibtc_clear();
    link_miss_clear();
    tcache.clear();
    step_traces_.clear();
    cc.reset();
    mmio_thunks_.clear();
    arena.reset();
    check_pool_.clear();
}

void Executor::unlink_all() {
    ibtc_clear();
    link_miss_clear();
    for (size_t i = 0; i < arena.used; ++i) {
        Trace& t = arena.pool[i];
        for (int j = 0; j < t.num_links; ++j) {
            auto& lk = t.links[j];
            if (lk.linked) {
                int32_t zero = 0;
                memcpy(lk.jmp_rel32, &zero, 4);
                lk.linked = false;
            }
        }
    }
}

void Executor::unlink_virtual_page(uint32_t va) {
    std::vector<uint32_t> eips;
    // The page's traces, and those of the page before whose last
    // instruction continues on it.
    for (const uint32_t page : { va >> 12, (va >> 12) - 1 }) {
        auto* pt = tcache.page_map[page & TraceCache::L1_MASK];
        if (!pt) continue;
        const bool spill_only = page != va >> 12;
        for (Trace* t : pt->slots)
            if (t && t->valid && (t->guest_eip >> 12) == page && (!spill_only || t->spill_pa != ~0u))
                eips.push_back(t->guest_eip);
    }
    if (!eips.empty()) {
        unlink_targets(eips);
        ibtc_clear();
    }
}

bool Executor::mapping_current(const Trace* t) const {
    if (!paging_enabled()) return true;
    const uint32_t pa = walk_va(t->guest_eip, false);
    return pa != ~0u && (pa & GUEST_PAGE_MASK) == (t->code_pa & GUEST_PAGE_MASK) && spill_current(t);
}

bool Executor::spill_current(const Trace* t) const {
    if (t->spill_pa == ~0u || !paging_enabled()) return true;
    const uint32_t pa = walk_va((t->guest_eip | 0xFFFu) + 1, false);
    return pa != ~0u && (pa & GUEST_PAGE_MASK) == t->spill_pa;
}

void Executor::exit_after_current_insn(Trace* t, const uint8_t* rip) {
    if (!t->insn_map || rip < t->host_code) return;
    const uint32_t off = uint32_t(rip - t->host_code);
    uint32_t i = 0;  // index of the first instruction starting after rip
    while (i < t->num_insns && uint32_t(t->insn_map[i]) <= off) ++i;
    if (i == 0 || i >= t->num_insns) return;  // the trace ends after this one anyway
    const uint32_t next_eip = t->guest_eip + uint32_t(t->insn_map[i] >> 32);
    uint8_t* next_host = t->host_code + uint32_t(t->insn_map[i]);

    // Stub: MOV dword [R13 + next_eip], imm32; JMP exception_exit
    // (which saves the guest registers and returns to the run loop).
    uint8_t* stub = cc.alloc_thunk(16);
    if (!stub) return;
    Emitter s(stub, 16);
    x64::mov_imm32(s, x64::mem(x64::R13, CTX_NEXT_EIP), next_eip);
    s.emit8(0xE9);
    Emitter::patch_rel32(s.reserve_rel32(), stubs.exception_exit);
    // The rest of the trace is dead: overwrite the next instruction.
    next_host[0] = 0xE9;
    Emitter::patch_rel32(next_host + 1, stub);
}

// ---------------------------------------------------------------------------
// Block linking helpers.
// ---------------------------------------------------------------------------

// Try to patch each unlinked exit of `t` to its target trace if present
// in the trace cache (and still mapped at that address).  Backward edges are
// only linked through budget-checked slots, so loops still return to the
// run loop for interrupts and device ticks.
void Executor::try_link_trace(Trace* t) {
    for (int i = 0; i < t->num_links; ++i) {
        auto& lk = t->links[i];
        if (lk.linked) continue;

        // Backward edges (loops) may only be linked through a budget-checked
        // slot, which still returns to the run loop after ctx.link_budget
        // iterations (interrupts, ticks, exit requests).
        if (lk.target_eip <= t->guest_eip && !lk.budgeted) continue;

        Trace* target = tcache.lookup(lk.target_eip);
        if (!target || !target->valid || target->self_check || target->countdown == 2 ||
            !mapping_current(target)) continue;
        if (is_hooked(lk.target_eip)) continue;

        // Patch the JMP rel32 to jump directly to the target's host_code.
        Emitter::patch_rel32(lk.jmp_rel32, target->host_code);
        lk.linked = true;
        ++ff_epoch_;
    }
}

// Whether the trace is exactly a countdown delay loop on a stack slot:
//     mov r32, [esp+d] ; dec r32 ; mov [esp+d], r32 ; jnz <start>
// (d is 0 in the short [esp] form).  `disp` receives d.
bool Executor::stack_countdown(const uint8_t* c, uint32_t len, int8_t& disp) {
    // mov r32, [esp+d8] = 8B /r with mod 01, r/m 100, SIB 24; [esp] = mod 00.
    uint32_t i = 0;
    if (len < 9 || c[0] != 0x8B) return false;
    const uint8_t modrm = c[1];
    const unsigned reg = (modrm >> 3) & 7;
    if (reg == 4 || c[2] != 0x24 || (modrm & 7) != 4) return false;  // not ESP itself
    if ((modrm & 0xC0) == 0x40) { disp = int8_t(c[3]); i = 4; }
    else if ((modrm & 0xC0) == 0x00) { disp = 0; i = 3; }
    else return false;
    if (c[i] != 0x48 + reg) return false;                          // dec r32
    ++i;
    if (c[i] != 0x89 || c[i + 1] != modrm || c[i + 2] != 0x24) return false;  // mov [esp+d], r32
    i += 3;
    if ((modrm & 0xC0) == 0x40) { if (int8_t(c[i]) != disp) return false; ++i; }
    if (c[i] != 0x75 || i + 2 != len) return false;                 // jnz rel8, the last insn
    return uint32_t(i + 2) + uint32_t(int32_t(int8_t(c[i + 1]))) == 0;  // back to the start
}

// Link the exit whose slot is `slot` (the one the last dispatch left
// through, in whichever trace) to `to`, just looked up or built at its
// target and so known to be current, under the rules of try_link_trace.
bool Executor::link_slot_to(uint8_t* slot, Trace* to) {
    if (to->self_check || to->countdown == 2) return false;   // never linked into
    Trace* from = arena.containing(slot);
    if (!from || !from->valid) return false;
    for (int i = 0; i < from->num_links; ++i) {
        auto& lk = from->links[i];
        if (lk.jmp_rel32 != slot) continue;
        if (lk.linked || lk.target_eip != to->guest_eip) return false;
        if (lk.target_eip <= from->guest_eip && !lk.budgeted) return false;
        if (is_hooked(lk.target_eip)) return false;
        Emitter::patch_rel32(lk.jmp_rel32, to->host_code);
        lk.linked = true;
        ++ff_epoch_;
        return true;
    }
    return false;
}

// Before invalidating a trace, unlink every trace that has a JMP patched
// into this trace's host_code.  We scan all traces in the arena — this is
// rare (only on SMC) so the O(N) scan is acceptable.
void Executor::unlink_targets(const std::vector<uint32_t>& eips) {
    ++ff_epoch_;
    link_miss_clear();
    for (size_t i = 0; i < arena.used; ++i) {
        Trace& src = arena.pool[i];
        if (!src.valid) continue;
        for (int j = 0; j < src.num_links; ++j) {
            auto& lk = src.links[j];
            if (!lk.linked) continue;
            for (uint32_t eip : eips) {
                if (lk.target_eip != eip) continue;
                // Reset JMP rel32 to 0: fall through to the exit stub.
                int32_t zero = 0;
                memcpy(lk.jmp_rel32, &zero, 4);
                lk.linked = false;
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// I/O port dispatch
// ---------------------------------------------------------------------------

bool Executor::register_io_range(uint16_t first, uint32_t count, IoReadFn read,
                                 IoWriteFn write, void* user, uint32_t cost) {
    io_ports.push_back({ first, count, read, write, user, cost });
    return true;
}

uint32_t Executor::io_cost(uint16_t port, unsigned size) const {
    for (const IoPortEntry& e : io_ports)
        if (uint32_t(port - e.first) < e.count && (e.read || e.write)) {
            if (e.cost_fn) return e.cost_fn(port, size, e.cost_user);
            return e.cost == IO_COST_DEFAULT ? io_cost_default : e.cost;
        }
    return io_cost_default;
}

// Port I/O and MMIO take bus time: the device clock moves on by it (the
// ticks it crosses fire here, after the access, before the next
// instruction).  steps, the instruction budget, does not.
void Executor::charge_io_steps() {
    if (!io_steps_) return;
    const uint64_t io = io_steps_;
    io_steps_ = 0;
    io_steps_total += io;
    if (!tick_period) return;
    uint64_t tc = uint64_t(tick_counter) + io;
    for (; tc >= tick_period; tc -= tick_period) {
        fire_tick();
        ++ff_epoch_;
    }
    tick_counter = uint32_t(tc);
}

bool Executor::set_io_cost_fn(uint16_t first, IoCostFn fn, void* user) {
    for (IoPortEntry& e : io_ports)
        if (e.first == first) {
            e.cost_fn = fn;
            e.cost_user = user;
            return true;
        }
    return false;
}

bool Executor::unregister_io(uint16_t first) {
    for (size_t i = 0; i < io_ports.size(); ++i) {
        if (io_ports[i].first == first) {
            io_ports.erase(io_ports.begin() + i);
            return true;
        }
    }
    return false;
}

void Executor::set_insn_trace(InsnTrace mode) {
    insn_trace_ = mode;
    apply_insn_trace();
    // Traces built in the previous mode (linked, or several instructions
    // long, or already logged) must be built again.
    if (ram) flush_translations();
}

void Executor::apply_insn_trace() {
    builder.log_insns = insn_trace_ == InsnTrace::translate;
    builder.max_insns = insn_trace_ == InsnTrace::execute ? 1 : 512;
    builder.follow    = insn_trace_ != InsnTrace::execute;
    ctx.link_back_edges = insn_trace_ != InsnTrace::execute;
}

void Executor::log_executed_insn() {
    if (!xlog::enabled(xlog::Level::info)) return;
    uint8_t bytes[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
    uint32_t len = 0;
    for (; len < sizeof bytes; ++len) {
        const uint32_t va = ctx.eip + len;
        const uint32_t pa = paging_enabled() ? translate_va(va, false) : unpaged_alias(ctx, va);
        if (pa == ~0u) break;
        if (pa < ram_size)  bytes[len] = phys[pa];
        else if (ctx.mmio)  bytes[len] = uint8_t(ctx.mmio->read(pa, 1));
        else break;
    }
    static const ZydisDecoder dec = [] { ZydisDecoder d; init_guest_decoder(d); return d; }();
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    char text[160];
    GuestBytes gb;
    const GuestDecode gd = decode_guest(dec, bytes, len, insn, ops, &gb);
    if (gd == GuestDecode::undecodable)
        std::snprintf(text, sizeof text, "%08X  (undecodable)", ctx.eip);
    else
        format_guest_insn(text, sizeof text, ctx.eip, gb.raw, insn, ops);
    if (gd == GuestDecode::not_p3)
        std::snprintf(text + std::strlen(text), sizeof text - std::strlen(text), "  (#UD: not on the guest CPU)");
    xlog::print(xlog::Level::info,
                "[insn] %-72s EAX=%08X ECX=%08X EDX=%08X EBX=%08X ESP=%08X EBP=%08X ESI=%08X EDI=%08X EFL=%08X\n",
                text, ctx.gp[GP_EAX], ctx.gp[GP_ECX], ctx.gp[GP_EDX], ctx.gp[GP_EBX],
                ctx.gp[GP_ESP], ctx.gp[GP_EBP], ctx.gp[GP_ESI], ctx.gp[GP_EDI], ctx.eflags);
}

void Executor::flush_translations() {
    for (uint32_t page = 0; page < ram_size; page += GUEST_PAGE_SIZE)
        if (is_code_page(page)) invalidate_code_page(page);
    // RAM may have been replaced wholesale (a snapshot): every page a host
    // cache watched counts as written.
    for (uint32_t n = 0; n < RAM_PAGES; ++n)
        if (ram_watched_[n].load(std::memory_order_relaxed) || ram_write_gen_[n].load(std::memory_order_relaxed))
            ram_write_gen_[n].fetch_add(1, std::memory_order_acq_rel);
    tlb_flush_all();
    reset_translations();
}

uint32_t Executor::io_read(uint16_t port, unsigned size) {
    for (const IoPortEntry& e : io_ports) {
        if (uint32_t(port - e.first) < e.count && e.read)
            return e.read(port, size, e.user);
    }
    xlog::print(xlog::Level::warning, "[io] unhandled read  port=%04X size=%u\n", port, size);
    return 0xFFFFFFFFu;
}

void Executor::io_write(uint16_t port, uint32_t val, unsigned size) {
    for (const IoPortEntry& e : io_ports) {
        if (uint32_t(port - e.first) < e.count && e.write) {
            e.write(port, val, size, e.user);
            return;
        }
    }
    xlog::print(xlog::Level::warning, "[io] unhandled write port=%04X val=%08X size=%u\n",
            port, val, size);
}

// ---------------------------------------------------------------------------
// Interrupt / exception delivery through the IDT.
//
// Reads the gate descriptor from the guest IDT, pushes an interrupt frame
// (EFLAGS, CS, EIP, and optionally an error code) onto the guest stack,
// clears IF for interrupt gates, and sets ctx.eip to the handler.
//
// Gate descriptor layout (32-bit protected mode, 8 bytes):
//   [0..1]  offset bits 0-15
//   [2..3]  segment selector
//   [4]     reserved (0)
//   [5]     type & attributes: P(1) DPL(2) 0(1) gate_type(4)
//           gate_type: 0xE = 32-bit interrupt gate (clears IF)
//                      0xF = 32-bit trap gate (leaves IF unchanged)
//   [6..7]  offset bits 16-31
// ---------------------------------------------------------------------------

void Executor::deliver_interrupt(uint8_t vector, uint32_t return_eip,
                                  bool has_error, uint32_t error_code) {
    ++ff_epoch_;
    // HLE without an IDT: CPU exceptions go to the HLE kernel's dispatcher,
    // except the #PF a title with its own handler takes (hle_paging): gate
    // 14 of the IDT the HLE shows it.
    uint32_t idt_base = ctx.idtr_base, idt_limit = ctx.idtr_limit;
    if (idt_limit == 0 && vector == 14 && hle_idt_base) { idt_base = hle_idt_base; idt_limit = 0x7FF; }
    else if (hle_exception && ctx.idtr_limit == 0 && vector < 32 &&
             hle_exception(*this, vector, return_eip, has_error ? error_code : 0, hle_user))
        return;
    uint32_t idt_offset = (uint32_t)vector * 8;
    if (idt_offset + 7 > idt_limit) {
        xlog::print(xlog::Level::error, "[exec] IDT vector %u exceeds limit (%u) at EIP=0x%08X\n",
                vector, idt_limit, return_eip);
        ctx.halted = true;
        return;
    }

    uint32_t desc_addr = idt_base + idt_offset;
    uint32_t desc_pa = desc_addr;
    if (paging_enabled()) {
        desc_pa = translate_va(desc_addr, false);
        if (desc_pa == ~0u) {
            // Diagnostic: dump PDE for the failing VA.
            uint32_t pdi = (desc_addr >> 22) & 0x3FF;
            uint32_t pde_pa = (ctx.cr3 & 0xFFFFF000u) + pdi * 4;
            uint32_t pde = 0;
            if (in_ram(pde_pa, 4))
                memcpy(&pde, phys + pde_pa, 4);
            xlog::print(xlog::Level::error, "[exec] IDT descriptor VA %08X page fault (vector=%u CR2=%08X CR3=%08X PDE[%03X]=%08X)\n",
                    desc_addr, vector, ctx.cr2, ctx.cr3, pdi, pde);
            ctx.halted = true;
            return;
        }
    }
    if (!in_ram(desc_pa, 8)) {
        xlog::print(xlog::Level::error, "[exec] IDT descriptor PA %08X out of range\n", desc_pa);
        ctx.halted = true;
        return;
    }

    // Parse gate descriptor.
    uint16_t offset_lo, selector, offset_hi;
    uint8_t  type_attr;
    memcpy(&offset_lo, phys + desc_pa + 0, 2);
    memcpy(&selector,  phys + desc_pa + 2, 2);
    memcpy(&type_attr, phys + desc_pa + 5, 1);
    memcpy(&offset_hi, phys + desc_pa + 6, 2);

    if (!(type_attr & 0x80)) {
        xlog::print(xlog::Level::error, "[exec] IDT vector %u not present (type_attr=0x%02X desc_pa=0x%08X return_eip=0x%08X current_eip=0x%08X)\n",
                vector, type_attr, desc_pa, return_eip, ctx.eip);
        // Dump 8 bytes of the IDT entry
        uint8_t idt_bytes[8];
        memcpy(idt_bytes, phys + desc_pa, 8);
        xlog::print(xlog::Level::error, "[exec] IDT[%u] bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                vector, idt_bytes[0], idt_bytes[1], idt_bytes[2], idt_bytes[3],
                idt_bytes[4], idt_bytes[5], idt_bytes[6], idt_bytes[7]);
        ctx.halted = true;
        return;
    }

    uint32_t handler = ((uint32_t)offset_hi << 16) | offset_lo;

    // Push interrupt frame: EFLAGS, CS, EIP (and optionally error code).
    // Merge virtual_if into the saved EFLAGS so IRETD can restore it.
    uint32_t saved_eflags = (ctx.eflags & ~(0x300u | GUEST_VFLAGS))
                          | (ctx.virtual_if ? 0x200u : 0u)
                          | (ctx.guest_tf ? 0x100u : 0u)
                          | ctx.guest_vflags
                          | 0x02u;  // bit 1 always set
    uint32_t esp = ctx.gp[GP_ESP];

    // Stack bounds check: if ESP is too low to push the interrupt frame
    // (12-16 bytes), halt to prevent infinite fault loops.
    // When paging is enabled, ESP is a VA — only check for near-zero wrap.
    // Unpaged, the frame's RAM is where ESP's view puts it (the HLE's
    // system region maps stacks there).
    // From CPL 3 (only software that enters user mode: Xbox Linux), the
    // handler runs on the TSS's ring-0 stack (SS0:ESP0) and the frame also
    // holds the interrupted SS:ESP and CS; a #PF says it was a user access
    // (error code bit 2).  Ring-0 code keeps the frame it always had.
    const bool from_user = (ctx.cs_sel & 3) != 0;
    uint32_t user_ss = 0, user_esp = 0;
    if (from_user) {
        uint32_t esp0 = 0, ss0 = 0;
        const uint32_t tss = load_segment_base(ctx.tr_sel);
        uint32_t tpa = paging_enabled() ? translate_va(tss + 4, false) : tss + 4;
        if (tss == 0 || tpa == ~0u || !in_ram(tpa, 8)) {
            xlog::print(xlog::Level::error, "[exec] no ring-0 stack in the TSS (TR=%04X) for vector %u from CPL 3\n",
                        ctx.tr_sel, vector);
            ctx.halted = true;
            return;
        }
        memcpy(&esp0, phys + tpa, 4);
        memcpy(&ss0, phys + tpa + 4, 4);
        user_ss = ctx.ss_sel; user_esp = ctx.gp[GP_ESP];
        esp = esp0;
        ctx.ss_sel = (uint16_t)ss0;
        if (vector == 14) error_code |= 4;
    }
    uint32_t frame_size = (has_error ? 16 : 12) + (from_user ? 8 : 0);
    if (esp < frame_size || (!paging_enabled() && unpaged_alias(ctx, esp - frame_size) >= ram_size)) {
        xlog::print(xlog::Level::error, "[exec] stack overflow delivering vector %u (ESP=0x%08X)\n",
                vector, esp);
        ctx.halted = true;
        return;
    }

    auto push32 = [&](uint32_t val) {
        esp -= 4;
        uint32_t pa = unpaged_alias(ctx, esp);
        if (paging_enabled()) {
            pa = translate_va(esp, true);
            if (pa == ~0u) return; // page fault during push
        }
        if (pa < ram_size) memcpy(phys + pa, &val, 4);
    };

    if (from_user) {
        push32(user_ss);
        push32(user_esp);
    }
    push32(saved_eflags);
    push32(from_user ? (uint32_t)ctx.cs_sel : (uint32_t)selector);
    push32(return_eip);
    if (from_user) {
        ctx.cs_sel = selector & ~3u;
        inline_if_cpl0_ = inline_if;
    }

    if (has_error) {
        push32(error_code);
    }

    ctx.gp[GP_ESP] = esp;

    // Every gate clears TF; an interrupt or exception taken during a
    // single-stepped instruction replaces its #DB (BOUNDARY_TF_TRAP).
    ctx.guest_tf = 0;
    boundary_flags_ &= uint8_t(~BOUNDARY_TF_TRAP);

    // Clear IF for interrupt gates (type nibble == 0xE); trap gates (0xF) leave IF.
    if ((type_attr & 0x0F) == 0x0E) {
        ctx.virtual_if = false;
    }

    ctx.eip = handler;
}



// ---------------------------------------------------------------------------
// Run loop
// ---------------------------------------------------------------------------

void Executor::log_guest_state(xlog::Level level, const char* what) {
    if (!xlog::enabled(level)) return;
    const GuestContext& c = ctx;
    xlog::print(level, "[exec] %s at EIP=%08X\n", what, c.eip);
    xlog::print(level, "[exec]   EAX=%08X ECX=%08X EDX=%08X EBX=%08X\n",
                c.gp[GP_EAX], c.gp[GP_ECX], c.gp[GP_EDX], c.gp[GP_EBX]);
    xlog::print(level, "[exec]   ESP=%08X EBP=%08X ESI=%08X EDI=%08X EFLAGS=%08X\n",
                c.gp[GP_ESP], c.gp[GP_EBP], c.gp[GP_ESI], c.gp[GP_EDI], c.eflags);
    xlog::print(level, "[exec]   CR0=%08X CR3=%08X IDTR=%08X/%04X\n",
                c.cr0, c.cr3, c.idtr_base, c.idtr_limit);
    auto phys = [&](uint32_t va) { return paging_enabled() ? translate_va(va, false) : unpaged_alias(ctx, va); };
    const uint32_t code = phys(c.eip);
    if (code != ~0u && in_ram(code, 16)) {
        xlog::print(level, "[exec]   code:");
        for (int i = 0; i < 16; ++i) xlog::print(level, " %02X", this->phys[code + i]);
        xlog::print(level, "\n");
    }
    const uint32_t stack = phys(c.gp[GP_ESP]);
    if (stack != ~0u && in_ram(stack, 32)) {
        xlog::print(level, "[exec]   stack:");
        for (int i = 0; i < 8; ++i) {
            uint32_t v;
            memcpy(&v, this->phys + stack + i * 4, 4);
            xlog::print(level, " %08X", v);
        }
        xlog::print(level, "\n");
    }
    xlog::print(level, "[exec]   recent traces (oldest first):\n");
    for (size_t i = 0; i < history_.size(); ++i) {
        const HistoryEntry& h = history_[(history_pos_ + i) % history_.size()];
        if (h.eip == 0 && h.esp == 0) continue;
        xlog::print(level, "[exec]     EIP=%08X ESP=%08X EBP=%08X\n", h.eip, h.esp, h.ebp);
    }
}

// Which memory accesses the instructions in [code, code + len) make
// (explicit or implicit operands; LEA and NOP-style operands do not count).
// The spin heuristics only fast-forward loops that do not store (a loop that
// stores is doing work), and set a counter register only in loops that do
// not touch memory at all (a loop that reads, like strlen, exits on what it
// reads).  Undecodable code, and code a Pentium III would not run (#UD),
// counts as both.
struct MemoryUse { bool reads = false, writes = false; };
static MemoryUse code_memory_use(const uint8_t* code, uint32_t len) {
    static const ZydisDecoder dec = [] { ZydisDecoder d; init_guest_decoder(d); return d; }();
    MemoryUse use;
    for (uint32_t off = 0; off < len;) {
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (decode_guest(dec, code + off, len - off, insn, ops) != GuestDecode::ok)
            return { true, true };
        for (int i = 0; i < insn.operand_count; ++i) {
            if (ops[i].type != ZYDIS_OPERAND_TYPE_MEMORY || ops[i].mem.type != ZYDIS_MEMOP_TYPE_MEM)
                continue;
            if (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_READ)  use.reads = true;
            if (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) use.writes = true;
        }
        off += insn.length;
    }
    return use;
}

// The guest's x87/SSE state is loaded for the whole outermost run(): the
// host state is saved, the guest image loaded and the host MXCSR restored
// (dispatch_trace switches MXCSR and XMM0-7 per trace).  On the way out the
// guest's x87 part goes back into its image (MXCSR and XMM0-7 are already
// there) and the host state is restored.  Between traces the run loop and
// device callbacks therefore see the guest's x87 registers: compiled x86-64
// code does not use x87 (no long double here).
#if defined(__x86_64__) || defined(_M_X64)
#define XERMU_HOST_FPU_SWITCH 1
struct FpuScope {
    Executor& x;
    bool outer;
    explicit FpuScope(Executor& e) : x(e), outer(e.fpu_depth_++ == 0) {
        if (!outer) return;
        fx_save(x.ctx.host_fpu);
        fx_restore(x.ctx.guest_fpu);
        uint32_t host_mxcsr;
        std::memcpy(&host_mxcsr, x.ctx.host_fpu + 24, 4);
        set_mxcsr(host_mxcsr);
    }
    ~FpuScope() {
        --x.fpu_depth_;
        if (!outer) return;
        alignas(16) uint8_t now[512];
        fx_save(now);
        std::memcpy(x.ctx.guest_fpu, now, 24);              // FCW..FDS
        std::memcpy(x.ctx.guest_fpu + 32, now + 32, 128);    // ST0-ST7
        fx_restore(x.ctx.host_fpu);
    }
    static void fx_save(uint8_t* p) {
#if defined(_MSC_VER)
        _fxsave(p);   // the 32-bit image layout, like the guest's
#else
        __asm__ volatile("fxsave %0" : "=m"(*reinterpret_cast<uint8_t(*)[512]>(p)));
#endif
    }
    static void fx_restore(const uint8_t* p) {
#if defined(_MSC_VER)
        _fxrstor(p);
#else
        __asm__ volatile("fxrstor %0" : : "m"(*reinterpret_cast<const uint8_t(*)[512]>(p)));
#endif
    }
    static void set_mxcsr(uint32_t v) {
#if defined(_MSC_VER)
        _mm_setcsr(v);
#else
        __asm__ volatile("ldmxcsr %0" : : "m"(v));
#endif
    }
};

#else
// No x86 host FPU to switch (see dispatch_trace above): guest_fpu holds the
// whole guest state at all times.
struct FpuScope {
    explicit FpuScope(Executor&) {}
};
#endif

// Marks the calling thread as this executor's CPU thread for run().
// Inside run() the x87 registers live in the host FPU (MXCSR and XMM0-7 are
// in guest_fpu between traces); outside, guest_fpu holds everything.
void Executor::save_fpu_state(uint8_t* image) {
#ifdef XERMU_HOST_FPU_SWITCH
    if (fpu_depth_ > 0) {
        alignas(16) uint8_t now[512];
        FpuScope::fx_save(now);
        std::memcpy(ctx.guest_fpu, now, 24);              // FCW..FDS
        std::memcpy(ctx.guest_fpu + 32, now + 32, 128);   // ST0-ST7
    }
#endif
    std::memcpy(image, ctx.guest_fpu, 512);
}

void Executor::load_fpu_state(const uint8_t* image) {
    std::memcpy(ctx.guest_fpu, image, 512);
#ifdef XERMU_HOST_FPU_SWITCH
    if (fpu_depth_ > 0) {
        // Load only the x87 part: keep the host's MXCSR and XMM registers.
        alignas(16) uint8_t now[512];
        FpuScope::fx_save(now);
        std::memcpy(now, image, 24);
        std::memcpy(now + 32, image + 32, 128);
        FpuScope::fx_restore(now);
    }
#endif
}

struct CpuThreadScope {
    Executor& x;
    const Executor* outer;
    explicit CpuThreadScope(Executor& e) : x(e), outer(Executor::tl_cpu_executor) {
        Executor::tl_cpu_executor = &e;
        e.running_.fetch_add(1, std::memory_order_acq_rel);
    }
    ~CpuThreadScope() {
        x.running_.fetch_sub(1, std::memory_order_acq_rel);
        Executor::tl_cpu_executor = outer;
    }
};

RunExit Executor::run(uint32_t entry_eip, uint64_t max_steps) {
    CpuThreadScope cpu_thread(*this);
    FpuScope fpu(*this);
    inline_if_cpl0_ = inline_if && !(ctx.cs_sel & 3u);
    if (!vwin_checked_) {   // after the machine set up (an HLE handler or not)
        vwin_checked_ = true;
        vwin_init();
    }
    // Guest MMIO accesses on this thread cost device time (charged with the
    // port I/O after each dispatch).
    struct MmioSteps {
        uint64_t* saved;
        explicit MmioSteps(uint64_t* s) : saved(MmioMap::tl_steps) { MmioMap::tl_steps = s; }
        ~MmioSteps() { MmioMap::tl_steps = saved; }
    } mmio_steps(&io_steps_);
    // MmioMap::read/write add the access's cost to io_steps_ before enter.
    trace_time_hook_ = { [](void* u) {
                             auto* x = static_cast<Executor*>(u);
                             x->trace_time_enter(0);
                         },
                         [](void* u) {
                             auto* x = static_cast<Executor*>(u);
                             x->trace_time_leave();
                             x->mmio_after_access();
                             x->trace_io_mark_ = x->io_steps_;
                         }, this };
    ctx.eip    = entry_eip;
    ctx.halted = false;
    sync_nm();

    uint64_t steps = 0;
    Trace* prev_trace = nullptr;
    uint8_t* prev_exit_slot = nullptr;  // the static exit the last dispatch took

    // Spin-loop detection: if the same trace is executed many times in a row,
    // scan for CMP immediate and fast-forward the counter register.
    uint32_t spin_eip    = 0;
    uint32_t spin_count  = 0;
    uint32_t spin_iters  = 0;   // loop iterations since the last evaluation
    uint32_t spin_regs[8] = {};  // registers one iteration before the threshold
    uint32_t stale_eip   = 0;   // tracks repeated spin triggers at same addr
    uint32_t stale_count = 0;
    static constexpr uint32_t SPIN_THRESHOLD = 16;

    RunExit result = RunExit::halted;
    bool yield_pending = false;  // set by the HLE spin heuristics below

    // Polling loops (see poll_fast_forward): the state at the last poll of
    // a candidate loop, and what the dispatches since then were.
    struct PollState {
        uint32_t gp[8], eflags, epoch, tick_epoch;
        bool     vif;
        uint64_t steps;
        uint32_t ticks;
        uint32_t spin[7];   // the spin heuristics' state
    };
    struct PollWatch {
        uint32_t  eip = 0;          // the poll's IN, or a CLI / STI (0: no candidate)
        bool      at_in = false;    // anchored at an IN (wins over a CLI / STI)
        PollState at{};
        uint64_t  seq = 0;          // hash of the dispatches since that poll
        uint32_t  seq_n = 0;
        bool      have_prev = false;  // the previous iteration's shape
        uint64_t  prev_seq = 0, prev_dsteps = 0;
        uint32_t  prev_dticks = 0;
        // The last skip: where it left the loop, and the proven iteration's
        // steps, ticks and instructions (poll_path_).
        bool      skip_valid = false;
        PollState skip_at{};
        uint64_t  skip_dsteps = 0, skip_path = 0;
        uint32_t  skip_dticks = 0;
    } poll;
    // Anchors: an IN of a pure port (add_pure_io_read), or a CLI / STI,
    // the latter only under a guest kernel (an HLE kernel has no idle loop
    // of its own, and its titles keep the stops free of the check).
    const bool poll_ff = spin_fast_forward && poll_fast_forward && (!pure_io_.empty() || !hle_handler);
    // The registers, flags, IF and the spin heuristics' state.
    auto same_poll_state = [](const PollState& a, const PollState& b) {
        return a.eflags == b.eflags && a.vif == b.vif && std::memcmp(a.gp, b.gp, sizeof a.gp) == 0 &&
               std::memcmp(a.spin, b.spin, sizeof a.spin) == 0;
    };
    auto poll_mix = [&](uint64_t v) { poll.seq = (poll.seq ^ v) * 0x100000001B3ull; ++poll.seq_n; };
    // At a privileged stop that did not halt.  A loop iteration (poll to
    // poll at the same IN) is skipped when the last one came back to the
    // same state (registers, flags, IF, the spin heuristics' state), nothing
    // in it could change the next one (ff_epoch_), it had the same shape
    // (dispatches, links, steps) as the one before, so that the executor's
    // own state (links, IBTC) is settled too, and poll_iteration_repeats()
    // shows that it stores nothing new.  Whole iterations are then counted
    // as run, up to the last one that ends before the next device tick and
    // the step limit; the rest run for real.
    auto poll_point = [&](uint32_t pe) {
        if (last_priv_ == PrivKind::other) {
            ++ff_epoch_;
            poll = PollWatch{};
            return;
        }
        // The loop's anchor: its IN; in a loop without one, a CLI or STI
        // (an idle loop polling RAM with an interrupt window).  An IN found
        // later takes over from a CLI / STI anchor.
        const bool is_in = last_priv_ == PrivKind::pure_in;
        // A CLI / STI anchor that the code has not come back to within a few
        // stops is not a loop's: the current stop becomes the candidate.
        if (poll.eip && !poll.at_in && (is_in || (pe != poll.eip && poll.seq_n >= 16))) poll = PollWatch{};
        if (poll.eip && (pe != poll.eip || (poll.at_in && !is_in))) {
            poll_mix(pe ^ (uint64_t(last_priv_) << 32));
            return;
        }
        PollState now;
        std::memcpy(now.gp, ctx.gp, sizeof now.gp);
        now.eflags = ctx.eflags;
        now.vif    = ctx.virtual_if;
        now.epoch  = ff_epoch_;
        now.tick_epoch = ff_tick_epoch_;
        now.steps  = steps;
        now.ticks  = tick_counter;
        const uint32_t spin_now[7] = { spin_eip, spin_count, spin_iters, stale_eip, stale_count,
                                       cycle_prev_eip_, cycle_count_ };
        std::memcpy(now.spin, spin_now, sizeof now.spin);
        if (poll.eip) {
            const PollState& at = poll.at;
            const uint64_t dsteps = steps - at.steps;
            const uint32_t dticks = tick_counter - at.ticks;
            const bool repeats = now.epoch == at.epoch && same_poll_state(now, at) && poll.have_prev &&
                                 poll.prev_seq == poll.seq && poll.prev_dsteps == dsteps &&
                                 poll.prev_dticks == dticks && dticks;
            // Or back at the state the last skip left, with regular device
            // ticks all that happened since (the iterations they crossed ran
            // for real, as may others after them): a proof that runs the
            // skipped iterations' instructions (poll_path_) from what memory
            // holds now (a tick may have changed it) skips again at once,
            // with their steps and ticks, instead of waiting for two
            // iterations that repeat.  The traces and links are those of
            // the skipped iterations: anything new bumps ff_epoch_ itself.
            const PollState& sk = poll.skip_at;
            const bool after_tick = !repeats && poll.skip_valid && same_poll_state(now, sk) &&
                                    now.epoch - sk.epoch == now.tick_epoch - sk.tick_epoch;
            const uint64_t per_steps = after_tick ? poll.skip_dsteps : dsteps;
            const uint32_t per_ticks = after_tick ? poll.skip_dticks : dticks;
            if ((repeats || after_tick) && tick_period && tick_counter < tick_period &&
                (poll.at_in || !device_events_pending_.load(std::memory_order_acquire)) &&
                !(irq_check ? irq_check(irq_user) : pending_irq != 0)) {
                // The iterations that fit before the next tick (and the step
                // limit), worked out first: with none, the proof is skipped.
                uint64_t n = (tick_period - 1 - tick_counter) / per_ticks;
                if (max_steps)
                    n = steps + 1 < max_steps && per_steps ? std::min<uint64_t>(n, (max_steps - 1 - steps) / per_steps)
                                                           : 0;
                if (!n) {
                    if (stats) stats->add(CpuStats::POLL_PROOF_NO_ROOM);
                } else if (poll_iteration_repeats(pe) && (!after_tick || poll_path_ == poll.skip_path)) {
                    steps        += n * per_steps;
                    tick_counter += uint32_t(n * per_ticks);
                    poll_skipped += n;
                    now.steps = steps;
                    now.ticks = tick_counter;
                    poll.skip_valid  = true;
                    poll.skip_at     = now;
                    poll.skip_dsteps = per_steps;
                    poll.skip_dticks = per_ticks;
                    poll.skip_path   = poll_path_;
                }
            }
            poll.have_prev   = tick_counter >= at.ticks;   // no tick in between
            poll.prev_seq    = poll.seq;
            poll.prev_dsteps = dsteps;
            poll.prev_dticks = dticks;
        }
        poll.eip   = pe;
        poll.at_in = is_in;
        poll.at    = now;
        poll.seq   = 0;
        poll.seq_n = 0;
    };
    while (!ctx.halted) {
        if (yield_pending) {
            result = RunExit::yielded;
            break;
        }
        if (max_steps && steps >= max_steps) {
            result = RunExit::step_limit;
            break;
        }
        // Code pages written by other threads, or a full thunk slab.
        if (pending_code_writes_.load(std::memory_order_acquire) && process_pending_code_writes()) {
            prev_trace = nullptr;
            ++ff_epoch_;
        }
        // Results published by device threads.
        if (device_events_pending_.load(std::memory_order_acquire)) {
            commit_device_events();
            prev_trace = nullptr;
            ++ff_epoch_;
        }
        // A plain load first: the locked exchange only when a request is
        // pending (this check runs on every dispatch).
        if (exit_requested_.load(std::memory_order_relaxed) &&
            exit_requested_.exchange(false, std::memory_order_relaxed)) {
            result = RunExit::exit_requested;
            break;
        }
        // Deliver pending hardware IRQs at trace boundaries.  In an STI's
        // interrupt shadow (BOUNDARY_STI_SHADOW, the first boundary after it) an
        // interrupt waits until the next instruction has run alone
        // (step_one).  The single-step trap of the instruction just run
        // comes first.
        const uint8_t slow = boundary_flags_;
        bool shadow = false;
        if (slow) {
            boundary_flags_ = 0;
            if (slow & BOUNDARY_TF_TRAP) {
                ctx.dr[6] |= 0x4000u;   // DR6.BS
                deliver_interrupt(1, ctx.eip);
                prev_trace = nullptr;
            }
            shadow = (slow & BOUNDARY_STI_SHADOW) != 0;
        }
        bool has_irq = irq_check ? irq_check(irq_user) : (pending_irq != 0);
        bool step_one = shadow && has_irq && ctx.virtual_if;
        if (step_one && stats) stats->add(CpuStats::IRQ_SHADOW);
        if (has_irq && ctx.virtual_if && !step_one) {
            uint8_t vector;
            if (irq_ack) {
                vector = irq_ack(irq_user);
            } else {
                // Legacy: simple bitmap, vectors 0x20+.
                unsigned irq = 0;
                uint32_t bits = pending_irq;
                while (!(bits & 1)) { bits >>= 1; ++irq; }
                pending_irq &= ~(1u << irq);
                vector = uint8_t(0x20 + irq);
            }

            deliver_interrupt(vector, ctx.eip);
            prev_trace = nullptr; // chain broken by interrupt
            if (stats) stats->add(CpuStats::IRQ_DELIVERED);
        }
        // Guest TF (Xbox Linux's ptrace and debuggers): one instruction a time.
        const bool tf_step = slow && ctx.guest_tf;
        step_one |= tf_step;
        // What a boundary that does not run the instruction keeps.
        const uint8_t keep = uint8_t((shadow ? BOUNDARY_STI_SHADOW : 0) | (tf_step ? BOUNDARY_TF : 0));

        uint32_t eip = ctx.eip;
        if (stats) cpu_stats_tick();

        if (eip == stop_at_eip) {
            boundary_flags_ |= keep;   // still before the instruction
            result = RunExit::exit_requested;
            break;
        }
        if (debug_stopped_after_step && on_hook) {
            debug_stopped_after_step = false;
            prev_trace = nullptr;
            ++ff_epoch_;
            on_hook(*this, eip, hook_user);
            ++steps;
            continue;
        }
        if (is_hooked(eip)) {
            if (hook_bypass_ == eip) {
                hook_bypass_ = ~0u;  // trampoline: run the guest code this once
            } else if (on_hook) {
                if (stats) stats->add(CpuStats::HLE_CALL);
                prev_trace = nullptr;
                ++ff_epoch_;
                on_hook(*this, eip, hook_user);
                ++steps;
                continue;
            }
        }

        step_one |= debug_step;
        record_history(eip);

        // HLE: EIP outside guest RAM and below the flash/device range
        // (0xF0000000+) is a bad jump.
        if (halt_sentinels && hle_handler && unpaged_alias(ctx, eip) >= ram_size && eip < 0xF0000000u) {
            log_guest_state(xlog::Level::error, "bad jump outside guest RAM");
            ctx.halted = true;
            break;
        }

        // When paging is enabled, translate EIP (VA) to PA for code fetch.
        // The trace cache keys on the guest VA (ctx.eip).
        uint32_t code_pa = unpaged_alias(ctx, eip);
        if (paging_enabled()) {
            code_pa = translate_va(eip, /*is_write=*/false);
            if (code_pa == ~0u) {
                // #PF on instruction fetch: deliver page fault (vector 14).
                // Error code: P and W/R bits set by translate_va, plus
                // bit 4 (instruction fetch).
                deliver_interrupt(14, eip, /*has_error=*/true,
                                  ctx.pf_error_code | 0x10u);
                prev_trace = nullptr;
                ++steps;  // count toward budget to prevent infinite PF loops
                continue;
            }
        }

        // Lookup trace in cache.  The cache is keyed by virtual address;
        // after a page-table change the code there may be different.
        Trace* t = nullptr;
        if (step_one) {
            const auto it = step_traces_.find(eip);
            if (it != step_traces_.end()) t = it->second;
        } else {
            t = tcache.lookup(eip);
        }
        bool fresh = false;  // built in this iteration

        if (t && !t->valid) t = nullptr;
        // A self-check trace whose code bytes changed: build it anew.
        if (t && t->self_check && stats) stats->add(CpuStats::SELF_CHECK);
        if (t && t->self_check && !self_check_ok(t)) {
            if (stats) stats->add(CpuStats::SELF_CHECK_CHANGED);
            t->valid = false;
            if (!step_one) tcache.invalidate(eip);
            t = nullptr;
        }
        // (Its last instruction may continue on a page mapped anew.)
        if (t && (t->code_pa != code_pa || (t->spill_pa != ~0u && !spill_current(t)))) {
            t->valid = false;
            if (!step_one) {
                unlink_targets({ eip });
                ibtc_clear();
            }
            t = nullptr;
        }

        // Build if missing.
        if (!t) {
            // Prepare code bytes for the trace builder.
            const uint8_t* code_ptr = nullptr;
            uint32_t code_len = 0;
            // The builder decodes a copy of the code bytes, never RAM
            // itself: another thread may write them meanwhile (it decodes
            // them twice), and register_trace_code checks the copy against
            // RAM once the page is protected.  A trace ends on its first
            // page, its last instruction spilling at most 14 bytes over.
            alignas(16) uint8_t rom_buf[GUEST_PAGE_SIZE + 16];

            if (code_pa < ram_size) {
                const uint32_t page_remain = GUEST_PAGE_SIZE - (code_pa & 0xFFF);
                code_ptr = rom_buf;
                if (!user_host_maps_.empty() && in_page_mapped(ctx, eip)) {
                    unhost_code_page(eip);
                    if (page_remain < 15) unhost_code_page((eip | 0xFFF) + 1);
                }
                if (!paging_enabled() && !unpaged_pages_apart(ctx, eip)) {
                    code_len = std::min(ram_size - code_pa, page_remain + 15);
                    memcpy(rom_buf, phys + code_pa, code_len);
                } else if (page_remain >= 15 && (paging_enabled() || in_page_mapped(ctx, eip))) {
                    code_len = page_remain;
                    memcpy(rom_buf, phys + code_pa, code_len);
                } else {
                    // The identity remap spills 15 bytes over, as linear RAM
                    // does (the same traces), from the next page's own RAM.
                    const bool remap = !paging_enabled() && !in_page_mapped(ctx, eip);
                    memcpy(rom_buf, phys + code_pa, page_remain);
                    uint32_t next_va = (eip | 0xFFF) + 1;
                    // A look-up only (peek_va): whether and when a trace is
                    // built depends on the host (code cache flushes, links),
                    // so the walk must not set A bits or fill the TLB.
                    uint32_t next_pa = paging_enabled() ? peek_va(next_va) : unpaged_alias(ctx, next_va);
                    if (next_pa != ~0u && next_pa < ram_size) {
                        const uint32_t extra = std::min(remap ? 15u : 15u - page_remain, ram_size - next_pa);
                        memcpy(rom_buf + page_remain, phys + next_pa, extra);
                        code_len = page_remain + extra;
                    } else {
                        code_len = page_remain;
                    }
                }
            } else if (ctx.mmio) {
                // Code is in MMIO space (e.g. flash ROM) — fetch via MMIO
                // reads into a temp buffer (one page max).
                uint32_t page_off = code_pa & 0xFFF;
                uint32_t fetch_len = 4096 - page_off;
                for (uint32_t i = 0; i < fetch_len; i += 4) {
                    uint32_t pa = code_pa + i;
                    uint32_t remain = fetch_len - i;
                    unsigned sz = (remain >= 4) ? 4 : remain;
                    uint32_t val = ctx.mmio->read(pa, sz);
                    memcpy(rom_buf + i, &val, sz);
                }
                code_ptr = rom_buf;
                code_len = fetch_len;
            }

            // Code on a self-check page (or running into one): a
            // self-checking trace (see Executor::note_data_write_fault).
            if (check_pool_.size() > MAX_CHECK_POOL) {
                reset_translations();
                prev_trace = nullptr;
            }
            const uint32_t next_pa = next_code_page(eip, code_pa);
            const bool self_check = self_check_pages_ &&
                                    (is_self_check_page(code_pa) || is_self_check_page(next_pa));
            builder.end_after_store = self_check;
            builder.follow = !self_check && insn_trace_ != InsnTrace::execute && !step_one;
            // In the STI shadow: the next instruction alone.
            const uint32_t max_insns = builder.max_insns;
            auto build = [&] {
                if (step_one) builder.max_insns = 1;
                Trace* r = builder.build(eip, code_ptr, code_len, ram, cc, arena, &ctx);
                builder.max_insns = max_insns;
                return r;
            };
            t = flush_every_builds && ++builds_since_flush_ >= flush_every_builds ? nullptr : build();
            if (!t) {
                // Code cache or arena full — flush and retry once.
                builds_since_flush_ = 0;
                static int flush_count = 0;
                flush_count++;
                if (flush_count <= 3)
                    xlog::print(xlog::Level::warning, "[exec] code cache full, flushing (#%d) at EIP=%08X\n", flush_count, eip);
                reset_translations();
                prev_trace = nullptr;
                // Retry build after flush
                t = build();
                if (!t) {
                    static int build_fail_count = 0;
                    if (build_fail_count < 3) {
                        build_fail_count++;
                        xlog::print(xlog::Level::error, "[exec] build failed at EIP=%08X (PA=%08X) bytes:", eip, code_pa);
                        for (uint32_t i = 0; i < 16 && code_pa + i < ram_size; i++)
                            xlog::print(xlog::Level::debug, " %02X", phys[code_pa + i]);
                        xlog::print(xlog::Level::debug, "\n");
                    }
                    break;
                }
            }
            if (on_translated) on_translated(*this, eip, translated_user);
            // XERMU_PERF_MAP=1: /tmp/perf-<pid>.map, so that `perf report`
            // names JIT samples by the trace's guest EIP (Linux).
#ifdef __linux__
            {
                static FILE* perf_map = [] {
                    const char* env = std::getenv("XERMU_PERF_MAP");
                    if (!env || !std::atoi(env)) return (FILE*)nullptr;
                    char name[64];
                    std::snprintf(name, sizeof name, "/tmp/perf-%d.map", int(getpid()));
                    return std::fopen(name, "w");
                }();
                if (perf_map) {
                    char line[80];
                    const int n = std::snprintf(line, sizeof line, "%llx %llx %s_%08x\n",
                                                (unsigned long long)(uintptr_t)t->host_code,
                                                (unsigned long long)t->host_size, step_one ? "step" : "trace", eip);
                    std::fwrite(line, 1, size_t(n), perf_map);
                    std::fflush(perf_map);
                }
            }
#endif
            if (step_one) step_traces_[eip] = t;
            else          tcache.insert(t);
            fresh = true;
            ++ff_epoch_;
            ++traces_built;
            // Track (and write-protect) its code pages for SMC detection.
            // Another thread may have written the code since it was read,
            // before the page was protected (no fault, no invalidation):
            // then build it again from the new bytes.
            if (!register_trace_code(t, code_pa, code_ptr)) {
                t->valid = false;
                if (!step_one) tcache.invalidate(eip);
                boundary_flags_ |= keep;   // the shadow holds until the instruction runs
                ++stale_builds;
                continue;
            }
            // Built with the next page not self-check: dropped if it becomes one.
            if (!self_check && !step_one && next_pa < ram_size &&
                (next_pa >> 12) != (code_pa >> 12) && (next_pa >> 12) < page_next_deps_.size())
                page_next_deps_[next_pa >> 12].push_back(t);
        }

        // A delay loop counting a stack slot down to zero (see the
        // skip below).  Recognised when built, before anything links to it:
        // it is entered through the run loop only, so that every entry is
        // skipped (a linked entry would run all its iterations).
        if (spin_fast_forward && !step_one && t->countdown == 0 && t->links_to_self()) {
            int8_t disp = 0;
            t->countdown = in_ram(code_pa, t->guest_len) &&
                           stack_countdown(phys + code_pa, t->guest_len, disp) ? 2 : 1;
            t->countdown_disp = disp;
        }

        // Indirect branch cache: dynamic exits to this EIP may now jump here
        // directly (the mapping was just checked).
        if (ctx.link_back_edges && !step_one && !is_hooked(eip) && !t->self_check && t->countdown != 2) {
            GuestContext::IbtcEntry& ent = ibtc_[eip & (GuestContext::IBTC_SIZE - 1)];
            ent.eip  = eip;
            ent.host = t->host_code;
        }

        // Block linking: a new trace links its exits to the traces that
        // exist; the previous trace links the exit that led here.  Together
        // these find every link without searching on every dispatch: an
        // exit whose target is built later is linked the first time it is
        // taken to that target.
        // (Not for the execute trace: every instruction returns here; nor
        // for a one-instruction trace of the STI shadow, never linked.)
        if (insn_trace_ != InsnTrace::execute && !step_one && link_traces) {
            if (fresh)
                try_link_trace(t);
            if (prev_trace && prev_exit_slot) {
                LinkMiss& m = link_miss_[link_miss_index(prev_exit_slot)];
                if ((m.slot != prev_exit_slot || m.to != t) && !link_slot_to(prev_exit_slot, t))
                    m = { prev_exit_slot, t };
            }
        }

        // A delay loop counting a stack slot down to zero (Halo's
        // wait spins through one of 400 iterations, over and over) does
        // nothing but let time pass.  Skip all but its last iteration and
        // count the skipped ones as executed (steps and device ticks), so
        // device time moves exactly as if they had run; the last iteration
        // runs for real and leaves the registers, the slot and the flags.
        // Under a guest kernel (no HLE handler), with interrupts enabled, a
        // skip stops one iteration short of the next device tick: that
        // iteration runs for real and ticks, and the interrupt it raises is
        // taken before the next one, as when the loop runs.  Then the loop
        // is entered, and skipped, again.  (HLE takes interrupts at its own
        // run_step boundaries and keeps the unbounded skip.)
        if (spin_fast_forward) {
            if (t->countdown == 2) {
                const uint32_t slot = ctx.gp[GP_ESP] + uint32_t(int32_t(t->countdown_disp));
                uint32_t count = 0;
                if (read_guest_block(slot, 4, &count) && count > 1) {
                    // Steps per iteration: 1, or with cycle time its cycles.
                    const uint64_t per = ctx.cycle_time ? std::max<uint32_t>(1, t->loop_cycles) : 1;
                    uint64_t skip = count - 1;
                    if (max_steps) skip = std::min<uint64_t>(skip, (max_steps - steps - 1) / per);
                    if (!hle_handler && tick_period && ctx.virtual_if)
                        skip = std::min<uint64_t>(skip, (tick_period - 1 - std::min(tick_counter, tick_period - 1)) / per);
                    if (skip) {
                        const uint32_t left = count - uint32_t(skip);
                        write_guest_block(slot, 4, &left);
                        steps += skip * per;
                        countdown_skipped += skip;
                        ++ff_epoch_;
                        if (tick_period) {
                            uint64_t tc = tick_counter + skip * per;
                            for (; tc >= tick_period; tc -= tick_period) fire_tick();
                            tick_counter = uint32_t(tc);
                        }
                    }
                }
            }
        }

        // Execute the trace.
        // Linked loop iterations allowed in this dispatch: bounded by the
        // step limit and the next device tick, so both stay on schedule.
        uint32_t budget = 0;
        if (ctx.link_back_edges && stop_at_eip == ~0u && !step_one) {
            uint64_t b = LINK_BUDGET;
            if (max_steps) b = std::min<uint64_t>(b, max_steps - steps - 1);
            if (tick_period) b = std::min<uint64_t>(b, tick_period - 1 - std::min(tick_counter, tick_period - 1));
            budget = uint32_t(b);
            // A loop of one trace (jumping back to its own start) runs
            // one iteration per dispatch until the spin heuristics below
            // have seen it compute, several times in a row: a wait loop must
            // be recognised, and yielded or fast-forwarded, after a few
            // iterations, not thousands.  The dispatch the heuristics judge
            // (registers before and after) is always one iteration: a polling
            // loop changes nothing in one iteration, but what it polls may
            // change over a thousand.  Loops of several traces run linked.
            if (spin_fast_forward && t->links_to_self() &&
                (!t->loop_computes() || (spin_eip == eip && spin_count == SPIN_THRESHOLD - 1)))
                budget = 0;
        }
        ctx.link_budget = budget;
        ctx.cycles_left = budget;   // cycle time: the same bound, in cycles
        ctx.cycles_start = budget;
        // CLI/STI in the trace (if_inline_helper, cycle time): where the
        // budget is the room to the next device tick (not the step limit),
        // and no HLE handler or polling skip watches the stops.
        ctx.inline_if_ok = inline_if_cpl0_ && ctx.cycle_time && budget && !hle_handler && !poll_ff && tick_period &&
                           budget == tick_period - 1 - std::min(tick_counter, tick_period - 1);
        ctx.exit_slot   = nullptr;
        ctx.eip         = eip;
        ctx.stop_reason = StopReason::none;
        if (insn_trace_ == InsnTrace::execute) log_executed_insn();
        if (ctx.cycle_time) {
            MmioMap::tl_time = &trace_time_hook_;
            trace_io_mark_ = io_steps_;
        }
        ctx.jit_base = ctx.paged_fastmem && (ctx.cr0 & 0x80000000u) ? (uint64_t)(uintptr_t)vwin_.base
                                                                     : ctx.fastmem_base;
        ctx.pa_window_from_jit = ctx.fastmem_base - ctx.jit_base;
        if (tf_step) boundary_flags_ |= BOUNDARY_TF | BOUNDARY_TF_TRAP;
        dispatch_trace(&ctx, t->host_code);
        if (debug_step) {
            debug_stopped_after_step = true;
            debug_step = false;
        }
        MmioMap::tl_time = nullptr;
        if (dispatch_bias_) {
            ctx.cycles_left += dispatch_bias_;
            dispatch_bias_ = 0;
            irq_exit_biased_ = false;
        }

        // Advance EIP to what the trace exit stub wrote.
        ctx.eip = ctx.next_eip;
        // Each linked loop iteration counts as a dispatched trace.  With
        // cycle time the dispatch counts the cycles its exits charged (at
        // least one: an exit for a fault charges nothing), and the device
        // ticks they cross fire below; linked iterations are estimated from
        // them for the spin heuristics.
        uint32_t linked_iterations;
        uint64_t cycles = 0;
        bool     ran_out;
        if (ctx.cycle_time) {
            const int64_t used = int64_t(budget) - ctx.cycles_left;
            cycles  = used > 0 ? uint64_t(used) : 1;
            steps  += cycles;
            linked_iterations = t->loop_cycles && cycles > t->loop_cycles
                              ? uint32_t(std::min<uint64_t>(cycles / t->loop_cycles - 1, 0xFFFFFFFFu)) : 0;
            ran_out = budget && ctx.cycles_left < 0;
        } else {
            ++steps;
            linked_iterations = budget - ctx.link_budget;
            steps        += linked_iterations;
            tick_counter += linked_iterations;
            ran_out = budget && !ctx.link_budget;
        }
        if (stats) {
            CpuStats::Counter why =
                ctx.stop_reason == StopReason::privileged ? CpuStats::DISPATCH_PRIV
              : ctx.stop_reason != StopReason::none       ? CpuStats::DISPATCH_FAULT
              : ran_out                                   ? CpuStats::DISPATCH_BUDGET
              : !budget && ctx.exit_slot && ctx.eip <= eip ? CpuStats::DISPATCH_NO_BUDGET
              : ctx.exit_slot                             ? CpuStats::DISPATCH_UNLINKED
                                                          : CpuStats::DISPATCH_INDIRECT;
            uint32_t from = eip;   // the trace that left: the dispatch's first one, or the exit's
            if (ctx.exit_slot)
                if (const Trace* x = arena.containing(ctx.exit_slot)) from = x->guest_eip;
            stats->note_dispatch(why, from, ctx.eip);
        }
        if (poll.eip) {
            // A dispatch that ran out of link budget would go further with
            // more: a loop iteration counts as repeated only without that.
            poll_mix(reinterpret_cast<uintptr_t>(t) ^ (uint64_t(linked_iterations) << 40) ^
                     (uint64_t(ran_out) << 63) ^ (uint64_t(ctx.stop_reason) << 56));
            poll_mix(reinterpret_cast<uintptr_t>(ctx.exit_slot));
            if (ran_out || poll.seq_n > 128) poll = PollWatch{};
        }

        // Periodic EIP sample to detect stalls (debug logging only)
        if ((steps & 0xFFFFF) == 0 && xlog::enabled(xlog::Level::debug)) {  // every ~1M steps
            static int eip_sample_count = 0;
            if (eip_sample_count < 5) {
                ++eip_sample_count;
                uint32_t sample_pa = unpaged_alias(ctx, ctx.eip);
                if (paging_enabled()) sample_pa = translate_va(ctx.eip, false);
                xlog::print(xlog::Level::debug, "[diag] EIP sample at step %llu: 0x%08X bytes:",
                        (unsigned long long)steps, ctx.eip);
                if (sample_pa != ~0u && in_ram(sample_pa, 16)) {
                    for (int i = 0; i < 16; ++i)
                        xlog::print(xlog::Level::debug, " %02X", phys[sample_pa + i]);
                }
                xlog::print(xlog::Level::debug, "\n");
            }
        }
        prev_trace = step_one ? nullptr : t;
        prev_exit_slot = step_one ? nullptr : ctx.exit_slot;

        // Spin-loop detection: if the trace loops back to itself many times,
        // it's a busy-wait or memclear loop. Break out by scanning the trace
        // for the CMP immediate and setting the register to that value.
        // These heuristics rewrite guest state and are tuned for the code
        // the machine runs; without spin_fast_forward every loop runs as
        // written.
        if (!spin_fast_forward) {
            // no spin heuristics
        } else if (ctx.eip == eip) {
            if (spin_eip == eip) {
                ++spin_count;
                spin_iters += 1 + linked_iterations;
                if (spin_count == SPIN_THRESHOLD - 1)
                    std::memcpy(spin_regs, ctx.gp, sizeof spin_regs);
                if (spin_count >= SPIN_THRESHOLD) {
                    ++ff_epoch_;
                    // Registers changed by the last iteration.  A wait loop
                    // changes nothing (polling) or only its counter (a delay
                    // loop); a loop that changes anything else is computing
                    // (hashing, swizzling, table builds) and is left alone.
                    uint32_t changed = 0;
                    for (unsigned r = 0; r < 8; ++r)
                        if (ctx.gp[r] != spin_regs[r]) changed |= 1u << r;
                    // A counting loop that is this trace alone, touching one
                    // register and the flags: the counter is set to its value
                    // before the last iteration, which then runs for real and
                    // leaves what the whole loop would (counter_loop.hpp).
                    // Any other loop is left to run (or yields, below).
                    bool handled = false;
                    // Loops that store are real work (array fills, copies):
                    // never fast-forward those.  Setting a counter register
                    // only ends a pure delay loop: one that reads memory
                    // (strlen, polling) exits on what it reads.
                    // Decoded once per trace (its code does not change while
                    // it is valid); this runs at every evaluation of a loop.
                    if (!t->mem_use_known) {
                        const MemoryUse u = in_ram(code_pa, t->guest_len)
                                                ? code_memory_use(phys + code_pa, t->guest_len)
                                                : MemoryUse{ true, true };
                        t->mem_reads = u.reads;
                        t->mem_writes = u.writes;
                        t->mem_use_known = true;
                    }
                    const MemoryUse use{ t->mem_reads, t->mem_writes };
                    const bool stores = use.writes;
                    const bool counter_only = !use.reads && !use.writes;
                    if (counter_only && in_ram(code_pa, t->guest_len)) {
                        static const ZydisDecoder loop_decoder = [] { ZydisDecoder d; init_guest_decoder(d); return d; }();
                        counter_loop::Shape shape;
                        if (counter_loop::match(loop_decoder, phys + code_pa, t->guest_len, eip, shape)) {
                            const unsigned r = unsigned(shape.reg - ZYDIS_REGISTER_EAX);
                            const uint64_t left = counter_loop::iterations_left(shape, ctx.gp[r], (ctx.eflags & 1) != 0);
                            uint64_t skip = left ? left - 1 : 0;
                            // Under a guest kernel the skipped iterations take
                            // their time, as the delay-loop skip above: steps
                            // and device ticks, up to one iteration short of the
                            // next tick while interrupts are on.  (HLE keeps the
                            // free skip of the step model.)
                            if (skip && !hle_handler) {
                                const uint64_t per = ctx.cycle_time ? std::max<uint32_t>(1, t->loop_cycles) : 1;
                                if (max_steps) skip = steps + 1 < max_steps ? std::min<uint64_t>(skip, (max_steps - steps - 1) / per) : 0;
                                if (tick_period && ctx.virtual_if)
                                    skip = std::min<uint64_t>(skip, (tick_period - 1 - std::min(tick_counter, tick_period - 1)) / per);
                                steps += skip * per;
                                if (tick_period) {
                                    uint64_t tc = tick_counter + skip * per;
                                    for (; tc >= tick_period; tc -= tick_period) fire_tick();
                                    tick_counter = uint32_t(tc);
                                }
                            }
                            if (skip) {
                                ctx.gp[r] += uint32_t(skip) * shape.step;
                                counter_loop_skipped += skip;
                                ++ff_epoch_;
                                handled = true;
                            }
                        }
                    }
                    // Under a guest kernel: a wait loop on RAM (a GPU or DMA
                    // pointer, a flag an interrupt sets) that changes nothing
                    // in an iteration repeats it until something else writes
                    // memory or interrupts: a device tick, a device event (both
                    // handled between dispatches) or an interrupt already
                    // pending.  The iterations up to the next device tick are
                    // counted as run (steps and ticks), as for the port polls
                    // above, and the tick fires where the last of them would
                    // have ended.  The proof that an iteration repeats loads
                    // RAM only (poll_loop.cpp).  (HLE yields such loops, below.)
                    // Writers of such words: the NV2A pusher (semaphore
                    // releases, D3D's fences) runs on this thread, at device
                    // ticks (tick_fifo) or at slice ends counted in steps (the
                    // GPU pusher), which the skip keeps where they were; a
                    // device thread's results are committed at ticks, or at a
                    // dispatch boundary once published (device_events.hpp), so
                    // nothing is skipped while one is pending.  Device threads'
                    // direct RAM writes race as DMA does, with or without it.
                    if (!handled && !hle_handler && poll_fast_forward && changed == 0 && !stores &&
                        use.reads && tick_period && !device_events_pending_.load(std::memory_order_acquire) &&
                        !(irq_check ? irq_check(irq_user) : pending_irq != 0)) {
                        const uint64_t per  = ctx.cycle_time ? std::max<uint64_t>(1, cycles) : 1;
                        const uint64_t room = uint64_t(tick_period) > tick_counter + per
                                            ? tick_period - tick_counter - per : 0;
                        uint64_t n = room / per;
                        if (max_steps) n = steps + 1 < max_steps ? std::min<uint64_t>(n, (max_steps - 1 - steps) / per) : 0;
                        if (!n) {
                            if (stats) stats->add(CpuStats::POLL_PROOF_NO_ROOM);
                        } else if (poll_iteration_repeats(eip, true)) {
                            steps        += n * per;
                            tick_counter += uint32_t(n * per);
                            poll_skipped += n;
                            handled = true;
                        }
                    }
                    if (!handled) {
                        // Unrecognized loop pattern.
                        // In HLE/XBE mode (hle_handler set), yield to run_step
                        // so the cooperative scheduler can advance time.
                        // In BIOS/LLE mode (no hle_handler), do NOT halt —
                        // the loop is legitimate code (RC4, decompression, etc.)
                        // and there's no scheduler to resume it.
                        // Exception: loops containing memory stores are real work
                        // (push buffer writing, memcpy, etc.) — don't yield.
                        if (hle_handler) {
                            // Decoded, not a byte scan: 3B C7 (CMP EAX, EDI)
                            // is no MOV store.
                            if (!stores && changed == 0) {
                                static int nospin_diag = 0;
                                if (nospin_diag < 5) {
                                    nospin_diag++;
                                    xlog::print(xlog::Level::debug, "[diag] Spin yield (no-store) at EIP=0x%08X steps=%llu\n", eip, (unsigned long long)steps);
                                }
                                yield_pending = true;
                            }
                        }
                        // else: let the loop continue naturally
                    }
                    // An iteration that changed registers or stored and was
                    // neither fast-forwarded nor yielded computed (a polling
                    // loop changes none; a delay loop that only counts in a
                    // register is fast-forwarded).  Enough of those in a row and the loop runs
                    // linked (see the budget above); any other iteration
                    // resets the streak.  (Not "not yielded" alone: the store
                    // scan above misreads some loops that change nothing.)
                    if (!handled && !yield_pending && (changed != 0 || stores)) {
                        if (t->compute_streak < Trace::COMPUTE_STREAK) ++t->compute_streak;
                    } else {
                        t->compute_streak = 0;
                    }
                    // Track "stale" spins: if the same address keeps triggering
                    // spin detection, yield to let HW devices advance.
                    // Only in HLE mode — BIOS loops are legitimate.
                    if (hle_handler) {
                        if (stale_eip == eip) {
                            // In units of SPIN_THRESHOLD iterations (a linked
                            // loop runs many per dispatch).
                            stale_count += std::max<uint32_t>(1, spin_iters / SPIN_THRESHOLD);
                            // A loop that only waits yields soon; one that
                            // computes (in registers or memory: a delay loop
                            // counting in a stack variable) only after ~1M
                            // iterations, for fairness.
                            if (stale_count >= (changed == 0 && !stores ? 64u : 65536u)) {
                                static int stale_diag = 0;
                                if (stale_diag < 3) {
                                    stale_diag++;
                                    xlog::print(xlog::Level::debug, "[diag] Stale spin at EIP=0x%08X (count=%u)\n", eip, stale_count);
                                }
                                yield_pending = true;
                                stale_count = 0;
                            }
                        } else {
                            stale_eip = eip;
                            stale_count = 1;
                        }
                    }
                    spin_count = 0;
                    spin_iters = 0;
                }
            } else {
                spin_eip = eip;
                spin_count = 1;
                spin_iters = 1 + linked_iterations;
            }
        } else {
            spin_count = 0;
            spin_iters = 0;

            // Slow-spin detection: track backward-edge targets across CALL
            // boundaries.  Loops containing function calls reset spin_count
            // on forward edges but the backward-edge target repeats.
            // After enough repetitions, fire tick so interrupts can preempt.
            // NOTE: Disabled for now — the high-frequency tick firing adds
            // overhead to legitimate long init loops (PGRAPH channel setup).
            // VBlank IRQs fire naturally through tick_period mechanism.
            #if 0
            if (ctx.eip < eip && hle_handler) {
                static uint32_t slow_target = 0;
                static uint32_t slow_count = 0;
                if (ctx.eip == slow_target) {
                    if (++slow_count >= 64) {
                        // Fire ticks to let VBlank/timer IRQs preempt the spin
                        if (tick_fn) {
                            for (int t = 0; t < 100; ++t)
                                fire_tick();
                        }
                        slow_count = 0;
                    }
                } else {
                    slow_target = ctx.eip;
                    slow_count = 1;
                }
            }
            #endif

            // Multi-trace cycle detection: catch 2-4 trace ping-pong loops
            // that the single-trace detector misses (e.g. BST cycles in kernel).
            // When detected, fire extra device ticks so timer IRQs can preempt
            // the stuck code via the normal interrupt delivery mechanism.
            // HLE only: the ticks are free device time, which a guest kernel
            // (whose own timer interrupts preempt it) sees as time passing
            // faster than its code runs.
            if (hle_handler) {
                uint32_t& prev_eip2    = cycle_prev_eip_;
                uint32_t& cycle2_count = cycle_count_;
                if (ctx.eip == prev_eip2 && ctx.eip != eip) {
                    if (++cycle2_count >= 100) {
                        cycle2_count = 0;
                        // Fire device ticks to advance time while CPU is stuck.
                        // Use burst mode (no VBLANK) to avoid re-asserting IRQs
                        // that the guest is actively trying to clear.
                        ++ff_epoch_;
                        if (TickFn burst = tick_fn_burst ? tick_fn_burst : tick_fn) {
                            for (int t = 0; t < 100; ++t)
                                burst(tick_user);
                        }
                    }
                } else {
                    cycle2_count = 0;
                }
                prev_eip2 = eip;
            }
        }

        // MMIO accesses of the trace (MmioMap costs).
        charge_io_steps();

        // Periodic device tick (e.g. PIT timer).
        if (ctx.cycle_time) {
            if (tick_period) {
                uint64_t tc = uint64_t(tick_counter) + cycles;
                for (; tc >= tick_period; tc -= tick_period) {
                    fire_tick();
                    ++ff_epoch_;
                    ++ff_tick_epoch_;
                }
                tick_counter = uint32_t(tc);
            }
        } else if (tick_period && ++tick_counter >= tick_period) {
            tick_counter = 0;
            fire_tick();
            ++ff_epoch_;
            ++ff_tick_epoch_;
        }

        // Privileged instruction stop: decode and handle in the run loop.
        if (ctx.stop_reason == StopReason::privileged) {
            prev_trace = nullptr; // chain broken
            const uint32_t priv_eip = ctx.eip;
            handle_privileged();
            if (!ctx.cycle_time) ++steps;  // count privileged ops toward budget (in the cycles otherwise)
            // decode_guest found an instruction a Pentium III lacks: raise #UD
            // below, as for one the trace builder rejected.
            if (ctx.stop_reason != StopReason::invalid_opcode) {
                charge_io_steps();
                if (poll_ff && !ctx.halted)
                    poll_point(priv_eip);
                else
                    ++ff_epoch_;

                // HLT (or an HLE handler yielding): spin-tick until an external
                // interrupt arrives.  ctx.eip already points where execution
                // resumes: past the HLT, or wherever the HLE handler left it.
                // Error stops leave it at the instruction that failed.
                if (ctx.halted && hle_halted_ && !hle_halt_fast_forward) {
                    hle_halted_ = false;   // an HLE handler's halt: no ticks here
                } else if (ctx.halted) {
                    hle_halted_ = false;
                    ctx.halted = false;
                    // Fast-forward ticks (not individual steps) until an IRQ fires.
                    // This keeps the host GUI responsive by limiting spin duration.
                    // Budget: allow up to 1024 ticks (≈1 frame worth of device time).
                    uint32_t hlt_ticks = 0;
                    constexpr uint32_t HLT_MAX_TICKS = 1024;
                    // Only a deliverable interrupt ends HLT: with IF clear a
                    // pending maskable IRQ does not wake the CPU (only NMI/reset
                    // would), so execution must not fall through past the HLT.
                    auto irq_wakes = [&] {
                        if (!ctx.virtual_if) return false;
                        return irq_check ? irq_check(irq_user) : pending_irq != 0;
                    };
                    bool hook_stop = halt_hook && halt_hook(halt_hook_user);
                    while (!irq_wakes()) {
                        // Without a device tick nothing can raise an IRQ, and with
                        // IF clear nothing can be delivered: stay halted.
                        if ((hook_stop && hlt_ticks) || !ctx.virtual_if || !tick_fn || hlt_ticks >= HLT_MAX_TICKS) {
                            ctx.halted = true;
                            break;
                        }
                        fire_tick();
                        hlt_ticks++;
                        hook_stop = halt_hook && halt_hook(halt_hook_user);
                    }
                    if (stats) stats->add(CpuStats::TICK_HALTED, hlt_ticks);
                    // Don't charge halted time to step budget — the CPU isn't
                    // executing real instructions, and we want the main loop to
                    // deliver the pending IRQ on the very next iteration.
                }
                continue;
            }
        }

        // A store into a RAM-watched page while GPU work is pending (see
        // gpu_flush): the work runs, then the store (ctx.eip) again.
        if (ctx.stop_reason == StopReason::gpu_flush) {
            prev_trace = nullptr;
            gpu_flush_eip_ = ctx.eip;
            if (gpu_flush) gpu_flush_timed(0);   // (the page unknown here: all the GPU work)
            continue;
        }
        gpu_flush_eip_ = ~0u;

        // Page fault during JIT memory access: deliver #PF (vector 14).
        // translate_va_jit already set CR2 to the faulting VA.
        if (ctx.stop_reason == StopReason::page_fault) {
            prev_trace = nullptr; // chain broken
            ++steps;  // count PFs toward budget
            // Page faults are normal guest behaviour (demand paging); only
            // trace them at debug level.
            static int pf_log_count = 0;
            if (xlog::enabled(xlog::Level::debug) && pf_log_count < 50) {
                ++pf_log_count;
                char what[96];
                snprintf(what, sizeof what, "#PF: CR2=%08X err=%02X", ctx.cr2, ctx.pf_error_code);
                log_guest_state(xlog::Level::debug, what);
            }
            // Use error code computed by translate_va_jit (P, W/R, U/S bits).
            deliver_interrupt(14, ctx.eip, /*has_error=*/true, ctx.pf_error_code);
            continue;
        }

        // #GP / #NP / #SS a helper found (IRET to CPL 3 with an unusable CS or SS).
        if (ctx.stop_reason == StopReason::protection) {
            prev_trace = nullptr;
            deliver_interrupt(uint8_t(ctx.fault_code >> 16), ctx.eip, true, ctx.fault_code & 0xFFFFu);
            ++steps;
            continue;
        }

        // Divide-by-zero (#DE, vector 0): VEH caught host EXCEPTION_INT_DIVIDE_BY_ZERO.
        if (ctx.stop_reason == StopReason::divide_error) {
            prev_trace = nullptr;
            deliver_interrupt(0, ctx.eip);
            ++steps;
            continue;
        }

        // Invalid opcode (#UD, vector 6): trace builder couldn't translate.
        if (ctx.stop_reason == StopReason::invalid_opcode) {
            prev_trace = nullptr;
            // HLE without an IDT: the HLE kernel's dispatcher (if any)
            // takes it, else nothing can handle it; halt.
            if (hle_handler && ctx.idtr_limit == 0 && !hle_exception) {
                log_guest_state(xlog::Level::error, "#UD with no IDT (HLE)");
                ctx.halted = true;
                break;
            }
            deliver_interrupt(6, ctx.eip);
            continue;
        }

        // Device not available (#NM, vector 7): an x87/MMX/SSE instruction (or
        // WAIT with MP) while CR0.TS is set.  EIP is the instruction's: the
        // handler (a lazy FPU switch) clears TS and returns to it.
        if (ctx.stop_reason == StopReason::device_not_available) {
            prev_trace = nullptr;
            deliver_interrupt(7, ctx.eip);
            ++steps;
            continue;
        }

        // HLE threads and the test harness return to 0xFFFFFFFF when they
        // are done.  (On other machines that is an ordinary address.)
        if (halt_sentinels && ctx.eip == 0xFFFF'FFFFu) {
            log_guest_state(xlog::Level::debug, "returned to 0xFFFFFFFF");
            ctx.halted = true;
            break;
        }
    }
    // Diagnostic: report steps completed on exit
    {
        static int run_exit_count = 0;
        if (run_exit_count < 20) {
            ++run_exit_count;
            xlog::print(xlog::Level::debug, "[diag] run() exit #%d: steps=%llu/%llu halted=%d EIP=0x%08X\n",
                    run_exit_count, (unsigned long long)steps, (unsigned long long)max_steps,
                    ctx.halted ? 1 : 0, ctx.eip);
        }
    }
    // Anything else that left the loop (halt, #UD, an untranslatable trace)
    // means the guest cannot continue.
    return result;
}
