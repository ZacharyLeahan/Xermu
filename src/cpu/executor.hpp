#pragma once
#include "context.hpp"
#include "cpu_stats.hpp"
#include "code_cache.hpp"
#include "trace.hpp"
#include "trace_builder.hpp"
#include "platform.hpp"
#include "log.hpp"
#include <array>
#include <map>
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// Default guest RAM size, and the RAM size the Xbox code assumes: 128 MB
// (Xbox devkit; retail units had 64 MB).  Executor::ram_size selects the
// size actually used.
static constexpr uint32_t GUEST_RAM_SIZE = 128u * 1024u * 1024u;

// Largest supported Executor::ram_size.  RAM sizes must be multiples of
// 64 KB (the Windows allocation granularity used by the fastmem window).
static constexpr uint32_t MAX_GUEST_RAM_SIZE = 256u * 1024u * 1024u;
static constexpr uint32_t RAM_SIZE_GRANULE   = 0x10000u;

// Contiguous memory alias (MCPX): PA 0x80000000 maps to the same physical
// RAM as PA 0x00000000.  nboxkrnl's page tables reference this range.
static constexpr uint32_t CONTIGUOUS_MEMORY_BASE = 0x80000000u;
// The Xbox kernel's system memory region (system allocations, kernel
// stacks, MmMapIoSpace mappings of RAM): Executor::map_system_page.
static constexpr uint32_t SYSTEM_VA_BASE = 0xD0000000u;
static constexpr uint32_t SYSTEM_VA_SIZE = 0x20000000u;
// HLE paged user memory: NtAllocateVirtualMemory regions whose pages
// are not at the physical addresses equal to their virtual ones
// (Executor::map_user_page).  Inside the user range (up to 0x7FFEFFFF),
// above RAM, its 0x0C000000 mirror and 256 MB of devkit RAM.
static constexpr uint32_t USER_PAGED_BASE = 0x40000000u;
static constexpr uint32_t USER_PAGED_SIZE = 0x3FFE0000u;

// Write-combined (WC) memory alias (MCPX): PA 0xF0000000 maps to the same
// physical RAM as PA 0x00000000, but with write-combine caching semantics.
// The window is 128 MB (to 0xF7FFFFFF): with 256 MB of RAM it shows the
// first 128 MB only, below the device registers at 0xFD000000 and up.
static constexpr uint32_t WRITE_COMBINED_BASE = 0xF0000000u;
static constexpr uint32_t WRITE_COMBINED_SIZE = 0x08000000u;
inline constexpr uint32_t write_combined_size(uint32_t ram_size) {
    return ram_size < WRITE_COMBINED_SIZE ? ram_size : WRITE_COMBINED_SIZE;
}

// Translate a physical address through the memory controller's RAM
// aliases (the MCPX's) when the machine has them (ctx.ram_aliases):
// PA 0x80000000-0x87FFFFFF → 0x00000000-0x07FFFFFF (contiguous/physical map)
// PA 0xF0000000-0xF7FFFFFF → 0x00000000-0x07FFFFFF (write-combined)
// All other PAs unchanged.
inline uint32_t alias_pa(const GuestContext& ctx, uint32_t pa) {
    if (!ctx.ram_aliases) return pa;
    if (pa >= CONTIGUOUS_MEMORY_BASE && pa - CONTIGUOUS_MEMORY_BASE < ctx.ram_size)
        return pa - CONTIGUOUS_MEMORY_BASE;
    if (pa >= WRITE_COMBINED_BASE && pa - WRITE_COMBINED_BASE < write_combined_size(ctx.ram_size))
        return pa - WRITE_COMBINED_BASE;
    return pa;
}

// HLE runs with paging off, yet uses the contiguous (0x80000000) and
// write-combined (0xF0000000) views of RAM directly: with
// ctx.unpaged_aliases those physical addresses alias RAM too.
// Part of those views may be overlaid onto other RAM
// (Executor::set_unpaged_overlay): the overlay wins.
// The identity range may have a part remapped onto other RAM
// (Executor::set_identity_remap): the Xbox kernel pages the XBE image, so
// the image's virtual addresses are not its physical ones.
// A page mapped in the system region (Executor::map_system_page) or the
// paged user range (Executor::map_user_page) is the RAM page it maps; any
// other address is itself.
inline uint32_t system_alias(const GuestContext& ctx, uint32_t va) {
    const uint32_t* map;
    uint32_t i;
    if (va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE) { map = ctx.sysmap; i = (va - SYSTEM_VA_BASE) >> 12; }
    else if (va - USER_PAGED_BASE < USER_PAGED_SIZE) { map = ctx.usermap; i = (va - USER_PAGED_BASE) >> 12; }
    else return va;
    if (!map) return va;
    const uint32_t e = map[i];
    return e ? (e & ~0xFFFu) | (va & 0xFFFu) : va;
}
// True for an address of the paged user range while it has pages mapped
// (physically scattered: an access must not run past its page as one).
inline bool in_user_paged(const GuestContext& ctx, uint32_t va) {
    return ctx.usermap && va - USER_PAGED_BASE < USER_PAGED_SIZE;
}
// True for an address of the paged user range or the system region while
// it has pages mapped: their virtual pages are not their physical ones.
inline bool in_page_mapped(const GuestContext& ctx, uint32_t va) {
    return in_user_paged(ctx, va) || (ctx.sysmap && va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE);
}
// Unpaged, whether `va`'s page and the next need not be adjacent in RAM:
// page-mapped regions and the identity remap (its pages: map_image_pages).
inline bool unpaged_pages_apart(const GuestContext& ctx, uint32_t va) {
    return in_page_mapped(ctx, va) || va - ctx.remap_va < ctx.remap_size;
}

// What unpaged_alias gives for a page of the identity remap that has no RAM
// (an XBE section not loaded): neither RAM nor a device, so accesses float.
static constexpr uint32_t UNBACKED_ALIAS_BASE = 0x20000000u;

inline uint32_t unpaged_alias(const GuestContext& ctx, uint32_t pa) {
    if (!ctx.unpaged_aliases) return system_alias(ctx, pa);
    if (pa - ctx.remap_va < ctx.remap_size) {
        const uint32_t e = ctx.remap_map[(pa - ctx.remap_va) >> 12];
        return e ? (e & ~0xFFFu) | (pa & 0xFFFu) : UNBACKED_ALIAS_BASE + (pa - ctx.remap_va);
    }
    if (pa - ctx.overlay_va < ctx.overlay_size) return pa - ctx.overlay_va + ctx.overlay_ram;
    if (pa >= CONTIGUOUS_MEMORY_BASE && pa - CONTIGUOUS_MEMORY_BASE < ctx.ram_size)
        return pa - CONTIGUOUS_MEMORY_BASE;
    if (pa >= WRITE_COMBINED_BASE && pa - WRITE_COMBINED_BASE < write_combined_size(ctx.ram_size))
        return pa - WRITE_COMBINED_BASE;
    return system_alias(ctx, pa);
}

// True if [pa, pa + size) lies inside guest RAM.  Overflow-safe: guest
// addresses near 4 GB must not wrap around into the check.
inline bool in_ram(const GuestContext& ctx, uint32_t pa, uint32_t size) {
    return pa < ctx.ram_size && size <= ctx.ram_size - pa;
}

// Bytes allocated past the end of guest RAM in MemoryMode::handlers, so that
// a helper copying a few bytes after a `pa < ram_size` check stays in
// bounds (in the fastmem window that range is either mapped or faults).
static constexpr uint32_t RAM_TAIL_SLACK = 0x1000u;

// Guest page geometry (4 KB pages, standard x86).
static constexpr uint32_t GUEST_PAGE_SIZE = 0x1000u;
static constexpr uint32_t GUEST_PAGE_MASK = ~(GUEST_PAGE_SIZE - 1u); // 0xFFFFF000

// x86 page-table entry (PDE/PTE) bit definitions.
static constexpr uint32_t PTE_PRESENT  = 0x01u;
static constexpr uint32_t PTE_RW       = 0x02u;
static constexpr uint32_t PTE_ACCESSED = 0x20u;
static constexpr uint32_t PTE_DIRTY    = 0x40u;
static constexpr uint32_t PDE_PS       = 0x80u;  // Page Size (4 MB when set)
static constexpr uint32_t PDE_4MB_BASE = 0xFFC00000u;
static constexpr uint32_t PDE_4MB_OFF  = 0x003FFFFFu;


// ---------------------------------------------------------------------------
// I/O port dispatch — callbacks for IN/OUT handled by the executor.
// ---------------------------------------------------------------------------

using IoReadFn  = uint32_t(*)(uint16_t port, unsigned size, void* user);
using IoWriteFn = void(*)(uint16_t port, uint32_t value, unsigned size, void* user);

// What one IN/OUT access (one element of INS/OUTS) costs in guest time, in
// device clock steps: Executor::tick_period of them make one device tick
// (on the Xbox 1024 steps per 1/716000 s tick, about one 733 MHz CPU cycle
// each).  IO_COST_DEFAULT: Executor::io_cost_default, looked up at access.
static constexpr uint32_t IO_COST_DEFAULT = ~0u;
// A cost that depends on the device's state (an IDE drive's programmed
// timing): steps for one access of `size` bytes.
using IoCostFn = uint32_t(*)(uint16_t port, unsigned size, void* user);

struct IoPortEntry {
    uint16_t   first;   // ports [first, first + count)
    uint32_t   count;
    IoReadFn   read;
    IoWriteFn  write;
    void*      user;
    uint32_t   cost = IO_COST_DEFAULT;   // device clock steps per access
    IoCostFn   cost_fn = nullptr;        // else this decides (set_io_cost_fn)
    void*      cost_user = nullptr;
};

// How JIT code reaches guest memory.
enum class MemoryMode {
    // RAM, its mirrors and MMIO live in one host address window; plain
    // loads/stores hit RAM directly and MMIO accesses fault into the fault
    // handler, which patches the site into a helper call.  Needs the 4 GB
    // (or 320 MB) aliased window.
    fastmem,
    // Every guest access calls mem_resolve(): RAM is a plain host
    // allocation, anything outside it goes through the MMIO callbacks via
    // a bounce buffer.  No address-space tricks or MMIO faults; slower.
    handlers,
};

// Why Executor::run() returned.
enum class RunExit {
    halted,          // the guest cannot continue: HLT with no interrupt
                     // source, #UD, or a trace that could not be built
    step_limit,      // `max_steps` traces were dispatched
    exit_requested,  // request_exit() was called
    yielded,         // HLE mode: a spin heuristic decided the guest is
                     // waiting and the host scheduler should run (the guest
                     // can continue; call run() again)
};

struct Executor {
    Executor() = default;
    ~Executor() { destroy(); }
    Executor(const Executor&) = delete;
    Executor& operator=(const Executor&) = delete;

    // Configuration: set before init().
    MemoryMode     memory_mode = MemoryMode::fastmem;
    // Guest RAM in bytes: a multiple of RAM_SIZE_GRANULE, at most
    // MAX_GUEST_RAM_SIZE.
    uint32_t       ram_size = GUEST_RAM_SIZE;
    // Machine properties and emulator options, off for a generic CPU and
    // set by the machine (the Xbox: XboxSystem,
    // src/systems/microsoft/xbox/hle/bootstrap.hpp).
    // ram_aliases: the memory controller's RAM aliases (the MCPX's): RAM
    // also at PA 0x80000000 and 0xF0000000 in page walks, and the 64 MB
    // RAM mirror at 0x0C000000 in the fastmem window.
    bool           ram_aliases = false;
    // spin_fast_forward: the run loop's spin-loop heuristics (fast-forwarding
    // delay and polling loops, yielding stale spins, burst ticks): a speed
    // option, tuned for the code the machine runs.
    bool           spin_fast_forward = false;
    // halt_sentinels: halt on a jump outside RAM below 0xF0000000 under an
    // HLE handler, and on a return to 0xFFFFFFFF (where HLE threads and the
    // test harness end).  On other machines that is an ordinary address.
    bool           halt_sentinels = false;
    // All three on (a machine with these properties, e.g. the Xbox) or off
    // (a generic CPU).
    void set_machine_options(bool on) { ram_aliases = spin_fast_forward = halt_sentinels = on; }
    // Cycle time (GuestContext::cycle_time) unless the environment says
    // otherwise: XERMU_CYCLE_TIME=1 turns it on, =0 off.
    bool           cycle_time_default = false;

    // Instruction trace, logged at LogLevel info (see InsnTrace).  The
    // XERMU_INSN_TRACE environment variable ("translate" or "execute")
    // sets it at init().  Changing it drops the translated code; call it
    // only while run() is not executing.
    void set_insn_trace(InsnTrace mode);
    InsnTrace insn_trace() const { return insn_trace_; }

    GuestContext   ctx {};
    // Guest memory as the CPU addresses it with paging off: in fastmem mode
    // the 4 GB window (RAM, its aliases and remaps at their guest
    // addresses); in handlers mode plain RAM, indexed by unpaged_alias().
    uint8_t*       ram  = nullptr;
    // Guest physical RAM [0 .. ram_size), offset == physical address, for
    // devices (DMA) and anything else that works with physical addresses.
    // The same as ram unless an identity remap is set in fastmem mode.
    uint8_t*       phys = nullptr;
    platform::AliasedWindow fastmem_window;  // 4 GB fastmem window (RAM + aliases)

    bool in_ram(uint32_t pa, uint32_t size) const { return ::in_ram(ctx, pa, size); }

    // The trace whose host code contains `host` (fault handling).
    Trace* trace_at(const uint8_t* host) { return arena.containing(host); }

    CodeCache      cc;
    TraceCache     tcache;
    TraceArena     arena;
    // Traces whose guest code lies on each physical RAM page (by page
    // number), for invalidation when the page is written.
    std::vector<std::vector<Trace*>> page_traces_;
    // The guest code bytes [lo, hi) of traces a code-cache reset dropped
    // (reset_translations), per page, until the page is invalidated.  The
    // page stays write-protected, and a store into those bytes is a store
    // into code (code_overlaps), as it is while the traces exist: whether a
    // store counts toward a self-check page must not depend on the flushes
    // (they change how traces split, so guest timing).
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> page_dropped_code_;
    // Traces built while the next code page was not a self-check page, by
    // that page: a trace's build depends on it (a self-check next page makes
    // it end after every store and follow no jumps), so they are dropped
    // when it becomes one (note_data_write_fault), as if built after.
    std::vector<std::vector<Trace*>> page_next_deps_;
    static void trace_code_on_page(const Trace* t, uint32_t page, uint32_t& lo, uint32_t& hi);
    std::vector<GuestContext::IbtcEntry> ibtc_;  // see GuestContext::ibtc
    void ibtc_clear();
    TraceBuilder   builder;
    SoftTlb        tlb;              // Software TLB for VA→PA (when CR0.PG=1)
    SharedStubs    stubs;     // pre-generated MMIO slow-path helpers

    // Per-page bitmap: tracks which RAM pages are write-protected for SMC detection.
    // When a trace is built for a page, the page is marked read-only.
    // Writes to protected pages fault via VEH, which invalidates traces and unprotects.
    static constexpr size_t CODE_PAGE_BITMAP_SIZE = MAX_GUEST_RAM_SIZE / 4096 / 8;
    uint8_t code_page_bitmap[CODE_PAGE_BITMAP_SIZE] = {};

    bool is_code_page(uint32_t pa) const {
        uint32_t page = pa >> 12;
        return (code_page_bitmap[page / 8] >> (page % 8)) & 1;
    }
    void set_code_page(uint32_t pa) {
        uint32_t page = pa >> 12;
        code_page_bitmap[page / 8] |= (1u << (page % 8));
    }
    void clear_code_page(uint32_t pa) {
        uint32_t page = pa >> 12;
        code_page_bitmap[page / 8] &= ~(1u << (page % 8));
    }

    // I/O port dispatch table.
    std::vector<IoPortEntry> io_ports;

    // Pending hardware IRQ bitmap (set by device callbacks, checked in run loop).
    uint32_t    pending_irq = 0;

    // Optional hardware interrupt controller (e.g. PIC pair).
    // When set, replaces the simple pending_irq bitmap for IRQ delivery.
    using IrqCheckFn = bool(*)(void*);    // returns true if IRQ pending
    using IrqAckFn   = uint8_t(*)(void*); // acknowledge + return IDT vector
    IrqCheckFn irq_check = nullptr;
    IrqAckFn   irq_ack   = nullptr;
    void*      irq_user   = nullptr;

    // Optional: called when an HLT starts fast-forwarding the device clock
    // and after each fast-forwarded tick, to service work outside the CPU
    // that would otherwise wait until the run slice ends (a guest kernel's
    // GPU push buffer: Nv2aState::sync_for_halt).  Returning true stops the
    // fast-forward after at least one tick and ends the slice with the CPU
    // still halted.  Null: an
    // HLT fast-forwards until an interrupt or HLT_MAX_TICKS, as before.
    using HaltHookFn = bool(*)(void*);
    HaltHookFn halt_hook      = nullptr;
    void*      halt_hook_user = nullptr;

    // Optional periodic tick callback (e.g. PIT timer).
    // Called every tick_period traces; tick_period=0 disables.
    using TickFn = void(*)(void*);
    TickFn   tick_fn        = nullptr;
    TickFn   tick_fn_burst  = nullptr;  // burst mode: skip VBLANK (for spin-detect)
    void*    tick_user      = nullptr;
    uint32_t tick_period    = 0;
    uint32_t tick_counter   = 0;

    // Device events (src/core/device_events.hpp): device threads publish
    // guest-visible results that the CPU thread commits.  After
    // signal_device_events() (any thread) the run loop calls
    // device_commit_fn at its next trace boundary, before it checks for
    // interrupts.
    using DeviceCommitFn = void(*)(void*);
    DeviceCommitFn device_commit_fn   = nullptr;
    void*          device_commit_user = nullptr;
    void signal_device_events() { device_events_pending_.store(true, std::memory_order_release); }
    std::atomic<bool> device_events_pending_{false};
    void commit_device_events() {
        device_events_pending_.store(false, std::memory_order_relaxed);
        if (device_commit_fn) device_commit_fn(device_commit_user);
    }
    // Set on device threads.  (Their writes into code pages take the
    // cross-thread path of code_page_written, as those of every thread but
    // the one in run() do.)
    static thread_local bool tl_device_thread;
    uint64_t traces_built   = 0;  // statistics (tests, diagnostics)
    uint64_t stale_builds   = 0;  // traces whose code was written while built
    // XERMU_CPU_STATS (cpu_stats.hpp): the counters, or null when off (also
    // in ctx.stats); cpu_stats_tick reports a window when it is over, and
    // destroy() the total.
    std::unique_ptr<CpuStats> stats;
    void cpu_stats_tick();
    void report_cpu_stats(bool total);
    // A device tick from the run loop (counted when the stats are on).
    void fire_tick() {
        if (stats) stats->add(CpuStats::TICK);
        tick_fn(tick_user);
    }
    // Stores by host code (HLE, devices) through phys into a protected page.
    std::atomic<uint64_t> phys_write_faults{0};
    // Test hook: called on the CPU thread after a trace is built from a copy
    // of its code bytes and before it is installed (tests force a write from
    // another thread into that window).
    using TranslatedFn = void(*)(Executor& exec, uint32_t eip, void* user);
    TranslatedFn on_translated   = nullptr;
    void*        translated_user = nullptr;
    uint64_t countdown_skipped = 0;  // delay-loop iterations skipped (counted as run)
    uint64_t counter_loop_skipped = 0;  // counting-loop iterations fast-forwarded (counter_loop.hpp)

    // Polling loops on a timer port (with spin_fast_forward): an iteration that reads a
    // pure port (add_pure_io_read: no side effects, a value that changes only
    // with the device clock) and comes back to the same state is repeated,
    // unchanged, until the next device tick; the run loop skips such
    // iterations and counts their steps (poll_loop.cpp proves the repeat).
    bool     poll_fast_forward = true;
    uint64_t poll_skipped = 0;   // polling-loop iterations skipped (counted as run)
    void add_pure_io_read(uint16_t first, uint16_t count);
    bool io_read_is_pure(uint16_t port) const;
    bool poll_iteration_repeats(uint32_t poll_eip, bool at_head = false);
    struct PureIoRange { uint16_t first, count; };
    std::vector<PureIoRange> pure_io_;
    // Bumped by whatever can make the next loop iteration differ from the
    // last one (interrupts, device ticks, new traces or links, the spin
    // heuristics acting); a polling loop is skipped only across none.
    uint32_t ff_epoch_ = 0;
    // The bumps of ff_epoch_ by the run loop's regular device tick: a
    // polling loop whose iteration a tick crossed may skip again at once
    // when ticks were all that changed (executor.cpp, poll_point).
    uint32_t ff_tick_epoch_ = 0;
    // The instructions (EIPs, hashed) of the last poll_iteration_repeats().
    uint64_t poll_path_ = 0;
    // What the last handle_privileged() ran (for the polling-loop skip).
    enum class PrivKind : uint8_t { other, if_flag, pure_in };
    PrivKind last_priv_ = PrivKind::other;

    // An MMIO access by an instruction the fault handler does not emulate:
    // it runs once against ctx.bounce with TF set; the trap that follows
    // writes the buffer back (fault_handler.cpp).
    struct MmioStep {
        bool     pending = false;
        bool     write   = false;
        uint32_t pa      = 0;
        uint32_t size    = 0;
        uint64_t r14     = 0;  // R14 before the redirection
    } mmio_step_;
    // The MMIO thunks the fault handler built, by address (the slab fills
    // upwards), each with the trace site that jumps to it: a #DE of the
    // instruction a thunk runs is its site's.
    std::vector<std::pair<const uint8_t*, const uint8_t*>> mmio_thunks_;

    // Physical 0x80000000 and 0xF0000000 (+ RAM size) alias RAM even with
    // paging off (HLE, which runs unpaged).  Not for LLE: the flash is
    // at 0xF0000000 there.  Set before init().
    bool unpaged_aliases = false;
    // Overlay [va, va + size) of one of those views onto RAM at ram_offset
    // instead (HLE: its kernel image at 0x80010000).  All three must be
    // 64 KB aligned (fastmem views), the range inside a view and RAM.  Set
    // before init(); returns false (and sets nothing) if the range is invalid.
    bool set_unpaged_overlay(uint32_t va, uint32_t size, uint32_t ram_offset);
    uint32_t unpaged_overlay_va   = 0;
    uint32_t unpaged_overlay_size = 0;   // 0: none
    uint32_t unpaged_overlay_ram  = 0;
    // Remap [va, va + size) of the unpaged identity range onto RAM at
    // ram_offset (64 KB aligned, inside RAM, not overlapping each other):
    // what the Xbox kernel's page tables do for the XBE image, whose pages
    // are not at the physical addresses equal to its virtual ones.  The
    // physical RAM at [va, va + size) stays reachable through the 0x80000000
    // / 0xF0000000 views and through phys (devices).  Call before init();
    // needs unpaged_aliases.  False if invalid.
    // With `paged`, the range's pages get RAM one run at a time instead
    // (map_image_pages: the kernel loads XBE sections on demand) and have
    // none at first; `ram_offset` (or NO_LINEAR_REMAP) is then only where
    // the whole range goes if the fastmem window cannot map pages
    // (image_paged() false after init()).
    static constexpr uint32_t NO_LINEAR_REMAP = ~0u;
    bool set_identity_remap(uint32_t va, uint32_t size, uint32_t ram_offset, bool paged = false);
    // After init(): whether the remap's pages are given RAM by map_image_pages.
    bool image_paged() const { return image_paged_; }
    // The unit map_image_pages takes (VA, RAM and length): what the fastmem
    // window maps pages in (64 KB on Windows), at least 4 KB.
    uint32_t map_granule() const {
        const size_t g = user_host_granule();
        return g > GUEST_PAGE_SIZE ? uint32_t(g) : GUEST_PAGE_SIZE;
    }
    // Give the paged remap's pages [va, va + len) the RAM [pa, pa + len), or
    // take their RAM away (their traces go; accesses float until mapped
    // again).  Units of map_granule(); false if out of range.
    bool map_image_pages(uint32_t va, uint32_t pa, uint32_t len);
    void unmap_image_pages(uint32_t va, uint32_t len);

    // HLE system memory: map the page at `va` in [SYSTEM_VA_BASE,
    // + SYSTEM_VA_SIZE) onto the RAM page `pa`, or unmap it.  What the
    // kernel's page tables do there; the HLE runs unpaged, so these pages
    // are reached through unpaged_alias: C paths, the JIT's resolve thunks
    // (an access there faults once in fastmem and its site is patched) and
    // the HLE's MMIO region for the region (emulated sites).  Code that never
    // touches the region pays nothing.  After init(); init() drops them.
    // False for an address outside the region or RAM.
    bool map_system_page(uint32_t va, uint32_t pa) {
        if (va - SYSTEM_VA_BASE >= SYSTEM_VA_SIZE || pa >= ram_size) return false;
        if (system_map_.empty()) system_map_.assign(SYSTEM_VA_SIZE >> 12, 0);
        system_map_[(va - SYSTEM_VA_BASE) >> 12] = (pa & ~0xFFFu) | 1u;
        ctx.sysmap = system_map_.data();
        return true;
    }
    void unmap_system_page(uint32_t va) {
        if (va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE && !system_map_.empty())
            system_map_[(va - SYSTEM_VA_BASE) >> 12] = 0;
    }
    bool system_page_mapped(uint32_t va) const {
        return va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE && !system_map_.empty() &&
               system_map_[(va - SYSTEM_VA_BASE) >> 12] != 0;
    }
    std::vector<uint32_t> system_map_;
    // MMIO callbacks for the region (user: the Executor), for the accesses
    // the JIT sends down its MMIO path (fastmem sites patched to MMIO
    // helpers, emulated sites): a mapped page reads and writes its RAM, an
    // unmapped one floats.  Register them for [SYSTEM_VA_BASE, +SIZE).
    static uint32_t system_region_read(uint32_t va, unsigned size, void* user) {
        const Executor& e = *static_cast<const Executor*>(user);
        uint32_t v = 0xFFFFFFFFu;
        if (!e.ctx.sysmap) return v;
        const uint32_t pa = system_alias(e.ctx, va);
        if (pa < e.ram_size && size <= e.ram_size - pa) memcpy(&v, e.phys + pa, size);
        return v;
    }
    static void system_region_write(uint32_t va, uint32_t val, unsigned size, void* user) {
        Executor& e = *static_cast<Executor*>(user);
        if (!e.ctx.sysmap) return;
        const uint32_t pa = system_alias(e.ctx, va);
        if (pa < e.ram_size && size <= e.ram_size - pa) {
            if (e.is_code_page(pa)) e.code_page_written(pa & ~0xFFFu);
            memcpy(e.phys + pa, &val, size);
        }
    }
    // HLE paged user memory: map the page at `va` in [USER_PAGED_BASE,
    // + USER_PAGED_SIZE) onto the RAM page `pa`, or unmap it.  Reached like
    // the system region's pages (unpaged_alias, resolve thunks, the MMIO
    // region below); the table exists only once a page was mapped, so
    // titles that never use the range pay nothing.  After init(); init()
    // drops them.  False for an address outside the range or RAM.
    bool map_user_page(uint32_t va, uint32_t pa) {
        if (va - USER_PAGED_BASE >= USER_PAGED_SIZE || pa >= ram_size) return false;
        if (user_map_.empty()) user_map_.assign(USER_PAGED_SIZE >> 12, 0);
        user_map_[(va - USER_PAGED_BASE) >> 12] = (pa & ~0xFFFu) | 1u;
        ctx.usermap = user_map_.data();
        return true;
    }
    void unmap_user_page(uint32_t va) {
        if (va - USER_PAGED_BASE < USER_PAGED_SIZE && !user_map_.empty())
            user_map_[(va - USER_PAGED_BASE) >> 12] = 0;
    }
    bool user_page_mapped(uint32_t va) const {
        return va - USER_PAGED_BASE < USER_PAGED_SIZE && !user_map_.empty() &&
               user_map_[(va - USER_PAGED_BASE) >> 12] != 0;
    }
    std::vector<uint32_t> user_map_;
    // The fast path for page-mapped user memory: [va, va + len) mapped onto
    // RAM [pa, pa + len) in the fastmem window itself (platform::window_map),
    // so JIT code reaches it directly instead of faulting into the table
    // path.  Only where the host can (user_host_granule: 0 if not; va, pa
    // and len aligned to it); false (the table path stays) otherwise.  Each
    // call's range is one host mapping; host_unmap_user removes every
    // mapping that overlaps the range it is given (their other pages go
    // back to the table path).  Such a mapping is one more view of its RAM
    // pages (user_host_view): write protection for code and RAM watches
    // covers it, and a store faulting there is taken as one to the page.
    // A page that code is translated from through the paged VA is taken
    // off (unhost_code_page): its writes must reach the range's callbacks.
    // The system region's pages (map_system_page) take the same fast path.
    size_t user_host_granule() const { return platform::window_map_granule(fastmem_window); }
    bool host_mappable(uint32_t va, uint32_t len) const {
        if (image_paged_ && va - identity_remap_va < identity_remap_size)
            return len <= identity_remap_va + identity_remap_size - va;
        if (va - USER_PAGED_BASE < USER_PAGED_SIZE) return len <= USER_PAGED_BASE + USER_PAGED_SIZE - va;
        return va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE && len <= SYSTEM_VA_BASE + SYSTEM_VA_SIZE - va;
    }
    bool host_map_user(uint32_t va, uint32_t pa, uint32_t len) {
        const size_t g = user_host_granule();
        if (!g || !host_mappable(va, len) || (va | pa | len) & (g - 1) || pa > ram_size || len > ram_size - pa)
            return false;
        std::lock_guard<std::mutex> lock(ram_watch_mutex_);
        if (!platform::window_map(fastmem_window, va, pa, len)) return false;
        user_host_maps_[va] = {len, pa};
        if (user_host_va_.empty()) user_host_va_.assign(ram_size >> 12, 0);
        for (uint32_t o = 0; o < len; o += 0x1000) {
            user_host_va_[(pa + o) >> 12] = (va + o) | 1u;
            // Protected in RAM's own views now: here too.
            if ((is_code_page(pa + o) && !is_self_check_page(pa + o)) || ram_write_watched(pa + o) ||
                watch_armed((pa + o) & ~0xFFFu) || gpu_write_guarded(pa + o)) {
                if (gpu_write_guarded(pa + o))
                    platform::protect_pages_none(static_cast<uint8_t*>(fastmem_window.base) + va + o, 0x1000);
                else
                    platform::protect_pages(static_cast<uint8_t*>(fastmem_window.base) + va + o, 0x1000, false);
                mprotect_calls.fetch_add(1, std::memory_order_relaxed);
                mprotect_pages.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return true;
    }
    // Unmap [va, va + len).  Where the window unmaps any page of a mapping
    // (4 KB granule, POSIX), only that part goes: the rest stays mapped as
    // it is (its pages keep their host page tables).  With whole views
    // (Windows) a mapping reaching outside is unmapped whole and its outside
    // parts mapped again (where granule aligned).
    void host_unmap_user(uint32_t va, uint32_t len) {
        if (user_host_maps_.empty()) return;
        const bool pieces = user_host_granule() == GUEST_PAGE_SIZE;
        struct Piece { uint32_t va, pa, len; };
        Piece keep[2];
        int kept = 0;
        {
            std::lock_guard<std::mutex> lock(ram_watch_mutex_);
            auto it = user_host_maps_.upper_bound(va);
            if (it != user_host_maps_.begin() && std::prev(it)->first + std::prev(it)->second.len > va) --it;
            while (it != user_host_maps_.end() && it->first < va + len) {
                const uint32_t mva = it->first, mlen = it->second.len, mpa = it->second.pa;
                const uint32_t lo = pieces ? (std::max)(mva, va) : mva;
                const uint32_t hi = pieces ? (std::min)(mva + mlen, va + len) : mva + mlen;
                platform::window_unmap(fastmem_window, lo, hi - lo);
                for (uint32_t o = lo - mva; o < hi - mva; o += 0x1000) user_host_va_[(mpa + o) >> 12] = 0;
                it = user_host_maps_.erase(it);
                if (mva < va) keep[kept++] = {mva, mpa, va - mva};
                if (mva + mlen > va + len) keep[kept++] = {va + len, mpa + (va + len - mva), mva + mlen - (va + len)};
            }
            if (pieces)
                for (int i = 0; i < kept; ++i) user_host_maps_[keep[i].va] = {keep[i].len, keep[i].pa};
        }
        if (!pieces)
            for (int i = 0; i < kept; ++i) host_map_user(keep[i].va, keep[i].pa, keep[i].len);
    }
    void unhost_code_page(uint32_t va) { host_unmap_user(va & ~0xFFFu, 0x1000); }
    // The paged VA RAM page `pa` is host-mapped at, 0 if none.
    uint32_t user_host_view(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return n < user_host_va_.size() ? user_host_va_[n] & ~0xFFFu : 0;
    }
    struct UserHostMap { uint32_t len, pa; };
    std::map<uint32_t, UserHostMap> user_host_maps_;   // VA -> mapping
    std::vector<uint32_t> user_host_va_;                // per RAM page: its host-mapped VA | 1, or 0

    // Paged fastmem (guest kernels; XERMU_PAGED_FASTMEM=0: off): traces built
    // with paging on address guest memory at [vwin_ + VA] instead of looking
    // the VA up in the soft TLB.  vwin_ is a second 4 GB window over the RAM
    // backing that starts empty; a JIT access faulting there is a TLB miss:
    // vwin_fault_in walks the page tables (translate_va_jit: A/D bits, #PF
    // and CR2 exactly as the TLB path) and maps that page.  Pages map read
    // only until a write walk (D set) allows writes, and stay read only
    // while the PA window protects their RAM page (code, host caches'
    // watches): protect_views changes every alias with it, so SMC and the
    // watches see stores through any VA.  INVLPG, CR3 and CR0 loads unmap
    // as they flush the soft TLB.  A page whose PA is not RAM is never
    // mapped: its sites take the TLB path in a thunk (fault_handler.cpp).
    // POSIX hosts with 4 KB pages; elsewhere vwin_ stays empty.
    platform::AliasedWindow vwin_;
    enum : uint32_t { VW_WRITE_OK = 1, VW_RW = 2, VW_MAPPED = 4 };   // vwin_page_ flags, RAM page << 12
    std::vector<uint32_t> vwin_page_;                // per guest VPN; 0 = not mapped
    std::vector<std::vector<uint32_t>> vwin_alias_;  // per RAM page: the VPNs mapping it
    std::vector<uint8_t>  pa_ro_;                    // per RAM page: read only in the PA window
    // Guest instructions that resolve their accesses through the soft TLB
    // against the PA window (vwin_resolve_in_line): sites no thunk takes
    // that met a page the window does not map.
    std::unordered_set<uint32_t> vwin_tlb_eips_;
    void vwin_resolve_in_line(Trace* t, uint32_t eip);
    void drop_trace_links(Trace* t);
    uint64_t vwin_maps = 0, vwin_flushes = 0;
    bool vwin_on() const { return vwin_.base != nullptr; }
    bool vwin_contains(uint64_t host) const {
        const auto b = (uintptr_t)vwin_.base;
        return b && host >= b && host - b < platform::WINDOW_SIZE;
    }
    void vwin_init();
    bool vwin_checked_ = false;
    enum class VwinFault { mapped, page_fault, protected_write, not_ram, failed };
    // A JIT access to `va` faulted in vwin_ (CPU thread).  For not_ram,
    // `pa` is the PA; for protected_write, the RAM PA the store goes to.
    VwinFault vwin_fault_in(uint32_t va, bool is_write, uint32_t& pa);
    // Whether `va` is mapped for this access (a read, or a write).
    bool vwin_mapped(uint32_t va, bool is_write) const {
        const uint32_t e = vwin_page_.empty() ? 0 : vwin_page_[va >> 12];
        return (e & VW_MAPPED) && (!is_write || (e & VW_RW));
    }
    void vwin_flush_all();
    void vwin_flush_va(uint32_t va);
    void vwin_unmap_locked(uint32_t vpn);
    // RAM pages [first, first + count) (page numbers): protect_views_run;
    // ram_watch_mutex_ held.  Adjacent VPNs changing the same way share one call.
    void vwin_protect_run(uint32_t first, uint32_t count, bool writable);
    // protect_views_run without the GPU write guards' exception: mode 0
    // read-only, 1 read-write, 2 no access.
    void protect_views_run_raw(uint32_t first, uint32_t count, int mode);
    // The soft TLB and the mapped pages together.
    void tlb_flush_all() { tlb.flush(); if (vwin_on()) vwin_flush_all(); }
    void tlb_flush_va(uint32_t va) { tlb.flush_va(va); if (vwin_on()) vwin_flush_va(va); }
    // MMIO callbacks for the paged user range, as the system region's; an
    // access running into the next page takes each byte from its own page.
    // An unmapped page first asks the HLE page tables (user_pa).
    uint32_t user_pa(uint32_t va) {
        const uint32_t pa = system_alias(ctx, va);
        if (pa < ram_size || !hle_paging) return pa;
        hle_paging(hle_paging_user, PAGE, va);   // only on the floating path
        return system_alias(ctx, va);
    }
    // The paged remap's pages (the HLE's XBE image) where the window does
    // not map them (a host that cannot map there, e.g. a Windows placeholder
    // it cannot split, or past vm.max_map_count): through remap_map; a page
    // without RAM floats.
    uint32_t image_pa(uint32_t va) { return unpaged_alias(ctx, va); }
    // Each byte from its own page (PA_OF), as MMIO callbacks.
    template <uint32_t (Executor::*PA_OF)(uint32_t)>
    static uint32_t pages_read(uint32_t va, unsigned size, void* user) {
        Executor& e = *static_cast<Executor*>(user);
        uint32_t v = 0;
        for (unsigned i = 0; i < size; ++i) {
            const uint32_t pa = (e.*PA_OF)(va + i);
            const uint32_t b = pa < e.ram_size ? e.phys[pa] : 0xFFu;
            v |= b << (8 * i);
        }
        return v;
    }
    template <uint32_t (Executor::*PA_OF)(uint32_t)>
    static void pages_write(uint32_t va, uint32_t val, unsigned size, void* user) {
        Executor& e = *static_cast<Executor*>(user);
        for (unsigned i = 0; i < size; ++i) {
            const uint32_t pa = (e.*PA_OF)(va + i);
            if (pa >= e.ram_size) continue;
            if (e.is_code_page(pa)) e.code_page_written(pa & ~0xFFFu);
            e.phys[pa] = uint8_t(val >> (8 * i));
        }
    }
    static uint32_t user_region_read(uint32_t va, unsigned size, void* user) {
        return pages_read<&Executor::user_pa>(va, size, user);
    }
    static void user_region_write(uint32_t va, uint32_t val, unsigned size, void* user) {
        pages_write<&Executor::user_pa>(va, val, size, user);
    }
    static uint32_t image_region_read(uint32_t va, unsigned size, void* user) {
        return pages_read<&Executor::image_pa>(va, size, user);
    }
    static void image_region_write(uint32_t va, uint32_t val, unsigned size, void* user) {
        pages_write<&Executor::image_pa>(va, val, size, user);
    }
    uint32_t identity_remap_va   = 0;
    uint32_t identity_remap_size = 0;    // 0: none
    uint32_t identity_remap_ram  = 0;
    bool     identity_remap_paged = false;   // asked for (set_identity_remap)
    bool     image_paged_ = false;           // in effect (init)
    std::vector<uint32_t> image_map_;        // GuestContext::remap_map
    bool     image_host_warned_ = false;     // host_image_runs: a mapping failed (logged once, info)
    // Host-map the backed runs of the paged remap in [lo, hi) (granule aligned).
    void host_image_runs(uint32_t lo, uint32_t hi);

    // Host hooks: when execution reaches a hooked address at a trace
    // boundary, on_hook runs instead of the guest code there; it updates the
    // guest state (typically emulating the function, including its return),
    // or sets hook_bypass_ to run the guest code there (a breakpoint).
    // Traces are never linked, cached or continued into a hooked address.
    using HookFn = void(*)(Executor& exec, uint32_t eip, void* user);
    // Opt-in debugger. Dispatch a single unlinked instruction without
    // exposing TF or delivering a trap to the guest.
    bool debug_step = false;
    bool debug_stopped_after_step = false;
    HookFn   on_debug_exception = nullptr;
    void*    debug_exception_user = nullptr;
    HookFn   on_hook   = nullptr;
    void*    hook_user = nullptr;
    void add_hook(uint32_t eip);      // both drop all translated code
    bool remove_hook(uint32_t eip);
    bool is_hooked(uint32_t eip) const { return !hooks_.empty() && hooks_.count(eip) != 0; }
    std::unordered_set<uint32_t> hooks_;
    // Run the guest code at this hooked address once instead of the hook
    // (a trampoline to the original function).
    uint32_t hook_bypass_ = ~0u;
    // run() returns RunExit::exit_requested when execution reaches this
    // address at a trace boundary (~0u: never).  Linked loops and the
    // indirect branch cache are off while it is set.
    uint32_t stop_at_eip = ~0u;
    int      fpu_depth_  = 0;  // nesting of run() (FpuScope in executor.cpp)

    // The guest's x87/MMX/SSE state as a 512-byte FXSAVE image (32-bit
    // layout, XMM0-7), e.g. for switching HLE threads.  Valid outside run()
    // and from callbacks called inside it (I/O, MMIO, HLE handlers); never
    // touches the host's own MXCSR/XMM state.
    void save_fpu_state(uint8_t* image512);
    void load_fpu_state(const uint8_t* image512);

    // HLE callback: if non-null, INT with this vector calls the handler
    // instead of delivering through IDT. Handler receives ordinal from EAX.
    // Returns true if handled, false to fall through to IDT delivery.
    using HleHandler = bool(*)(Executor& exec, uint32_t ordinal, void* user);
    HleHandler  hle_handler = nullptr;
    uint8_t     hle_vector  = 0x20;   // INT vector used for HLE traps
    void*       hle_user    = nullptr;
    // Whether a halt an HLE handler asks for (a kernel call that ends the
    // thread's turn, an ISR or DPC returning) fast-forwards device ticks
    // until an interrupt, as an HLT instruction does.  False: run() returns
    // at once, and the HLE scheduler accounts for the time that passes.
    bool        hle_halt_fast_forward = true;
    bool        hle_halted_ = false;   // the current halt is an HLE handler's
    // HLE CPU exceptions: with no IDT (idtr_limit 0), an exception vector
    // (0-31) goes to this callback (with hle_user) instead of halting; it
    // returns false if it does not take the exception.
    using HleExceptionHandler = bool(*)(Executor& exec, uint8_t vector, uint32_t eip,
                                        uint32_t error_code, void* user);
    HleExceptionHandler hle_exception = nullptr;
    // HLE page tables (paging off; xbox/hle/hle_paging.hpp): with CR0.PG
    // clear, a CR3 read (CR3_READ), a CR3 load (CR3_LOAD), INVLPG and an
    // access to an unmapped page of the paged user range (PAGE, with its
    // address) go to this callback, which keeps the user range in step with
    // page tables the title edits itself.  For PAGE it returns true when the
    // page is still missing and the title has its own page-fault handler:
    // the access takes a #PF (mem_resolve, the host fault handler) instead
    // of floating.  SIDT with no IDT of the CPU's (SIDT) asks for the IDT
    // the title sees, hle_idt_base (0: none); its gate 14 takes those #PFs.
    enum HlePagingOp { CR3_READ, CR3_LOAD, PAGE, SIDT };
    using HlePagingFn = bool(*)(void* user, HlePagingOp op, uint32_t va);
    HlePagingFn hle_paging = nullptr;
    void*       hle_paging_user = nullptr;
    uint32_t    hle_idt_base = 0;

    // -----------------------------------------------------------------------
    // Allocate guest memory and the code cache, and start routing host faults
    // to this executor.  destroy() (also run by the destructor) releases
    // everything; it is safe to call more than once or after a failed init().
    bool init(MmioMap* mmio = nullptr);
    void destroy();
    bool live_ = false;  // between init() and destroy()

    // Load `size` bytes at guest PA `pa` from the host buffer `src`.
    void load_guest(uint32_t pa, const void* src, size_t size);
    // Guest RAM [pa, pa + size) is about to be written through something
    // that cannot take the SMC write fault: a host system call (fread's
    // read(2) into a guest buffer gets EFAULT on a protected page, it does
    // not fault).  Lifts the protection of the code pages there and drops
    // their traces (CPU thread) or queues them (any other thread, where the
    // CPU thread may protect a page again before the write: call it from
    // the CPU thread, as HLE does).  Plain stores need nothing: they fault
    // on a code page, through every view, phys included.
    void prepare_host_write(uint32_t pa, uint32_t size);

    // Run the executor loop from `entry_eip` until the guest halts,
    // `max_steps` traces have been dispatched (0 = unlimited), or
    // request_exit() is called.
    RunExit run(uint32_t entry_eip, uint64_t max_steps = 0);

    // Make run() return at the next trace boundary.  Safe to call from any
    // thread; a request made while run() is not executing applies to the
    // next call.
    void request_exit() { exit_requested_.store(true, std::memory_order_relaxed); }
    std::atomic<bool> exit_requested_{false};

    // Upper bound on linked loop iterations per dispatch (generic mode).
    static constexpr uint32_t LINK_BUDGET = 1024;

    // Recently dispatched traces, for diagnostics when the guest goes wrong.
    struct HistoryEntry { uint32_t eip, esp, ebp; };
    std::array<HistoryEntry, 64> history_{};
    size_t history_pos_ = 0;
    void record_history(uint32_t eip) {
        history_[history_pos_++ % history_.size()] = { eip, ctx.gp[GP_ESP], ctx.gp[GP_EBP] };
    }
    // Log `what`, the registers, code at EIP, the top of the stack and the
    // recent trace history at `level`.
    void log_guest_state(xlog::Level level, const char* what);
    // Log the instruction at ctx.eip and the registers (execute trace).
    void log_executed_insn();
    void apply_insn_trace();
    InsnTrace insn_trace_ = InsnTrace::off;

    // Multi-trace cycle detector state (run loop); per executor, and kept
    // across run() calls.
    uint32_t cycle_prev_eip_ = 0;
    uint32_t cycle_count_    = 0;

    // Interpret the 16-bit real-mode boot stub (reset vector → far JMP to PM).
    // Sets ctx.eip to the 32-bit protected mode entry point.
    // Returns true if successful, false if interpretation failed.
    bool interpret_real_mode_boot();

    // SMC: protect a code page as read-only, invalidate traces on write.
    // Every host view of the page is protected (the RAM mapping and any
    // alias such as the Xbox mirror).
    void protect_code_page(uint32_t pa);
    void invalidate_code_page(uint32_t pa);

    // A code page was written (store fault, load_guest, ...), possibly by
    // another thread than the one in run(): invalidate it now on the CPU
    // thread; on any other (even while no run() is active) only lift the
    // write protection and queue it, and the CPU thread invalidates it at
    // its next trace boundary (the trace cache is the CPU thread's).
    void code_page_written(uint32_t pa);
    // Whether [pa, pa + len) (within one page) overlaps guest code bytes of
    // a trace registered on that page.  Data that shares a page with code
    // can then be written without dropping the code (fault_handler.cpp).
    bool code_overlaps(uint32_t pa, uint32_t len) const;
    // Lift or restore the write protection of a code page in every view,
    // without changing what is registered on it.
    void set_code_page_writable(uint32_t page, bool writable);

    // Self-check pages.  A store that misses the code bytes of a protected
    // page is single-stepped with the page unprotected (two faults and an
    // mprotect per view, twice): fine for occasional data writes, ruinous
    // for data written all the time next to code.  After
    // SELF_CHECK_THRESHOLD such stores a page stays writable for the rest of
    // the run, and its traces check their code bytes on entry instead
    // (Trace::self_check): they are never linked into or cached in the IBTC,
    // follow no jumps and end after every store, so a store into their own
    // code is seen at the next entry.
    static constexpr uint16_t SELF_CHECK_THRESHOLD = 64;
    bool is_self_check_page(uint32_t pa) const {
        return (pa >> 12) < self_check_page_.size() && self_check_page_[pa >> 12];
    }
    // A data-only store fault on code page `pa` (CPU thread): count it and
    // return true if the page has just become a self-check page (it is then
    // writable and its traces are gone).
    bool note_data_write_fault(uint32_t pa);
    // Whether a self-check trace's code bytes are still what it was built from.
    bool self_check_ok(const Trace* t) const;
    std::vector<uint16_t> data_write_faults_;  // per RAM page
    std::vector<uint8_t>  self_check_page_;    // per RAM page
    uint32_t              self_check_pages_ = 0;
    std::vector<uint8_t>  check_pool_;         // self-check traces' code bytes
    static constexpr size_t MAX_CHECK_POOL = 64u << 20;  // then drop all translations

    bool on_cpu_thread() const;
    static thread_local const Executor* tl_cpu_executor;  // set by run()
    std::atomic<int>  running_{0};          // threads inside run()
    std::atomic<bool> pending_code_writes_{false};
    std::mutex        pending_mutex_;
    std::vector<uint32_t> pending_pages_;
    // Pages in pending_pages_ (set and cleared under pending_mutex_; read
    // without it by load_guest, as a hint: its page is writable then).
    std::atomic<uint8_t> pending_page_bitmap_[CODE_PAGE_BITMAP_SIZE] = {};
    bool page_pending(uint32_t pa) const {
        const uint32_t page = pa >> 12;
        return (pending_page_bitmap_[page / 8].load(std::memory_order_relaxed) >> (page % 8)) & 1;
    }
    void set_page_pending(uint32_t pa, bool on) {
        const uint32_t page = pa >> 12;
        if (on) pending_page_bitmap_[page / 8].fetch_or(uint8_t(1u << (page % 8)), std::memory_order_relaxed);
        else    pending_page_bitmap_[page / 8].fetch_and(uint8_t(~(1u << (page % 8))), std::memory_order_relaxed);
    }
    // The fault handler (CPU thread) ran out of thunk space: drop all
    // translations at the next trace boundary (it shares the flag above).
    bool translation_reset_requested_ = false;
    void request_translation_reset() {
        translation_reset_requested_ = true;
        pending_code_writes_.store(true, std::memory_order_release);
    }
    // Returns true when all translations were dropped.
    bool process_pending_code_writes();

    // Write watches on RAM pages (HLE: patches of its kernel image).
    // A store to a watched page, through any view and from any thread,
    // calls on_watched_write with its physical address and then completes;
    // the watch is armed again at the next trace boundary, so later stores
    // are reported too.  A watched page may also hold code: SMC detection
    // works as before.  At most MAX_WATCHED_PAGES pages.
    // The store, as far as the fault shows it: the guest EIP of the storing
    // instruction (~0u: not from translated code, e.g. a device thread), its
    // size in bytes (0: unknown), and the guest GP registers (host registers
    // in translated code; ctx.gp, possibly stale, for a store a C helper
    // made, `helper`).  The store has not happened yet.
    struct WatchSite {
        uint32_t eip  = ~0u;
        uint32_t size = 0;
        uint32_t gp[8] = {};
        bool     helper = false;
    };
    using WatchFn = void(*)(Executor& exec, uint32_t pa, const WatchSite& site, void* user);
    WatchFn on_watched_write = nullptr;
    void*   watch_user       = nullptr;
    // Called when a reported page's watch is armed again (at the trace
    // boundary after the store, which has happened by then).  Optional.
    using RearmFn = void(*)(Executor& exec, uint32_t page, void* user);
    RearmFn on_watch_rearmed = nullptr;
    bool watch_page(uint32_t pa);         // false: not RAM, or no room left
    void unwatch_all();
    // Fault handler: a store hit page `pa`.  Returns false if the page is
    // not watched (or the watch is not armed); otherwise reports the store
    // and lifts the watch's write protection (not a code page's).
    bool watched_page_written(uint32_t pa, const WatchSite& site);
    bool watch_armed(uint32_t page) const;
    static constexpr int MAX_WATCHED_PAGES = 16;
    struct Watch {
        uint32_t          page = 0;
        std::atomic<bool> armed{false};
    };
    Watch watches_[MAX_WATCHED_PAGES];
    std::atomic<int> watch_count_{0};
    std::vector<uint32_t> pending_rearm_;  // under pending_mutex_

    // Write tracking for host caches of guest RAM (the NV2A texture cache).
    // watch_ram_writes() write-protects the pages of [pa, pa + size); the
    // first store to a watched page, from any thread and through any view
    // (also prepare_host_write()), bumps the page's write generation and
    // lifts the protection (code pages and armed write watches stay
    // protected).  A cache keeps the generations of its pages and re-checks
    // only what changed.  Thread-safe.
    void watch_ram_writes(uint32_t pa, uint32_t size);
    // A host copy of RAM (the NV2A renderer's mirror without
    // VK_EXT_external_memory_host): the pages [0, pages) written since
    // gen[n] was taken (all with `all`) are watched again (not as GPU reads),
    // gen[n] updated, and passed to copy(user, first_page, count) in runs.
    void ram_copy_changed(uint32_t* gen, uint32_t pages, bool all,
                          void (*copy)(void* user, uint32_t first, uint32_t count), void* user);
    // Watched for a reader on the GPU: a store waits for its pending work.
    bool gpu_read_watched(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return ram_write_watched(pa) && (ram_gpu_full_[n].load(std::memory_order_relaxed) ||
                                         ram_gpu_read_[n].load(std::memory_order_relaxed));
    }
    uint32_t ram_write_gen(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return n < RAM_PAGES ? ram_write_gen_[n].load(std::memory_order_acquire) : 0;
    }
    bool ram_write_watched(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return n < RAM_PAGES && ram_watched_[n].load(std::memory_order_acquire) == RAM_WATCHED;
    }
    // Fault handler: a store hit page `pa`.  True if this mechanism watched
    // it (the store may run again: the page is writable now unless code or a
    // write watch protect it, which the caller handles).
    // `gpu_read`: set when this store lifted the watch of a page draws read.
    // `run`: the store is JIT code's on the CPU thread and no GPU flush is
    // wanted (gpu_flush_wanted false now, so until the next kick): if the
    // page is one draws read, the adjacent watched ones are lifted with it.
    bool ram_watch_written(uint32_t pa, bool* gpu_read = nullptr, bool run = false);
    bool gpu_read_run_page(uint32_t n) const;     // (lock held)
    void lift_gpu_read_page_locked(uint32_t n);
    std::atomic<uint64_t> ram_watch_faults{0};   // stores that lifted a watch
    // Run lifts (ram_watch_written with `run`): their number and the pages
    // they lifted in all (the faulting pages included).
    std::atomic<uint64_t> gpu_run_lifts{0};
    std::atomic<uint64_t> gpu_run_pages{0};
    // Churn counters (reported by the capture tool): host protection calls
    // made for RAM pages (mprotect / VirtualProtect, every view), and the
    // write faults on RAM-watched pages, split: a store that left its trace
    // for gpu_flush; one that lifted the watch of a page draws read
    // (ram_gpu_read_) and was not the re-run of a flushed store; the rest
    // (other watches lifted, re-runs after a flush, already lifted or held).
    // mprotect_pages: the pages those calls covered, i.e. the calls one per
    // page and view would have made (the count before runs were merged).
    std::atomic<uint64_t> mprotect_calls{0};
    std::atomic<uint64_t> mprotect_pages{0};
    std::atomic<uint64_t> watch_fault_flush{0};
    std::atomic<uint64_t> watch_fault_gpu_read{0};
    std::atomic<uint64_t> watch_fault_other{0};
    // Pending GPU work before a store (the NV2A: draws read guest RAM when
    // they run, later than on hardware).  A store from JIT code on the CPU
    // thread into a RAM-watched page, while gpu_flush_wanted says GPU work
    // is pending, leaves the trace before it (StopReason::gpu_flush); the
    // run loop calls gpu_flush, then the store runs again and lifts the
    // watch as usual.  gpu_flush_wanted runs in the fault handler: it only
    // reads.  REP MOVS / STOS (gpu_flush_before_store), HLE host writes
    // (prepare_host_write) and the IDE's DMA (xbox_system.hpp) run the flush
    // first; device threads (the APU, NVNet) have no CPU-thread point to
    // run the pusher at, so their writes only lift the watch.
    bool (*gpu_flush_wanted)(void* user) = nullptr;
    void (*gpu_flush)(void* user)        = nullptr;
    void* gpu_flush_user                 = nullptr;
    // The flush only waits on the host (the NV2A render thread's pending
    // jobs, Nv2aLagModel) and changes nothing the guest sees: the fault
    // handler then calls gpu_flush itself and the store goes on in its
    // trace, so that trace cuts do not depend on it.
    bool gpu_flush_inline                = false;
    uint32_t gpu_flush_eip_ = ~0u;   // the store just flushed for: not again (fault handler)
    // Statistics only (XERMU_PB_STORE_STATS=1; Nv2aState::s0_pb_store): a
    // store into a RAM-watched page, by its address, before a GPU flush
    // runs for it (fault handler).  Unset: nothing is called.
    void (*ram_store_probe)(void* user, uint32_t pa) = nullptr;
    void* ram_store_probe_user                       = nullptr;
    // The pages draws read (the NV2A renderer: its textures): watched as by
    // watch_ram_writes, and marked.  A store lifts the watch as usual (the
    // draws queued so far have run, or run first: gpu_flush); a draw queued
    // after it may read the page again, so rearm_gpu_reads() (at each push
    // buffer kick) watches the marked pages lifted since again.
    void watch_gpu_reads(uint32_t pa, uint32_t size);
    // The same for pages only vertex fetches read, which the renderer copies
    // at the parse (the NV2A vertex arena): a store there waits only for the
    // parse (gpu_flush_parse, when set), not for the GPU.  A page any other
    // watch covers (watch_ram_writes, watch_gpu_reads) waits as before.
    void watch_gpu_vertex_reads(uint32_t pa, uint32_t size);
    // Statistics (the capture's report): what the GPU reads in a page (bits:
    // 1 surface, 2 texture / palette, 4 vertex array on RAM), and the full
    // GPU flushes by the kinds of the stored-to page: count and time.
    std::atomic<uint8_t> ram_gpu_kind_[MAX_GUEST_RAM_SIZE / 4096] = {};
    void note_gpu_kind(uint32_t pa, uint32_t size, uint32_t kind) {
        if (!size) return;
        const uint64_t end = std::min<uint64_t>(uint64_t(pa) + size, MAX_GUEST_RAM_SIZE);
        for (uint64_t p = pa >> 12; p << 12 < end; ++p)
            ram_gpu_kind_[p].fetch_or(uint8_t(kind), std::memory_order_relaxed);
    }
    std::atomic<uint64_t> gpu_flush_kind_n[8] = {}, gpu_flush_kind_ns[8] = {};
    // gpu_flush, counted by kind; then, with gpu_read_wait set, the GPU
    // work of the deferred renders that read [pa, pa + size) (size 0: all).
    void gpu_flush_timed(uint32_t kind, uint32_t pa = 0, uint32_t size = 0);
    bool gpu_page_vertex_only(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return n < RAM_PAGES && ram_gpu_read_[n].load(std::memory_order_relaxed) != 0 &&
               !ram_gpu_full_[n].load(std::memory_order_relaxed);
    }
    // With gpu_flush_inline: the flush for a store into a vertex-only page
    // (gpu_page_vertex_only); unset: gpu_flush.
    void (*gpu_flush_parse)(void* user) = nullptr;
    void rearm_gpu_reads();
    static constexpr uint8_t GPU_READ = 1, GPU_READ_LISTED = 2;   // ram_gpu_read_ (0: not marked)
    std::atomic<uint8_t>  ram_gpu_read_[MAX_GUEST_RAM_SIZE / 4096] = {};
    std::atomic<uint8_t>  ram_gpu_full_[MAX_GUEST_RAM_SIZE / 4096] = {};   // (sticky) a reader other than the vertex fetch
    std::vector<uint32_t> gpu_lifted_;   // marked pages lifted since the last rearm (under ram_watch_mutex_)
    std::vector<uint32_t> gpu_rearm_;    // (rearm_gpu_reads(): the list being re-armed)
    // A C helper on the CPU thread about to store into [pa, pa + size) of
    // RAM (REP MOVS / STOS runs): the same, before its stores.
    // (Pages only vertex fetches read: the parse flush, gpu_flush_parse,
    // unless another watched page needs the full one.)
    void gpu_flush_before_store(uint32_t pa, uint32_t size) {
        gpu_guard_range(pa, size);
        if (!gpu_flush_wanted || !size) return;
        bool any = false, full = !gpu_flush_parse;
        for (uint32_t p = pa & ~0xFFFu; p - (pa & ~0xFFFu) < size + (pa & 0xFFFu); p += 0x1000u)
            if (gpu_read_watched(p)) {
                any = true;
                if (!gpu_page_vertex_only(p)) { full = true; break; }
            }
        if (!any || !gpu_flush_wanted(gpu_flush_user)) return;
        if (!full) {
            gpu_flush_parse(gpu_flush_user);
            // (A parse may have found a page read by the GPU after all.)
            for (uint32_t p = pa & ~0xFFFu; p - (pa & ~0xFFFu) < size + (pa & 0xFFFu); p += 0x1000u)
                if (gpu_read_watched(p) && !gpu_page_vertex_only(p)) { full = true; break; }
        }
        if (full) {
            uint32_t kind = 0;
            for (uint32_t p = pa & ~0xFFFu; p - (pa & ~0xFFFu) < size + (pa & 0xFFFu); p += 0x1000u)
                if (gpu_read_watched(p) && (p >> 12) < RAM_PAGES) kind |= ram_gpu_kind_[p >> 12].load(std::memory_order_relaxed);
            gpu_flush_timed(kind, pa, size);
        }
    }
    // Pages the GPU writes with its work still running (the NV2A renderer's
    // deferred render end): no access through any
    // view until that work is done.  Any thread's access faults, waits for
    // the GPU (gpu_guard_wait) and lifts the guard (gpu_guard_fault); a host
    // write (prepare_host_write, gpu_flush_before_store) does the same
    // first.  ram_gpu_guard_[n]: the GPU serial to wait for (0: none).
    // guard_gpu_writes: the pages set in page_bits (bit p of byte p / 8),
    // all with `serial`; false (nothing guarded) where it cannot: paged
    // fastmem, no wait hook, a code page among them.
    bool guard_gpu_writes(const uint8_t* page_bits, uint32_t pages, uint64_t serial);
    bool gpu_write_guarded(uint32_t pa) const {
        const uint32_t n = pa >> 12;
        return n < MAX_GUEST_RAM_SIZE / 4096 && ram_gpu_guard_[n].load(std::memory_order_acquire) != 0;
    }
    // Waits for the page's serial, then lifts every guard of work done by
    // then (lift_gpu_guards); false: the page is not guarded.
    bool gpu_guard_fault(uint32_t pa);
    // A fault on a page whose guard another thread was lifting: the lift
    // clears the page's guard before it restores the protection, so the
    // access can find the page unguarded but still without access.  True
    // when, that lift done, the restored protection lets the access run
    // again (a store into a code or write-watched page gives false).
    bool gpu_guard_just_lifted(uint32_t pa, bool write);
    void gpu_guard_range(uint32_t pa, uint32_t size) {
        if (!gpu_guards_.load(std::memory_order_acquire) || !size) return;
        for (uint32_t p = pa & ~0xFFFu; p - (pa & ~0xFFFu) < size + (pa & 0xFFFu); p += 0x1000u)
            if (gpu_write_guarded(p)) gpu_guard_fault(p);
    }
    void (*gpu_guard_wait)(void* user, uint64_t serial) = nullptr;   // any thread
    // A guard with no GPU work yet: GPU_OWNED (guard_gpu_writes with it).
    // The pages hold an older copy of data the GPU keeps (a render target
    // not written back yet).  An access asks the owner for the write-back
    // (gpu_owned_writeback, any thread), which returns once the owner has
    // guarded the page with that work's serial (or lifted it); the access
    // then waits for that serial as for any guard.  The owner must never
    // access such a page itself.  A lift (lift_gpu_guards) keeps them.
    static constexpr uint64_t GPU_OWNED = ~uint64_t(0);
    void (*gpu_owned_writeback)(void* user, uint32_t pa) = nullptr;   // (gpu_guard_user)
    // Guest RAM [pa, pa + size) is about to be read through something that
    // cannot take the fault (a host system call): guarded pages first.
    void prepare_host_read(uint32_t pa, uint32_t size) { gpu_guard_range(pa, size); }
    void* gpu_guard_user = nullptr;
    std::atomic<uint64_t> ram_gpu_guard_[MAX_GUEST_RAM_SIZE / 4096] = {};
    // The pages a render left in flight reads (the NV2A renderer's
    // hz_read_pages at its deferred end): its GPU serial (0: none).  With
    // gpu_read_wait set, gpu_flush only runs the pending jobs; a store then
    // waits for the GPU up to its pages' serial (gpu_flush_timed), ~0: all.
    std::atomic<uint64_t> ram_gpu_read_serial_[MAX_GUEST_RAM_SIZE / 4096] = {};
    void note_gpu_reads(const uint8_t* page_bits, uint32_t pages, uint64_t serial);
    void (*gpu_read_wait)(void* user, uint64_t serial) = nullptr;   // (gpu_guard_user)
    std::atomic<uint32_t> gpu_guards_{0};          // pages guarded now
    std::atomic<uint64_t> gpu_guard_faults{0};     // accesses that met a guard
    std::atomic<uint64_t> gpu_guard_pages_set{0};  // pages guarded (each time)
    // The guarded pages (bit n % 64 of word n / 64; under ram_watch_mutex_).
    uint64_t gpu_guard_bits_[MAX_GUEST_RAM_SIZE / 4096 / 64] = {};
    // Every page guarded for GPU work up to serial `done` gets back the
    // protection its other watches want, one host call per run of pages
    // with the same protection; caller holds ram_watch_mutex_.
    void lift_gpu_guards(uint64_t done);
    static constexpr uint32_t RAM_PAGES = MAX_GUEST_RAM_SIZE / 4096;
    // ram_watched_ states (0: none): watched (protected), lifted by a store
    // (writable), held open for a host write until the next trace boundary
    // (prepare_host_write; _WANT: watched again then; _NEW: was not watched).
    static constexpr uint8_t RAM_WATCHED = 1, RAM_LIFTED = 2, RAM_HOST = 3, RAM_HOST_WANT = 4, RAM_HOST_NEW = 5;
    void ram_host_write(uint32_t pa);   // prepare_host_write
    std::vector<uint32_t> ram_host_pages_;   // held open (under ram_watch_mutex_)
    std::atomic<uint32_t> ram_write_gen_[RAM_PAGES] = {};
    std::atomic<uint8_t>  ram_watched_[RAM_PAGES] = {};
    // Every protection change of a RAM page (code pages, write watches,
    // these watches) runs under this lock; after pending_mutex_ when both.
    std::mutex            ram_watch_mutex_;
    void protect_views(uint32_t page, bool writable);   // every view; caller holds ram_watch_mutex_
    // RAM pages [first, first + count) (page numbers), every view: as
    // protect_views on each, with one host call per contiguous host range.
    void protect_views_run(uint32_t first, uint32_t count, bool writable);
    // watch_ram_writes for page numbers [first, last]; ram_watch_mutex_ held.
    // Pages to protect gather in [run_first, run_first + run_count), protected
    // when the next one is not adjacent (and by the caller at the end).
    void watch_ram_pages_locked(uint32_t first, uint32_t last, uint32_t& run_first, uint32_t& run_count);

    // Drop all translated code and the code-page write protection (after
    // guest RAM or the CPU state was replaced wholesale, e.g. a snapshot).
    // Also counts every RAM-watched page as written: call it after the new
    // RAM contents are in place (load_guest() writes are tracked anyway).
    void flush_translations();
    // Drop all translated code (paging mode change, full code cache).
    void reset_translations();
    // Use only `n` soft TLB entries (a power of two; SoftTlb::set_entries).
    // Traces bake the TLB mask in: all are dropped.
    void set_tlb_entries(uint32_t n) { tlb.set_entries(n); reset_translations(); }
    // ctx.nm_trap / nm_wait from CR0.TS and MP (after any CR0 change; run()
    // does it on entry for CR0 set from outside).  The first TS set turns on
    // the trace builder's #NM checks and drops the code built without them.
    void sync_nm();
    // Record that `t` holds guest code from physical `code_pa` (and the
    // next page when its last instruction runs into it), and protect the
    // pages for SMC detection.  `bytes` are the code bytes it was built
    // from; returns false if RAM no longer holds them (written by another
    // thread before the protection was in place).
    bool register_trace_code(Trace* t, uint32_t code_pa, const uint8_t* bytes);
    // Physical address of the page after the one holding `eip` (~0u: unmapped).
    uint32_t next_code_page(uint32_t eip, uint32_t code_pa);
    // The page tables changed (CR3 write): linked jumps may lead to code
    // that is no longer mapped at their target address.
    void unlink_all();
    // INVLPG: unlink jumps into traces on the virtual page of `va`.
    void unlink_virtual_page(uint32_t va);
    // A store invalidated the trace `t` that is running at `rip`: leave it
    // once the current guest instruction completes.  Called by the fault
    // handler.
    void exit_after_current_insn(Trace* t, const uint8_t* rip);

    // RAM address behind a fastmem window offset (the RAM mapping or an
    // alias view), or ~0u if the offset is not RAM.
    uint32_t ram_pa_of_window_offset(uint64_t offset) const;

    // Register an I/O handler (read and/or write callback) for one port or
    // for ports [first, first + count).  The first matching entry wins.
    // `cost`: device clock steps an access by IN/OUT/INS/OUTS takes (the
    // bus cycle the CPU waits for); IO_COST_DEFAULT takes io_cost_default.
    bool register_io(uint16_t port, IoReadFn read, IoWriteFn write,
                     void* user = nullptr, uint32_t cost = IO_COST_DEFAULT) {
        return register_io_range(port, 1, read, write, user, cost);
    }
    bool register_io_range(uint16_t first, uint32_t count, IoReadFn read,
                           IoWriteFn write, void* user = nullptr,
                           uint32_t cost = IO_COST_DEFAULT);
    // Remove the entry registered with this first port; false if none.
    bool unregister_io(uint16_t first);
    // The entry registered with this first port takes its cost from `fn`.
    bool set_io_cost_fn(uint16_t first, IoCostFn fn, void* user);
    // Device accesses (no guest time passes: host callers such as the HLE
    // kernel use these too).  The IN/OUT instructions add io_cost().
    uint32_t io_read(uint16_t port, unsigned size);
    void     io_write(uint16_t port, uint32_t val, unsigned size);
    // Guest time of one access to `port` by an instruction, in device clock
    // steps: the entry's cost, else io_cost_default (also for ports no
    // device claims: the cycle still runs on the bus and times out).
    uint32_t io_cost(uint16_t port, unsigned size) const;
    uint32_t io_cost_default = 0;
    // Steps the last handle_privileged() spent on port I/O; the run loop
    // moves the device clock by them (charge_io_time).
    // MMIO accesses add to it too (MmioMap::tl_steps).
    uint64_t io_steps_ = 0;
    size_t   code_cache_bytes = 0;  // 0: CODE_CACHE_BYTES (XERMU_CODE_CACHE_MB overrides); set before init()
    // Tests: every n-th trace build finds the code cache full, and is made
    // after a flush of all translations, as when the cache is full (0: no).
    // A flush rate that does not depend on the size of the host code.
    uint32_t flush_every_builds = 0;
    uint32_t builds_since_flush_ = 0;
    bool     link_traces = true;  // XERMU_LINK=0: no trace linking (tests: guest state must not change)
    bool     inline_if = true;   // CLI/STI in the trace where exact (if_inline_helper)
    // The STI interrupt shadow: an STI that sets IF (IF was clear) lets an
    // interrupt in only after the next instruction.  The run loop's STI sets
    // BOUNDARY_STI_SHADOW; at the next boundary an interrupt waiting is held, and
    // that one instruction runs alone (a one-instruction trace from
    // step_traces_, never linked or cached in the IBTC), then it is taken.
    // An STI in the trace never meets a boundary before its next
    // instruction (TraceBuilder).
    // The guest's trap flag (ctx.guest_tf, Xbox Linux's ptrace): the
    // helpers that set it raise BOUNDARY_TF; then each boundary runs one
    // instruction alone and raises BOUNDARY_TF_TRAP for it: #DB at the next
    // boundary, unless an interrupt or exception came first (deliver_interrupt).
    // Rare work at the next trace boundary, all in one byte the run loop
    // reads once per dispatch (zero: none).
    static constexpr uint8_t BOUNDARY_STI_SHADOW = 1, BOUNDARY_TF = 2, BOUNDARY_TF_TRAP = 4;
    uint8_t  boundary_flags_ = 0;
    // inline_if while the CPU is at CPL 0 (CPL 3 runs CLI/STI on the
    // privileged path: the IOPL check); updated where the CPL changes.
    bool     inline_if_cpl0_ = true;
    std::unordered_map<uint32_t, Trace*> step_traces_;
    uint64_t io_steps_total = 0;   // statistics (tests)
    void charge_io_steps();

    // -----------------------------------------------------------------------
    // Privileged-instruction thunks (called from run loop on StopReason::privileged).
    void handle_privileged();

    // The guest's time-stamp counter (RDTSC, RDMSR 0x10).  Without a hook
    // it is the host TSC; a machine sets guest_tsc to a clock of its own,
    // e.g. derived from its device time, so runs are deterministic.
    using GuestTscFn = uint64_t (*)(void* user);
    GuestTscFn guest_tsc = nullptr;
    void*      guest_tsc_user = nullptr;
    uint64_t   read_tsc();
    // Guest time inside a trace (cycle time).  tick_counter holds the steps
    // at the dispatch's start; a timer read by an instruction in the trace
    // (RDTSC in the trace, MMIO) sees them moved on by the cycles the
    // dispatch's earlier traces charged, the device time of its accesses so
    // far (io_steps_) and `pre`, the cycles of the trace's instructions
    // before it (RDTSC; 0 for MMIO: the time at the trace's start, or at its
    // last inline CLI/STI).  Linked or not, a trace then reads the same
    // time: guest timing depends on the guest instructions only.
    uint64_t   read_tsc_in_trace(uint32_t pre);
    void       trace_time_enter(uint32_t pre);
    void       trace_time_leave() { tick_counter = trace_time_saved_; }
    uint32_t   trace_time_saved_ = 0;
    // An MMIO access in a trace that leaves an interrupt deliverable (a
    // device raised it, IF set): the dispatch ends at the end of this trace,
    // linked or not, by pushing cycles_left below zero for the link checks.
    // The device time an MMIO access in a trace takes (its MmioMap cost,
    // charged after the dispatch with the port I/O) counts against the
    // dispatch's budget too, so that a device tick it crosses also ends the
    // dispatch at this trace's end.  Both go into dispatch_bias_, taken back
    // out of cycles_left after the dispatch.
    void       mmio_after_access() {
        const uint64_t io = io_steps_ - trace_io_mark_;
        if (io) {
            ctx.cycles_left -= int64_t(io);
            dispatch_bias_ += int64_t(io);
        }
        if (!irq_exit_biased_ && ctx.virtual_if && irq_waiting()) {
            irq_exit_biased_ = true;
            ctx.cycles_left -= IRQ_EXIT_BIAS;
            dispatch_bias_ += IRQ_EXIT_BIAS;
        }
        clamp_cycles_left();
    }
    static constexpr int64_t IRQ_EXIT_BIAS = int64_t(1) << 40;
    // The link checks (emit_link_slot, the indirect exit) see cycles_left
    // below zero from its high dword alone: all ones from -1 down to -2^32.
    // What a dispatch pushes it below that (IRQ_EXIT_BIAS, a long REP's
    // cycles, I/O time) would hide it from them, and a loop linked to itself
    // would never leave: cycles_left stops at CYCLES_LEFT_FLOOR (no trace
    // charges 2^31 cycles in one exit), the rest goes into dispatch_bias_,
    // so that it comes out the same after the dispatch.
    static constexpr int64_t CYCLES_LEFT_FLOOR = -(int64_t(1) << 31);
    void       clamp_cycles_left() {
        if (ctx.cycles_left < CYCLES_LEFT_FLOOR) {
            dispatch_bias_ += ctx.cycles_left - CYCLES_LEFT_FLOOR;
            ctx.cycles_left = CYCLES_LEFT_FLOOR;
        }
    }
    int64_t    dispatch_bias_ = 0;
    bool       irq_exit_biased_ = false;
    uint64_t   trace_io_mark_ = 0;
    MmioMap::TimeHook trace_time_hook_{};
    // Decoded privileged instructions by EIP, checked against their bytes.
    struct PrivilegedDecode {
        uint32_t                eip = 0;
        uint8_t                 bytes[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
        ZydisDecodedInstruction insn {};
        ZydisDecodedOperand     ops[ZYDIS_MAX_OPERAND_COUNT] {};
    };
    std::array<PrivilegedDecode, 256> priv_decode_ {};
    // Decodes of the instructions the polling-loop proof interprets
    // (poll_iteration_repeats), by EIP, checked against their bytes before
    // each use; only the fields the proof reads (it reads ops[0..1] only).
    // len = 0: empty.
    struct PollDecode {
        uint32_t                   eip = 0;
        uint8_t                    len = 0;
        uint8_t                    operand_width = 0;
        uint8_t                    operand_count_visible = 0;
        uint8_t                    bytes[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
        ZydisMnemonic              mnemonic = ZYDIS_MNEMONIC_INVALID;
        ZydisInstructionAttributes attributes = 0;
        ZydisDecodedOperand        ops[2] {};
    };
    std::array<PollDecode, 256> poll_decode_ {};

    // Deliver an interrupt/exception through the IDT.
    //   vector       — IDT vector number (0..255)
    //   return_eip   — EIP pushed onto guest stack (instruction to resume)
    //   has_error    — if true, push error_code after EFLAGS/CS/EIP frame
    //   error_code   — hardware error code (only if has_error == true)
    void deliver_interrupt(uint8_t vector, uint32_t return_eip,
                           bool has_error = false, uint32_t error_code = 0);

    // Raise a pending hardware IRQ line (checked at trace boundaries).
    void raise_irq(unsigned irq_line) { pending_irq |= (1u << irq_line); }
    // A maskable IRQ waits for delivery (what the run loop checks).
    bool irq_waiting() { return irq_check ? irq_check(irq_user) : pending_irq != 0; }

    // Translate guest VA → PA via page-table walk (when CR0.PG=1).
    // Returns PA on success, or ~0u on fault (sets CR2 and optionally
    // delivers #PF).  `is_write` controls W/R bit in error code.
    uint32_t translate_va(uint32_t va, bool is_write);
    // The same walk without side effects: no TLB lookup or fill, no A/D
    // bits, no CR2.  PA, or ~0u where translate_va would fault.  For
    // decisions that must not depend on what the TLB holds (its size).
    uint32_t walk_va(uint32_t va, bool is_write) const;
    // A read's PA as the TLB path would find it (a TLB hit, else walk_va),
    // without side effects: for look-ahead (the trace builder's next page).
    uint32_t peek_va(uint32_t va) const {
        uint32_t pa;
        if (SoftTlb::lookup(tlb.read_tlb[(va >> 12) & tlb.mask], va, pa)) return pa;
        return walk_va(va, false);
    }

    // Is paging currently enabled?
    bool paging_enabled() const { return (ctx.cr0 & 0x80000000u) != 0; }

    // Block linking: try to patch a trace's unlinked exits to their targets.
    void try_link_trace(Trace* t);
    // True when it patched the slot.
    bool link_slot_to(uint8_t* slot, Trace* to);
    // Exits that link_slot_to declined, with the trace they led to: a loop
    // of traces that never link (a backward edge without a budget check)
    // returns through the run loop on every iteration, and finding the
    // exit's trace (a binary search of the arena) each time cost Kabuki
    // Warriors ~10 % of its run time.  A declined link can only be made
    // after links are undone or traces dropped (reset_translations,
    // unlink_all, unlink_targets), which clear this.
    struct LinkMiss { const uint8_t* slot; const Trace* to; };
    static constexpr uint32_t LINK_MISS_SIZE = 64;
    LinkMiss link_miss_[LINK_MISS_SIZE] = {};
    static uint32_t link_miss_index(const uint8_t* slot) {
        return uint32_t(reinterpret_cast<uintptr_t>(slot) >> 2) & (LINK_MISS_SIZE - 1);
    }
    void link_miss_clear() { for (auto& m : link_miss_) m = {}; }
    static bool stack_countdown(const uint8_t* code, uint32_t len, int8_t& disp);
    // Unlink every jump into a trace at one of these guest EIPs.
    void unlink_targets(const std::vector<uint32_t>& eips);
    // Whether the code at t->guest_eip is still at t->code_pa, by the page
    // tables (walk_va), never by the soft TLB: what it holds depends on its
    // size, and linking changes how many dispatches, so device time, a run
    // takes.
    bool mapping_current(const Trace* t) const;
    // Whether the page a trace's last instruction continues on (spill_pa)
    // is still the one mapped after its first page.
    bool spill_current(const Trace* t) const;

    // Load segment base address from GDT descriptor given a selector.
    uint32_t load_segment_base(uint16_t sel);
    // The descriptor a selector names in the GDT (false: none readable).
    bool read_gdt_descriptor(uint16_t sel, uint8_t desc[8]);
    // LAR / LSL / VERR / VERW: the descriptor a selector names in the GDT or
    // LDT, within the table's limit (false: none).
    bool read_table_descriptor(uint16_t sel, uint8_t desc[8]);
    // IRET to an outer level: the checks of the new CS and SS (0: they
    // pass, else the fault as GuestContext::fault_code).
    uint32_t iret_outer_check(uint16_t cs, uint16_t ss);
    // A far JMP or RETF: the checks of the new CS (0: it passes, else the
    // fault as GuestContext::fault_code).  `ret`: RETF (RPL may be outer).
    uint32_t far_cs_check(uint16_t cs, bool ret);
    void segment_check(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops);

    // CPL 3 (only Xbox Linux runs code there): may it run this privileged
    // instruction, or touch these ports (IOPL, else the TSS I/O bitmap)?
    // Checked on the privileged-instruction path only.
    bool user_may_run(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops);
    bool io_permitted(uint16_t port, unsigned size);

    // -----------------------------------------------------------------------
    // Block memory access helpers (paging-aware, page-boundary-safe).
    // Copy 'size' bytes between a host buffer and guest virtual memory.
    // Handles page table translation and page boundary crossings.
    // Returns true on success, false if a page fault would occur.
    // -----------------------------------------------------------------------
    bool read_guest_block(uint32_t va, uint32_t size, void* buf);
    bool write_guest_block(uint32_t va, uint32_t size, const void* buf);
};

// ---------------------------------------------------------------------------
// Assembly trampoline: load guest registers, call trace, save back.
//
// GCC/Clang: naked function with inline asm in executor.cpp.
// MSVC:      MASM implementation in dispatch_trace.asm.
//
// System V AMD64: args in RDI, RSI.
// Windows x64:    args in RCX, RDX; RDI/RSI are callee-saved.
// ---------------------------------------------------------------------------

extern "C" void dispatch_trace(GuestContext* ctx, void* host_code);
