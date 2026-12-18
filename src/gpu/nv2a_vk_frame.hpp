#pragma once
// ---------------------------------------------------------------------------
// nv2a_vk_frame.hpp — connect the emulated NV2A (Nv2aState) to the GPU
// renderer: hand the PFIFO pusher registers to the GPU pusher and take them
// back, and derive the scanout display mode.
// ---------------------------------------------------------------------------

#include "gpu/gpu_fault.hpp"
#include "gpu/nv2a_fetch.hpp"
#include "gpu/nv2a_render_worker.hpp"
#include "gpu/nv2a_vk_renderer.hpp"
#include "core/device_events.hpp"
#include "systems/microsoft/xbox/nv2a.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include "cpu/log.hpp"

namespace systems::inline microsoft::xbox {

// The guest-visible results of one pusher run (render-thread design 1.1:
// GET, REF, PGRAPH 0xB10, a trap, the flip counters, the method mirrors,
// SUBROUTINE, CACHE1 not empty), as run_gpu_pusher applies them at once and
// the lag model a fixed lag later.
struct Nv2aPusherEffects {
    uint32_t dma_get = 0, subroutine = 0, surface = 0;
    uint32_t mirrors[std::size(pgraph_ctl::METHOD_MIRRORS)] = {};
    bool     trapped = false;
    uint32_t trap_addr = 0, trap_data = 0, trap_nsource = 0;
    bool     ref_valid = false, pgraph_ref_valid = false;
    uint32_t ref = 0, pgraph_ref = 0;
    bool     cache1_held = false;   // methods fetched into CACHE1, not executed
    uint32_t dma_error = 0;         // CACHE1_DMA_STATE [31:29] the pusher stopped at
    // The pusher's method state and shadows: CACHE1_DMA_STATE [28:0], DCOUNT,
    // GET_JMP_SHADOW, DATA_SHADOW; the methods it has executed (cumulative)
    // and the ones held in CACHE1.
    uint32_t dma_state = 0, dcount = 0, jmp_shadow = 0, data_shadow = 0, methods = 0, cache1_count = 0;
};
template <class R> Nv2aPusherEffects pusher_effects(R& r, const Nv2aVkRenderer::PusherRegs& p) {
    Nv2aPusherEffects e;
    e.dma_get = p.dma_get;
    e.subroutine = p.subroutine;
    e.surface = p.pgraph_surface;
    // PGRAPH registers that mirror method state, complete before a trap is
    // raised (the GPU's method register file is at the state buffer start).
    const uint32_t* pg = static_cast<const uint32_t*>(r.state_ptr);
    for (size_t i = 0; i < std::size(pgraph_ctl::METHOD_MIRRORS); ++i) e.mirrors[i] = pg[pgraph_ctl::METHOD_MIRRORS[i].method / 4];
    e.trapped = p.trapped;
    e.trap_addr = p.trap_addr;
    e.trap_data = p.trap_data;
    e.trap_nsource = p.trap_nsource;
    e.ref_valid = p.ref_valid;
    e.ref = p.ref;
    e.pgraph_ref_valid = p.pgraph_ref_valid;
    e.pgraph_ref = p.pgraph_ref;
    const PfifoControlBlock* c = r.ctl();
    e.cache1_held = c->cache1_count != 0;
    e.dma_error = p.dma_error;
    // METHOD_TYPE [0], METHOD [12:2], SUBCHANNEL [15:13], METHOD_COUNT
    // [28:18] from the header form; DCOUNT: the header's data words taken, 4
    // a word (Emusyne hardware research, raddad772: mk_pfifo_shadow, 800h
    // after 512 words).
    const uint32_t pm = c->partial_method, pc = c->partial_count;
    e.dma_state = (pc << 18) | (pm & 0xFFFCu) | ((pm >> 30) & 1u);
    e.dcount = ((((pm >> 18) & 0x7FFu) - pc) & 0x7FFu) << 2;
    e.jmp_shadow = c->jmp_shadow;
    e.data_shadow = c->data_shadow;
    e.methods = c->stat_methods;
    e.cache1_count = c->cache1_count;
    return e;
}
inline void apply_pusher_effects(Nv2aState& nv, const Nv2aPusherEffects& e) {
    auto& regs = nv.pfifo_regs;
    regs[pfifo::CACHE1_DMA_SUBROUTINE / 4] = e.subroutine;
    for (size_t i = 0; i < std::size(pgraph_ctl::METHOD_MIRRORS); ++i)
        nv.pgraph_regs[pgraph_ctl::METHOD_MIRRORS[i].reg / 4] = e.mirrors[i];
    nv.pgraph_regs[pgraph_ctl::SURFACE / 4] = e.surface;
    if (e.trapped) {
        // As xemu: TRAPPED_ADDR = method [12:2] | subchannel [18:16] |
        // channel [24:20], TRAPPED_DATA_LOW, NSOURCE (the parser's:
        // NOTIFICATION for a software method), PGRAPH_INTR ERROR.  A method
        // error also takes FIFO access away (hardware, nxdk_pgraph_tests
        // PR #410; nv2a_method_error.glsl).
        uint32_t channel = regs[pfifo::CACHE1_PUSH1 / 4] & 0x1F;
        nv.pgraph_regs[pgraph_ctl::TRAPPED_ADDR / 4] = (e.trap_addr & 0x7FFFC) | (channel << 20);
        nv.pgraph_regs[pgraph_ctl::TRAPPED_DATA_LOW / 4] = e.trap_data;
        nv.pgraph_regs[pgraph_ctl::NSOURCE / 4] = e.trap_nsource;
        if (e.trap_nsource != 1u) nv.pgraph_regs[pgraph_ctl::FIFO / 4] &= ~1u;
        nv.pgraph_regs[pgraph_ctl::INTR / 4] |= pgraph_ctl::INTR_ERROR;
        nv.pgraph_trap_pending = true;
        nv.update_irq();
    }
    if (e.ref_valid) regs[pfifo::CACHE1_REF / 4] = e.ref;
    if (e.pgraph_ref_valid) nv.pgraph_regs[0xB10 / 4] = e.pgraph_ref;
    // The pusher's registers as the console's read them idle (Emusyne
    // hardware research, raddad772: mk_pfifo_shadow): DMA_STATE, DCOUNT, the
    // GET and data shadows (envytools dma-pusher.rst); RSVD_SHADOW reads 0.
    // CACHE1's GET takes a word per method executed, PUT the held ones too
    // ([9:2]).
    uint32_t& state = regs[pfifo::CACHE1_DMA_STATE / 4];
    state = (state & pfifo::DMA_STATE_ERROR) | e.dma_state;
    regs[pfifo::CACHE1_DMA_DCOUNT / 4] = e.dcount;
    regs[pfifo::CACHE1_DMA_GET_JMP_SHADOW / 4] = e.jmp_shadow;
    regs[pfifo::CACHE1_DMA_DATA_SHADOW / 4] = e.data_shadow;
    uint32_t& c1_get = regs[pfifo::CACHE1_GET / 4];
    c1_get = (c1_get + (e.methods - nv.cache1_methods) * 4u) & 0x3FCu;
    nv.cache1_methods = e.methods;
    regs[pfifo::CACHE1_PUT / 4] = (c1_get + e.cache1_count * 4u) & 0x3FCu;
    nv.set_dma_get(e.dma_get);
    if (e.dma_error) nv.raise_pusher_error(e.dma_error);
    // Methods fetched into CACHE1 but not executed yet (PGRAPH waits for a
    // trap's handler) keep CACHE1 from reading empty, as on hardware:
    // pbkit's pb_assign_tile waits for that before it changes the tile
    // registers the queued blits clip to (Image_blit BlitBeyondWidth).
    if (e.cache1_held) regs[pfifo::CACHE1_STATUS / 4] = 0;
}

// The pusher's inputs from the registers (GET, SUBROUTINE and the flip
// counters as the guest-visible registers hold them).
inline Nv2aVkRenderer::PusherRegs pusher_regs(const Nv2aState& nv) {
    const auto& regs = nv.pfifo_regs;
    Nv2aVkRenderer::PusherRegs p;
    p.dma_put     = regs[pfifo::CACHE1_DMA_PUT / 4];
    p.dma_get     = regs[pfifo::CACHE1_DMA_GET / 4];
    p.dma_base    = nv.resolve_dma_base();
    p.subroutine  = regs[pfifo::CACHE1_DMA_SUBROUTINE / 4];
    p.ramht       = nv.ramht_reg();   // (with the channel: nv2a_ramht.glsl)
    p.pramin_base = nv.pramin_gpu_base();
    p.pgraph_surface = nv.pgraph_regs[pgraph_ctl::SURFACE / 4];
    {
        const uint64_t ns = nv.ptimer_read_ns();   // as TIME_0 / TIME_1 read it
        p.ptimer_lo = uint32_t(ns & 0xFFFFFFE0u);
        p.ptimer_hi = uint32_t(ns >> 32) & 0x1FFFFFFFu;
    }
    for (int i = 0; i < 8; ++i) {   // NV_PFB_TILE(i) base / limit: 0x100240 + i * 16
        p.tiles[i * 2]     = nv.pfb_regs[(0x240 + i * 16) / 4];
        p.tiles[i * 2 + 1] = nv.pfb_regs[(0x244 + i * 16) / 4];
    }
    {
        // NV_DMA limit: instance + 4.  The pusher fetches in 8-byte units
        // and runs up to two words past the limit: it faults with GET at
        // (limit & ~7) + 16 (hardware, nxdk_low_level_nv2a_tests DMA Limit:
        // limits 0x3F, 0x40, 0x43 fault at words 18, 20, 20, the batch at
        // DMA offset 0; other batch alignments untested).  The parsers fault
        // at a GET above the last word they may fetch, kept here.
        uint32_t limit = nv.pramin_read32(((regs[pfifo::CACHE1_DMA_INSTANCE / 4] & 0xFFFF) << 4) + 4);
        p.dma_limit = limit == 0 || limit >= 0xFFFFFFF0u ? 0xFFFFFFFFu : (limit & ~7u) + 12u;
    }
    return p;
}

// S0 counters (nv2a_s0_stats.hpp) after a pusher run: the run, and a stall
// it ended in.  In two parts, for the render thread (Nv2aLagModel): what
// the CPU thread knows at the input (whether GET moved, the stop, the CACHE1
// entries held) and what only the parser knows (dwords, batches).
inline void s0_run_stop(Nv2aState& nv, bool moved, uint32_t status, uint32_t cache1_count) {
    auto& s = nv.s0;
    s.runs.add();
    if (moved) s.runs_moved.add();
    const int32_t kind = status == 2 ? int32_t(Nv2aS0Stats::STALL_TRAP)
                       : status == 3 ? int32_t(Nv2aS0Stats::STALL_FLIP)
                       : status == 4 ? int32_t(Nv2aS0Stats::STALL_DMA_FAULT) : -1;
    const uint64_t now = nv.device_clock ? *nv.device_clock : 0;
    if (s.stall_open >= 0 && s.stall_open != Nv2aS0Stats::STALL_TRAP && (moved || kind != s.stall_open))
        s.stall_close(now);
    if (kind >= 0 && s.stall_open < 0) {
        s.stall_open = kind;
        s.stall_t0 = now;
        s.stalls[kind].add();
        s.cache1_held_sum.add(cache1_count);
        s.cache1_held_max.max(cache1_count);
    }
}
// `get0`, `methods0`, `batches0`: GET and the control block's counts before
// the run.
template <class R>
void s0_after_run(R& r, Nv2aState& nv, const Nv2aVkRenderer::PusherRegs& p, uint32_t get0,
                  uint32_t methods0, uint32_t batches0) {
    const auto* c = r.ctl();
    auto& s = nv.s0;
    s.dwords.add(uint32_t(c->stat_methods - methods0));
    s.batches.add(uint32_t(c->stat_batches - batches0));
    s0_run_stop(nv, p.dma_get != get0, c->status, c->cache1_count);
    if (Nv2aS0Stats::store_stats_on()) {
        const int32_t kind = c->status >= 2 && c->status <= 4 ? 1 : -1;
        const uint32_t held = std::min<uint32_t>(c->cache1_count, PfifoControlBlock::CACHE1_DEPTH);
        s.pb_held.store(held, std::memory_order_relaxed);
        // (An entry's address is in RAM: base + GET.)
        if (held)
            s.pb_committed.store(c->cache1[(c->cache1_head % PfifoControlBlock::CACHE1_DEPTH) * 3 + 2] - c->dma_base,
                                 std::memory_order_relaxed);
        s.pb_stalled.store(kind >= 0 ? 1u : 0u, std::memory_order_relaxed);
    }
}

// Run the GPU pusher over the pending push buffer, if any.  Makes the GPU
// the push buffer's only consumer (Nv2aState::gpu_pusher).  True when the
// run stopped at a software method trap.
// A guest write of CACHE1_DMA_STATE, into the parser's method state:
// METHOD_TYPE [0], METHOD [12:2], SUBCHANNEL [15:13], METHOD_COUNT [28:18]
// (the control block's partial method is in header form).  Only while the
// CPU thread owns the control block (no job pending).
// Also a guest write of PGRAPH CTX_SWITCH1 (Nv2aState::ctx_switch1_written).
inline void apply_dma_state_write(Nv2aState& nv, PfifoControlBlock* c) {
    if (nv.ctx_switch1_written && c) {
        nv.ctx_switch1_written = false;
        const uint32_t cls = nv.pgraph_regs[pgraph_ctl::CTX_SWITCH1 / 4] & 0xFFu;
        bool off = false;
        for (uint32_t& k : c->subchan_class) {
            if (cls == 0 && k == 0x97u) k = pgraph_ctl::CLASS_NONE;
            else if (cls != 0 && k == pgraph_ctl::CLASS_NONE) k = cls;
            off |= k == pgraph_ctl::CLASS_NONE;
        }
        nv.kelvin_disabled = off;
    }
    if (!nv.dma_state_written || !c) return;
    nv.dma_state_written = false;
    const uint32_t v = nv.pfifo_regs[pfifo::CACHE1_DMA_STATE / 4];
    const uint32_t count = (v >> 18) & 0x7FFu;
    c->partial_count = count;
    c->partial_method = ((v & 1u) << 30) | (count << 18) | (v & 0xFFFCu);
}

inline bool run_gpu_pusher(Nv2aVkRenderer& r, Nv2aState& nv) {
    nv.gpu_pusher = true;
    auto& regs = nv.pfifo_regs;
    if (nv.pull0_stopped) return false;   // the puller is stopped: nothing runs (Nv2aState::stalled_get)
    // A software method trap stalls the pusher until the CPU has handled
    // the PGRAPH interrupt and given FIFO access back.
    if (nv.pgraph_trap_pending) {
        if ((nv.pgraph_regs[pgraph_ctl::INTR / 4] & pgraph_ctl::INTR_ERROR) ||
            !(nv.pgraph_regs[pgraph_ctl::FIFO / 4] & 1))
            return false;
        nv.pgraph_trap_pending = false;
        if (nv.s0.stall_open == Nv2aS0Stats::STALL_TRAP) nv.s0.stall_close(nv.device_clock ? *nv.device_clock : 0);
    }
    if (!(regs[pfifo::CACHE1_DMA_PUSH / 4] & pfifo::DMA_PUSH_ENABLE) ||
        !(regs[pfifo::CACHE1_PUSH0 / 4] & 1) || nv.pusher_error())
        return false;
    if (regs[pfifo::CACHE1_DMA_PUT / 4] == regs[pfifo::CACHE1_DMA_GET / 4] && r.ctl()->cache1_count == 0) return false;
    apply_dma_state_write(nv, r.ctl());
    Nv2aVkRenderer::PusherRegs p = pusher_regs(nv);
    // XERMU_GPU_PUSHER_TRACE=1: one line per render (and the first dwords
    // at GET, from guest RAM).
    // =2 also dumps the main Kelvin state after each render.
    static const int trace = [] { const char* e = getenv("XERMU_GPU_PUSHER_TRACE"); return e && *e >= '1' && *e <= '9' ? *e - '0' : 0; }();
    if (trace) {
        // The line is built first and logged once.
        char word[64];
        snprintf(word, sizeof word, "[gpu-pusher] get=0x%08X put=0x%08X base=0x%08X:", p.dma_get, p.dma_put,
                 p.dma_base);
        std::string line = word;
        // =3 dumps up to 256 dwords, =4 up to 4096.
        uint32_t n = trace >= 3 ? std::min<uint32_t>((p.dma_put - p.dma_get) / 4, trace >= 4 ? 4096 : 256) : 8;
        for (uint32_t i = 0; i < n && nv.pramin_ram; ++i) {
            uint32_t v;
            memcpy(&v, nv.pramin_ram + ((p.dma_base + p.dma_get + i * 4) & (r.ram_bytes - 1)), 4);
            snprintf(word, sizeof word, " %08X", v);
            line += word;
        }
        xlog::print(xlog::Level::trace, "%s\n", line.c_str());
    }
    const uint32_t s0_get = p.dma_get, s0_methods = r.ctl()->stat_methods, s0_batches = r.ctl()->stat_batches;
    r.render(p);
    s0_after_run(r, nv, p, s0_get, s0_methods, s0_batches);
    if (trace) {
        auto* c = r.ctl();
        xlog::print(xlog::Level::trace, "[gpu-pusher]   -> get=0x%08X status=%u methods=%u draws=%u clears=%u errors=%u"
                                        " zpass=%u\n",
                    p.dma_get, c->status, c->stat_methods, c->stat_draws, c->stat_clears, c->error, c->zpass_count);
        if (trace >= 2) {
            const uint32_t* pg = static_cast<const uint32_t*>(r.state_ptr);
            auto f = [&](uint32_t m) { float v; memcpy(&v, &pg[m / 4], 4); return v; };
            xlog::print(xlog::Level::trace, "[gpu-pusher]   surf fmt=%08X pitch=%08X color=%08X zeta=%08X clip=%08X/%08X"
                                            " clear=%08X zclear=%08X\n",
                        pg[0x208 / 4], pg[0x20C / 4], pg[0x210 / 4], pg[0x214 / 4], pg[0x200 / 4], pg[0x204 / 4],
                        pg[0x1D90 / 4], pg[0x1D8C / 4]);
            xlog::print(xlog::Level::trace, "[gpu-pusher]   depth en=%u func=%X mask=%u stencil en=%u blend en=%u %X/%X eq=%X"
                                            " alphatest en=%u func=%X ref=%u cull en=%u face=%X front=%X light=%u spec=%u"
                                            " fog en=%u xform=%X shaderstages=%08X vp scale %g %g %g off %g %g %g zclip %g..%g\n",
                        pg[0x30C / 4], pg[0x354 / 4], pg[0x35C / 4], pg[0x32C / 4], pg[0x304 / 4], pg[0x344 / 4],
                        pg[0x348 / 4], pg[0x350 / 4], pg[0x300 / 4], pg[0x33C / 4], pg[0x340 / 4], pg[0x308 / 4],
                        pg[0x39C / 4], pg[0x3A0 / 4], pg[0x314 / 4], pg[0x3B8 / 4], pg[0x2A4 / 4], pg[0x1E94 / 4],
                        pg[0x1E70 / 4], f(0xAF0), f(0xAF4), f(0xAF8), f(0xA20), f(0xA24), f(0xA28), f(0x394), f(0x398));
            // Texture stages: offset, format, CONTROL0, filter (methods 0x1B00 + 64 · t).
            for (uint32_t t = 0; t < 4; ++t)
                xlog::print(xlog::Level::trace, "[gpu-pusher]   tex%u offset=%08X format=%08X control0=%08X filter=%08X\n", t,
                            pg[(0x1B00 + t * 64) / 4], pg[(0x1B04 + t * 64) / 4], pg[(0x1B0C + t * 64) / 4],
                            pg[(0x1B14 + t * 64) / 4]);
            // Vertex arrays: format (SET_VERTEX_DATA_ARRAY_FORMAT, 0x1760 + 4 · i) and offset
            // (0x1720 + 4 · i) of each array with a non-zero size [7:4].
            std::string va = "[gpu-pusher]   arrays";
            for (uint32_t i = 0; i < 16; ++i) {
                uint32_t fmt = pg[(0x1760 + i * 4) / 4];
                if ((fmt >> 4) & 0xF) {
                    char w[48];
                    snprintf(w, sizeof w, " v%u=%08X@%08X", i, fmt, pg[(0x1720 + i * 4) / 4]);
                    va += w;
                }
            }
            xlog::print(xlog::Level::trace, "%s\n", va.c_str());
        }
        if (trace >= 4) {
            // =4 also dumps the vertex program (from its start slot to the
            // final flag) and the non-zero program constants.
            const uint32_t* pg = static_cast<const uint32_t*>(r.state_ptr);
            const uint32_t* prog = pg + 0xA0000 / 4;
            const float* cst = reinterpret_cast<const float*>(prog + 136 * 4);
            uint32_t start = std::min<uint32_t>(pg[0x1EA0 / 4], 135);
            for (uint32_t s = start; s < 136; ++s) {
                const uint32_t* w = prog + s * 4;
                xlog::print(xlog::Level::trace, "[gpu-pusher]   vp[%3u] %08X %08X %08X %08X\n", s, w[0], w[1], w[2], w[3]);
                if (w[3] & 1) break;
            }
            for (uint32_t c = 0; c < 192; ++c) {
                const float* v = cst + c * 4;
                if (v[0] != 0 || v[1] != 0 || v[2] != 0 || v[3] != 0)
                    xlog::print(xlog::Level::trace, "[gpu-pusher]   c[%4d] %g %g %g %g\n", int(c) - 96, v[0], v[1], v[2], v[3]);
            }
        }
    }
    apply_pusher_effects(nv, pusher_effects(r, p));
    return p.trapped;
}

// One reading of the S0 counters (nv2a_s0_stats.hpp); the executor's RAM
// watch counters are added by s0_exec_counters (else left 0).
inline Nv2aS0Snapshot s0_snapshot(const Nv2aVkRenderer& r, const Nv2aState& nv) {
    Nv2aS0Snapshot o;
    const Nv2aS0Stats& s = nv.s0;
    for (uint32_t i = 0; i < Nv2aS0Stats::CAUSE_N; ++i) {
        o.runs_by_cause[i] = s.runs_by_cause[i].get();
        o.norun_same_pair[i] = s.norun_same_pair[i].get();
        o.norun_put_eq_get[i] = s.norun_put_eq_get[i].get();
    }
    o.kicks = s.kicks.get(); o.kicks_backwards = s.kicks_backwards.get(); o.kick_bytes = s.kick_bytes.get();
    for (uint32_t k = 0; k < Nv2aS0Stats::HIST_N; ++k) o.kick_hist[k] = s.kick_hist[k].get();
    o.runs = s.runs.get(); o.runs_moved = s.runs_moved.get(); o.dwords = s.dwords.get(); o.batches = s.batches.get();
    for (uint32_t k = 0; k < Nv2aS0Stats::STALL_N; ++k) o.stalls[k] = s.stalls[k].get();
    o.cache1_held_sum = s.cache1_held_sum.get(); o.cache1_held_max = s.cache1_held_max.get();
    o.stall_ticks_sum = s.stall_ticks_sum.get(); o.stall_ticks_max = s.stall_ticks_max.get();
    o.stalls_released = s.stalls_released.get();
    o.flips = s.flips.get();
    o.pb_arms = s.pb_arms.get();
    for (uint32_t k = 0; k < Nv2aS0Stats::STORE_N; ++k) o.pb_stores[k] = s.pb_stores[k].get();
    o.lag_inputs = s.lag_inputs.get(); o.lag_commits = s.lag_commits.get(); o.lag_commits_early = s.lag_commits_early.get();
    o.lag_barriers = s.lag_barriers.get(); o.lag_mismatch = s.lag_mismatch.get(); o.lag_fetched = s.lag_fetched.get();
    o.lag_kick_watches = s.lag_kick_watches.get(); o.lag_kick_watch_ns = s.lag_kick_watch_ns.get();
    o.lag_ticks_sum = s.lag_ticks_sum.get();
    o.rt_jobs = s.rt_jobs.get();
    for (uint32_t k = 0; k < Nv2aS0Stats::RT_N; ++k) { o.rt_waits[k] = s.rt_waits[k].get(); o.rt_wait_ns[k] = s.rt_wait_ns[k].get(); }
    o.write_flushes = nv.write_flushes;
    o.renders = r.s0_renders.get(); o.renders_work = r.s0_renders_work.get(); o.submits = r.s0_submits.get();
    o.fence_waits = r.s0_fence_waits.get(); o.frames = r.s0_frames.get();
    for (uint32_t k = 0; k < NW_N; ++k) { o.waits[k] = r.s0_waits[k].get(); o.wait_ns[k] = r.s0_wait_ns[k].get(); }
    for (uint32_t k = 0; k < NS_N; ++k) {
        o.submit_kind[k] = r.s0_submit_kind[k].get();
        o.submit_gpu_ns[k] = r.s0_submit_gpu_ns[k].get();
    }
    for (uint32_t k = 0; k < NB_N; ++k) {
        o.batch_end[k] = r.s0_batch_end[k].get();
        o.batch_end_raster[k] = r.s0_batch_end_raster[k].get();
    }
    if (const PfifoControlBlock* c = r.state_ptr ? const_cast<Nv2aVkRenderer&>(r).ctl() : nullptr) {
        o.jumps = c->stat_s0[0]; o.calls = c->stat_s0[1]; o.returns = c->stat_s0[2];
        o.reports = c->stat_s0[3]; o.reports_zpass = c->stat_s0[4]; o.report_draws = c->stat_s0[5];
    }
    return o;
}
template <class Exec> void s0_exec_counters(const Exec& e, Nv2aS0Snapshot& o) {
    o.watch_fault_flush = e.watch_fault_flush.load(std::memory_order_relaxed);
    o.watch_fault_gpu_read = e.watch_fault_gpu_read.load(std::memory_order_relaxed);
    o.watch_fault_other = e.watch_fault_other.load(std::memory_order_relaxed);
    o.run_lifts = e.gpu_run_lifts.load(std::memory_order_relaxed);
    o.mprotect_calls = e.mprotect_calls.load(std::memory_order_relaxed);
}

// ---------------------------------------------------------------------------
// The lag model (the default; render-thread design slice S1, with the render
// thread off).  The sync model (XERMU_GPU_MODEL=sync): the pusher runs lazily
// when a hook asks (run_gpu_pusher above) and its effects are visible at once.
//
// Here kicks (DMA_PUT writes) and stall releases (PGRAPH INTR acknowledged,
// FIFO access given back, INCREMENT READ_3D) are input events, handled in
// order on the CPU thread at their device time:
//   1. the CPU thread fetches what the hardware pusher would have fetched at
//      that time (Nv2aStallScanner, nv2a_fetch.hpp: the CACHE1 model);
//   2. the puller (the CPU parser) runs over those dwords now, inline (the
//      render thread is a later slice); its fence RAM writes are logged;
//   3. its guest-visible effects (Nv2aPusherEffects, the logged writes)
//      commit on the device event queue at due = max(now + LAG, last due)
//      (a FIFO: each input has a latency of LAG; commits stay in order).
// The pusher's own state (GET, SUBROUTINE, the flip counters, the trap)
// runs ahead of the committed registers by the pending effects.  The hooks
// that run the pusher in the sync model read committed state only
// (Nv2aState::pusher_input set).  A guest write of the pusher's registers
// and a capture are barriers: the pending effects commit at once.
//
// LAG: XERMU_RENDER_LAG_TICKS device ticks (default 72, about 0.1 ms: the
// HLE scheduler's GPU_ROUND_TICKS).  The value is open (design D2, U5).
static constexpr uint64_t XERMU_RENDER_LAG_TICKS = 72;
inline uint64_t render_lag_ticks() {
    static const uint64_t v = [] {
        const char* e = getenv("XERMU_RENDER_LAG_TICKS");
        return e && *e ? std::strtoull(e, nullptr, 10) : XERMU_RENDER_LAG_TICKS;
    }();
    return v;
}

// The render thread (default on, XERMU_VK_RENDER_THREAD=0: off; design slice S5;
// needs the lag model and device threads, XERMU_DEVICE_THREADS != 0).  Step 2
// then runs on a worker thread (Nv2aRenderWorker, nv2a_render_worker.hpp):
// the CPU thread fetches, posts a job with the fetched dwords and the
// pusher's registers of that device time, and goes on.  It no longer reads
// the parser's control block: its own pusher state (GET, SUBROUTINE, the
// flip counters, the stall, CACHE1's entries) is the stall scanner's, which
// stops where the parser stops (the job compares the two when it has
// parsed; a disagreement is counted, logged, and the next input starts with
// a barrier that reloads the scanner).  The same inputs, fetched dwords, due
// times and effects as with the thread off.  The CPU thread waits for the
// render thread only where it needs a job's results (counted by cause,
// Nv2aS0Stats::RtWait):
//   - commit: an effect batch is due and its job is not done (the registers
//     and fence writes the guest sees from then on are the parser's);
//   - barrier: a guest write of the pusher's registers, a capture: all jobs;
//   - store: a CPU-thread store into a RAM page host caches or draws read
//     (the executor's RAM watch) while jobs are pending: all jobs, since a
//     job may still read the page (inside the fault handler, without
//     leaving the trace: only a host wait);
//   - rdi: a PGRAPH RDI access (the live vertex constants are the parser's
//     state): all jobs.
// Not covered, as design 3.3 / 4 say: RAM a job reads for the first time
// (no watch yet) or writes (2D results, surface stores) races with a guest
// that touches it before the job's effects are committed, i.e. without
// waiting for the GPU through any register or fence.
// The pages a kick's methods will read (Nv2aKickReads), watched: a CPU
// store there before the draws are parsed runs them first.  `parse_ok`:
// what the parse copies (vertex arrays into the vertex arena; textures
// while it may snapshot them, Nv2aTexCache::Snapshots; one it does not is
// watched in full then) is watched for the parse only (watch_gpu_vertex_
// reads); else everything in full.  Returns the ranges watched.
template <class R>
uint64_t watch_kick_reads(R* r, const Nv2aKickReads& k, bool parse_ok) {
    uint64_t n = 0;
    if constexpr (requires { r->texcache.ram_watch; }) {
        const auto& w = r->texcache.ram_watch;
        bool snaps = false;
        if constexpr (requires { r->snapshots_on; r->ram_mirror; })
            snaps = r->vertex_arena_on && r->snapshots_on && r->texcache.enabled && !r->ram_mirror;
        auto vtx = parse_ok && r->vertex_arena_on && w.watch_vtx ? w.watch_vtx : w.watch_gpu;
        auto tex = parse_ok && snaps && w.watch_vtx ? w.watch_vtx : w.watch_gpu;
        for (const auto& v : k.vertex) { vtx(w.user, v.lo, v.hi - v.lo); ++n; }
        for (const auto& v : k.surfaces) { w.watch_gpu(w.user, v.lo, v.hi - v.lo); ++n; }
        for (const auto& t : k.textures) {
            uint32_t lo, size, pal_lo;
            if (!Nv2aTexCache::texture_source(t.fmt, t.off, t.ctl1, t.pal, t.rect, r->ram_bytes, lo, size, pal_lo)) continue;
            if (size) { tex(w.user, lo, size); ++n; }
            if (pal_lo != ~0u) { tex(w.user, pal_lo, 1024); ++n; }
        }
    }
    return n;
}

// The frontend's renderer lock (PusherSync::lock) taken, and marked held
// on this thread (held()): a guest RAM page the render thread owns
// (Executor::GPU_OWNED) must not be touched under it, as its write-back
// needs that thread, which takes this lock for its jobs.  No-op without a
// lock.
struct RendererLock {
    std::unique_lock<std::mutex> g;
    explicit RendererLock(std::mutex* m) {
        if (!m) return;
        g = std::unique_lock<std::mutex>(*m);
        held() = true;
    }
    RendererLock(const RendererLock&) = delete;
    RendererLock& operator=(const RendererLock&) = delete;
    ~RendererLock() { unlock(); }
    void unlock() {
        if (!g.owns_lock()) return;
        held() = false;
        g.unlock();
    }
    static bool& held() { static thread_local bool h = false; return h; }
};

template <class R>
struct Nv2aLagModelT {
    R*                r = nullptr;
    Nv2aState*        nv = nullptr;
    DeviceEventQueue* events = nullptr;
    const uint64_t*   clock = nullptr;   // device time
    std::mutex*       lock = nullptr;    // the frontend's renderer lock (PusherSync::lock)
    uint64_t          lag = render_lag_ticks();

    // The pusher's own state, ahead of the registers by `pending`.  Loaded
    // from the registers (and the scanner from the parser's control block)
    // when invalid: at the start and after a barrier.
    bool     valid = false;
    uint32_t get = 0, subr = 0, surface = 0;
    bool     trapped = false;   // stopped at a software method, not released
    uint32_t stall = 0;         // the last run's stop (Nv2aStallScanner::Status; 0 = none)
    Nv2aStallScanner scan;
    Nv2aKickReads kick_reads;   // (threaded: see watch_kicked)
    bool kick_reads_loaded = false;
    Nv2aFetchSource  src;
    std::vector<Nv2aFenceWrite> fence_buf;

    // One input's pusher run for the render thread.
    struct Job {
        // In (the CPU thread, at the input):
        Nv2aVkRenderer::PusherRegs p;
        Nv2aFetchSource src;
        bool     trap_fill = false, carry_busy = false;
        uint32_t predicted = 0;   // the scanner's stop, and its state there
        uint32_t s_get = 0, s_pm = 0, s_pc = 0, s_subr = 0, s_surface = 0, s_qcount = 0, s_cls[8] = {};
        // Out (the render thread; final once marked READY, Nv2aVkRenderer::ready_hook):
        Nv2aPusherEffects e;
        std::vector<Nv2aFenceWrite> fences;
        bool     ready = false;
    };

    struct Pending {
        uint64_t seq = 0, due = 0, input_time = 0, incr = 0;
        Nv2aPusherEffects e;
        std::vector<Nv2aFenceWrite> fences;
        Job*     job = nullptr;   // the render thread: its results, once job_seq is done
        uint64_t job_seq = 0;
    };
    std::deque<Pending> pending;
    uint64_t seq = 0, last_due = 0;
    uint64_t incr = 0;          // the guest's INCREMENT READ_3D writes so far
    uint32_t mismatch_logged = 0;

    // The render thread.
    Nv2aRenderWorker worker;
    bool threaded = false;
    std::vector<Job*> free_jobs;   // (CPU thread)
    std::deque<std::pair<uint64_t, Job*>> retired;   // committed, still running: job_seq, job (CPU thread)
    Job*     rt_job = nullptr;     // the job the render thread runs
    // The render thread's: a job disagreed with the scanner; from then on
    // the jobs go on from the parser's own state, until the CPU thread's
    // barrier (rt_mismatch) has reloaded the scanner.
    std::atomic<bool> rt_mismatch{false};
    bool     rt_diverged = false;
    uint32_t rt_get = 0, rt_subr = 0, rt_surface = 0;

    Nv2aLagModelT() = default;
    Nv2aLagModelT(const Nv2aLagModelT&) = delete;
    Nv2aLagModelT& operator=(const Nv2aLagModelT&) = delete;
    ~Nv2aLagModelT() {
        stop_thread();
        for (Pending& pe : pending) delete pe.job;
        for (Job* j : free_jobs) delete j;
        for (auto& rj : retired) delete rj.second;
    }

    uint64_t now() const { return clock ? *clock : 0; }

    // Unless XERMU_VK_RENDER_THREAD=0 (and with device threads on).
    static bool render_thread_from_env() {
        const char* e = getenv("XERMU_VK_RENDER_THREAD");
        return !(e && e[0] == '0') && device_threads_from_env();
    }

    void install(R& rr, Nv2aState& n, DeviceEventQueue& q, const uint64_t* device_time, std::mutex* l,
                 bool render_thread = render_thread_from_env()) {
        r = &rr; nv = &n; events = &q; clock = device_time; lock = l;
        scan.flip_fill = Nv2aStallScanner::flip_fill_from_env();
        n.lag_user = this;
        n.pusher_input = [](void* u, uint32_t kind) { static_cast<Nv2aLagModelT*>(u)->input(kind); };
        n.pusher_barrier = [](void* u) { static_cast<Nv2aLagModelT*>(u)->barrier(); };
        // The GPU pusher owns the push buffer from the start (the sync model
        // sets this at its first run, every capture step): Nv2aState's CPU
        // pusher (tick_fifo) stays off.
        n.gpu_pusher = true;
        if (render_thread) {
            threaded = true;
            if constexpr (requires { rr.write_back_owned(); }) {
                worker.set_service([](void* u) {
                    auto* m = static_cast<Nv2aLagModelT*>(u);
                    RendererLock g(m->lock);
                    m->r->write_back_owned();
                });
                rr.wb_user = this;
                rr.wb_served = [](void* u) {
                    auto* m = static_cast<Nv2aLagModelT*>(u);
                    {
                        std::lock_guard<std::mutex> g(m->wb_m);
                        m->wb_done = m->wb_req;
                    }
                    m->wb_cv.notify_all();
                };
            }
            worker.start([](void* u, void* job) { static_cast<Nv2aLagModelT*>(u)->run_job(*static_cast<Job*>(job)); },
                         this, [](void*) { Executor::tl_device_thread = true; });
            // (The renderer: once a job's batches are parsed and their vertex
            // arrays copied, before it waits for their GPU work.)
            rr.parsed_user = this;
            rr.parsed_hook = [](void* u) { static_cast<Nv2aLagModelT*>(u)->worker.mark_running(); };
            // (And once its results are final: what the commit waits for.)
            rr.ready_hook = [](void* u, const Nv2aVkRenderer::PusherRegs& p) { static_cast<Nv2aLagModelT*>(u)->ready(p); };
        }
    }
    // Finish the queued jobs and end the render thread (before the renderer
    // lets go of the machine's RAM).  Their effects stay pending.
    void stop_thread() {
        write_back_owned();
        worker.stop();
        if (r) {
            r->parsed_hook = nullptr; r->ready_hook = nullptr; r->parsed_user = nullptr;
            r->wait_gpu_idle_mt();   // (deferred render ends: their GPU work)
            r->defer_drain = false;
        }
    }

    // CPU thread: wait until render thread job `job_seq` is done.
    void wait_job(uint64_t job_seq, Nv2aS0Stats::RtWait cause) {
        if (!threaded || worker.done(job_seq)) return;
        const auto t0 = std::chrono::steady_clock::now();
        worker.wait(job_seq);
        waited(cause, t0);
    }
    void waited(Nv2aS0Stats::RtWait cause, std::chrono::steady_clock::time_point t0) {
        nv->s0.rt_waits[cause].add();
        nv->s0.rt_wait_ns[cause].add(uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                         std::chrono::steady_clock::now() - t0).count()));
    }
    // CPU thread: until job `job_seq`'s results are final (READY, or done).
    void wait_ready(uint64_t job_seq) {
        if (!threaded || worker.marked(job_seq, Nv2aRenderWorker::READY)) return;
        const auto t0 = std::chrono::steady_clock::now();
        worker.wait_marked(job_seq, Nv2aRenderWorker::READY);
        waited(Nv2aS0Stats::RT_COMMIT, t0);
    }
    // Every job posted so far is done: the parser's state and the RAM it
    // read and wrote are those of all inputs (nothing is committed).
    void sync(Nv2aS0Stats::RtWait cause) { wait_job(worker.posted(), cause); }
    // Every job posted so far has parsed (the renderer's parsed_hook): the
    // RAM their parses read, the vertex arrays their draws copied (the
    // vertex arena) included, is read; their GPU work may still run.
    void sync_parsed(Nv2aS0Stats::RtWait cause) {
        const uint64_t job_seq = worker.posted();
        if (!threaded || worker.marked(job_seq)) return;
        const auto t0 = std::chrono::steady_clock::now();
        worker.wait_marked(job_seq);
        waited(cause, t0);
    }
    // (Any thread, the fault handler: atomics only.)
    bool jobs_pending() const { return threaded && !worker.idle(); }
    // CPU thread: the GPU work the renders left in flight is done (after
    // sync(): the jobs that left it).
    void wait_gpu(Nv2aS0Stats::RtWait cause) {
        if (!threaded || !r->gpu_pending_mt()) return;
        const auto t0 = std::chrono::steady_clock::now();
        r->wait_gpu_idle_mt();
        nv->s0.rt_waits[cause].v.fetch_add(1, std::memory_order_relaxed);
        nv->s0.rt_wait_ns[cause].v.fetch_add(uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                 std::chrono::steady_clock::now() - t0).count()),
                                             std::memory_order_relaxed);
    }
    // CPU thread, a store after the flush (Executor::gpu_flush_timed): the
    // renders left in flight that read its pages are done, up to GPU serial
    // `serial` (~0: all of them).
    static void read_wait(void* u, uint64_t serial) {
        auto* m = static_cast<Nv2aLagModelT*>(u);
        if (serial == ~uint64_t(0)) { m->wait_gpu(Nv2aS0Stats::RT_GPU); return; }
        if (!m->threaded || m->r->gpu_done_mt.load(std::memory_order_acquire) >= serial) return;
        const auto t0 = std::chrono::steady_clock::now();
        m->r->wait_gpu_mt(serial);
        m->nv->s0.rt_waits[Nv2aS0Stats::RT_GPU].v.fetch_add(1, std::memory_order_relaxed);
        m->nv->s0.rt_wait_ns[Nv2aS0Stats::RT_GPU].v.fetch_add(
            uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count()),
            std::memory_order_relaxed);
    }
    // The renderer's owned entry (Nv2aVkRenderer::owned, its pages guarded
    // Executor::GPU_OWNED) written back by the render thread: asked for
    // (wb_req) and served (wb_done, Nv2aVkRenderer::wb_served).  Any thread
    // but that one, never under the renderer lock, which the write-back
    // between jobs takes (RendererLock): either would deadlock.
    std::mutex wb_m;
    std::condition_variable wb_cv;
    uint64_t wb_req = 0, wb_done = 0;
    void write_back_owned() {
        if constexpr (requires { r->write_back_owned(); }) {
            if (!threaded || !r->owned_mt.load(std::memory_order_acquire)) return;
            if (RendererLock::held() || worker.on_worker_thread()) {
                xlog::print(xlog::Level::error, "[nv2a] a page the render thread owns accessed %s: deadlock\n",
                            RendererLock::held() ? "under the renderer lock" : "by the render thread");
                std::abort();
            }
            uint64_t t;
            {
                std::lock_guard<std::mutex> g(wb_m);
                t = ++wb_req;
            }
            r->wb_wanted.store(true, std::memory_order_release);
            worker.wake_service();
            std::unique_lock<std::mutex> g(wb_m);
            wb_cv.wait(g, [&] { return wb_done >= t; });
        }
    }
    // Executor::gpu_owned_writeback (any thread, the fault handler).
    static void owned_writeback(void* u, uint32_t) { static_cast<Nv2aLagModelT*>(u)->write_back_owned(); }
    // Any thread (the fault handler): GPU serial `serial` is done.
    static void guard_wait(void* u, uint64_t serial) {
        auto* m = static_cast<Nv2aLagModelT*>(u);
        if (m->r->gpu_done_mt.load(std::memory_order_acquire) >= serial) return;
        const auto t0 = std::chrono::steady_clock::now();
        m->r->wait_gpu_mt(serial);
        m->nv->s0.rt_waits[Nv2aS0Stats::RT_GUARD].v.fetch_add(1, std::memory_order_relaxed);
        m->nv->s0.rt_wait_ns[Nv2aS0Stats::RT_GUARD].v.fetch_add(
            uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count()),
            std::memory_order_relaxed);
    }

    // The scanner's state from the parser's control block (the CPU thread
    // owns both while the render thread is off; with it, only while no job
    // is pending).
    void sync_scanner() {
        const PfifoControlBlock* c = r->ctl();
        scan.get = get;
        scan.subr = subr;
        scan.surface = surface;
        scan.pm = c->partial_method;
        scan.pc = c->partial_count;
        for (int i = 0; i < 8; ++i) scan.cls[i] = c->subchan_class[i];
        scan.qhead = c->cache1_head % Nv2aStallScanner::CACHE1_DEPTH;
        scan.qcount = std::min<uint32_t>(c->cache1_count, Nv2aStallScanner::CACHE1_DEPTH);
        for (uint32_t i = 0; i < Nv2aStallScanner::CACHE1_DEPTH; ++i)
            scan.q[i] = Nv2aStallScanner::Entry{c->cache1[i * 3], c->cache1[i * 3 + 1]};
        // (The method registers: the parser's own copy when it has one.)
        if constexpr (requires { r->cpu_parser.host_state(); r->texcache.ram_watch; }) {
            const uint32_t* pg = r->cpu_parser.host_state() ? r->cpu_parser.host_state()
                                                             : static_cast<const uint32_t*>(r->state_ptr);
            kick_reads.init(pg + GpuBufferLayout::PGRAPH_STATE_OFFSET / 4);
            kick_reads_loaded = true;
        }
    }
    // The fetch's pages (Nv2aKickReads), watched now, on the CPU thread at
    // the kick (watch_kick_reads).
    void watch_kicked() {
        const auto t0 = std::chrono::steady_clock::now();
        const uint64_t n = watch_kick_reads(r, kick_reads, true);
        if (!n) return;
        nv->s0.lag_kick_watches.add(n);
        nv->s0.lag_kick_watch_ns.add(uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - t0).count()));
    }
    bool kick_watch_ready() {
        if constexpr (requires { r->texcache.ram_watch; }) return r->texcache.ram_watch.watch_gpu != nullptr;
        else return false;
    }
    void load() {
        const Nv2aState& n = *nv;
        get = n.pfifo_regs[pfifo::CACHE1_DMA_GET / 4];
        subr = n.pfifo_regs[pfifo::CACHE1_DMA_SUBROUTINE / 4];
        surface = n.pgraph_regs[pgraph_ctl::SURFACE / 4];
        trapped = n.pgraph_trap_pending;
        stall = trapped ? uint32_t(Nv2aStallScanner::TRAP) : 0u;
        if (r->state_ptr) {
            apply_dma_state_write(*nv, r->ctl());   // (after the write's barrier: no job pending)
            sync_scanner();
        }
        valid = true;
    }

    // The scanner and the parser agree on where the run stopped?
    bool agrees(uint32_t predicted) const {
        const PfifoControlBlock* c = r->ctl();
        if (predicted != c->status || scan.get != c->dma_get || scan.pc != c->partial_count ||
            scan.subr != c->subroutine || scan.surface != c->pgraph_surface || scan.qcount != c->cache1_count)
            return false;
        if (scan.pc != 0 && scan.pm != c->partial_method) return false;
        for (int i = 0; i < 8; ++i)
            if (scan.cls[i] != c->subchan_class[i]) return false;
        return true;
    }
    // The same for a job (the scanner's state as the job carries it), and
    // the trap as the CPU thread took it from the scanner's stop.
    bool job_agrees(const Job& j) const {
        const PfifoControlBlock* c = r->ctl();
        if (j.predicted != c->status || j.s_get != c->dma_get || j.s_pc != c->partial_count ||
            j.s_subr != c->subroutine || j.s_surface != c->pgraph_surface || j.s_qcount != c->cache1_count)
            return false;
        if (j.s_pc != 0 && j.s_pm != c->partial_method) return false;
        for (int i = 0; i < 8; ++i)
            if (j.s_cls[i] != c->subchan_class[i]) return false;
        return j.p.trapped == (!j.trap_fill && j.predicted == Nv2aStallScanner::TRAP);
    }

    void update_busy() {
        Nv2aState& n = *nv;
        n.lag_busy = !pending.empty();
        n.lag_get = get;
        n.lag_next_due = pending.empty() ? ~0ull : pending.front().due;
        if (n.lag_busy) n.pfifo_regs[pfifo::CACHE1_STATUS / 4] = 0;
    }

    // An input event at the current device time.
    void input(uint32_t kind) {
        Nv2aState& n = *nv;
        n.s0.lag_inputs.add();
        // (The render thread found the scanner wrong: start over from what
        // the parser committed.)
        if (threaded && rt_mismatch.load(std::memory_order_acquire)) {
            barrier();
            rt_diverged = false;
            rt_mismatch.store(false, std::memory_order_release);
        }
        if (kind == Nv2aState::INPUT_INCREMENT) {
            // (The register is advanced already, Nv2aState's INCREMENT write.)
            if (valid) {
                surface = Nv2aStallScanner::increment_read(surface);
                scan.surface = Nv2aStallScanner::increment_read(scan.surface);
            }
            ++incr;
        }
        if (!valid) load();
        Nv2aS0Stats::Cause cause = Nv2aS0Stats::KICK;
        if (kind == Nv2aState::INPUT_REL_INTR || kind == Nv2aState::INPUT_REL_FIFO) {
            // A release counts once the trap is committed, its interrupt
            // acknowledged and FIFO access given back (run_gpu_pusher's gate).
            if (!n.pgraph_trap_pending || (n.pgraph_regs[pgraph_ctl::INTR / 4] & pgraph_ctl::INTR_ERROR) ||
                !(n.pgraph_regs[pgraph_ctl::FIFO / 4] & 1)) {
                update_busy();
                return;
            }
            n.pgraph_trap_pending = false;
            if (n.s0.stall_open == Nv2aS0Stats::STALL_TRAP) n.s0.stall_close(now());
            trapped = false;
            stall = 0;
            cause = kind == Nv2aState::INPUT_REL_INTR ? Nv2aS0Stats::REL_INTR_ACK : Nv2aS0Stats::REL_FIFO_ENABLE;
        } else if (kind == Nv2aState::INPUT_INCREMENT) {
            cause = Nv2aS0Stats::REL_INCREMENT;
        }
        // Behind a trap a kick only fetches on into CACHE1 (until it is
        // full); at a flip stall nothing moves the pusher but INCREMENT (a
        // kick only queues more behind it), unless CACHE1 fills there too
        // (the flag).
        const auto& regs = n.pfifo_regs;
        const uint32_t put = regs[pfifo::CACHE1_DMA_PUT / 4];
        const bool enabled = (regs[pfifo::CACHE1_DMA_PUSH / 4] & pfifo::DMA_PUSH_ENABLE) &&
                             (regs[pfifo::CACHE1_PUSH0 / 4] & 1) && !n.pusher_error() && r->state_ptr;
        const bool trap_fill = trapped && kind == Nv2aState::INPUT_KICK;
        // (CACHE1's entries: the scanner's count while the render thread
        // owns the control block; the two agree.)
        const uint32_t held = !enabled ? 0u : threaded ? scan.qcount : r->ctl()->cache1_count;
        // (A pusher error stops it until the guest clears DMA_STATE: its
        // register writes reload this state, barrier().)
        const bool fault = stall == Nv2aStallScanner::FAULT;
        bool can_run;
        if (trapped)
            can_run = trap_fill && enabled && !fault && put != get && held < PfifoControlBlock::CACHE1_DEPTH;
        else
            can_run = enabled && !fault &&
                  !((kind == Nv2aState::INPUT_KICK || kind == Nv2aState::INPUT_REG) && stall == Nv2aStallScanner::FLIP &&
                    !scan.flip_fill) &&
                      !(put == get && held == 0);
        if (can_run) {
            if (threaded) {
                // (A release starts draws as a kick does: the pages draws
                // read are watched again, Nv2aState::on_kick.)
                if (kind != Nv2aState::INPUT_KICK && n.on_kick) n.on_kick(n.on_kick_user);
                post(cause, trap_fill);
            } else {
                RendererLock g(lock);
                run(cause, trap_fill);
            }
        }
        update_busy();
        if (n.pfifo_regs[pfifo::CACHE1_DMA_PUT / 4] != n.pfifo_regs[pfifo::CACHE1_DMA_GET / 4])
            n.pfifo_regs[pfifo::CACHE1_STATUS / 4] = 0;   // (work queued: not idle until a commit says so)
    }

    // 1. The fetch, on the CPU thread, at this device time: the scanner's
    // walk from its state, the dwords read into `out`.  Returns the stop.
    uint32_t fetch(const Nv2aVkRenderer::PusherRegs& p, Nv2aFetchSource& out, bool trap_fill) {
        Nv2aStallScanner::Env env;
        env.ram = r->guest_ram;
        env.ram_mask = r->ram_bytes - 1;
        env.base = p.dma_base & (r->ram_bytes - 1);
        env.put = p.dma_put;
        env.dma_limit = p.dma_limit;
        env.ramht = p.ramht;
        env.pramin_base = p.pramin_base;
        out.clear();
        // (The render thread parses later: the pages the fetched methods
        // read are watched now.)
        const bool note = threaded && kick_reads_loaded && env.ram && kick_watch_ready();
        if (note) {
            kick_reads.begin_walk(env.ram_mask);
            scan.reads = &kick_reads;
        }
        const uint32_t predicted = env.ram ? scan.run(env, &out, trap_fill) : uint32_t(Nv2aStallScanner::MORE);
        if (note) {
            scan.reads = nullptr;
            kick_reads.end_walk();
            watch_kicked();
        }
        nv->s0.lag_fetched.add(out.words.size());
        return predicted;
    }
    // 2. The puller over what was fetched; fence writes logged.  (Either
    // thread, under the renderer's lock.)
    void pull(Nv2aVkRenderer::PusherRegs& p, const Nv2aFetchSource& from, std::vector<Nv2aFenceWrite>& fences,
              bool trap_fill, bool carry_busy) {
        r->cpu_parser.fetch = &from;
        r->cpu_parser.fence_log = &fences;
        r->cpu_parser.flip_fill = scan.flip_fill;
        r->cpu_parser.trap_fill = trap_fill;
        // A run reaches PUT at every kick here, which the parser takes for
        // the GPU running idle (the vertex output carryover's round robin
        // starts over, fog_carryover_tests); in emulated time it is idle
        // only once the last run's effects are committed.
        r->cpu_parser.carry_busy = carry_busy;
        // (And it ends where a kick ends it, not the batch: see
        // Nv2aCpuPusher::carry_resolve_all.)
        r->cpu_parser.carry_resolve_all = true;
        fences.clear();
        // (render() stops after MAX_ITERATIONS batches: the run goes on.)
        for (int i = 0; i < 1024; ++i) {
            r->render(p);
            if (r->ctl()->status != 1 || gpu_fault::device_lost()) break;
        }
        r->cpu_parser.fetch = nullptr;
        r->cpu_parser.fence_log = nullptr;
        r->cpu_parser.flip_fill = false;
        r->cpu_parser.trap_fill = false;
        r->cpu_parser.carry_busy = false;
        r->cpu_parser.carry_resolve_all = false;
    }
    void log_mismatch(uint32_t s_get, uint32_t predicted, uint32_t s_qcount) {
        nv->s0.lag_mismatch.add();
        if (mismatch_logged >= 8) return;
        ++mismatch_logged;
        const PfifoControlBlock* c = r->ctl();
        xlog::print(xlog::Level::warning,
                    "[nv2a] lag model: the stall scanner stopped at get=0x%08X status %u cache1 %u, the parser at "
                    "get=0x%08X status %u cache1 %u (resynced)\n",
                    s_get, predicted, s_qcount, c->dma_get, c->status, c->cache1_count);
    }
    // 3. The effects, due a lag later.
    Pending& reserve() {
        Pending pe;
        pe.seq = ++seq;
        pe.input_time = now();
        pe.due = std::max(pe.input_time + lag, last_due);
        last_due = pe.due;
        pe.incr = incr;
        pending.push_back(std::move(pe));
        return pending.back();
    }

    // The render thread off: the three steps inline.
    // `trap_fill`: the pusher waits at a trap; this run only fetches on
    // into CACHE1.
    void run(Nv2aS0Stats::Cause cause, bool trap_fill) {
        Nv2aState& n = *nv;
        n.gpu_pusher = true;
        Nv2aVkRenderer::PusherRegs p = pusher_regs(n);
        p.dma_get = get;
        p.subroutine = subr;
        p.pgraph_surface = surface;
        const uint32_t predicted = fetch(p, src, trap_fill);
        const PfifoControlBlock* c = r->ctl();
        const uint32_t get0 = p.dma_get, methods0 = c->stat_methods, batches0 = c->stat_batches;
        n.s0.runs_by_cause[cause].add();
        pull(p, src, fence_buf, trap_fill, !pending.empty());
        c = r->ctl();
        s0_after_run(*r, n, p, get0, methods0, batches0);
        if (!agrees(predicted)) log_mismatch(scan.get, predicted, scan.qcount);
        get = p.dma_get;
        subr = p.subroutine;
        surface = p.pgraph_surface;
        trapped = trap_fill || p.trapped;   // (a fill raises no trap of its own)
        stall = c->status >= 2 ? c->status : 0u;
        sync_scanner();   // (the same state when they agree)
        Pending& pe = reserve();
        pe.e = pusher_effects(*r, p);
        pe.fences.swap(fence_buf);
        events->post(pe.due, &Nv2aLagModelT::commit_event, this, pe.seq);
    }

    // The render thread on: step 1 here, step 2 as a job, step 3 reserved.
    void post(Nv2aS0Stats::Cause cause, bool trap_fill) {
        Nv2aState& n = *nv;
        n.gpu_pusher = true;
        reap();
        Job* j;
        if (free_jobs.empty()) {
            j = new Job;
        } else {
            j = free_jobs.back();
            free_jobs.pop_back();
        }
        j->p = pusher_regs(n);
        j->p.dma_get = get;
        j->p.subroutine = subr;
        j->p.pgraph_surface = surface;
        j->trap_fill = trap_fill;
        j->carry_busy = !pending.empty();
        j->ready = false;
        const uint32_t get0 = get;
        j->predicted = fetch(j->p, j->src, trap_fill);
        j->s_get = scan.get; j->s_pm = scan.pm; j->s_pc = scan.pc; j->s_subr = scan.subr;
        j->s_surface = scan.surface; j->s_qcount = scan.qcount;
        for (int i = 0; i < 8; ++i) j->s_cls[i] = scan.cls[i];
        n.s0.runs_by_cause[cause].add();
        // The pusher's state after the run: where the scanner stopped.
        get = scan.get;
        subr = scan.subr;
        surface = scan.surface;
        trapped = trap_fill || j->predicted == Nv2aStallScanner::TRAP;
        stall = j->predicted >= 2 ? j->predicted : 0u;
        s0_run_stop(n, get != get0, j->predicted, scan.qcount);
        Pending& pe = reserve();
        pe.job = j;
        n.s0.rt_jobs.add();
        pe.job_seq = worker.post(j);
        events->post(pe.due, &Nv2aLagModelT::commit_event, this, pe.seq);
    }
    // The render thread: one job.
    void run_job(Job& j) {
        RendererLock g(lock);
        if (rt_diverged) {
            j.p.dma_get = rt_get;
            j.p.subroutine = rt_subr;
            j.p.pgraph_surface = rt_surface;
        }
        const PfifoControlBlock* c = r->ctl();
        const uint32_t methods0 = c->stat_methods, batches0 = c->stat_batches;
        rt_job = &j;
        pull(j.p, j.src, j.fences, j.trap_fill, j.carry_busy);
        rt_job = nullptr;
        c = r->ctl();
        nv->s0.dwords.add(uint32_t(c->stat_methods - methods0));
        nv->s0.batches.add(uint32_t(c->stat_batches - batches0));
        if (!rt_diverged && !job_agrees(j)) {
            log_mismatch(j.s_get, j.predicted, j.s_qcount);
            rt_diverged = true;
            rt_mismatch.store(true, std::memory_order_release);
        }
        rt_get = j.p.dma_get;
        rt_subr = j.p.subroutine;
        rt_surface = j.p.pgraph_surface;
        if (!j.ready) j.e = pusher_effects(*r, j.p);   // (READY: the CPU thread may read them already)
    }
    // The render thread, inside the job's last render (ready_hook): its
    // effects and fence writes are final; the commit takes them from here on.
    void ready(const Nv2aVkRenderer::PusherRegs& p) {
        if (!rt_job || !worker.on_worker_thread()) return;
        rt_job->e = pusher_effects(*r, p);
        rt_job->ready = true;
        worker.mark_running(Nv2aRenderWorker::READY);
    }
    // (CPU thread) The committed jobs done since: reused.
    void reap() {
        while (!retired.empty() && worker.done(retired.front().first)) {
            free_job(retired.front().second);
            retired.pop_front();
        }
    }
    void free_job(Job* j) {
        j->fences.clear();
        if (free_jobs.size() < 16) free_jobs.push_back(j);
        else delete j;
    }

    static void commit_event(void* u, uint64_t s) {
        auto* m = static_cast<Nv2aLagModelT*>(u);
        // (Already committed by a barrier: nothing left of it.)
        if (!m->pending.empty() && m->pending.front().seq == s) m->commit_front(false);
    }
    void commit_front(bool early) {
        Nv2aState& n = *nv;
        Pending pe = std::move(pending.front());
        pending.pop_front();
        if (Job* j = pe.job) {
            // The job's results, once final (a barrier: once it is done,
            // since the pusher's state is reloaded from the parser's).  The
            // job may still run on: reused once done.
            if (early) wait_job(pe.job_seq, Nv2aS0Stats::RT_BARRIER);
            else wait_ready(pe.job_seq);
            pe.e = j->e;
            pe.fences.swap(j->fences);
            if (worker.done(pe.job_seq)) free_job(j);
            else retired.emplace_back(pe.job_seq, j);
        }
        // The guest's INCREMENTs since the run apply on top of the flip
        // counters it left.
        for (uint64_t k = pe.incr; k < incr; ++k) pe.e.surface = Nv2aStallScanner::increment_read(pe.e.surface);
        if (r->guest_ram)
            for (const Nv2aFenceWrite& f : pe.fences)
                if (f.addr <= r->ram_bytes - 4) memcpy(r->guest_ram + f.addr, &f.value, 4);
        apply_pusher_effects(n, pe.e);
        n.s0.lag_commits.add();
        if (early) n.s0.lag_commits_early.add();
        n.s0.lag_ticks_sum.add(now() - pe.input_time);
        update_busy();
    }

    // Commit everything pending now; the pusher's state is reloaded from
    // the registers at the next input.  (The render thread: every job is
    // done first, each waited for by its commit.)
    void barrier() {
        nv->s0.lag_barriers.add();
        while (!pending.empty()) commit_front(true);
        sync(Nv2aS0Stats::RT_BARRIER);   // (committed jobs still running)
        write_back_owned();
        reap();
        wait_gpu(Nv2aS0Stats::RT_GPU);   // (deferred render ends: their GPU work too)
        valid = false;
    }
};
using Nv2aLagModel = Nv2aLagModelT<Nv2aVkRenderer>;

// Lets the emulated CPU run the GPU pusher when it reads DMA_GET
// (Nv2aState::get_for_cpu).  When the CPU runs on another thread than the
// frontend, `lock` serialises the pusher and the shared Vulkan queue: the
// frontend holds it around its own run_gpu_pusher and queue submissions.
//
// A software method trap raised by such a run (mid time slice) calls
// `end_slice`: the HLE scheduler calls device ISRs between time slices, and
// the CPU must not run on for the rest of the slice (often a whole frame of
// push buffer, written past the trapped GET) before the trap is handled, as
// the hardware's interrupt would preempt it.
struct PusherSync {
    Nv2aVkRenderer* renderer = nullptr;
    Nv2aState*      nv       = nullptr;
    std::mutex*     lock     = nullptr;
    void (*end_slice)(void* user) = nullptr;
    void*           end_slice_user = nullptr;
    // S0 counters per host-perf window, at debug level (the renderer's
    // s0_window hook): the executor's counters, and the last window's
    // reading.
    void (*exec_counters)(const void* exec, Nv2aS0Snapshot& o) = nullptr;
    const void*     exec_ptr = nullptr;
    Nv2aS0Snapshot  s0_prev;
    // The lag model (the default; XERMU_GPU_MODEL=sync: off), when installed (install_lag).
    std::unique_ptr<Nv2aLagModel> lag;

    // The lag model on the device event queue `q` of the machine whose
    // device time is `device_time`.  After install().  No-op in the sync
    // model (XERMU_GPU_MODEL=sync; no render thread then).
    void install_lag(DeviceEventQueue& q, const uint64_t* device_time) {
        if (!renderer || !nv || !Nv2aState::gpu_model_lag()) return;
        lag = std::make_unique<Nv2aLagModel>();
        // The puller is the CPU parser (step 2 above), also for Auto and
        // XERMU_PUSHER=gpu: the render thread's jobs run what the scanner
        // fetched, and the GPU parser's stops are not the scanner's in every
        // case.  (With the GPU parser, Auto's measurement included, pgraph
        // tests saved frames older than their own: Texture_render_target.)
        if (renderer->pusher_mode != Nv2aVkRenderer::PusherMode::Cpu) {
            xlog::print(xlog::Level::info, "[nv2a] lag model: push buffer parser CPU\n");
            renderer->use_cpu_pusher();
        }
        lag->install(*renderer, *nv, q, device_time, lock, Nv2aLagModel::render_thread_from_env());
        if (lag->threaded) {
            // A CPU-thread store into a RAM-watched page while jobs are
            // pending waits for them, inside the fault handler (and before
            // a C helper's or the IDE's stores): Executor::gpu_flush_inline.
            // A store into a page only vertex fetches read waits for the
            // parses only (the vertex arena copies the arrays there);
            // arena off (XERMU_VK_VERTEX_ARENA=0): for the jobs, GPU work included.
            void (*flush_parse)(void*) = nullptr;
            if (renderer->vertex_arena_on)
                flush_parse = [](void* u) {
                    auto* m = static_cast<Nv2aLagModel*>(u);
                    if (m->r->vertex_arena_on) m->sync_parsed(Nv2aS0Stats::RT_STORE_VTX);
                    else m->sync(Nv2aS0Stats::RT_STORE);   // (no memory for it after all)
                };
            // Deferred render end (with the executor's RAM guard): renders
            // leave their GPU work in flight.  A store into a page it reads waits for it too (after
            // the jobs; the GPU work: the executor waits for the renders
            // that read the stored-to pages, read_wait); the pages it writes are guarded against every
            // access (Executor::guard_gpu_writes, Nv2aLagModelT::guard_wait).
            const bool defer = set_flush && set_guard;
            using Pending = bool (*)(void*);
            const Pending pending = defer ? Pending([](void* u) {
                auto* m = static_cast<Nv2aLagModel*>(u);
                return m->jobs_pending() || m->r->gpu_pending_mt();
            }) : Pending([](void* u) { return static_cast<Nv2aLagModel*>(u)->jobs_pending(); });
            if (set_flush)
                set_flush(const_cast<void*>(exec_ptr), pending,
                          [](void* u) { static_cast<Nv2aLagModel*>(u)->sync(Nv2aS0Stats::RT_STORE); },
                          flush_parse, lag.get());
            if (defer) {
                set_guard(const_cast<void*>(exec_ptr), &Nv2aLagModel::guard_wait, &Nv2aLagModel::read_wait,
                          &Nv2aLagModel::owned_writeback, lag.get());
                renderer->guard_user = const_cast<void*>(exec_ptr);
                renderer->guard_writes = guard_exec;
                renderer->note_reads = reads_exec;
                renderer->defer_drain = true;
            }
            xlog::print(xlog::Level::info, "[nv2a] render thread on (XERMU_VK_RENDER_THREAD=0: off)%s%s\n",
                        set_flush ? "" : "; no RAM watch: stores do not wait for it",
                        renderer->defer_drain ? "; deferred render end" : "");
        }
    }
    // A barrier (a capture): the pending effects commit now (the render
    // thread: every job is done first).
    void lag_barrier() { if (lag) lag->barrier(); }
    // The render thread ends, its queued jobs done: before the renderer
    // lets go of the machine's RAM (attach_guest_ram(nullptr, 0)).
    void lag_stop() { if (lag) lag->stop_thread(); }
    // The render thread has run every input so far (no commit): before the
    // CPU thread reads or writes the parser's state.
    void lag_sync(Nv2aS0Stats::RtWait cause) { if (lag && lag->threaded) lag->sync(cause); }
    // The executor's GPU write guards (install_write_flush): the wait hook,
    // and guard_gpu_writes for the renderer.
    void (*set_guard)(void* exec, void (*wait)(void*, uint64_t), void (*read_wait)(void*, uint64_t),
                      void (*owned)(void*, uint32_t), void* user) = nullptr;
    bool (*guard_exec)(void* exec, const uint8_t* bits, uint32_t pages, uint64_t serial) = nullptr;
    void (*reads_exec)(void* exec, const uint8_t* bits, uint32_t pages, uint64_t serial) = nullptr;
    void (*host_read)(void* exec, uint32_t pa, uint32_t size) = nullptr;   // (Executor::prepare_host_read)
    // The RAM update_display latches (the scanout's framebuffer, the
    // overlay's input), made readable before the frontend takes the
    // renderer lock for it: guarded pages wait here (RendererLock).
    void prepare_display() const;
    // Sets the executor's GPU flush hooks to run inline (install_write_flush).
    void (*set_flush)(void* exec, bool (*wanted)(void*), void (*flush)(void*), void (*flush_parse)(void*),
                      void* user) = nullptr;

    void install(Nv2aVkRenderer& r, Nv2aState& n, std::mutex* l = nullptr) {
        renderer = &r; nv = &n; lock = l;
        r.s0_window_user = this;
        r.s0_window = [](void* u) {
            auto* s = static_cast<PusherSync*>(u);
            if (!s->renderer || !s->nv || !xlog::enabled(xlog::Level::debug)) return;
            Nv2aS0Snapshot cur = s0_snapshot(*s->renderer, *s->nv);
            if (s->exec_counters) s->exec_counters(s->exec_ptr, cur);
            const std::string lines = cur.delta(s->s0_prev).format("[s0] window: ");
            s->s0_prev = cur;
            xlog::print(xlog::Level::debug, "%s", lines.c_str());
        };
        // PGRAPH RDI: the live vertex constants are in the renderer's state buffer.
        n.rdi_user = this;
        // (The render thread: once it has run every input so far.)
        n.rdi_const_read = [](void* u, uint32_t dw) {
            auto* s = static_cast<PusherSync*>(u);
            s->lag_sync(Nv2aS0Stats::RT_RDI);
            RendererLock g(s->lock);
            return s->renderer->vsh_const_read(dw);
        };
        n.rdi_const_write = [](void* u, uint32_t dw, uint32_t v) {
            auto* s = static_cast<PusherSync*>(u);
            s->lag_sync(Nv2aS0Stats::RT_RDI);
            RendererLock g(s->lock);
            s->renderer->vsh_const_write(dw, v);
        };
        n.pusher_sync_user = this;
        n.pusher_sync = [](void* u) {
            auto* s = static_cast<PusherSync*>(u);
            bool trapped;
            {
                RendererLock g(s->lock);
                trapped = run_gpu_pusher(*s->renderer, *s->nv);
            }
            if (trapped && s->end_slice && !s->nv->pusher_sync_in_release) s->end_slice(s->end_slice_user);
        };
    }
    // The sync model's kick watch: the pusher runs at polls and syncs, not
    // at kicks, so the CPU could rewrite a texture (or array, or surface)
    // the queued draws read before they are parsed, unwatched when no
    // earlier batch read it.  At each kick the push buffer from the last
    // walk's end (or, the pusher having moved, from GET with the parser's
    // state) to PUT is walked as the lag model's fetch walks it, through
    // traps and flip stalls (note_all), and the pages its methods read are
    // watched in full: a store there runs the pusher first (write_flush).
    Nv2aStallScanner kick_scan;
    Nv2aKickReads kick_notes;
    uint32_t kick_walk_get = ~0u;   // GET when the walk state was loaded (~0u: not loaded)
    void sync_kick_watch() {
        if constexpr (requires { renderer->texcache.ram_watch; renderer->cpu_parser.host_state(); }) {
            Nv2aVkRenderer& r = *renderer;
            if (!r.texcache.ram_watch.watch_gpu || !r.state_ptr || !r.guest_ram || !r.ram_bytes) return;
            const Nv2aVkRenderer::PusherRegs p = pusher_regs(*nv);
            if (p.dma_get != kick_walk_get) {
                const PfifoControlBlock* c = r.ctl();
                kick_scan.get = p.dma_get;
                kick_scan.subr = p.subroutine;
                kick_scan.pm = c->partial_method;
                kick_scan.pc = c->partial_count;
                for (int i = 0; i < 8; ++i) kick_scan.cls[i] = c->subchan_class[i];
                kick_scan.qcount = 0;
                kick_scan.note_all = true;
                const uint32_t* pg = r.cpu_parser.host_state() ? r.cpu_parser.host_state()
                                                                : static_cast<const uint32_t*>(r.state_ptr);
                kick_notes.init(pg + GpuBufferLayout::PGRAPH_STATE_OFFSET / 4);
                kick_walk_get = p.dma_get;
            }
            Nv2aStallScanner::Env env;
            env.ram = r.guest_ram;
            env.ram_mask = r.ram_bytes - 1;
            env.base = p.dma_base & (r.ram_bytes - 1);
            env.put = p.dma_put;
            env.dma_limit = p.dma_limit;
            env.ramht = p.ramht;
            env.pramin_base = p.pramin_base;
            kick_notes.begin_walk(env.ram_mask);
            kick_scan.reads = &kick_notes;
            kick_scan.run(env, nullptr, false, uint64_t(1) << 22);
            kick_scan.reads = nullptr;
            kick_notes.end_walk();
            watch_kick_reads(&r, kick_notes, false);
        }
    }
    // CPU stores into pages the renderer's draws read run the pending push
    // buffer first (Nv2aState::write_flush).  XERMU_GPU_WRITE_FLUSH=0: off.
    template <class Exec> void install_write_flush(Exec& e) {
        static const bool off = [] { const char* v = getenv("XERMU_GPU_WRITE_FLUSH"); return v && v[0] == '0'; }();
        if (!nv) return;
        exec_ptr = &e;
        exec_counters = [](const void* x, Nv2aS0Snapshot& o) { s0_exec_counters(*static_cast<const Exec*>(x), o); };
        set_flush = [](void* x, bool (*wanted)(void*), void (*flush)(void*), void (*flush_parse)(void*), void* user) {
            auto* ex = static_cast<Exec*>(x);
            ex->gpu_flush_wanted = wanted;
            ex->gpu_flush = flush;
            ex->gpu_flush_parse = flush_parse;
            ex->gpu_flush_user = user;
            ex->gpu_flush_inline = true;
        };
        set_guard = [](void* x, void (*wait)(void*, uint64_t), void (*read_wait)(void*, uint64_t),
                       void (*owned)(void*, uint32_t), void* user) {
            auto* ex = static_cast<Exec*>(x);
            ex->gpu_guard_user = user;
            ex->gpu_guard_wait = wait;
            ex->gpu_read_wait = read_wait;
            ex->gpu_owned_writeback = owned;
        };
        guard_exec = [](void* x, const uint8_t* bits, uint32_t pages, uint64_t serial) {
            return static_cast<Exec*>(x)->guard_gpu_writes(bits, pages, serial);
        };
        reads_exec = [](void* x, const uint8_t* bits, uint32_t pages, uint64_t serial) {
            static_cast<Exec*>(x)->note_gpu_reads(bits, pages, serial);
        };
        host_read = [](void* x, uint32_t pa, uint32_t size) { static_cast<Exec*>(x)->prepare_host_read(pa, size); };
        // XERMU_PB_STORE_STATS=1 (statistics, adds faults): the push buffer
        // store watch (Nv2aState::s0_kick, s0_pb_store).
        if (Nv2aS0Stats::store_stats_on()) {
            nv->pb_watch_user = &e;
            nv->pb_watch = [](void* u, uint32_t pa, uint32_t size) { static_cast<Exec*>(u)->watch_ram_writes(pa, size); };
            e.ram_store_probe_user = nv;
            e.ram_store_probe = Nv2aState::s0_pb_store;
        }
        if (off) return;
        e.gpu_flush_wanted = Nv2aState::write_flush_wanted;
        e.gpu_flush        = Nv2aState::write_flush;
        e.gpu_flush_user   = nv;
        nv->on_kick_user   = this;
        nv->on_kick        = [](void* u) {
            auto* s = static_cast<PusherSync*>(u);
            static_cast<Exec*>(const_cast<void*>(s->exec_ptr))->rearm_gpu_reads();
            if (!Nv2aState::gpu_model_lag()) s->sync_kick_watch();
        };
        if (renderer) renderer->watch_draw_reads = true;
    }
};

// Scanout display mode.  From the HLE AvSetDisplayMode values (D3D format
// and pitch); the height follows from the width (NTSC/HD modes).
struct DisplayMode {
    uint32_t start = 0, width = 640, height = 480, pitch = 640 * 4;
    uint32_t line_shift = 0;   // 1: field buffer, display line y shows buffer line y / 2
    bool blank = false;        // no mode programmed: no picture (black), not RAM at START
    Nv2aVkRenderer::DisplayFormat format = Nv2aVkRenderer::DisplayFormat::X8R8G8B8;
    uint32_t bpp() const { return format == Nv2aVkRenderer::DisplayFormat::X8R8G8B8 ? 4 : 2; }
};

inline DisplayMode display_mode(const Nv2aState& nv) {
    DisplayMode m;
    m.start = nv.pcrtc_regs[pcrtc::START / 4];
    switch (nv.av_format) {
    case 0x05: case 0x11:   // (LIN_)R5G6B5
        m.format = Nv2aVkRenderer::DisplayFormat::R5G6B5; break;
    case 0x03: case 0x1C:   // (LIN_)X1R5G5B5
        m.format = Nv2aVkRenderer::DisplayFormat::X1R5G5B5; break;
    default:                // (LIN_)X8R8G8B8 / A8R8G8B8
        break;
    }
    if (nv.av_pitch) {
        m.pitch = nv.av_pitch;
        m.width = nv.av_pitch / m.bpp();
        // Field rendering (D3DPRESENTFLAG_FIELD): D3D passes half the
        // field buffer's pitch (FieldRender: 1280 for 640 x 240 at 32 bits
        // in a 640 x 480 mode), so the CRTC's even lines are the buffer's
        // lines and its odd lines start half a line in (the picture shifted
        // sideways).  Interim: the field is shown with each line twice
        // (bob); the field parity is not modelled, so the two fields are
        // not woven.
        const uint32_t mode_width = av_mode_width(nv.av_mode);
        if (mode_width && uint64_t(nv.av_pitch) * 2 == uint64_t(mode_width) * m.bpp()) {
            m.pitch *= 2;
            m.width = mode_width;
            m.line_shift = 1;
        } else if (mode_width && mode_width < m.width) {
            // A pitch wider than the picture (D3D's 720-wide modes: a
            // 768-pixel pitch): the mode's width is what scans out.
            m.width = mode_width;
        }
        m.height = m.width >= 1920 ? 1080 : m.width >= 1280 ? 720 : 480;
        // XODK can switch to a padded triple buffer after AvSetDisplayMode.
        // The Kodi probe uses 768 pixels per row with only 720 visible.
        // Apply only to this mode, for both the frontend and RAM captures.
        if (m.width == 720 && m.height == 480 && m.pitch == 2880 && m.bpp() == 4 && !m.line_shift) {
            static const bool padded = [] {
                const char* v = getenv("XERMU_PAD_720");
                return v && v[0] == '1' && !v[1];
            }();
            if (padded) m.pitch = 3072;
        }
    } else if (const uint8_t* cr = nv.crtc_cr; cr[0x28] & 3) {
        // No HLE display mode: the mode a kernel programmed into the CRTC
        // (pixel depth, pitch, display end) and the RAMDAC (16-bit format).
        if ((cr[0x28] & 3) == 2)
            m.format = nv.pramdac_regs[pramdac::GENERAL_CTRL / 4] & pramdac::GENERAL_CTRL_ALT_MODE_SEL
                           ? Nv2aVkRenderer::DisplayFormat::R5G6B5
                           : Nv2aVkRenderer::DisplayFormat::X1R5G5B5;
        const uint32_t offset = cr[0x13] | (uint32_t(cr[0x19] & 0xE0) << 3) | (uint32_t(cr[0x25] & 0x20) << 6);
        m.pitch = offset ? offset * 8 : m.width * m.bpp();
        m.width = cr[0x01] ? (cr[0x01] + 1u) * 8 : m.pitch / m.bpp();
        const uint32_t vde = cr[0x12] | (uint32_t(cr[0x07] & 0x02) << 7) | (uint32_t(cr[0x07] & 0x40) << 3) |
                             (uint32_t(cr[0x25] & 0x02) << 9);
        m.height = vde ? vde + 1 : m.width >= 1920 ? 1080 : m.width >= 1280 ? 720 : 480;
        if (offset && m.pitch < m.width * m.bpp()) {   // a field buffer (see above; interim bob)
            m.pitch *= 2;
            m.line_shift = 1;
        }
    } else {
        // Neither: nothing programmed the display yet (HLE before the title's
        // first AvSetDisplayMode, which no boot animation precedes; a guest
        // kernel before its CRTC setup), so it shows no picture.
        m.pitch = m.width * m.bpp();
        m.blank = true;
    }
    return m;
}

// The PVIDEO overlay state: the registers of the buffer in use (BUFFER
// [0] / [4]; buffer 1's registers follow buffer 0's by 4 bytes).  A
// SIZE_IN of 0xFFFFFFFF, which titles write when they set up or tear down
// the overlay, hides it (as xemu).
inline Nv2aVkRenderer::Overlay overlay_state(const Nv2aState& nv) {
    Nv2aVkRenderer::Overlay o;
    const uint32_t* p = nv.pvideo_regs;
    const uint32_t buffer = p[pvideo::BUFFER / 4];
    if (!(buffer & 0x11)) return o;
    const uint32_t b = (buffer & 1) ? 0 : 1;   // register pair index
    auto reg = [&](uint32_t r0) { return p[r0 / 4 + b]; };
    const uint32_t size_in = reg(pvideo::SIZE_IN0);
    if (size_in == 0xFFFFFFFFu) return o;
    const uint32_t fmt = reg(pvideo::FORMAT0);
    o.enabled   = true;
    o.color_key = (fmt >> 20) & 1;
    o.yuy2      = ((fmt >> 16) & 3) == 1;
    o.address   = reg(pvideo::BASE0) + reg(pvideo::OFFSET0);
    o.limit     = reg(pvideo::BASE0) + reg(pvideo::LIMIT0);
    o.pitch     = fmt & 0x1FFF;
    o.in_width  = size_in & 0x7FF;
    o.in_height = (size_in >> 16) & 0x7FF;
    o.point_in  = reg(pvideo::POINT_IN0);
    const uint32_t point_out = reg(pvideo::POINT_OUT0), size_out = reg(pvideo::SIZE_OUT0);
    o.out_x      = point_out & 0xFFF;
    o.out_y      = (point_out >> 16) & 0xFFF;
    o.out_width  = size_out & 0xFFF;
    o.out_height = (size_out >> 16) & 0xFFF;
    o.ds_dx = reg(pvideo::DS_DX0);
    o.dt_dy = reg(pvideo::DT_DY0);
    o.key   = p[pvideo::COLOR_KEY / 4];
    return o;
}

// The display state of now, latched for the next scanout
// (Nv2aVkRenderer::latch_display): with the pusher idle, once per frame.
inline void update_display(Nv2aVkRenderer& r, const Nv2aState& nv) {
    DisplayMode m = display_mode(nv);
    r.set_display(m.start, m.width, m.height, m.pitch, m.format, m.line_shift, m.blank);
    r.set_overlay(overlay_state(nv));
    r.set_gamma(nv.dac_palette, nv.dac_palette_written);
    r.latch_display();   // the picture of now, whatever the pusher does next
}

inline void PusherSync::prepare_display() const {
    if (!host_read || !nv || !renderer || !renderer->ram_bytes) return;
    const uint32_t ram = renderer->ram_bytes;
    auto read = [&](uint32_t pa, uint64_t n) {   // (RAM addresses wrap, as latch_display copies)
        pa &= ram - 1;
        n = std::min<uint64_t>(n, ram);
        const uint32_t first = uint32_t(std::min<uint64_t>(n, ram - pa));
        host_read(const_cast<void*>(exec_ptr), pa, first);
        if (first < n) host_read(const_cast<void*>(exec_ptr), 0, uint32_t(n - first));
    };
    const DisplayMode m = display_mode(*nv);
    if (!m.blank) read(m.start, uint64_t(m.pitch) * ((m.height + (1u << m.line_shift) - 1) >> m.line_shift));
    const Nv2aVkRenderer::Overlay o = overlay_state(*nv);
    if (o.enabled) read(o.address, uint64_t(o.pitch) * o.in_height);
}

} // namespace systems::xbox
