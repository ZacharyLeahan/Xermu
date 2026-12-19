#pragma once
// ---------------------------------------------------------------------------
// emu_thread.hpp — Emulation host thread.
//
// Runs the guest CPU and HLE scheduler on a dedicated thread, decoupling
// emulation from the main (UI / rendering) thread.  The main thread can
// read shared state (RAM, NV2A regs, PGRAPH) at any time — aligned 32-bit
// loads/stores are naturally atomic on x86.
// ---------------------------------------------------------------------------

#include "cpu/log.hpp"
#include "hle/bootstrap.hpp"
#include <thread>
#include "tools/guest_debug.hpp"
#include "host_thread.hpp"
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <functional>
#include <vector>

namespace systems::inline microsoft::xbox {

struct EmuThread {
    // Owning pointers — set before start().
    XboxSystem*    sys       = nullptr;
    NboxkrnlState* nbox      = nullptr;       // only used in Nboxkrnl mode
    BootMode       boot_mode = BootMode::None;

    // --------------- Lifecycle ---------------

    void start(XboxSystem* s, NboxkrnlState* nb, BootMode mode) {
        sys       = s;
        nbox      = nb;
        boot_mode = mode;
        stop_flag.store(false, std::memory_order_relaxed);
        pusher_requested.store(false, std::memory_order_relaxed);
        paused_flag.store(false, std::memory_order_relaxed);
        halted_flag.store(false, std::memory_order_relaxed);
        halt_eip_.store(0, std::memory_order_relaxed);   // (another machine's)
        halt_eax_.store(0, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lock(post_mtx);
            posted.clear();
        }
        worker = platform::HostThread([this] { run(); });
    }

    void stop() {
        stop_flag.store(true, std::memory_order_release);
        wake();
        if (worker.joinable())
            worker.join();
    }

    ~EmuThread() { stop(); }

    // --------------- Control ---------------

    /// Pause emulation (the thread spins down to a CV wait).
    bool stopping() const { return stop_flag.load(std::memory_order_acquire); }

    void pause()  { paused_flag.store(true,  std::memory_order_release); }

    /// Resume from pause.
    void resume() { paused_flag.store(false, std::memory_order_release); wake(); }

    /// Run `fn` on the emulation thread between time slices (device state
    /// the guest walks, e.g. plugging in a controller), or right away when
    /// the thread is not running.
    void post(std::function<void(XboxSystem&)> fn) {
        if (!worker.joinable() || !sys) {
            if (sys) fn(*sys);
            return;
        }
        std::lock_guard<std::mutex> lock(post_mtx);
        posted.push_back(std::move(fn));
    }

    /// The frontend's per-frame GPU pusher run, on this thread before its
    /// next time slice (not while paused).  The pusher writes back device
    /// state the guest's CPU thread also writes (PGRAPH's flip counters,
    /// DMA_GET, trap and interrupt state): run from another thread, a guest
    /// write that lands during a render is lost, e.g. the flip read
    /// increment of a vblank ISR, and the pusher then waits in a flip stall
    /// for good.  False when the thread is not running (stopped, halted):
    /// the caller may run the pusher itself.
    bool request_gpu_pusher() {
        if (!worker.joinable() || halted()) return false;
        pusher_requested.store(true, std::memory_order_release);
        return true;
    }

    /// True if the guest CPU halted (fatal or HLT with no more work).
    bool halted() const { return halted_flag.load(std::memory_order_acquire); }

    /// True if the thread is alive and not paused.
    bool running() const {
        return worker.joinable() &&
               !stop_flag.load(std::memory_order_acquire) &&
               !paused_flag.load(std::memory_order_acquire) &&
               !halted_flag.load(std::memory_order_acquire);
    }

    /// Snapshot: last halt EIP (valid when halted() == true).
    uint32_t halt_eip() const { return halt_eip_.load(std::memory_order_relaxed); }
    uint32_t halt_eax() const { return halt_eax_.load(std::memory_order_relaxed); }

    /// The time the thread slept holding the guest to real time (ns, all
    /// titles): the rest of the time it was busy.
    uint64_t paced_ns() const { return pacer.slept_ns.get(); }

private:
    platform::HostThread    worker;   // 8 MB stack (macOS: 512 KB otherwise)
    std::mutex              mtx;
    std::condition_variable cv;
    std::atomic<bool>       stop_flag{false};
    std::atomic<bool>       paused_flag{false};
    std::atomic<bool>       halted_flag{false};
    std::atomic<bool>       pusher_requested{false};
    std::atomic<uint32_t>   halt_eip_{0};
    std::atomic<uint32_t>   halt_eax_{0};
    RealtimePacer           pacer{DEVICE_TICKS_PER_SECOND};
    std::mutex              post_mtx;
    std::vector<std::function<void(XboxSystem&)>> posted;

    void run_posted() {
        std::vector<std::function<void(XboxSystem&)>> work;
        {
            std::lock_guard<std::mutex> lock(post_mtx);
            work.swap(posted);
        }
        for (auto& fn : work) fn(*sys);
    }

    // The flag a waiter checks (paused_flag, stop_flag) is stored before
    // this, outside mtx: taking mtx here orders the notify after the waiter's
    // check, which runs under mtx.  Without it a resume() landing between the
    // check and the wait was lost, and the thread slept paused for good
    // (posted presses never ran).
    void wake() {
        { std::lock_guard<std::mutex> lock(mtx); }
        cv.notify_one();
    }

    void run() {
        // Steps per iteration.  Large enough for meaningful progress,
        // small enough that pause/stop respond promptly.
        constexpr uint32_t STEPS_PER_ITER = 4'000'000;
        // The device clock is held to the wall clock (hw_pace): the guest
        // runs at hardware speed, as on the console, and online never ahead
        // of the other players.  Unpaced, a fast host runs it ahead of real
        // time (the device clock counts executed instructions and skips
        // through idle and spin loops), and the title's timing and audio
        // with it: the host audio sink then drops what does not fit.
        // (A new machine's device clock starts below the last one's: the
        // pacer starts over.)
        XboxHardware* paced = nullptr;
        struct Unpace {   // no machine keeps the pacer after run()
            XboxHardware*& hw;
            ~Unpace() { if (hw) hw->realtime = nullptr; }
        } unpace{paced};

        GuestDebug debug;
        if (sys && boot_mode == BootMode::Hle) {
            debug.configure_from_env();
            debug.threads = [this] { return hle_dump_threads(*sys); };
            debug.stopping = [this] { return stopping(); };
            debug.attach(*sys->exec);
        }
        while (!stop_flag.load(std::memory_order_acquire)) {
            // Handle pause.
            {
                std::unique_lock<std::mutex> lock(mtx);
                cv.wait(lock, [this] {
                    return stop_flag.load(std::memory_order_acquire) ||
                           !paused_flag.load(std::memory_order_acquire);
                });
            }
            if (stop_flag.load(std::memory_order_acquire)) break;
            if (sys) run_posted();
            if (sys && sys->hw && pusher_requested.exchange(false, std::memory_order_acq_rel)) {
                // The frontend's frame: the pusher hook it installed (its
                // lock, the GPU pusher).  A trap it raises ends the next
                // slice at once, so the ISR runs before more guest code.
                Nv2aState& nv = sys->hw->nv2a;
                // (Not in the lag model: the pusher runs at kicks and releases.)
                if (nv.gpu_pusher && nv.pusher_sync && !nv.pusher_syncing && !nv.pusher_input) {
                    nv.s0.runs_by_cause[Nv2aS0Stats::UI_FRAME].add();
                    nv.pusher_syncing = true;
                    nv.pusher_sync(nv.pusher_sync_user);
                    nv.pusher_syncing = false;
                }
            }
            if (!sys || !sys->running) {
                // Nothing to do — sleep briefly and re-check.
                std::unique_lock<std::mutex> lock(mtx);
                cv.wait_for(lock, std::chrono::milliseconds(10));
                continue;
            }

            if (sys->hw != paced) {
                if (paced) paced->realtime = nullptr;
                paced = sys->hw;
                if (paced) paced->realtime = &pacer;
            }
            if (boot_mode == BootMode::Nboxkrnl || boot_mode == BootMode::LleKernel || boot_mode == BootMode::Lle) {
                // A kernel of its own (nboxkrnl, an xboxkrnl.exe booted from
                // its entry point, or a BIOS's): plain execution, real
                // interrupts, as xermu_capture runs them.
                // Its HLT runs the GPU pusher over what the CPU queued
                // (the frontend's pusher hook, under its lock), so a guest
                // waiting for the GPU does not wait for the slice to end.
                if (sys->hw) {
                    sys->exec->halt_hook = &Nv2aState::sync_for_halt;
                    sys->exec->halt_hook_user = &sys->hw->nv2a;
                }
                sys->exec->ctx.halted = false;
                sys->exec->run(sys->exec->ctx.eip, STEPS_PER_ITER);

                // halted=true after run() means budget was exhausted during HLT
                // spin (no fatal error).  Just loop back for another iteration.
                // Only truly halt on fatal EIP or explicit stop.
                if (sys->exec->ctx.halted) {
                    uint32_t eip = sys->exec->ctx.eip;
                    // Fatal: EIP=0xFFFFFFFF or execution of illegal instruction
                    // A kernel that halts with interrupts off has stopped
                    // (HalReturnToFirmware, a bug check).
                    const bool stopped = (boot_mode == BootMode::LleKernel || boot_mode == BootMode::Lle) &&
                                         !sys->exec->ctx.virtual_if;
                    if (eip == 0xFFFF'FFFFu || stopped) {
                        halt_eip_.store(eip, std::memory_order_relaxed);
                        halt_eax_.store(sys->exec->ctx.gp[GP_EAX], std::memory_order_relaxed);
                        halted_flag.store(true, std::memory_order_release);
                        sys->running = false;
                        break;
                    }
                    // Non-fatal halt (budget exhausted during HLT spin) —
                    // just loop back to give another time slice.
                }
            } else {
                // HLE: its scheduler (run_step).
                if (debug.active()) debug.poll();
                if (!run_step(*sys, STEPS_PER_ITER)) {
                    if (debug.active()) xlog::print(xlog::Level::trace, "%s", hle_dump_threads(*sys).c_str());
                    halt_eip_.store(sys->exec->ctx.eip, std::memory_order_relaxed);
                    halt_eax_.store(sys->exec->ctx.gp[GP_EAX], std::memory_order_relaxed);
                    halted_flag.store(true, std::memory_order_release);
                    sys->running = false;
                    break;
                }
            }
        }
    }
};

} // namespace systems::xbox
