#pragma once
// ---------------------------------------------------------------------------
// hle_seh.hpp — structured exception handling for the HLE kernel:
// RtlRaiseException, RtlUnwind and the CPU exceptions a title takes
// (KiDispatchException), dispatched through the thread's FS:[0] chain of
// EXCEPTION_REGISTRATION_RECORDs {Prev, Handler} as the Xbox kernel does
// (nboxkrnl's rtl/exp_sup.cpp, after NT's RtlDispatchException/RtlUnwind).
//
// The guest's handlers are called from the kernel:
//   EXCEPTION_DISPOSITION __cdecl Handler(EXCEPTION_RECORD*, PVOID EstablisherFrame,
//                                         CONTEXT*, PVOID* DispatcherContext)
// with the HLE_SEH_RETURN stub as their return address, which hands the
// disposition back to the dispatcher (seh_handler_returned).  Each call is
// guarded, as RtlpExecuteHandler does, by a registration of the kernel's own
// whose handler (the HLE_SEH_NESTED / HLE_SEH_NESTED_UNWIND stubs) reports
// an exception or unwind that reaches it from inside the handler: a nested
// exception or a collided unwind.
//
// A dispatch or unwind keeps its EXCEPTION_RECORD, CONTEXT and call frame on
// the guest stack below the ESP it started at, and its state in a SehFrame of
// the thread's.  A handler may never return (a C++ catch: the handler calls
// RtlUnwind, then jumps to the catch block): its SehFrame is dropped once
// the stack is found above the frame's area.
//
// Included by hle_kernel.hpp (after gptr / guest_mem / hle_stub_addr).
// ---------------------------------------------------------------------------
#include "xbe_loader.hpp"
#include "cpu/log.hpp"
#include <cstdint>
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace xbe {

namespace seh {
constexpr uint32_t CHAIN_END = 0xFFFFFFFFu;
// EXCEPTION_RECORD.ExceptionFlags
constexpr uint32_t NONCONTINUABLE = 0x01, UNWINDING = 0x02, EXIT_UNWIND = 0x04, STACK_INVALID = 0x08,
                   NESTED_CALL = 0x10, TARGET_UNWIND = 0x20, COLLIDED_UNWIND = 0x40;
// EXCEPTION_DISPOSITION
constexpr uint32_t CONTINUE_EXECUTION = 0, CONTINUE_SEARCH = 1, NESTED_EXCEPTION = 2, COLLIDED = 3;
// EXCEPTION_RECORD {Code, Flags, Record*, Address, NumberParameters, Information[15]}
constexpr uint32_t REC_CODE = 0x00, REC_FLAGS = 0x04, REC_RECORD = 0x08, REC_ADDRESS = 0x0C,
                   REC_NPARAMS = 0x10, REC_INFO = 0x14, REC_SIZE = 0x50;
// The Xbox CONTEXT: ContextFlags, FLOATING_SAVE_AREA (516 bytes, FXSAVE
// layout and Cr0NpxState), then the integer and control registers.
constexpr uint32_t CTX_FLAGS = 0x000, CTX_EDI = 0x208, CTX_ESI = 0x20C, CTX_EBX = 0x210, CTX_EDX = 0x214,
                   CTX_ECX = 0x218, CTX_EAX = 0x21C, CTX_EBP = 0x220, CTX_EIP = 0x224, CTX_CS = 0x228,
                   CTX_EFLAGS = 0x22C, CTX_ESP = 0x230, CTX_SS = 0x234, CTX_SIZE = 0x238;
constexpr uint32_t X_CONTEXT_FULL = 0x00010007u;   // CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS
// NTSTATUS codes
constexpr uint32_t ST_UNWIND = 0xC0000027u, ST_BAD_STACK = 0xC0000028u, ST_INVALID_UNWIND_TARGET = 0xC0000029u,
                   ST_NONCONTINUABLE = 0xC0000025u, ST_INVALID_DISPOSITION = 0xC0000026u,
                   ST_ACCESS_VIOLATION = 0xC0000005u, ST_ILLEGAL_INSTRUCTION = 0xC000001Du,
                   ST_ARRAY_BOUNDS = 0xC000008Cu, ST_INTEGER_DIVIDE_BY_ZERO = 0xC0000094u,
                   ST_INTEGER_OVERFLOW = 0xC0000095u, ST_BREAKPOINT = 0x80000003u, ST_SINGLE_STEP = 0x80000004u;
}

// One dispatch (RtlRaiseException, a CPU exception) or unwind (RtlUnwind)
// in progress on a thread.
struct SehFrame {
    bool     unwind      = false;
    uint32_t area_top    = 0;   // ESP the dispatch started at; its data lies below
    uint32_t call_esp    = 0;   // ESP of the pending handler call (its arguments)
    uint32_t record      = 0;   // EXCEPTION_RECORD
    uint32_t context     = 0;   // CONTEXT: where execution goes on
    uint32_t guard       = 0;   // the kernel's registration around the handler call (12 bytes)
    uint32_t dispatcher  = 0;   // the handler's DispatcherContext slot
    uint32_t reg         = 0;   // the registration whose handler was called
    uint32_t nested      = 0;   // dispatch: NestedFrame
    uint32_t target      = 0;   // unwind: TargetFrame
};
// The threads that stopped on something nothing handled (seh_park): a
// count the frontend polls, and the first one's cause, for its notice.
struct SehParked {
    struct Stop { std::string what; uint32_t code = 0, address = 0, fs = 0; };
    std::atomic<uint32_t> count{0};
    // An exception nothing handled: the kernel stops the machine
    // (KeBugCheckEx KMODE_EXCEPTION_NOT_HANDLED), and so does the run.
    std::atomic<bool> fatal{false};
    SehParked() = default;
    SehParked(const SehParked& o) { *this = o; }
    SehParked& operator=(const SehParked& o) {   // a machine moved whole (XboxSystem)
        if (this == &o) return *this;
        Stop f = o.first();
        std::lock_guard<std::mutex> lock(m_);
        first_ = std::move(f);
        count.store(o.count.load(std::memory_order_acquire), std::memory_order_relaxed);
        fatal.store(o.fatal.load(std::memory_order_acquire), std::memory_order_relaxed);
        return *this;
    }
    void note(const char* what, uint32_t code, uint32_t address, uint32_t fs) {
        std::lock_guard<std::mutex> lock(m_);
        if (count.load(std::memory_order_relaxed) == 0) first_ = {what, code, address, fs};
        count.fetch_add(1, std::memory_order_release);
    }
    Stop first() const { std::lock_guard<std::mutex> lock(m_); return first_; }
    void clear() {
        std::lock_guard<std::mutex> lock(m_);
        first_ = {};
        count.store(0, std::memory_order_relaxed);
        fatal.store(false, std::memory_order_relaxed);
    }
private:
    mutable std::mutex m_;
    Stop first_;
};

// A thread's dispatches in progress, and where a thread that stops is noted.
struct SehFrames : std::vector<SehFrame> {
    SehParked* parked = nullptr;
};

inline uint32_t seh_rd(Executor& exec, uint32_t va) {
    GuestMem mem = guest_mem(exec);
    return mem.rd32(va);
}
inline void seh_wr(Executor& exec, uint32_t va, uint32_t v) {
    GuestMem mem = guest_mem(exec);
    mem.wr32(va, v);
}

// A thread that took an exception nothing handled stops there: the stub
// re-executes for ever (the real kernel bugchecks).
inline void seh_park(Executor& exec, SehParked* parked, const char* what, uint32_t code, uint32_t address) {
    xlog::print(xlog::Level::error, "[hle] unhandled %s 0x%08X at 0x%08X (thread FS 0x%08X): thread stopped\n",
                what, code, address, exec.ctx.fs_base);
    if (parked) parked->note(what, code, address, exec.ctx.fs_base);
    exec.ctx.eip = hle_stub_addr(HLE_THREAD_PARKED);
    exec.ctx.halted = true;
}

// An exception no handler took: the kernel bug-checks
// (KMODE_EXCEPTION_NOT_HANDLED) and the machine stops; the run ends there
// instead of going on with the title's other threads.
inline void seh_stop_machine(SehParked* parked) {
    if (!parked) return;
    xlog::print(xlog::Level::error, "[hle] KMODE_EXCEPTION_NOT_HANDLED: the machine stops\n");
    parked->fatal.store(true, std::memory_order_release);
}

// The registers into a CONTEXT, with `eip` and `esp` for EIP and ESP.
inline void seh_capture(Executor& exec, uint32_t ctx, uint32_t eip, uint32_t esp) {
    using namespace seh;
    GuestMem mem = guest_mem(exec);
    if (!mem.ok(ctx, CTX_SIZE)) return;
    mem.zero(ctx, CTX_SIZE);
    mem.wr32(ctx + CTX_FLAGS, X_CONTEXT_FULL);
    mem.wr32(ctx + CTX_EDI, exec.ctx.gp[GP_EDI]);
    mem.wr32(ctx + CTX_ESI, exec.ctx.gp[GP_ESI]);
    mem.wr32(ctx + CTX_EBX, exec.ctx.gp[GP_EBX]);
    mem.wr32(ctx + CTX_EDX, exec.ctx.gp[GP_EDX]);
    mem.wr32(ctx + CTX_ECX, exec.ctx.gp[GP_ECX]);
    mem.wr32(ctx + CTX_EAX, exec.ctx.gp[GP_EAX]);
    mem.wr32(ctx + CTX_EBP, exec.ctx.gp[GP_EBP]);
    mem.wr32(ctx + CTX_EIP, eip);
    mem.wr32(ctx + CTX_CS, 0x08);
    mem.wr32(ctx + CTX_EFLAGS, exec.ctx.eflags);
    mem.wr32(ctx + CTX_ESP, esp);
    mem.wr32(ctx + CTX_SS, 0x10);
}

// VOID RtlCaptureContext(PCONTEXT), from its stub that pushed the caller's
// EAX ([ESP]; the return address and the argument above it): the caller's
// integer and control registers as they are after the call returns (EIP the
// return address, ESP above the argument).  The context flags and the
// floating point area are left as they are, as a console does (Xbox kernel
// test suite); CS and SS are the selectors the CPU holds.
inline void rtl_capture_context(Executor& exec) {
    using namespace seh;
    GuestMem mem = guest_mem(exec);
    const uint32_t esp = exec.ctx.gp[GP_ESP];
    const uint32_t eax = mem.rd32(esp), ret = mem.rd32(esp + 4), ctx = mem.rd32(esp + 8);
    if (mem.ok(ctx, CTX_SIZE)) {
        mem.wr32(ctx + CTX_EDI, exec.ctx.gp[GP_EDI]);
        mem.wr32(ctx + CTX_ESI, exec.ctx.gp[GP_ESI]);
        mem.wr32(ctx + CTX_EBX, exec.ctx.gp[GP_EBX]);
        mem.wr32(ctx + CTX_EDX, exec.ctx.gp[GP_EDX]);
        mem.wr32(ctx + CTX_ECX, exec.ctx.gp[GP_ECX]);
        mem.wr32(ctx + CTX_EAX, eax);
        mem.wr32(ctx + CTX_EBP, exec.ctx.gp[GP_EBP]);
        mem.wr32(ctx + CTX_EIP, ret);
        mem.wr32(ctx + CTX_CS, exec.ctx.cs_sel);
        mem.wr32(ctx + CTX_EFLAGS, exec.ctx.eflags);
        mem.wr32(ctx + CTX_ESP, esp + 12);
        mem.wr32(ctx + CTX_SS, exec.ctx.ss_sel);
    }
    exec.ctx.gp[GP_EAX] = eax;
    exec.ctx.gp[GP_ESP] = esp + 12;
    exec.ctx.eip = ret;
}

// The return addresses of the calls on the stack, innermost first, from a
// kernel call's stub, as oxkrnl's RtlWalkFrameChain walks them: the call's
// own return address ([ESP], with EBP as the frame above it), then each EBP
// frame's ([EBP + 4]), inside the thread's stack (the TIB's StackBase at
// FS:4).  A frame is taken only when its saved EBP leads further up the
// stack, so the walk ends without the frame whose saved EBP is the 0 a
// thread starts with: a console's walk stops in the title's outermost
// function (xbox_kernel_test_suite pull request 75, hardware log).  A
// return address inside the stack or below 64 KiB also ends it.
// At most `max` (RtlWalkFrameChain; RtlCaptureStackBackTrace takes a slice).
inline uint32_t hle_walk_frames(Executor& exec, uint32_t* out, uint32_t max) {
    GuestMem mem = guest_mem(exec);
    const uint32_t fs = exec.ctx.fs_base;
    const uint32_t end = fs ? mem.rd32(fs + 4) : 0;
    uint32_t fp = exec.ctx.gp[GP_ESP] - 4;   // as if the stub had pushed EBP
    if (!end || fp >= end) return 0;
    uint32_t next = exec.ctx.gp[GP_EBP], ret = mem.rd32(fp + 4);
    const uint32_t start = fp;
    uint32_t n = 0;
    while (n < max) {
        if (!(fp < next && next < end)) break;
        if ((start < ret && ret < end) || ret < 0x10000u) break;
        out[n++] = ret;
        fp = next;
        if (fp >= end || end - fp < 8) break;
        next = mem.rd32(fp);
        ret = mem.rd32(fp + 4);
    }
    return n;
}

// Go on where a CONTEXT says (NtContinue).
inline void seh_continue_at(Executor& exec, uint32_t ctx) {
    using namespace seh;
    GuestMem mem = guest_mem(exec);
    exec.ctx.gp[GP_EDI] = mem.rd32(ctx + CTX_EDI);
    exec.ctx.gp[GP_ESI] = mem.rd32(ctx + CTX_ESI);
    exec.ctx.gp[GP_EBX] = mem.rd32(ctx + CTX_EBX);
    exec.ctx.gp[GP_EDX] = mem.rd32(ctx + CTX_EDX);
    exec.ctx.gp[GP_ECX] = mem.rd32(ctx + CTX_ECX);
    exec.ctx.gp[GP_EAX] = mem.rd32(ctx + CTX_EAX);
    exec.ctx.gp[GP_EBP] = mem.rd32(ctx + CTX_EBP);
    exec.ctx.gp[GP_ESP] = mem.rd32(ctx + CTX_ESP);
    exec.ctx.eip        = mem.rd32(ctx + CTX_EIP);
    // Arithmetic and control flags only (IF and IOPL stay the kernel's).
    constexpr uint32_t USER_FLAGS = 0x00000CD5u;   // CF PF AF ZF SF DF OF
    exec.ctx.eflags = (exec.ctx.eflags & ~USER_FLAGS) | (mem.rd32(ctx + CTX_EFLAGS) & USER_FLAGS);
}

// Drop the dispatches whose stack area the thread has left (handlers that
// never returned).
inline void seh_drop_abandoned(SehFrames& frames, uint32_t esp) {
    while (!frames.empty() && frames.back().area_top < esp) frames.pop_back();
}

// Whether a registration lies on the thread's stack (NT_TIB StackBase,
// StackLimit at FS:[4], FS:[8]) and is aligned.
inline bool seh_valid_registration(Executor& exec, uint32_t reg) {
    const uint32_t base = seh_rd(exec, exec.ctx.fs_base + 4), limit = seh_rd(exec, exec.ctx.fs_base + 8);
    if (reg & 3) return false;
    if (base && limit && (reg < limit || reg + 8 > base)) return false;
    return guest_mem(exec).ok(reg, 8);
}

inline void seh_step(Executor& exec, SehFrames& frames);

// Start dispatching an exception: its record (written at `record`, or made
// below ESP when 0: code, flags, address and up to two parameters) and the
// CONTEXT (`eip`, `esp`, the other registers as they are) go on the stack
// below ESP, then the chain is walked from FS:[0].
inline void seh_raise(Executor& exec, SehFrames& frames, uint32_t record, uint32_t code, uint32_t flags,
                      uint32_t address, uint32_t nparams, const uint32_t* params,
                      uint32_t eip, uint32_t esp, uint32_t chained = 0) {
    using namespace seh;
    uint32_t top = exec.ctx.gp[GP_ESP] & ~3u;
    seh_drop_abandoned(frames, top);
    SehFrame f;
    f.area_top = top;
    uint32_t sp = top;
    if (!record) {
        sp -= REC_SIZE;
        record = sp;
        GuestMem mem = guest_mem(exec);
        mem.zero(record, REC_SIZE);
        mem.wr32(record + REC_CODE, code);
        mem.wr32(record + REC_FLAGS, flags);
        mem.wr32(record + REC_RECORD, chained);
        mem.wr32(record + REC_ADDRESS, address);
        mem.wr32(record + REC_NPARAMS, nparams);
        for (uint32_t i = 0; i < nparams && i < 15; ++i) mem.wr32(record + REC_INFO + 4 * i, params[i]);
    }
    sp -= CTX_SIZE;
    f.context = sp;
    seh_capture(exec, f.context, eip, esp);
    f.record = record;
    f.dispatcher = sp -= 4;
    f.guard = sp -= 12;
    f.call_esp = sp - 20;
    f.reg = seh_rd(exec, exec.ctx.fs_base);
    f.unwind = false;
    frames.push_back(f);
    seh_step(exec, frames);
}

// Call the handler of frames.back().reg (guarded), returning to HLE_SEH_RETURN.
inline void seh_call_handler(Executor& exec, SehFrame& f) {
    const uint32_t handler = seh_rd(exec, f.reg + 4);
    const uint32_t fs = exec.ctx.fs_base;
    // The guard: {Prev = the chain's head, Handler, EstablisherFrame of the call}.
    seh_wr(exec, f.guard, seh_rd(exec, fs));
    seh_wr(exec, f.guard + 4, hle_stub_addr(f.unwind ? HLE_SEH_NESTED_UNWIND : HLE_SEH_NESTED));
    seh_wr(exec, f.guard + 8, f.reg);
    seh_wr(exec, fs, f.guard);
    seh_wr(exec, f.dispatcher, 0);
    const uint32_t sp = f.call_esp;
    seh_wr(exec, sp + 0,  hle_stub_addr(HLE_SEH_RETURN));
    seh_wr(exec, sp + 4,  f.record);
    seh_wr(exec, sp + 8,  f.reg);          // EstablisherFrame
    seh_wr(exec, sp + 12, f.context);
    seh_wr(exec, sp + 16, f.dispatcher);
    exec.ctx.gp[GP_ESP] = sp;
    exec.ctx.eip = handler;
}

// The dispatch or unwind on top goes on: the next handler is called, or it
// ends (execution goes on where the CONTEXT says, or the thread stops).
inline void seh_step(Executor& exec, SehFrames& frames) {
    using namespace seh;
    SehFrame& f = frames.back();
    const uint32_t flags = seh_rd(exec, f.record + REC_FLAGS);
    if (!f.unwind) {
        if (f.reg == CHAIN_END || !seh_valid_registration(exec, f.reg)) {
            if (f.reg != CHAIN_END) seh_wr(exec, f.record + REC_FLAGS, flags | STACK_INVALID);
            const uint32_t code = seh_rd(exec, f.record + REC_CODE), addr = seh_rd(exec, f.record + REC_ADDRESS);
            frames.pop_back();
            seh_park(exec, frames.parked, "exception", code, addr);
            seh_stop_machine(frames.parked);
            return;
        }
        seh_call_handler(exec, f);
        return;
    }
    // RtlUnwind: up to TargetFrame, unlinking each registration after its handler.
    if (f.reg == f.target) {                       // done: back to RtlUnwind's caller
        const uint32_t ctx = f.context;
        frames.pop_back();
        seh_continue_at(exec, ctx);
        return;
    }
    if (f.reg == CHAIN_END) {                      // TargetFrame not on this thread's chain
        const uint32_t code = seh_rd(exec, f.record + REC_CODE), addr = seh_rd(exec, f.record + REC_ADDRESS);
        frames.pop_back();
        seh_park(exec, frames.parked, "exception (unwind)", code, addr);
        seh_stop_machine(frames.parked);
        return;
    }
    uint32_t status = 0;
    if (f.target && f.target < f.reg) status = ST_INVALID_UNWIND_TARGET;
    else if (!seh_valid_registration(exec, f.reg)) status = ST_BAD_STACK;
    if (status) {
        const SehFrame g = f;
        frames.pop_back();
        seh_raise(exec, frames, 0, status, NONCONTINUABLE, seh_rd(exec, g.record + REC_ADDRESS), 0, nullptr,
                  seh_rd(exec, g.context + CTX_EIP), seh_rd(exec, g.context + CTX_ESP), g.record);
        return;
    }
    seh_call_handler(exec, f);
}

// HLE_SEH_RETURN: a handler returned its disposition (saved on the stack by
// the stub, above the handler's arguments).
inline void seh_handler_returned(Executor& exec, SehFrames& frames) {
    using namespace seh;
    // The handler's RET took the return address off; the stub pushed EAX in
    // its place, so ESP is the call's again.
    const uint32_t esp = exec.ctx.gp[GP_ESP];
    const uint32_t disposition = seh_rd(exec, esp);
    seh_drop_abandoned(frames, esp);
    if (frames.empty() || frames.back().call_esp != esp) {
        xlog::print(xlog::Level::error, "[hle] exception handler returned to no dispatch (ESP 0x%08X)\n", esp);
        seh_park(exec, frames.parked, "exception handler return", disposition, exec.ctx.eip);
        return;
    }
    SehFrame& f = frames.back();
    seh_wr(exec, exec.ctx.fs_base, seh_rd(exec, f.guard));   // the guard comes off the chain
    const uint32_t flags = seh_rd(exec, f.record + REC_FLAGS);
    const uint32_t dc = seh_rd(exec, f.dispatcher);
    auto invalid = [&](uint32_t status) {
        const SehFrame g = f;
        seh_raise(exec, frames, 0, status, NONCONTINUABLE, seh_rd(exec, g.record + REC_ADDRESS), 0, nullptr,
                  seh_rd(exec, g.context + CTX_EIP), seh_rd(exec, g.context + CTX_ESP), g.record);
    };
    if (!f.unwind) {
        if (f.nested == f.reg) {                   // past the frame of the nested exception
            seh_wr(exec, f.record + REC_FLAGS, flags & ~NESTED_CALL);
            f.nested = 0;
        }
        switch (disposition) {
        case CONTINUE_EXECUTION: {
            if (flags & NONCONTINUABLE) { invalid(ST_NONCONTINUABLE); return; }
            const uint32_t ctx = f.context;
            frames.pop_back();
            seh_continue_at(exec, ctx);
            return;
        }
        case CONTINUE_SEARCH:
            break;
        case NESTED_EXCEPTION:
            seh_wr(exec, f.record + REC_FLAGS, seh_rd(exec, f.record + REC_FLAGS) | NESTED_CALL);
            if (dc > f.nested) f.nested = dc;
            break;
        default:
            invalid(ST_INVALID_DISPOSITION);
            return;
        }
        f.reg = seh_rd(exec, f.reg);
        seh_step(exec, frames);
        return;
    }
    switch (disposition) {
    case CONTINUE_SEARCH:
        break;
    case COLLIDED:                                 // another unwind got to `dc` already
        seh_wr(exec, f.record + REC_FLAGS, flags | COLLIDED_UNWIND);
        f.reg = dc;
        break;
    default:
        invalid(ST_INVALID_DISPOSITION);
        return;
    }
    const uint32_t next = seh_rd(exec, f.reg);
    seh_wr(exec, exec.ctx.fs_base, next);          // unlink the registration
    f.reg = next;
    seh_step(exec, frames);
}

// HLE_SEH_NESTED / HLE_SEH_NESTED_UNWIND, called as a handler (cdecl) when
// an exception or unwind reaches the guard of a handler call: a nested
// exception (dispatch guard, not unwinding) or a collided unwind (unwind
// guard, unwinding); *DispatcherContext = the frame whose handler was called.
inline void seh_guard_handler(Executor& exec, bool unwind_guard) {
    using namespace seh;
    const uint32_t esp = exec.ctx.gp[GP_ESP];
    const uint32_t record = seh_rd(exec, esp + 4), guard = seh_rd(exec, esp + 8), dc = seh_rd(exec, esp + 16);
    const bool unwinding = (seh_rd(exec, record + REC_FLAGS) & (UNWINDING | EXIT_UNWIND)) != 0;
    if (unwinding != unwind_guard) {
        exec.ctx.gp[GP_EAX] = CONTINUE_SEARCH;
        return;
    }
    seh_wr(exec, dc, seh_rd(exec, guard + 8));
    exec.ctx.gp[GP_EAX] = unwind_guard ? COLLIDED : NESTED_EXCEPTION;
}

// RtlRaiseException(PEXCEPTION_RECORD), stdcall: the caller's context (it
// goes on after the call if a handler continues execution).
inline void seh_rtl_raise(Executor& exec, SehFrames& frames) {
    const uint32_t esp = exec.ctx.gp[GP_ESP];
    const uint32_t ret = seh_rd(exec, esp), record = seh_rd(exec, esp + 4);
    if (!guest_mem(exec).ok(record, seh::REC_SIZE)) {
        seh_park(exec, frames.parked, "exception (bad record)", 0, ret);
        return;
    }
    seh_wr(exec, record + seh::REC_ADDRESS, ret);
    exec.ctx.gp[GP_EAX] = 0;                       // the stub's ordinal is no register of the caller's
    seh_raise(exec, frames, record, 0, 0, 0, 0, nullptr, ret, esp + 8);
}

// RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue), stdcall:
// the registrations above TargetFrame have their handlers called (unwinding)
// and come off the chain; then RtlUnwind returns to its caller with EAX =
// ReturnValue (the Xbox ignores TargetIp).  TargetFrame null: all of them
// (an exit unwind).
inline void seh_rtl_unwind(Executor& exec, SehFrames& frames) {
    using namespace seh;
    const uint32_t esp = exec.ctx.gp[GP_ESP];
    const uint32_t ret = seh_rd(exec, esp), target = seh_rd(exec, esp + 4);
    uint32_t record = seh_rd(exec, esp + 12);
    const uint32_t value = seh_rd(exec, esp + 16);
    uint32_t top = esp & ~3u;
    seh_drop_abandoned(frames, top);
    SehFrame f;
    f.unwind = true;
    f.area_top = top;
    uint32_t sp = top;
    GuestMem mem = guest_mem(exec);
    if (!record) {
        sp -= REC_SIZE;
        record = sp;
        mem.zero(record, REC_SIZE);
        mem.wr32(record + REC_CODE, ST_UNWIND);
        mem.wr32(record + REC_ADDRESS, ret);
    }
    uint32_t flags = mem.rd32(record + REC_FLAGS) | UNWINDING;
    if (!target) flags |= EXIT_UNWIND;
    mem.wr32(record + REC_FLAGS, flags);
    sp -= CTX_SIZE;
    f.context = sp;
    exec.ctx.gp[GP_EAX] = value;
    seh_capture(exec, f.context, ret, esp + 20);   // after the return address and 4 arguments
    f.record = record;
    f.dispatcher = sp -= 4;
    f.guard = sp -= 12;
    f.call_esp = sp - 20;
    f.reg = mem.rd32(exec.ctx.fs_base);
    f.target = target;
    frames.push_back(f);
    seh_step(exec, frames);
}

// A CPU exception the guest took (no IDT in HLE): its code and record, as
// KiDispatchException makes them.  Returns false for vectors not dispatched.
inline bool seh_cpu_exception(Executor& exec, SehFrames& frames, uint8_t vector, uint32_t eip, uint32_t error) {
    using namespace seh;
    uint32_t code = 0, n = 0, params[2] = {};
    uint32_t address = eip;
    switch (vector) {
    case 0:  code = ST_INTEGER_DIVIDE_BY_ZERO; break;
    case 1:  code = ST_SINGLE_STEP; break;
    case 3:  code = ST_BREAKPOINT; address = eip - 1; eip -= 1; break;   // after INT3
    case 4:  code = ST_INTEGER_OVERFLOW; break;
    case 5:  code = ST_ARRAY_BOUNDS; break;
    case 6:  code = ST_ILLEGAL_INSTRUCTION; break;
    case 13: code = ST_ACCESS_VIOLATION; n = 2; params[0] = 0; params[1] = 0xFFFFFFFFu; break;
    case 14: code = ST_ACCESS_VIOLATION; n = 2; params[0] = (error & 2) ? 1 : 0; params[1] = exec.ctx.cr2; break;
    default: return false;
    }
    // Rare, and a #UD may be an instruction the translator lacks: always told.
    xlog::print(xlog::Level::warning, "[hle] CPU exception %u at 0x%08X (code 0x%08X) dispatched to the title's handlers\n",
                vector, address, code);
    if (exec.on_debug_exception) {
        if (vector == 14)
            xlog::print(xlog::Level::warning, "[hle] page fault %s va=0x%08X\n", (error & 2) ? "write" : "read", params[1]);
        exec.on_debug_exception(exec, address, exec.debug_exception_user);
    }
    seh_raise(exec, frames, 0, code, 0, address, n, params, eip, exec.ctx.gp[GP_ESP]);
    return true;
}

} // namespace xbe
