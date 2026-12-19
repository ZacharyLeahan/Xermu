// test_hle_objects.cpp — HLE kernel calls on handles and objects
// (src/systems/microsoft/xbox/hle/hle_kernel.hpp), made through default_hle_handler as a title
// makes them: stdcall arguments on the guest stack, the status in EAX.
// Covers NtClose, NtDuplicateObject (file, dispatcher and thread handles,
// DUPLICATE_CLOSE_SOURCE, NtCurrentThread()), ObReferenceObjectByHandle,
// mutant ownership, NtSignalAndWaitForSingleObjectEx, IoCreateFile and
// symbolic link objects, the file and volume queries, pulsed events, waits
// satisfied when their object is signaled, named
// objects, NtClose of handles not in the table, object reference counts,
// XBE sections, the recorded page protection of contiguous memory and
// virtual memory regions (partial release, commit state, protection) and
// PKCS #1 signature checks, and the string initialisers on contiguous
// memory addresses.
#include "systems/microsoft/xbox/xbox.hpp"
#include "systems/microsoft/xbox/hle/hle_kernel.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

namespace fsys = std::filesystem;
using namespace xbe;

static int g_failures = 0;
#define CHECK(cond) do { if (!(cond)) { printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_failures; } } while (0)

constexpr uint32_t X_STATUS_SUCCESS = 0, X_STATUS_INVALID_HANDLE = 0xC0000008u;
constexpr uint32_t RAM_SIZE = 0x02000000u, STACK = 0x00080000u, SCRATCH = 0x00090000u;
constexpr uint32_t RET_ADDR = 0x00012345u, FS_BASE = 0x00070000u;

struct Kernel {
    std::vector<uint8_t> ram = std::vector<uint8_t>(RAM_SIZE);
    Executor exec;
    XbeHeap heap;
    uint32_t pops = 0;   // dwords the last call popped

    Kernel() {
        exec.set_machine_options(true);
        exec.ram = exec.phys = ram.data();
        exec.ram_size = RAM_SIZE;
        exec.ctx.fs_base = FS_BASE;
        heap.reset(0x00100000u);
        heap.set_ram(RAM_SIZE, 0);
        heap.ram_exec = &exec;
    }
    ~Kernel() { exec.ram = exec.phys = nullptr; }

    // Guest bytes by address: system-region VAs go through their mapping.
    struct Mem {
        Kernel* k;
        uint8_t* operator+(uint32_t a) const { return k->ram.data() + unpaged_alias(k->exec.ctx, a); }
        uint8_t& operator[](uint32_t a) const { return *(*this + a); }
    } mem{this};
    uint32_t rd32(uint32_t a) const { uint32_t v; memcpy(&v, ram.data() + unpaged_alias(exec.ctx, a), 4); return v; }
    void wr32(uint32_t a, uint32_t v) { memcpy(ram.data() + unpaged_alias(exec.ctx, a), &v, 4); }

    // Call kernel export `ordinal` with stdcall arguments; returns EAX.
    uint32_t call(uint32_t ordinal, std::initializer_list<uint32_t> args) {
        uint32_t esp = STACK;
        wr32(esp, RET_ADDR);
        uint32_t i = 0;
        for (uint32_t a : args) wr32(esp + 4 + 4 * i++, a);
        exec.ctx.gp[GP_ESP] = esp;
        exec.ctx.gp[GP_EAX] = 0xDEADBEEFu;
        default_hle_handler(exec, ordinal, &heap);
        pops = (exec.ctx.gp[GP_ESP] - esp) / 4;
        CHECK(rd32(exec.ctx.gp[GP_ESP]) == RET_ADDR);   // the return address moved up
        return exec.ctx.gp[GP_EAX];
    }
    // A FASTCALL export taking one argument in ECX (ObfReferenceObject, ...).
    void fastcall(uint32_t ordinal, uint32_t ecx) {
        exec.ctx.gp[GP_ECX] = ecx;
        call(ordinal, {});
        CHECK(pops == 0);
    }
};

// OBJECT_ATTRIBUTES {Root, ObjectName, Attributes} for `name`, in scratch memory.
static uint32_t object_attributes(Kernel& k, const char* name) {
    const uint32_t str = SCRATCH + 0x100, buf = SCRATCH + 0x120, oa = SCRATCH + 0x1A0;
    const uint32_t len = (uint32_t)strlen(name);
    memcpy(k.mem + buf, name, len);
    k.wr32(str, len | (len + 1) << 16);                  // OBJECT_STRING {Length, MaximumLength, Buffer}
    k.wr32(str + 4, buf);
    k.wr32(oa, 0); k.wr32(oa + 4, str); k.wr32(oa + 8, 0x40);
    return oa;
}

// A file opened on the title media (\Device\CdRom0).
static uint32_t open_media_file(Kernel& k) {
    const uint32_t oa = object_attributes(k, "\\Device\\CdRom0\\file.bin");
    const uint32_t handle_out = SCRATCH, iosb = SCRATCH + 8;
    uint32_t st = k.call(ORD_NtCreateFile, {handle_out, 0x80000000u, oa, iosb, 0, 0, 1, 1 /*FILE_OPEN*/, 0});
    CHECK(st == X_STATUS_SUCCESS && k.pops == 9);
    return k.rd32(handle_out);
}

// Only the pages at `pas` stay free (to run the allocator out of RAM).
static void only_free(Kernel& k, std::initializer_list<uint32_t> pas) {
    xbe::PhysPages& pg = k.heap.pages;
    for (uint32_t p = 0; p < pg.size(); ++p)
        if (pg.is_free(p)) pg.take_free(p, xbe::PhysPages::FIXED);
    for (uint32_t pa : pas) pg.make_free(pa >> 12, false, false);
}

static void test_io_create_file(Kernel& k) {
    printf("=== IoCreateFile ===\n");
    const uint32_t out = SCRATCH, iosb = SCRATCH + 8, buf = SCRATCH + 0x200;
    // IoCreateFile opens the file like NtCreateFile, with one more argument.
    uint32_t oa = object_attributes(k, "\\Device\\CdRom0\\file.bin");
    CHECK(k.call(ORD_IoCreateFile, {out, 0x80000000u, oa, iosb, 0, 0, 1, 1 /*FILE_OPEN*/, 0, 0}) == X_STATUS_SUCCESS);
    CHECK(k.pops == 10 && k.rd32(iosb) == X_STATUS_SUCCESS && k.rd32(iosb + 4) == 1 /*FILE_OPENED*/);
    const uint32_t h = k.rd32(out);
    CHECK(k.heap.fs.is_file_handle(h));
    const uint32_t off = SCRATCH + 0x10;
    k.wr32(off, 2); k.wr32(off + 4, 0);
    CHECK(k.call(ORD_NtReadFile, {h, 0, 0, 0, iosb, buf, 4, off}) == X_STATUS_SUCCESS && k.pops == 8);
    CHECK(memcmp(k.mem + buf, "2345", 4) == 0 && k.rd32(iosb + 4) == 4);
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);
    oa = object_attributes(k, "\\Device\\CdRom0\\missing.bin");
    CHECK(k.call(ORD_IoCreateFile, {out, 0x80000000u, oa, iosb, 0, 0, 1, 1, 0, 0}) == 0xC0000034u);  // NAME_NOT_FOUND
    CHECK(k.pops == 10 && k.rd32(out) == 0);
}

static void test_close_and_duplicate_events(Kernel& k) {
    printf("=== events: NtClose, NtDuplicateObject ===\n");
    const uint32_t out = SCRATCH, prev = SCRATCH + 4;
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 1 /*SynchronizationEvent*/, 0}) == X_STATUS_SUCCESS && k.pops == 4);
    const uint32_t ev = k.rd32(out);
    CHECK(k.call(ORD_NtDuplicateObject, {ev, out, 0}) == X_STATUS_SUCCESS && k.pops == 3);
    const uint32_t dup = k.rd32(out);
    CHECK(dup != ev && dup != 0);
    // One object: setting it through the copy signals the source.
    CHECK(k.call(ORD_NtSetEvent, {dup, prev}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_NtWaitForSingleObject, {ev, 0, 0}) == 0 && k.pops == 3);
    // Closing the source leaves the copy usable; a closed handle is invalid.
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS && k.pops == 1);
    CHECK(k.call(ORD_NtSetEvent, {ev, prev}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.call(ORD_NtSetEvent, {dup, prev}) == X_STATUS_SUCCESS);
    // DUPLICATE_CLOSE_SOURCE.
    CHECK(k.call(ORD_NtDuplicateObject, {dup, out, 1}) == X_STATUS_SUCCESS);
    const uint32_t moved = k.rd32(out);
    CHECK(moved != dup);
    CHECK(k.call(ORD_NtClearEvent, {dup}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.call(ORD_NtClearEvent, {moved}) == X_STATUS_SUCCESS);
    // Handles not tracked (NtCurrentProcess()) are copied as they are.
    CHECK(k.call(ORD_NtDuplicateObject, {XbeHeap::CURRENT_PROCESS, out, 2}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(out) == XbeHeap::CURRENT_PROCESS);
}

static void test_file_handles(Kernel& k) {
    printf("=== file handles: duplicate, close, ObReferenceObjectByHandle ===\n");
    const uint32_t h = open_media_file(k), out = SCRATCH + 0x20;
    CHECK(k.call(ORD_NtDuplicateObject, {h, out, 0}) == X_STATUS_SUCCESS);
    const uint32_t dup = k.rd32(out);
    CHECK(dup != h && k.heap.fs.is_file_handle(dup));
    // One FILE_OBJECT per handle, however often it is referenced; it has a
    // file handle of its own, open while it is referenced.
    const uint32_t file_type = KDATA_BASE + KDATA_OFF_IoFileObjectType;
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {h, file_type, out}) == X_STATUS_SUCCESS && k.pops == 3);
    const uint32_t fo = k.rd32(out), own = k.heap.file_handle_of(fo);
    CHECK(fo != 0 && own != h && k.heap.fs.is_file_handle(own));
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {h, 0, out}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(out) == fo);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {h, KDATA_BASE + KDATA_OFF_ExEventObjectType, out}) == 0xC0000024u);
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);
    CHECK(!k.heap.fs.is_file_handle(h) && k.heap.fs.is_file_handle(dup));
    CHECK(k.call(ORD_NtClose, {dup}) == X_STATUS_SUCCESS);
    // The file stays open for the referenced FILE_OBJECT (IoQueryFileInformation
    // reads its size) until the last ObfDereferenceObject.
    const uint32_t info = SCRATCH + 0x400, ret_len = SCRATCH + 0x24;
    CHECK(k.call(ORD_IoQueryFileInformation, {fo, 5, 24, info, ret_len}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 8) == 10);
    k.fastcall(ORD_ObfDereferenceObject, fo);
    CHECK(k.heap.fs.is_file_handle(own) && k.heap.refs.count(fo));
    k.fastcall(ORD_ObfDereferenceObject, fo);
    CHECK(!k.heap.fs.is_file_handle(own) && !k.heap.refs.count(fo) && !k.heap.file_objects.count(fo));
    // Handles that name nothing are invalid.
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {0x4321, 0, out}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.rd32(out) == 0);
}

static void test_thread_reclamation() {
    printf("=== thread create/exit/close: bounded KPCR allocations ===\n");
    auto kp = std::make_unique<Kernel>();
    Kernel& k = *kp;
    size_t warm_maps = 0;
    uint64_t warm_free = 0;
    for (unsigned i = 0; i < 32; ++i) {
        CHECK(k.call(ORD_PsCreateSystemThreadEx,
                     {SCRATCH, 0, 0x4000, 0x100, 0, 0x11000, 0, 0, 0, 0}) == 0);
        const PendingThread t = k.heap.pending_threads.back();
        k.heap.pending_threads.pop_back();
        const ThreadStart st = ps_start_thread(k.heap, k.exec, t, 0);
        if (i == 0) { warm_maps = k.heap.sys_maps.size(); warm_free = k.heap.free_bytes(); }
        CHECK(k.heap.sys_maps.size() == warm_maps);
        CHECK(k.heap.free_bytes() == warm_free);
        if (i == 31) printf("  32 cycles: mappings=%zu free=%llu (warm mappings=%zu free=%llu)\n",
                            k.heap.sys_maps.size(), (unsigned long long)k.heap.free_bytes(),
                            warm_maps, (unsigned long long)warm_free);
        k.exec.ctx.fs_base = st.fs_base;
        CHECK(k.call(ORD_NtClose, {t.handle}) == 0); // close before exit
        k.call(ORD_PsTerminateSystemThread, {0});
        // The scheduler's exit sequence, then another thread's context.
        k.heap.sys_release(k.exec, t.stack);
        k.heap.signal_thread_object(k.ram.data(), RAM_SIZE, t.handle);
        CHECK(k.heap.sys_mapping(st.fs_base) != nullptr); // never free active FS
        k.exec.ctx.fs_base = FS_BASE;
    }
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.kpcr_allocated == 32 && k.heap.kpcr_reclaimed == 32);
    CHECK(k.heap.thread_pointer_objects.empty() && k.heap.retired_kpcr.empty());
}

static void test_thread_referenced_lifetime() {
    printf("=== thread lifetime: references, notify, APC and active FS ===\n");
    auto kp = std::make_unique<Kernel>();
    Kernel& k = *kp;
    CHECK(k.call(ORD_PsCreateSystemThreadEx,
                 {SCRATCH, 0, 0x4000, 0x100, 0, 0x11000, 0, 0, 0, 0}) == 0);
    const PendingThread t = k.heap.pending_threads.back();
    k.heap.pending_threads.clear();
    const ThreadStart st = ps_start_thread(k.heap, k.exec, t, 0);
    k.exec.ctx.fs_base = st.fs_base;
    const uint32_t obj = k.heap.objects.at(t.handle), kt = st.fs_base + HLE_KPCR_KTHREAD;
    CHECK(k.rd32(kt + xboxkrnl::kthread::TLS_DATA) >= t.stack);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {XbeHeap::CURRENT_THREAD, 0, SCRATCH}) == 0);
    CHECK(k.rd32(SCRATCH) == kt && k.heap.refs.at(obj) == 3);
    CHECK(k.call(ORD_ObReferenceObjectByPointer, {kt, KDATA_PsThreadObjectType()}) == 0);
    CHECK(k.heap.refs.at(obj) == 4);
    k.fastcall(ORD_ObfDereferenceObject, kt);
    CHECK(k.call(ORD_NtDuplicateObject, {t.handle, SCRATCH, 0}) == 0);
    const uint32_t dup = k.rd32(SCRATCH);
    CHECK(k.call(ORD_NtClose, {t.handle}) == 0);
    // A waiter holding the referenced second KTHREAD must be signaled
    // just like a waiter on a real handle to the canonical object.
    k.exec.ctx.fs_base = FS_BASE;
    k.exec.ctx.eip = hle_stub_addr(ORD_KeWaitForSingleObject) + 7;
    k.call(ORD_KeWaitForSingleObject, {kt, 0, 0, 0, 0});
    CHECK(k.heap.waiting_on.count(FS_BASE) && k.heap.wait_retry);
    k.exec.ctx.fs_base = st.fs_base;
    k.heap.thread_notify.push_back(0x11200);
    // Notify must run with valid KPCR/stack before termination, not be
    // discarded by the reaper. Simulate its NTAPI return into terminate.
    k.exec.ctx.gp[GP_ESP] = STACK;
    k.wr32(STACK, RET_ADDR); k.wr32(STACK + 4, 0x42);
    default_hle_handler(k.exec, ORD_PsTerminateSystemThread, &k.heap);
    CHECK(k.heap.exit_notified.count(st.fs_base));
    CHECK(k.heap.thread_objects.count(t.handle) && k.heap.sys_mapping(st.fs_base));
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.kpcr_reclaimed == 0);
    k.exec.ctx.gp[GP_ESP] = STACK;
    k.wr32(STACK, RET_ADDR); k.wr32(STACK + 4, 0x42);
    default_hle_handler(k.exec, ORD_PsTerminateSystemThread, &k.heap);
    CHECK(!k.heap.exit_notified.count(st.fs_base) && k.exec.ctx.eip == 0xFFFFFFFFu);
    k.heap.sys_release(k.exec, t.stack);
    k.heap.signal_thread_object(k.ram.data(), RAM_SIZE, t.handle);
    CHECK(k.rd32(obj + 0x120) == 0x42 && k.rd32(kt + 0x120) == 0x42);
    CHECK(k.rd32(obj + 4) == 1 && k.rd32(kt + 4) == 1);
    CHECK(k.heap.pulsed.count(FS_BASE));
    k.exec.ctx.fs_base = FS_BASE;
    k.exec.ctx.eip = hle_stub_addr(ORD_KeWaitForSingleObject) + 7;
    CHECK(k.call(ORD_KeWaitForSingleObject, {kt, 0, 0, 0, 0}) == 0);
    k.exec.ctx.fs_base = st.fs_base;
    CHECK(k.call(ORD_NtWaitForSingleObject, {dup, 0, 0}) == 0);
    // Retained pointer can still open a new real handle after exit.
    CHECK(k.call(ORD_ObOpenObjectByPointer, {kt, KDATA_PsThreadObjectType(), SCRATCH}) == 0);
    const uint32_t late = k.rd32(SCRATCH);
    CHECK(k.call(ORD_NtClose, {dup}) == 0);
    k.exec.ctx.fs_base = FS_BASE;
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.sys_mapping(st.fs_base) && k.heap.refs.at(obj) == 2);
    k.fastcall(ORD_ObfDereferenceObject, kt);
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.sys_mapping(st.fs_base)); // late handle still holds it
    CHECK(k.call(ORD_NtClose, {late}) == 0);
    k.exec.ctx.fs_base = st.fs_base;
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.sys_mapping(st.fs_base)); // even zero refs cannot free active FS
    k.exec.ctx.fs_base = FS_BASE;
    // User APCs/timer APC targets must not survive FS reuse.
    k.heap.apcs[st.fs_base].push_back({0x11400, 0, 0, 0});
    k.heap.timers[SCRATCH].apc = 0x11400;
    k.heap.timers[SCRATCH].apc_fs = st.fs_base;
    k.heap.wait_deadline[st.fs_base] = 123;
    // Kernel APC rundown is not implemented: explicitly retain until gone.
    k.heap.kernel_apcs[st.fs_base].push_back(SCRATCH + 0x100);
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(k.heap.sys_mapping(st.fs_base) && k.heap.pinned_kpcr.count(st.fs_base));
    k.heap.kernel_apcs.erase(st.fs_base);
    k.heap.reap_thread_kpcr(k.exec);
    CHECK(!k.heap.sys_mapping(st.fs_base) && k.heap.kpcr_reclaimed == 1);
    CHECK(!k.heap.apcs.count(st.fs_base) && !k.heap.wait_deadline.count(st.fs_base));
    CHECK(k.heap.timers.at(SCRATCH).apc == 0 && k.heap.timers.at(SCRATCH).apc_fs == 0);
    CHECK(k.heap.thread_fs.empty() && k.heap.thread_pointer_objects.empty());
}

static void test_thread_object_allocation_failure() {
    printf("=== thread object allocation failure: release stack and KPCR ===\n");
    auto kp = std::make_unique<Kernel>();
    Kernel& k = *kp;
    // Enough physical pages for stack+TLS (five) and KPCR (two), but not
    // the object manager's first pool chunk.
    only_free(k, {0x100000, 0x101000, 0x102000, 0x103000, 0x104000, 0x105000, 0x106000});
    const uint64_t before = k.heap.free_bytes();
    CHECK(k.call(ORD_PsCreateSystemThreadEx,
                 {SCRATCH, 0, 0x4000, 0x100, 0, 0x11000, 0, 0, 0, 0}) == 0xC000009Au);
    CHECK(k.heap.free_bytes() == before && k.heap.sys_maps.empty());
    CHECK(k.heap.pending_threads.empty() && k.heap.thread_kpcr.empty());
}

static void test_thread_handles(Kernel& k) {
    printf("=== thread handles: duplicates, NtCurrentThread(), exit signal ===\n");
    const uint32_t out = SCRATCH + 0x40, prev = SCRATCH + 0x44;
    // PsCreateSystemThreadEx(Handle, ExtSize, StackSize, TlsSize, ThreadId,
    //     StartRoutine, StartContext, CreateSuspended, Debugger, SystemRoutine)
    const uint32_t tid = SCRATCH + 0x48;
    CHECK(k.call(ORD_PsCreateSystemThreadEx, {out, 0, 0x4000, 0, tid, 0x11000, 0, 1, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t th = k.rd32(out);
    CHECK(k.heap.thread_suspend[th] == 1);
    // The thread's id is its ETHREAD UniqueThread (0x12C), in its object
    // and in the KTHREAD its KPCR names once it runs (XAPI's
    // GetCurrentThreadId reads it there).
    CHECK(k.rd32(tid) == th && k.rd32(k.heap.objects[th] + 0x12C) == th);
    {
        const ThreadStart st = ps_start_thread(k.heap, k.exec, k.heap.pending_threads.back(), 0);
        // The KPCR is in the system region (XbeHeap::sys_alloc).
        CHECK(st.fs_base - SYSTEM_VA_BASE < SYSTEM_VA_SIZE);
        CHECK(st.fs_base && k.rd32(st.fs_base + xboxkrnl::kpcr::CURRENT_THREAD) == st.fs_base + 0x1000);
        CHECK(k.rd32(st.fs_base + 0x1000 + 0x12C) == th);
        k.heap.thread_fs.erase(th);
    }
    // Resuming through a duplicate resumes the thread.
    CHECK(k.call(ORD_NtDuplicateObject, {th, out, 2}) == X_STATUS_SUCCESS);
    const uint32_t dup = k.rd32(out);
    CHECK(dup != th);
    CHECK(k.call(ORD_NtResumeThread, {dup, prev}) == X_STATUS_SUCCESS && k.pops == 2);
    CHECK(k.rd32(prev) == 1 && k.heap.thread_suspend[th] == 0);
    // The thread runs on FS_BASE: NtCurrentThread() duplicates to a real
    // handle to it; a reference through it gives the thread's KTHREAD
    // (KeGetCurrentThread(), as on a console), through a handle its object;
    // NtCurrentProcess() is no handle (Xbox kernel test suite).
    k.heap.thread_fs[th] = FS_BASE;
    constexpr uint32_t KTHREAD = SCRATCH + 0xC00;
    k.wr32(FS_BASE + xboxkrnl::kpcr::CURRENT_THREAD, KTHREAD);
    k.mem[KTHREAD] = 6;                                          // a thread's dispatcher header
    CHECK(k.call(ORD_NtDuplicateObject, {XbeHeap::CURRENT_THREAD, out, 2}) == X_STATUS_SUCCESS);
    const uint32_t cur = k.rd32(out);
    CHECK(cur != XbeHeap::CURRENT_THREAD && cur != th);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {XbeHeap::CURRENT_THREAD, 0, out}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(out) == KTHREAD);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {XbeHeap::CURRENT_THREAD, KDATA_PsThreadObjectType(), out}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {XbeHeap::CURRENT_THREAD, KDATA_ExEventObjectType(), out}) == 0xC0000024u &&
          k.rd32(out) == 0);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {XbeHeap::CURRENT_PROCESS, 0, out}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {cur, KDATA_PsThreadObjectType(), out}) == X_STATUS_SUCCESS);
    const uint32_t obj = k.rd32(out);
    CHECK(obj == k.heap.objects[th] && obj == k.heap.objects[cur]);
    // Priorities set through the KTHREAD or the object are the thread's one entry.
    CHECK(k.call(ORD_KeSetBasePriorityThread, {KTHREAD, 2}) == 0);
    CHECK(k.call(ORD_KeQueryBasePriorityThread, {obj}) == 2);
    CHECK(k.call(ORD_KeSetBasePriorityThread, {obj, 0}) == 2);
    // NtSuspendThread / NtResumeThread on no thread: an invalid handle.
    CHECK(k.call(ORD_NtSuspendThread, {0, 0}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.call(ORD_NtResumeThread, {0xDEADBEEFu, 0}) == X_STATUS_INVALID_HANDLE);
    k.wr32(FS_BASE + xboxkrnl::kpcr::CURRENT_THREAD, 0);
    // Closing the thread's own handle: the thread still signals its object
    // when it exits, seen through the duplicate.
    CHECK(k.call(ORD_NtClose, {th}) == X_STATUS_SUCCESS);
    k.heap.signal_thread_object(k.ram.data(), (uint32_t)k.ram.size(), th);
    CHECK(k.rd32(obj + 4) == 1 && k.mem[obj + 0x77] == 1);      // signaled, HasTerminated
    CHECK(k.call(ORD_NtWaitForSingleObject, {dup, 0, 0}) == 0);
    // Without memory for its stack, a thread is not created (nboxkrnl:
    // MmCreateKernelStack fails, STATUS_INSUFFICIENT_RESOURCES).
    const auto saved_pages = k.heap.pages;
    const size_t queued = k.heap.pending_threads.size();
    only_free(k, {});
    CHECK(k.call(ORD_PsCreateSystemThreadEx, {out, 0, 0x4000, 0, tid, 0x11000, 0, 0, 0, 0}) == 0xC000009Au);
    CHECK(k.heap.pending_threads.size() == queued);
    k.heap.pages = saved_pages;
}

static void test_mutants_and_signal_and_wait(Kernel& k) {
    printf("=== NtReleaseMutant ownership, NtSignalAndWaitForSingleObjectEx ===\n");
    constexpr uint32_t MUTANT_NOT_OWNED = 0xC0000046u, KTHREAD_A = 0x00071000u, KTHREAD_B = 0x00072000u;
    const uint32_t out = SCRATCH + 0x60, prev = SCRATCH + 0x64;
    k.wr32(FS_BASE + 0x28, KTHREAD_A);                     // the current thread
    CHECK(k.call(ORD_NtCreateMutant, {out, 0, 1 /*InitialOwner*/}) == X_STATUS_SUCCESS && k.pops == 3);
    const uint32_t mu = k.rd32(out);
    k.wr32(FS_BASE + 0x28, KTHREAD_B);                     // another thread may not release it
    CHECK(k.call(ORD_NtReleaseMutant, {mu, prev}) == MUTANT_NOT_OWNED && k.pops == 2);
    k.wr32(FS_BASE + 0x28, KTHREAD_A);
    CHECK(k.call(ORD_NtReleaseMutant, {mu, prev}) == X_STATUS_SUCCESS && k.rd32(prev) == 0);
    CHECK(k.call(ORD_NtReleaseMutant, {mu, prev}) == MUTANT_NOT_OWNED);  // free now

    // Signal an event and wait on a semaphore that is not available: the
    // event is set once, the wait retries (the stub re-executes) until the
    // semaphore is released.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0 /*NotificationEvent*/, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out);
    CHECK(k.call(ORD_NtCreateSemaphore, {out, 0, 0, 1}) == X_STATUS_SUCCESS && k.pops == 4);
    const uint32_t sem = k.rd32(out);
    const uint32_t ev_obj = k.heap.objects[ev], sem_obj = k.heap.objects[sem];
    k.exec.ctx.eip = 0x80011100u;
    k.exec.ctx.halted = false;
    k.call(ORD_NtSignalAndWaitForSingleObjectEx, {ev, sem, 1, 0, 0});
    CHECK(k.rd32(ev_obj + 4) == 1);                        // signaled
    CHECK(k.exec.ctx.eip == 0x80011100u - 7 && k.exec.ctx.halted);  // retrying
    k.wr32(ev_obj + 4, 0);                                 // someone consumed the event
    k.exec.ctx.eip = 0x80011100u;
    k.call(ORD_NtSignalAndWaitForSingleObjectEx, {ev, sem, 1, 0, 0});
    CHECK(k.rd32(ev_obj + 4) == 0);                        // not signaled again
    k.wr32(sem_obj + 4, 1);                                // the semaphore is released
    k.exec.ctx.eip = 0x80011100u;
    CHECK(k.call(ORD_NtSignalAndWaitForSingleObjectEx, {ev, sem, 1, 0, 0}) == X_STATUS_SUCCESS && k.pops == 5);
    CHECK(k.rd32(sem_obj + 4) == 0 && k.heap.signal_and_wait.empty());
    // A semaphore at its limit cannot be signaled.
    k.wr32(sem_obj + 4, 1);
    CHECK(k.call(ORD_NtSignalAndWaitForSingleObjectEx, {sem, ev, 1, 0, 0}) == 0xC0000047u);
    CHECK(k.call(ORD_NtSignalAndWaitForSingleObjectEx, {0x4321, ev, 1, 0, 0}) == X_STATUS_INVALID_HANDLE);
}

static void test_symbolic_links(Kernel& k) {
    printf("=== NtOpenSymbolicLinkObject, NtQuerySymbolicLinkObject ===\n");
    // IoCreateSymbolicLink(POBJECT_STRING Link, POBJECT_STRING Device), as XAPI makes D:.
    const uint32_t link = SCRATCH + 0x300, dev = SCRATCH + 0x308, lbuf = SCRATCH + 0x310, dbuf = SCRATCH + 0x320;
    memcpy(k.mem + lbuf, "\\??\\D:", 6);
    memcpy(k.mem + dbuf, "\\Device\\CdRom0", 14);
    k.wr32(link, 6 | 7 << 16); k.wr32(link + 4, lbuf);
    k.wr32(dev, 14 | 15 << 16); k.wr32(dev + 4, dbuf);
    CHECK(k.call(ORD_IoCreateSymbolicLink, {link, dev}) == X_STATUS_SUCCESS && k.pops == 2);

    const uint32_t out = SCRATCH, target = SCRATCH + 0x340, tbuf = SCRATCH + 0x350, ret_len = SCRATCH + 0x348;
    uint32_t oa = object_attributes(k, "\\??\\d:");          // names ignore case
    CHECK(k.call(ORD_NtOpenSymbolicLinkObject, {out, oa}) == X_STATUS_SUCCESS && k.pops == 2);
    const uint32_t h = k.rd32(out);
    k.wr32(target, 0 | 64 << 16); k.wr32(target + 4, tbuf);    // empty, 64 bytes of room
    CHECK(k.call(ORD_NtQuerySymbolicLinkObject, {h, target, ret_len}) == X_STATUS_SUCCESS && k.pops == 3);
    CHECK((k.rd32(target) & 0xFFFF) == 14 && memcmp(k.mem + tbuf, "\\Device\\CdRom0", 14) == 0);
    CHECK(k.rd32(ret_len) == 15);
    k.wr32(target, 0 | 8 << 16);                                 // too small
    CHECK(k.call(ORD_NtQuerySymbolicLinkObject, {h, target, ret_len}) == 0xC0000023u);
    CHECK(k.rd32(ret_len) == 15);
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_NtQuerySymbolicLinkObject, {h, target, 0}) == X_STATUS_INVALID_HANDLE);
    oa = object_attributes(k, "\\??\\Q:");
    CHECK(k.call(ORD_NtOpenSymbolicLinkObject, {out, oa}) == 0xC0000034u && k.rd32(out) == 0);
}

static void test_query_information(Kernel& k) {
    printf("=== NtQueryInformationFile, NtQueryVolumeInformationFile ===\n");
    constexpr uint32_t INVALID_INFO_CLASS = 0xC0000003u, INFO_LENGTH_MISMATCH = 0xC0000004u, INVALID_PARAMETER = 0xC000000Du;
    const uint32_t h = open_media_file(k), iosb = SCRATCH + 8, info = SCRATCH + 0x400;
    // FileStandardInformation: EndOfFile = 10.
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 24, 5}) == X_STATUS_SUCCESS && k.pops == 5);
    CHECK(k.rd32(info + 8) == 10 && k.rd32(iosb) == X_STATUS_SUCCESS && k.rd32(iosb + 4) == 24);
    // Class and length are checked first; the status block is left alone.
    k.wr32(iosb, 0x5A5A5A5Au);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 24, 8 /*FileAccessInformation*/}) == INVALID_INFO_CLASS);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 24, 99}) == INVALID_INFO_CLASS);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 16, 5}) == INFO_LENGTH_MISMATCH);
    CHECK(k.call(ORD_NtQueryInformationFile, {0x4321, iosb, info, 24, 5}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.rd32(iosb) == 0x5A5A5A5Au && k.pops == 5);

    // The title media is a DVD: 2048-byte sectors, read-only removable media.
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 24, 3 /*FileFsSizeInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.pops == 5 && k.rd32(info + 16) == 1 && k.rd32(info + 20) == 2048 && k.rd32(info + 8) == 0);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 8, 4 /*FileFsDeviceInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info) == 2 && k.rd32(info + 4) == 3);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 24, 1 /*FileFsVolumeInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(iosb + 4) == 17);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 16, 5 /*FileFsAttributeInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 8) == 4 && memcmp(k.mem + info + 12, "GDFX", 4) == 0);
    k.wr32(iosb, 0x5A5A5A5Au);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 18, 1}) == INFO_LENGTH_MISMATCH);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 24, 2 /*FileFsLabelInformation*/}) == INVALID_INFO_CLASS);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {0x4321, iosb, info, 24, 3}) == X_STATUS_INVALID_HANDLE);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {h, iosb, info, 64, 8 /*FileFsObjectIdInformation*/}) == INVALID_PARAMETER);
    CHECK(k.rd32(iosb) == 0x5A5A5A5Au);
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);

    // A hard disk partition: FATX, 16 KB clusters of 512-byte sectors.
    const uint32_t out = SCRATCH, oa = object_attributes(k, "\\Device\\Harddisk0\\Partition1\\");
    CHECK(k.call(ORD_NtOpenFile, {out, 0x80000000u, oa, iosb, 3, 1 /*FILE_DIRECTORY_FILE*/}) == X_STATUS_SUCCESS && k.pops == 6);
    const uint32_t d = k.rd32(out);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {d, iosb, info, 16, 5 /*FileFsAttributeInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 4) == 42 && k.rd32(info + 8) == 4 && memcmp(k.mem + info + 12, "FATX", 4) == 0);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {d, iosb, info, 8, 4}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info) == 7 && k.rd32(info + 4) == 0);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {d, iosb, info, 24, 3 /*FileFsSizeInformation*/}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 16) == 32 && k.rd32(info + 20) == 512 && k.rd32(iosb + 4) == 24);
    // FATX does not answer FileFsFullSizeInformation (the retail kernel):
    // STATUS_INVALID_PARAMETER, the status block left alone.
    k.wr32(iosb, 0x5A5A5A5Au);
    CHECK(k.call(ORD_NtQueryVolumeInformationFile, {d, iosb, info, 32, 7 /*FileFsFullSizeInformation*/}) == INVALID_PARAMETER);
    CHECK(k.rd32(iosb) == 0x5A5A5A5Au);
    CHECK(k.call(ORD_NtClose, {d}) == X_STATUS_SUCCESS);
}

static void test_query_directory(Kernel& k) {
    printf("=== NtQueryDirectoryFile ===\n");
    const uint32_t out = SCRATCH, iosb = SCRATCH + 8, info = SCRATCH + 0x400;
    const uint32_t oa = object_attributes(k, "\\Device\\CdRom0\\dir");
    CHECK(k.call(ORD_NtOpenFile, {out, 0x80000000u, oa, iosb, 3, 1 /*FILE_DIRECTORY_FILE*/}) == X_STATUS_SUCCESS);
    const uint32_t d = k.rd32(out);
    // (HANDLE, Event, ApcRoutine, ApcContext, IOSB, FileInformation, Length,
    //  FILE_INFORMATION_CLASS, POBJECT_STRING FileMask, BOOLEAN RestartScan)
    // An entry that does not fit is returned again by the next call.
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d, 0, 0, 0, iosb, info, 0x42, 1, 0, 1}) == 0x80000005u);  // BUFFER_OVERFLOW
    CHECK(k.pops == 10 && k.rd32(info + 0x3C) == 7 && k.rd32(iosb + 4) == 0x42);
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d, 0, 0, 0, iosb, info, 0x100, 1, 0, 0}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 0x3C) == 7 && memcmp(k.mem + info + 0x40, "aaa.bin", 7) == 0);
    CHECK(k.rd32(info + 0x28) == 3);                                 // EndOfFile
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d, 0, 0, 0, iosb, info, 0x100, 1, 0, 0}) == X_STATUS_SUCCESS);
    CHECK(memcmp(k.mem + info + 0x40, "bbb.bin", 7) == 0);
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d, 0, 0, 0, iosb, info, 0x100, 1, 0, 0}) == 0x80000006u);  // NO_MORE_FILES
    CHECK(k.call(ORD_NtClose, {d}) == X_STATUS_SUCCESS);

    // A scan whose mask matches nothing: its first query fails with
    // STATUS_NO_SUCH_FILE (FindFirstFile: ERROR_FILE_NOT_FOUND), and a
    // later one ends it with STATUS_NO_MORE_FILES.
    const uint32_t mask = SCRATCH + 0x200, mask_buf = SCRATCH + 0x210;
    memcpy(k.mem + mask_buf, "ccc.bin", 7);
    k.wr32(mask, 7 | 8 << 16);
    k.wr32(mask + 4, mask_buf);
    CHECK(k.call(ORD_NtOpenFile, {out, 0x80000000u, object_attributes(k, "\\Device\\CdRom0\\dir"), iosb, 3, 1}) == X_STATUS_SUCCESS);
    const uint32_t d2 = k.rd32(out);
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d2, 0, 0, 0, iosb, info, 0x100, 1, mask, 0}) == 0xC000000Fu);  // NO_SUCH_FILE
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d2, 0, 0, 0, iosb, info, 0x100, 1, mask, 0}) == 0x80000006u);  // NO_MORE_FILES
    // RestartScan starts a new scan: its first query again finds no match.
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d2, 0, 0, 0, iosb, info, 0x100, 1, mask, 1}) == 0xC000000Fu);
    CHECK(k.call(ORD_NtClose, {d2}) == X_STATUS_SUCCESS);

    // An empty directory: STATUS_OBJECT_NAME_NOT_FOUND.
    CHECK(k.call(ORD_NtOpenFile, {out, 0x80000000u, object_attributes(k, "\\Device\\CdRom0\\empty"), iosb, 3, 1}) == X_STATUS_SUCCESS);
    const uint32_t d3 = k.rd32(out);
    CHECK(k.call(ORD_NtQueryDirectoryFile, {d3, 0, 0, 0, iosb, info, 0x100, 1, 0, 1}) == 0xC0000034u);
    CHECK(k.call(ORD_NtClose, {d3}) == X_STATUS_SUCCESS);

    // NtQueryFullAttributesFile (OBJECT_ATTRIBUTES, FILE_NETWORK_OPEN_INFORMATION):
    // a missing name in an existing directory is STATUS_OBJECT_NAME_NOT_FOUND,
    // a missing directory on the way STATUS_OBJECT_PATH_NOT_FOUND.
    CHECK(k.call(ORD_NtQueryFullAttributesFile, {object_attributes(k, "\\Device\\CdRom0\\dir\\aaa.bin"), info}) == X_STATUS_SUCCESS);
    CHECK(k.pops == 2);
    CHECK(k.call(ORD_NtQueryFullAttributesFile, {object_attributes(k, "\\Device\\CdRom0\\dir\\zzz.bin"), info}) == 0xC0000034u);
    CHECK(k.call(ORD_NtQueryFullAttributesFile, {object_attributes(k, "\\Device\\CdRom0\\nodir\\zzz.bin"), info}) == 0xC000003Au);
    CHECK(k.pops == 2);
}

// A wait made by the thread on FS base `fs`: true if it completed (EAX), false
// if it is to be retried (the stub re-executes).
static bool wait_as(Kernel& k, uint32_t fs, uint32_t handle, uint32_t& status) {
    k.exec.ctx.fs_base = fs;
    k.exec.ctx.eip = 0x80011100u;
    status = k.call(ORD_NtWaitForSingleObject, {handle, 0, 0});
    const bool done = k.exec.ctx.eip != 0x80011100u - 7;
    k.exec.ctx.fs_base = FS_BASE;
    return done;
}

static void test_pulse_event(Kernel& k) {
    printf("=== KePulseEvent / NtPulseEvent release the waiting threads ===\n");
    constexpr uint32_t A = 0x00073000u, B = 0x00074000u, C = 0x00075000u;
    const uint32_t out = SCRATCH + 0x80, prev = SCRATCH + 0x84;
    uint32_t st = 0;
    // A notification event releases every thread waiting at the pulse.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0 /*NotificationEvent*/, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out), ev_obj = k.heap.objects[ev];
    CHECK(!wait_as(k, A, ev, st) && !wait_as(k, B, ev, st));
    CHECK(k.call(ORD_NtPulseEvent, {ev, prev}) == X_STATUS_SUCCESS && k.pops == 2 && k.rd32(prev) == 0);
    CHECK(k.rd32(ev_obj + 4) == 0);                        // left not signaled
    CHECK(!wait_as(k, C, ev, st));                         // C came after the pulse
    CHECK(wait_as(k, A, ev, st) && st == 0);
    CHECK(wait_as(k, B, ev, st) && st == 0);
    CHECK(!wait_as(k, C, ev, st));
    // A synchronization event releases one of them.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 1 /*SynchronizationEvent*/, 0}) == X_STATUS_SUCCESS);
    const uint32_t sync = k.rd32(out), sync_obj = k.heap.objects[sync];
    CHECK(!wait_as(k, A, sync, st) && !wait_as(k, B, sync, st));
    CHECK(k.call(ORD_KePulseEvent, {sync_obj, 0, 0}) == 0 && k.pops == 3);
    const bool a = wait_as(k, A, sync, st), b = wait_as(k, B, sync, st);
    CHECK(a != b);
    // Pulsing a signaled event resets it and releases nobody.
    k.wr32(sync_obj + 4, 1);
    CHECK(k.call(ORD_KePulseEvent, {sync_obj, 0, 0}) == 1 && k.rd32(sync_obj + 4) == 0);
    CHECK(k.heap.pulsed.empty());
}

// Signaling satisfies the threads waiting at that moment, oldest wait first
// (NT's KiWaitTest): what happens to the object afterwards does not undo it.
static void test_signal_satisfies_waiters(Kernel& k) {
    printf("=== a signal satisfies the waiting threads at once, oldest wait first ===\n");
    constexpr uint32_t A = 0x00076000u, B = 0x00077000u, C = 0x00078000u;   // threads with no wait yet
    const uint32_t out = SCRATCH + 0xA0, prev = SCRATCH + 0xA4;
    uint32_t st = 0;
    // Notification event: every waiter; the first one to run resets the
    // event by hand (D3D's BlockUntilVerticalBlank), the other still goes.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0 /*NotificationEvent*/, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out), ev_obj = k.heap.objects[ev];
    CHECK(!wait_as(k, A, ev, st) && !wait_as(k, B, ev, st));
    CHECK(k.heap.waiters_of(k.heap.obj_pa(ev_obj)) == (std::vector<uint32_t>{A, B}));
    CHECK(k.call(ORD_KeSetEvent, {ev_obj, 0, 0}) == 0 && k.rd32(ev_obj + 4) == 1);
    CHECK(wait_as(k, A, ev, st) && st == 0);
    k.wr32(ev_obj + 4, 0);
    CHECK(wait_as(k, B, ev, st) && st == 0);
    CHECK(!k.heap.wait_order.count(A) && !k.heap.wait_order.count(B) && !k.heap.pulsed.count(B));
    // Synchronization event: the oldest waiter takes it (B waited first),
    // the event stays reset; the next set goes to A.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 1 /*SynchronizationEvent*/, 0}) == X_STATUS_SUCCESS);
    const uint32_t sync = k.rd32(out), sync_obj = k.heap.objects[sync];
    CHECK(!wait_as(k, B, sync, st) && !wait_as(k, A, sync, st));
    CHECK(k.call(ORD_NtSetEvent, {sync, prev}) == X_STATUS_SUCCESS && k.rd32(sync_obj + 4) == 0);
    CHECK(!wait_as(k, A, sync, st));
    CHECK(wait_as(k, B, sync, st) && st == 0);
    CHECK(k.call(ORD_NtSetEvent, {sync, prev}) == X_STATUS_SUCCESS && k.rd32(sync_obj + 4) == 0);
    CHECK(wait_as(k, A, sync, st) && st == 0);
    // Semaphore: one waiter per count released, oldest first.
    CHECK(k.call(ORD_NtCreateSemaphore, {out, 0, 0, 10}) == X_STATUS_SUCCESS);
    const uint32_t sem = k.rd32(out), sem_obj = k.heap.objects[sem];
    CHECK(!wait_as(k, C, sem, st) && !wait_as(k, A, sem, st) && !wait_as(k, B, sem, st));
    CHECK(k.call(ORD_NtReleaseSemaphore, {sem, 2, prev}) == X_STATUS_SUCCESS && k.rd32(prev) == 0);
    CHECK(k.rd32(sem_obj + 4) == 0);
    CHECK(!wait_as(k, B, sem, st));
    CHECK(wait_as(k, C, sem, st) && wait_as(k, A, sem, st));
    CHECK(k.call(ORD_NtReleaseSemaphore, {sem, 1, prev}) == X_STATUS_SUCCESS);
    CHECK(wait_as(k, B, sem, st) && k.rd32(sem_obj + 4) == 0);
    for (uint32_t t : {A, B, C}) CHECK(!k.heap.wait_order.count(t) && !k.heap.waiting_on.count(t) && !k.heap.pulsed.count(t));
    for (uint32_t h : {ev, sync, sem}) CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);

    // A synchronous I/O request waiting for its driver: the scheduler sees
    // the event it waits on, and the completion that sets it is given to it.
    const uint32_t block = k.heap.alloc(24, 16);
    k.wr32(block, 0x00040001u);                        // SynchronizationEvent, not signaled
    k.wr32(block + 16, 0x1234u);                       // the IO_STATUS_BLOCK's status
    XbeHeap::IoSync io;
    io.block = block; io.esp = STACK; io.nargs = 5; io.pending = true;
    k.heap.io_syncs[A].push_back(io);
    auto sync_wait = [&] {
        k.exec.ctx.fs_base = A;
        k.exec.ctx.gp[GP_ESP] = STACK;
        k.wr32(STACK, RET_ADDR);
        k.exec.ctx.eip = hle_stub_addr(HLE_IO_SYNC_WAIT) + 7;
        default_hle_handler(k.exec, HLE_IO_SYNC_WAIT, &k.heap);
        k.exec.ctx.fs_base = FS_BASE;
        return k.exec.ctx.eip == RET_ADDR;
    };
    CHECK(!sync_wait());
    CHECK(k.heap.waiting_on.count(A) && k.heap.waiting_on[A] == std::vector<uint32_t>{block});
    k.wr32(block + 4, 1);                              // IopCompleteRequest sets the event
    k.heap.satisfy_waiters(k.ram.data(), RAM_SIZE, block);
    CHECK(k.rd32(block + 4) == 0 && k.heap.pulsed.count(A));
    CHECK(sync_wait() && k.exec.ctx.gp[GP_EAX] == 0x1234u);
    CHECK(!k.heap.waiting_on.count(A) && !k.heap.pulsed.count(A) && !k.heap.wait_order.count(A));
}

// A relative timeout longer than KeTickCount can count to (INFINITE ms, as
// the Xbox kernel test suite waits for its threads) waits, without a
// deadline that wrapped around to now.
static void test_very_long_timeout(Kernel& k) {
    printf("=== a relative timeout of INFINITE ms does not time out at once ===\n");
    const uint32_t out = SCRATCH + 0xB0, timeout = SCRATCH + 0xB8;
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out);
    const int64_t t = (int64_t)0xFFFFFFFFu * -10000;
    k.wr32(timeout, (uint32_t)t); k.wr32(timeout + 4, (uint32_t)((uint64_t)t >> 32));
    constexpr uint32_t T = 0x00079000u;
    k.exec.ctx.fs_base = T;
    k.exec.ctx.eip = 0x80011100u;
    k.call(ORD_NtWaitForSingleObject, {ev, 0, timeout});
    CHECK(k.exec.ctx.eip == 0x80011100u - 7 && !k.heap.wait_deadline.count(T));   // to be retried
    k.exec.ctx.fs_base = FS_BASE;
    CHECK(k.call(ORD_NtSetEvent, {ev, 0}) == X_STATUS_SUCCESS);
    k.exec.ctx.fs_base = T;
    k.exec.ctx.eip = 0x80011100u;
    CHECK(k.call(ORD_NtWaitForSingleObject, {ev, 0, timeout}) == X_STATUS_SUCCESS && k.exec.ctx.eip == 0x80011100u);
    k.exec.ctx.fs_base = FS_BASE;
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS);
}

static void test_absolute_timeout(Kernel& k) {
    printf("=== absolute waits block until signaled or past system time ===\n");
    constexpr uint32_t out = SCRATCH + 0xB0, timeout = SCRATCH + 0xB8;
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out);
    uint64_t clock = systems::xbox::DEVICE_TICKS_PER_SECOND;
    k.heap.device_clock = &clock;
    const uint64_t now = k.heap.boot_system_time + k.heap.interrupt_time();
    constexpr uint32_t T = 0x00078000u;
    k.exec.ctx.fs_base = T;
    auto wait = [&](uint64_t due) {
        k.wr32(timeout, uint32_t(due));
        k.wr32(timeout+4, uint32_t(due >> 32));
        k.exec.ctx.eip = 0x80011100u;
        return k.call(ORD_NtWaitForSingleObject, {ev, 0, timeout});
    };
    CHECK(wait(0) == 0x102u);
    CHECK(wait(now - 1) == 0x102u);
    CHECK(wait(now) == 0x102u);
    const uint64_t deadline = now + 5'000'000;
    wait(deadline);
    CHECK(k.exec.ctx.eip == 0x80011100u - 7 && k.heap.wait_deadline.count(T));
    clock += systems::xbox::DEVICE_TICKS_PER_SECOND / 2;
    CHECK(wait(deadline) == 0x102u && !k.heap.wait_deadline.count(T));
    wait(deadline + 1);
    CHECK(k.exec.ctx.eip == 0x80011100u - 7 && k.heap.wait_deadline.count(T));
    k.exec.ctx.fs_base = FS_BASE;
    CHECK(k.call(ORD_NtSetEvent, {ev, 0}) == X_STATUS_SUCCESS);
    k.exec.ctx.fs_base = T;
    CHECK(wait(deadline + 1) == X_STATUS_SUCCESS && !k.heap.wait_deadline.count(T));
    k.exec.ctx.fs_base = FS_BASE;
    k.heap.device_clock = nullptr;
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS);
}

// NtSuspendThread stops at MAXIMUM_SUSPEND_COUNT (the Xbox kernel test suite).
static void test_suspend_count_limit(Kernel& k) {
    printf("=== NtSuspendThread: STATUS_SUSPEND_COUNT_EXCEEDED past 0x7F ===\n");
    constexpr uint32_t H = 0x7777u;                     // a thread handle (of no running thread)
    const uint32_t prev = SCRATCH + 0xC0;
    k.heap.thread_fs[H] = 0;
    for (uint32_t i = 0; i < 0x7F; ++i) CHECK(k.call(ORD_NtSuspendThread, {H, prev}) == X_STATUS_SUCCESS && k.rd32(prev) == i);
    CHECK(k.call(ORD_NtSuspendThread, {H, prev}) == 0xC000004Au && k.pops == 2);
    CHECK(k.heap.thread_suspend[H] == 0x7F);
    k.heap.thread_suspend.erase(H);
    k.heap.thread_fs.erase(H);
}

// Xbox critical sections: {KEVENT, LockCount, RecursionCount, OwningThread};
// a thread that finds one owned waits until the owner's last leave.
static void test_critical_sections(Kernel& k) {
    printf("=== critical sections: the Xbox layout, a contended enter waits ===\n");
    constexpr uint32_t A = 0x0007A000u, B = 0x0007C000u, CS = SCRATCH + 0x100;
    for (uint32_t t : {A, B}) k.wr32(t + xboxkrnl::kpcr::CURRENT_THREAD, t + 0x800);
    auto call_as = [&](uint32_t fs, uint32_t ord) {
        k.exec.ctx.fs_base = fs;
        k.exec.ctx.eip = 0x80011100u;
        k.call(ord, {CS});
        k.exec.ctx.fs_base = FS_BASE;
        return k.exec.ctx.eip != 0x80011100u - 7;          // completed (else retried)
    };
    k.call(ORD_RtlInitializeCriticalSection, {CS});
    CHECK(k.rd32(CS) == 0x00040001u && (int32_t)k.rd32(CS + 0x10) == -1 && k.rd32(CS + 0x14) == 0 && k.rd32(CS + 0x18) == 0);
    CHECK(call_as(A, ORD_RtlEnterCriticalSection) && call_as(A, ORD_RtlEnterCriticalSection));
    CHECK(k.rd32(CS + 0x10) == 1 && k.rd32(CS + 0x14) == 2 && k.rd32(CS + 0x18) == A + 0x800);
    CHECK(!call_as(B, ORD_RtlEnterCriticalSection) && k.rd32(CS + 0x10) == 2);
    CHECK(!call_as(B, ORD_RtlEnterCriticalSection) && k.rd32(CS + 0x10) == 2);   // a retry does not count again
    CHECK(call_as(A, ORD_RtlLeaveCriticalSection) && k.rd32(CS + 0x18) == A + 0x800);
    CHECK(call_as(A, ORD_RtlLeaveCriticalSection) && k.rd32(CS + 0x18) == 0 && k.heap.pulsed.count(B));
    CHECK(call_as(B, ORD_RtlEnterCriticalSection));
    CHECK(k.rd32(CS + 0x10) == 0 && k.rd32(CS + 0x14) == 1 && k.rd32(CS + 0x18) == B + 0x800 && k.rd32(CS + 4) == 0);
    k.exec.ctx.fs_base = A;
    CHECK(k.call(ORD_RtlTryEnterCriticalSection, {CS}) == 0);
    k.exec.ctx.fs_base = FS_BASE;
    CHECK(call_as(B, ORD_RtlLeaveCriticalSection) && (int32_t)k.rd32(CS + 0x10) == -1);
    // Critical regions: KTHREAD.KernelApcDisable.
    k.exec.ctx.fs_base = A;
    k.call(ORD_KeEnterCriticalRegion, {});
    CHECK(k.rd32(A + 0x800 + 0x68) == 0xFFFFFFFFu);
    k.call(ORD_KeLeaveCriticalRegion, {});
    CHECK(k.rd32(A + 0x800 + 0x68) == 0);
    k.exec.ctx.fs_base = FS_BASE;
}

static void test_named_objects(Kernel& k) {
    printf("=== named objects: create, open, ObOpenObjectByName ===\n");
    constexpr uint32_t NAME_EXISTS = 0x40000000u, NAME_COLLISION = 0xC0000035u, TYPE_MISMATCH = 0xC0000024u,
                       NAME_NOT_FOUND = 0xC0000034u, NAME_INVALID = 0xC0000033u, OBJ_OPENIF = 0x80u;
    const uint32_t out = SCRATCH + 0x90, prev = SCRATCH + 0x94;
    // XAPI's CreateEvent: relative to ObWin32NamedObjectsDirectory(), OBJ_OPENIF.
    uint32_t oa = object_attributes(k, "GameReady");
    k.wr32(oa, 0xFFFFFFFCu); k.wr32(oa + 8, 0x40 | OBJ_OPENIF);
    CHECK(k.call(ORD_NtCreateEvent, {out, oa, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out);
    // The same name (any case) opens the same event.
    oa = object_attributes(k, "gameready");
    k.wr32(oa, 0xFFFFFFFCu); k.wr32(oa + 8, 0x40 | OBJ_OPENIF);
    CHECK(k.call(ORD_NtCreateEvent, {out, oa, 1, 0}) == NAME_EXISTS && k.pops == 4);
    const uint32_t ev2 = k.rd32(out);
    CHECK(ev2 != ev && k.heap.objects[ev2] == k.heap.objects[ev]);
    CHECK(k.call(ORD_NtSetEvent, {ev2, prev}) == X_STATUS_SUCCESS);
    uint32_t st = 0;
    CHECK(wait_as(k, FS_BASE, ev, st) && st == 0);
    // Without OBJ_OPENIF the name collides; another kind of object mismatches.
    k.wr32(oa + 8, 0x40);
    CHECK(k.call(ORD_NtCreateEvent, {out, oa, 0, 0}) == NAME_COLLISION);
    k.wr32(oa + 8, 0x40 | OBJ_OPENIF);
    CHECK(k.call(ORD_NtCreateSemaphore, {out, oa, 0, 1}) == TYPE_MISMATCH && k.pops == 4);
    // ObOpenObjectByName(ObjectAttributes, ObjectType, ParseContext, Handle).
    const uint32_t event_type = KDATA_BASE + KDATA_OFF_ExEventObjectType;
    CHECK(k.call(ORD_ObOpenObjectByName, {oa, event_type, 0, out}) == X_STATUS_SUCCESS && k.pops == 4);
    CHECK(k.heap.objects[k.rd32(out)] == k.heap.objects[ev]);
    CHECK(k.call(ORD_ObOpenObjectByName, {oa, 0, 0, out}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_ObOpenObjectByName, {oa, KDATA_BASE + KDATA_OFF_ExMutantObjectType, 0, out}) == TYPE_MISMATCH);
    CHECK(k.rd32(out) == 0);
    oa = object_attributes(k, "Nobody");
    k.wr32(oa, 0xFFFFFFFCu);
    CHECK(k.call(ORD_ObOpenObjectByName, {oa, event_type, 0, out}) == NAME_NOT_FOUND);
    // An absolute name has no root; a relative one needs one.
    oa = object_attributes(k, "NoRoot");
    CHECK(k.call(ORD_NtCreateMutant, {out, oa, 0}) == NAME_INVALID && k.pops == 3);
    // Unnamed objects are never found by name.
    CHECK(k.call(ORD_NtCreateMutant, {out, 0, 0}) == X_STATUS_SUCCESS);
    // The name goes with the object's last handle.
    oa = object_attributes(k, "GameReady");
    k.wr32(oa, 0xFFFFFFFCu); k.wr32(oa + 8, 0x40 | OBJ_OPENIF);
    std::vector<uint32_t> handles;
    for (const auto& [h, o] : k.heap.objects) if (o == k.heap.objects[ev]) handles.push_back(h);
    for (uint32_t h : handles) CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_ObOpenObjectByName, {oa, 0, 0, out}) == NAME_NOT_FOUND);
    CHECK(k.call(ORD_NtCreateSemaphore, {out, oa, 0, 1}) == X_STATUS_SUCCESS);   // the name is free again
}

static void test_query_name_classes(Kernel& k) {
    printf("=== NtQueryInformationFile: name, all, attribute tag ===\n");
    constexpr uint32_t BUFFER_OVERFLOW = 0x80000005u, INVALID_PARAMETER = 0xC000000Du;
    const uint32_t h = open_media_file(k), iosb = SCRATCH + 8, info = SCRATCH + 0x400;
    // FileNameInformation: the name on the volume.
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 64, 9}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info) == 9 && memcmp(k.mem + info + 4, "\\file.bin", 9) == 0);
    CHECK(k.rd32(iosb + 4) == 13);
    // Too small for the name: what fits, STATUS_BUFFER_OVERFLOW.
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 8, 9}) == BUFFER_OVERFLOW);
    CHECK(k.rd32(info) == 9 && k.rd32(iosb) == BUFFER_OVERFLOW && k.rd32(iosb + 4) == 8);
    // FileAllInformation: Standard at 40 (EndOfFile 10), Access at 76, Position
    // at 80, the name at 96.
    const uint32_t pos = SCRATCH + 0x10;
    k.wr32(pos, 3); k.wr32(pos + 4, 0);
    CHECK(k.call(ORD_NtSetInformationFile, {h, iosb, pos, 8, 14}) == X_STATUS_SUCCESS);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 128, 18}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info + 48) == 10 && k.rd32(info + 76) == 0x80000000u && k.rd32(info + 80) == 3);
    CHECK(k.rd32(info + 96) == 9 && memcmp(k.mem + info + 100, "\\file.bin", 9) == 0);
    CHECK(k.rd32(iosb + 4) == 109);
    // FileAttributeTagInformation; no short names or streams on FATX.
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 8, 35}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(info) == 0x01 /*READONLY: the media*/ && k.rd32(info + 4) == 0);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 64, 21}) == INVALID_PARAMETER);
    CHECK(k.call(ORD_NtQueryInformationFile, {h, iosb, info, 64, 22}) == INVALID_PARAMETER);
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_SUCCESS);
    // Closing again, or closing a pseudo-handle: not in the handle table.
    CHECK(k.call(ORD_NtClose, {h}) == X_STATUS_INVALID_HANDLE && k.pops == 1);
    CHECK(k.call(ORD_NtClose, {XbeHeap::CURRENT_THREAD}) == X_STATUS_INVALID_HANDLE);
}

// With a kernel image, titles hold the object type exports at their kernel
// addresses (0x8001xxxx): ObReferenceObjectByHandle and ObOpenObjectByName
// take those as well as the RAM addresses.
static void test_kernel_image_types(Kernel& k) {
    printf("=== object types at kernel image addresses ===\n");
    const uint32_t out = SCRATCH + 0x500;
    const uint32_t saved = KIMAGE_PA;
    KIMAGE_PA = KDATA_BASE - KIMAGE_OFF_DATA;      // KDATA where the image's .data is
    const uint32_t ev_type = hle_guest_addr(KDATA_BASE + KDATA_OFF_ExEventObjectType);
    const uint32_t mu_type = hle_guest_addr(KDATA_BASE + KDATA_OFF_ExMutantObjectType);
    CHECK(ev_type >= KIMAGE_VA && hle_ram_addr(ev_type) == KDATA_BASE + KDATA_OFF_ExEventObjectType);
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out), obj = k.heap.objects[ev];
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {ev, ev_type, out}) == X_STATUS_SUCCESS && k.rd32(out) == obj);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {ev, mu_type, out}) == 0xC0000024u);
    k.fastcall(ORD_ObfDereferenceObject, obj);
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS);
    KIMAGE_PA = saved;
}

// Facts from the Xbox kernel test suite (a console's results).
static void test_object_types_and_headers(Kernel& k) {
    printf("=== object types: their procedures and tags; OBJECT_HEADER of each object ===\n");
    init_kernel_data(k.ram.data());
    const uint32_t ev_type = KDATA_ExEventObjectType(), mu_type = KDATA_ExMutantObjectType();
    CHECK(k.rd32(ev_type + obtype::ALLOCATE) == kernel_export_addr(ORD_ExAllocatePoolWithTag));
    CHECK(k.rd32(ev_type + obtype::FREE) == kernel_export_addr(ORD_ExFreePool));
    CHECK(k.rd32(ev_type + obtype::POOL_TAG) == 0x76657645u && k.rd32(ev_type + obtype::DELETE_PROC) == 0);
    CHECK(k.rd32(mu_type + obtype::DELETE_PROC) != 0 && k.rd32(mu_type + obtype::POOL_TAG) == 0x6174754Du);
    CHECK(k.rd32(KDATA_IoFileObjectType() + obtype::DEFAULT_OBJECT) == 0x38);
    CHECK(k.rd32(KDATA_IoDeviceObjectType() + obtype::PARSE) != 0);
    // IdexChannelObject's device queue: an empty list (Midtown Madness 3 walks it).
    const uint32_t idex_queue = hle_guest_addr(KDATA_IdexChannelObject() + 0x28);
    CHECK(k.rd32(KDATA_IdexChannelObject() + 0x28) == idex_queue && k.rd32(KDATA_IdexChannelObject() + 0x2C) == idex_queue);
    // Every object this kernel creates has an OBJECT_HEADER naming its type.
    const uint32_t out = SCRATCH + 0x500;
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out), obj = k.heap.objects[ev];
    CHECK(k.rd32(obj - 0x10 + 8) == ev_type);
    CHECK(k.call(ORD_NtCreateMutant, {out, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t mu = k.rd32(out);
    CHECK(k.rd32(k.heap.objects[mu] - 0x10 + 8) == mu_type);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {mu, ev_type, out}) == 0xC0000024u);
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS && k.call(ORD_NtClose, {mu}) == X_STATUS_SUCCESS);
    // MmIsAddressValid: the kernel's views of RAM too.
    CHECK(k.call(ORD_MmIsAddressValid, {0x80000000u + SCRATCH}) == 1 && k.call(ORD_MmIsAddressValid, {0xEFFFF000u}) == 0);
}

static void test_read_write_locks(Kernel& k) {
    printf("=== read/write locks: the ERWLOCK counts, a contended acquire waits ===\n");
    constexpr uint32_t A = 0x0007A000u, B = 0x0007C000u, L = SCRATCH + 0x600;
    auto call_as = [&](uint32_t fs, uint32_t ord) {
        k.exec.ctx.fs_base = fs;
        k.exec.ctx.eip = 0x80011100u;
        k.call(ord, {L});
        k.exec.ctx.fs_base = FS_BASE;
        return k.exec.ctx.eip != 0x80011100u - 7;          // completed (else retried)
    };
    auto counts = [&](int32_t lock, uint32_t ww, uint32_t rw, uint32_t re) {
        return (int32_t)k.rd32(L) == lock && k.rd32(L + 4) == ww && k.rd32(L + 8) == rw && k.rd32(L + 12) == re;
    };
    k.call(ORD_ExInitializeReadWriteLock, {L});
    CHECK(counts(-1, 0, 0, 0) && k.mem[L + 0x10] == 1 && k.mem[L + 0x20] == 5);
    CHECK(call_as(A, ORD_ExAcquireReadWriteLockExclusive) && counts(0, 0, 0, 0));
    CHECK(!call_as(B, ORD_ExAcquireReadWriteLockExclusive) && counts(1, 1, 0, 0));
    CHECK(!call_as(B, ORD_ExAcquireReadWriteLockExclusive) && counts(1, 1, 0, 0));   // a retry counts once
    CHECK(call_as(A, ORD_ExReleaseReadWriteLock) && counts(0, 0, 0, 0));
    CHECK(call_as(B, ORD_ExAcquireReadWriteLockExclusive));                        // B owns it now
    CHECK(call_as(B, ORD_ExReleaseReadWriteLock) && counts(-1, 0, 0, 0));
    CHECK(call_as(A, ORD_ExAcquireReadWriteLockShared) && counts(0, 0, 0, 1));
    CHECK(call_as(B, ORD_ExAcquireReadWriteLockShared) && counts(1, 0, 0, 2));      // readers share it
    CHECK(call_as(A, ORD_ExReleaseReadWriteLock) && call_as(B, ORD_ExReleaseReadWriteLock) && counts(-1, 0, 0, 0));
}

static void test_symbolic_link_status(Kernel& k) {
    printf("=== IoCreateSymbolicLink / IoDeleteSymbolicLink status codes ===\n");
    const uint32_t s1 = SCRATCH + 0x700, s2 = SCRATCH + 0x708, b1 = SCRATCH + 0x710, b2 = SCRATCH + 0x760;
    auto str = [&](uint32_t s, uint32_t b, const char* text) {
        const uint32_t len = (uint32_t)strlen(text);
        memcpy(k.mem + b, text, len);
        k.wr32(s, len | (len + 1) << 16); k.wr32(s + 4, b);
        return s;
    };
    auto create = [&](const char* link, const char* dev) {
        return k.call(ORD_IoCreateSymbolicLink, {link ? str(s1, b1, link) : 0, str(s2, b2, dev)});
    };
    CHECK(create("\\xkts", "\\Device\\Harddisk0\\Partition5") == 0);
    CHECK(create("\\xkts", "\\Device\\Harddisk0\\Partition5") == 0xC0000035u);       // collision
    CHECK(k.call(ORD_IoDeleteSymbolicLink, {str(s1, b1, "\\xkts")}) == 0);
    CHECK(k.call(ORD_IoDeleteSymbolicLink, {str(s1, b1, "\\xkts")}) == 0xC0000034u);
    CHECK(k.call(ORD_IoDeleteSymbolicLink, {0}) == 0xC0000033u);
    CHECK(create(nullptr, "\\Device\\Harddisk0\\Partition5") == 0);
    CHECK(create("xkts", "\\Device\\Harddisk0\\Partition5") == 0xC0000033u);
    CHECK(create("\\xkts\\bad", "\\Device\\Harddisk0\\Partition5") == 0xC000003Au);
    CHECK(create("\\Device\\Harddisk0\\Partition5", "\\Device\\Harddisk0\\Partition5") == 0xC000003Au);
    CHECK(create("\\xkts", "Device\\Harddisk0\\Partition5") == 0xC000000Du);
    CHECK(create("\\xkts", "\\Device\\Hardd:sk0\\Partition5") == 0xC000000Du);
    CHECK(create("\\xkts", "\\Device\\Harddisk0\\Partition5\\none") == 0xC0000034u);
    CHECK(create("\\xkts", "\\Device\\Harddisk0\\Partition5\\") == 0);
    CHECK(k.call(ORD_IoDeleteSymbolicLink, {str(s1, b1, "\\xkts")}) == 0);
}

static void test_des(Kernel& k) {
    printf("=== XcKeyTable / XcBlockCrypt / XcBlockCryptCBC: DES and triple DES ===\n");
    const uint32_t key = SCRATCH + 0x800, table = SCRATCH + 0x900, in = SCRATCH + 0x880, out = SCRATCH + 0x890;
    const uint32_t fb = SCRATCH + 0x8A0;
    // FIPS 46-3 worked example: key 133457799BBCDFF1, 0123456789ABCDEF -> 85E813540F0AB405.
    const uint8_t k1[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    const uint8_t p[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    const uint8_t c[8] = {0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05};
    for (int i = 0; i < 3; ++i) memcpy(k.mem + key + 8 * i, k1, 8);
    memcpy(k.mem + in, p, 8);
    k.call(ORD_XcKeyTable, {0, table, key});
    CHECK(k.pops == 3);
    k.call(ORD_XcBlockCrypt, {0, out, in, table, 1});
    CHECK(k.pops == 5 && memcmp(k.mem + out, c, 8) == 0);
    k.call(ORD_XcBlockCrypt, {0, out, out, table, 0});
    CHECK(memcmp(k.mem + out, p, 8) == 0);
    // The round keys' layout (hle_des.hpp): bytes 0-3 hold six bits each at
    // bits 2-7; bytes 4-7, as a word, six-bit groups rotated left by four.
    for (uint32_t r = 0; r < 16; ++r) {
        for (uint32_t i = 0; i < 4; ++i) CHECK((k.mem[table + 8 * r + i] & 0x03) == 0);
        const uint32_t w = k.rd32(table + 8 * r + 4), unrotated = (w >> 4) | (w << 28);
        CHECK((unrotated & 0x03030303u) == 0);
    }
    // Triple DES with one key three times is DES.
    k.call(ORD_XcKeyTable, {1, table, key});
    k.call(ORD_XcBlockCrypt, {1, out, in, table, 1});
    CHECK(memcmp(k.mem + out, c, 8) == 0);
    // CBC: a zero IV's first block is the block cipher's; the feedback ends on it.
    memset(k.mem + fb, 0, 8);
    k.call(ORD_XcBlockCryptCBC, {0, 8, out, in, table, 1, fb});
    CHECK(k.pops == 7 && memcmp(k.mem + out, c, 8) == 0 && memcmp(k.mem + fb, c, 8) == 0);
    memset(k.mem + fb, 0, 8);
    k.call(ORD_XcBlockCryptCBC, {0, 8, out, out, table, 0, fb});
    CHECK(memcmp(k.mem + out, p, 8) == 0);
}

static void test_reference_counts(Kernel& k) {
    printf("=== object reference counts ===\n");
    const uint32_t out = SCRATCH + 0x500, prev = SCRATCH + 0x504;
    constexpr uint32_t A = 0x00076000u;
    uint32_t st = 0;
    // A handle holds one reference; ObReferenceObjectByHandle adds one.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t ev = k.rd32(out), obj = k.heap.objects[ev];
    CHECK(k.heap.refs[obj] == 1);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {ev, KDATA_BASE + KDATA_OFF_ExEventObjectType, out}) == X_STATUS_SUCCESS);
    CHECK(k.rd32(out) == obj && k.heap.refs[obj] == 2);
    CHECK(k.call(ORD_ObReferenceObjectByHandle, {ev, KDATA_BASE + KDATA_OFF_ExMutantObjectType, out}) == 0xC0000024u);
    CHECK(k.heap.refs[obj] == 2);
    k.fastcall(ORD_ObfReferenceObject, obj);
    CHECK(k.heap.refs[obj] == 3);
    CHECK(k.call(ORD_ObReferenceObjectByPointer, {obj, KDATA_BASE + KDATA_OFF_ExEventObjectType}) == X_STATUS_SUCCESS);
    CHECK(k.pops == 2 && k.heap.refs[obj] == 4);
    // Closing the handle drops its reference; the object lives on.
    CHECK(k.call(ORD_NtClose, {ev}) == X_STATUS_SUCCESS && k.heap.refs[obj] == 3);
    // ObOpenObjectByPointer gives a handle back; a null type is a mismatch
    // (the Xbox kernel compares the header's type).
    CHECK(k.call(ORD_ObOpenObjectByPointer, {obj, 0, out}) == 0xC0000024u && k.pops == 3 && k.rd32(out) == 0);
    CHECK(k.call(ORD_ObReferenceObjectByPointer, {obj, 0}) == 0xC0000024u && k.heap.refs[obj] == 3);
    CHECK(k.call(ORD_ObOpenObjectByPointer, {obj, KDATA_BASE + KDATA_OFF_ExEventObjectType, out}) == X_STATUS_SUCCESS);
    const uint32_t h2 = k.rd32(out);
    CHECK(k.heap.objects[h2] == obj && k.heap.refs[obj] == 4);
    // The counts are in the OBJECT_HEADER too (PointerCount, HandleCount).
    CHECK(k.rd32(obj - 0x10) == 4 && k.rd32(obj - 0x0C) == 1);
    CHECK(k.call(ORD_NtClose, {h2}) == X_STATUS_SUCCESS);
    for (int i = 0; i < 2; ++i) k.fastcall(ORD_ObfDereferenceObject, obj);
    CHECK(k.heap.refs[obj] == 1);
    k.fastcall(ORD_ObfDereferenceObject, obj);          // the last reference: freed
    CHECK(!k.heap.refs.count(obj) && k.heap.allocation_size(obj) == 0);

    // A waited object is kept alive: the wait holds it although its only
    // handle is closed, and it is freed when the wait completes.
    CHECK(k.call(ORD_NtCreateEvent, {out, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t w = k.rd32(out), wobj = k.heap.objects[w];
    CHECK(!wait_as(k, A, w, st) && k.heap.refs[wobj] == 2);
    CHECK(k.call(ORD_NtClose, {w}) == X_STATUS_SUCCESS && k.heap.refs[wobj] == 1);
    CHECK(!wait_as(k, A, w, st));                        // still waiting, on the held object
    k.wr32(wobj + 4, 1);                                 // signaled (by a pointer the guest kept)
    CHECK(wait_as(k, A, w, st) && st == 0);
    CHECK(!k.heap.refs.count(wobj) && !k.heap.wait_objects.count(A));

    // A thread object outlives its handle while the thread runs.
    CHECK(k.call(ORD_PsCreateSystemThreadEx, {out, 0, 0x4000, 0, 0, 0x11000, 0, 0, 0, 0}) == X_STATUS_SUCCESS);
    const uint32_t th = k.rd32(out), tobj = k.heap.objects[th];
    CHECK(k.heap.refs[tobj] == 2);
    CHECK(k.call(ORD_NtClose, {th}) == X_STATUS_SUCCESS && k.heap.refs[tobj] == 1);
    k.heap.signal_thread_object(k.ram.data(), (uint32_t)k.ram.size(), th);       // the thread exits
    CHECK(!k.heap.refs.count(tobj));
    (void)prev;
}

static void test_xe_sections(Kernel& k, const fsys::path& xbe) {
    printf("=== XeLoadSection / XeUnloadSection ===\n");
    constexpr uint32_t INVALID_PARAMETER = 0xC000000Du;
    // An XBE whose section data is "SECTION!" at file offset 0x100.
    {
        std::string file(0x100, '\0');
        file += "SECTION!";
        std::ofstream(xbe, std::ios::binary) << file;
    }
    k.heap.set_xbe_path(xbe.string());
    // XBEIMAGE_SECTION: Flags, VirtualAddress, VirtualSize, FileAddress,
    // FileSize, SectionName, SectionReferenceCount, HeadReferenceCount*,
    // TailReferenceCount*.
    const uint32_t sec = SCRATCH + 0x600, head = SCRATCH + 0x640, tail = SCRATCH + 0x642, va = 0x00200000u;
    k.wr32(sec, 0); k.wr32(sec + 4, va); k.wr32(sec + 8, 0x20); k.wr32(sec + 0xC, 0x100); k.wr32(sec + 0x10, 8);
    k.wr32(sec + 0x18, 0); k.wr32(sec + 0x1C, head); k.wr32(sec + 0x20, tail); k.wr32(head, 0);
    memset(k.mem + va, 0xCC, 0x40);
    // The first load reads the section: its data, zeros to VirtualSize.
    CHECK(k.call(ORD_XeLoadSection, {sec}) == X_STATUS_SUCCESS && k.pops == 1);
    CHECK(memcmp(k.mem + va, "SECTION!", 8) == 0 && k.mem[va + 8] == 0 && k.mem[va + 0x1F] == 0);
    CHECK(k.mem[va + 0x20] == 0xCC);                                    // past VirtualSize
    CHECK(k.rd32(sec + 0x18) == 1 && (k.rd32(head) & 0xFFFF) == 1 && (k.rd32(head) >> 16) == 1);
    // Later loads only count; unloads count down and keep the contents.
    k.mem[va] = 'X';
    CHECK(k.call(ORD_XeLoadSection, {sec}) == X_STATUS_SUCCESS && k.rd32(sec + 0x18) == 2 && k.mem[va] == 'X');
    CHECK(k.call(ORD_XeUnloadSection, {sec}) == X_STATUS_SUCCESS && k.pops == 1 && k.rd32(sec + 0x18) == 1);
    CHECK(k.call(ORD_XeUnloadSection, {sec}) == X_STATUS_SUCCESS && k.rd32(sec + 0x18) == 0);
    CHECK(k.rd32(head) == 0 && k.mem[va] == 'X');
    CHECK(k.call(ORD_XeUnloadSection, {sec}) == INVALID_PARAMETER);
    // Loaded again: read afresh (an overlay switched back in).
    CHECK(k.call(ORD_XeLoadSection, {sec}) == X_STATUS_SUCCESS && k.mem[va] == 'S');
}

static void test_dpc_and_interrupt_removal(Kernel& k) {
    printf("=== KeInsertQueueDpc, KeRemoveQueueDpc, KeIsExecutingDpc, KeDisconnectInterrupt ===\n");
    // While a DPC routine is active (KPCR + 0x58) a DPC is queued (Inserted
    // set, its arguments stored); inserted again: FALSE.  KeRemoveQueueDpc
    // takes it off the queue.  (Xbox kernel test suite.)
    const uint32_t dpc = SCRATCH + 0x700, active = FS_BASE + KPCR_DPC_ROUTINE_ACTIVE;
    memset(k.mem + dpc, 0, 0x20);                 // a fresh KDPC (KeInitializeDpc)
    k.wr32(dpc + 0x0C, 0x00012000u);                     // DeferredRoutine
    k.wr32(dpc + 0x10, 0x00000077u);                     // DeferredContext
    k.wr32(active, 1);
    CHECK(k.call(121, {}) == 1);
    CHECK(k.call(ORD_KeInsertQueueDpc, {dpc, 1, 2}) == 1 && k.heap.pending_dpcs.size() == 1);
    CHECK(k.mem[dpc + 2] == 1 && k.rd32(dpc + 0x14) == 1 && k.rd32(dpc + 0x18) == 2);
    CHECK(k.call(ORD_KeInsertQueueDpc, {dpc, 3, 4}) == 0 && k.rd32(dpc + 0x14) == 1 && k.heap.pending_dpcs.size() == 1);
    CHECK(k.call(ORD_KeRemoveQueueDpc, {dpc}) == 1 && k.pops == 1 && k.heap.pending_dpcs.empty() && k.mem[dpc + 2] == 0);
    CHECK(k.call(ORD_KeRemoveQueueDpc, {dpc}) == 0);
    // A KDPC or KTIMER whose RAM lies at addresses the XBE image's remap
    // covers (here a contiguous-view object over [0x200000, + 64 KB)) is
    // set up in that RAM: its physical address is not an image address.
    {
        const uint32_t remap_pages[16] = {};
        const uint32_t ram_was = k.exec.ctx.ram_size;
        k.exec.ctx.ram_size = RAM_SIZE;
        k.exec.ctx.unpaged_aliases = true;
        k.exec.ctx.remap_va = 0x00200000u;
        k.exec.ctx.remap_size = 0x10000u;
        k.exec.ctx.remap_map = remap_pages;
        k.call(ORD_KeInitializeDpc, {0x80200100u, 0x00012000u, 0x55u});
        CHECK(k.ram[0x200100] == 19 && k.rd32(0x80200100u + 0x0C) == 0x00012000u && k.rd32(0x80200100u + 0x10) == 0x55u);
        k.call(ORD_KeInitializeTimerEx, {0x80200200u, 1});
        CHECK(k.ram[0x200200] == 9 && k.rd32(0x80200200u + 8) == 0x80200208u);
        k.exec.ctx.remap_size = 0;
        k.exec.ctx.remap_va = 0;
        k.exec.ctx.remap_map = nullptr;
        k.exec.ctx.unpaged_aliases = false;
        k.exec.ctx.ram_size = ram_was;
    }
    // From a thread with no DPC active, it runs at once: Routine(Dpc,
    // Context, Arg1, Arg2) returning to HLE_DPC_RETURN, which returns TRUE.
    k.wr32(active, 0);
    k.wr32(STACK, RET_ADDR); k.wr32(STACK + 4, dpc); k.wr32(STACK + 8, 5); k.wr32(STACK + 12, 6);
    k.exec.ctx.gp[GP_ESP] = STACK;
    k.exec.ctx.halted = false;
    default_hle_handler(k.exec, ORD_KeInsertQueueDpc, &k.heap);
    const uint32_t esp = k.exec.ctx.gp[GP_ESP];
    // It runs at DISPATCH_LEVEL; the caller's IRQL is kept below the frame.
    CHECK(k.exec.ctx.eip == 0x00012000u && k.rd32(active) == 1 && k.heap.pending_dpcs.empty() && k.mem[dpc + 2] == 0);
    CHECK(k.rd32(esp) == hle_stub_addr(HLE_DPC_RETURN) && k.rd32(esp + 4) == dpc && k.rd32(esp + 8) == 0x77 &&
          k.rd32(esp + 12) == 5 && k.rd32(esp + 16) == 6 && k.rd32(esp + 20) == 0 && k.rd32(esp + 24) == RET_ADDR);
    CHECK(k.mem[FS_BASE + KPCR_IRQL] == 2);
    k.exec.ctx.gp[GP_ESP] = esp + 20;                    // the routine returned (stdcall, 4 arguments)
    default_hle_handler(k.exec, HLE_DPC_RETURN, &k.heap);
    CHECK(k.exec.ctx.gp[GP_EAX] == 1 && k.rd32(active) == 0 && k.rd32(k.exec.ctx.gp[GP_ESP]) == RET_ADDR);
    CHECK(k.mem[FS_BASE + KPCR_IRQL] == 0);
    CHECK(!k.exec.ctx.halted);
    // At DISPATCH_LEVEL it is queued and the DISPATCH interrupt requested;
    // lowering the IRQL below it ends the thread's run (run_step runs it).
    k.mem[FS_BASE + KPCR_IRQL] = 2;
    CHECK(k.call(ORD_KeInsertQueueDpc, {dpc, 7, 8}) == 1 && k.heap.pending_dpcs.size() == 1 && k.mem[dpc + 2] == 1);
    CHECK(hle_irql_pending(k.exec) == 4u);
    k.fastcall(ORD_KfLowerIrql, 1);
    CHECK(k.mem[FS_BASE + KPCR_IRQL] == 1 && k.exec.ctx.halted && k.heap.irql_exit && hle_irql_pending(k.exec) == 0);
    k.exec.ctx.halted = false; k.heap.irql_exit = false;
    CHECK(k.call(ORD_KeRemoveQueueDpc, {dpc}) == 1);
    k.mem[FS_BASE + KPCR_IRQL] = 0;
    // KeDisconnectInterrupt: the ISR is no longer connected.
    const uint32_t intr = SCRATCH + 0x740;
    memset(k.mem + intr, 0, 0x20);
    k.wr32(intr, 0x00013000u); k.wr32(intr + 4, 0x1234); k.wr32(intr + 8, 3);   // routine, context, bus level
    k.mem[intr + 0x10] = 0;                                                         // not connected
    CHECK(k.call(ORD_KeConnectInterrupt, {intr}) == 1 && k.heap.isrs.count(3) && k.mem[intr + 0x10] == 1);
    CHECK(k.call(ORD_KeConnectInterrupt, {intr}) == 0);                             // connected already
    CHECK(k.call(ORD_KeDisconnectInterrupt, {intr}) == 1 && k.pops == 1 && !k.heap.isrs.count(3));
    CHECK(k.call(ORD_KeDisconnectInterrupt, {intr}) == 0);
}

static void test_interrupt_vector(Kernel& k) {
    printf("=== HalGetInterruptVector ===\n");
    // Vector 0x30 + level, IRQL 26 - level; the IRQL is one byte (KIRQL):
    // the bytes after it are left alone.
    const uint32_t irql_out = SCRATCH + 0x780;
    k.wr32(irql_out, 0xAAAAAAAAu);
    CHECK(k.call(ORD_HalGetInterruptVector, {14, irql_out}) == 0x3E && k.pops == 2 && k.rd32(irql_out) == 0xAAAAAA0Cu);
    CHECK(k.call(ORD_HalGetInterruptVector, {3, irql_out}) == 0x33 && k.rd32(irql_out) == 0xAAAAAA17u);
    CHECK(k.call(ORD_HalGetInterruptVector, {27, irql_out}) == 0 && k.pops == 2 && k.rd32(irql_out) == 0xAAAAAA17u);
}

static void test_irql(Kernel& k) {
    printf("=== IRQL: raise/lower, software interrupts, interrupt vectors, KeSynchronizeExecution ===\n");
    // The IRQL is the KPCR's Irql byte; raising returns the old one.
    k.mem[FS_BASE + KPCR_IRQL] = 0;
    CHECK(k.call(ORD_KeGetCurrentIrql, {}) == 0);
    k.exec.ctx.gp[GP_ECX] = 2;
    CHECK(k.call(ORD_KfRaiseIrql, {}) == 0 && k.mem[FS_BASE + KPCR_IRQL] == 2);
    CHECK(k.call(ORD_KeRaiseIrqlToDpcLevel, {}) == 2 && k.call(130, {}) == 2 && k.mem[FS_BASE + KPCR_IRQL] == 28);
    // A software interrupt requested while masked stays pending until the
    // IRQL goes below it; one cleared before is not taken.
    k.fastcall(48, 1);
    k.fastcall(48, 2);
    CHECK(hle_irql_pending(k.exec) == 6u);
    k.fastcall(38, 2);
    CHECK(hle_irql_pending(k.exec) == 2u);
    k.fastcall(ORD_KfLowerIrql, 2);
    CHECK(k.mem[FS_BASE + KPCR_IRQL] == 2 && hle_irql_pending(k.exec) == 2u && !k.exec.ctx.halted);
    k.fastcall(ORD_KiUnlockDispatcherDatabase, 0);       // the APC interrupt is dismissed (no run exit)
    CHECK(k.mem[FS_BASE + KPCR_IRQL] == 0 && hle_irql_pending(k.exec) == 0 && !k.exec.ctx.halted);
    // A device interrupt held at its IRQL ends the run when unmasked.
    k.mem[FS_BASE + KPCR_IRQL] = 20;
    hle_set_irql_pending(k.exec, 1u << 12);
    k.fastcall(ORD_KfLowerIrql, 12);
    CHECK(!k.exec.ctx.halted && hle_irql_pending(k.exec) == 1u << 12);
    k.fastcall(ORD_KfLowerIrql, 11);
    CHECK(k.exec.ctx.halted && k.heap.irql_exit && hle_irql_pending(k.exec) == 0);
    k.exec.ctx.halted = false; k.heap.irql_exit = false;
    k.mem[FS_BASE + KPCR_IRQL] = 0;
    // KeSynchronizeExecution: the routine runs at the interrupt's IRQL with
    // its context and returns to HLE_SYNC_RETURN, which gives its result
    // back with the caller's IRQL.
    const uint32_t intr = SCRATCH + 0x7C0;
    memset(k.mem + intr, 0, 0x20);
    k.mem[intr + 0x0C] = 12;
    k.wr32(STACK, RET_ADDR); k.wr32(STACK + 4, intr); k.wr32(STACK + 8, 0x00014000u); k.wr32(STACK + 12, 0x55);
    k.exec.ctx.gp[GP_ESP] = STACK;
    default_hle_handler(k.exec, ORD_KeSynchronizeExecution, &k.heap);
    CHECK(k.exec.ctx.eip == 0x00014000u && k.exec.ctx.gp[GP_ESP] == STACK && k.mem[FS_BASE + KPCR_IRQL] == 12);
    CHECK(k.rd32(STACK) == hle_stub_addr(HLE_SYNC_RETURN) && k.rd32(STACK + 4) == 0x55 && k.rd32(STACK + 8) == 0 &&
          k.rd32(STACK + 12) == RET_ADDR);
    k.wr32(STACK + 4, 1);                                // the routine returned TRUE (RET 4); the stub pushed EAX
    k.exec.ctx.gp[GP_ESP] = STACK + 4;
    default_hle_handler(k.exec, HLE_SYNC_RETURN, &k.heap);
    CHECK(k.exec.ctx.gp[GP_EAX] == 1 && k.exec.ctx.eip == RET_ADDR && k.exec.ctx.gp[GP_ESP] == STACK + 16 &&
          k.mem[FS_BASE + KPCR_IRQL] == 0);
}

static void test_kernel_apc(Kernel& k) {
    printf("=== KeInitializeApc, KeInsertQueueApc (kernel APC delivery), KeInitializeInterrupt ===\n");
    // KeInitializeApc: type 18, not inserted; without a normal routine a
    // kernel-mode APC with no normal context.
    const uint32_t apc = SCRATCH + 0x800, me = 0x00071000u;
    k.wr32(FS_BASE + 0x28, me);                          // KPCR CurrentThread
    memset(k.mem + apc, 0xCC, 0x28);
    CHECK(k.call(ORD_KeInitializeApc, {apc, me, 0x00015000u, 0, 0, 1, 0x1234}) == 0xDEADBEEFu && k.pops == 7);
    CHECK((k.rd32(apc) & 0xFFFF) == 18 && k.mem[apc + 2] == 0 && k.mem[apc + 3] == 0 && k.rd32(apc + 4) == me);
    CHECK(k.rd32(apc + 0x10) == 0x00015000u && k.rd32(apc + 0x18) == 0 && k.rd32(apc + 0x1C) == 0);
    // Queued to the current thread at PASSIVE_LEVEL it is delivered before
    // the call returns: KernelRoutine(Apc, &Normal, &Context, &Arg1, &Arg2)
    // at APC_LEVEL, returning to HLE_APC_RETURN, which gives TRUE back.
    k.mem[FS_BASE + KPCR_IRQL] = 0;
    k.wr32(STACK, RET_ADDR); k.wr32(STACK + 4, apc); k.wr32(STACK + 8, 0x11); k.wr32(STACK + 12, 0x22);
    k.wr32(STACK + 16, 0);
    k.exec.ctx.gp[GP_ESP] = STACK;
    default_hle_handler(k.exec, 118, &k.heap);
    const uint32_t esp = k.exec.ctx.gp[GP_ESP];
    CHECK(k.exec.ctx.eip == 0x00015000u && k.mem[FS_BASE + KPCR_IRQL] == 1 && k.mem[apc + 3] == 0);
    CHECK(k.rd32(esp) == hle_stub_addr(HLE_APC_RETURN) && k.rd32(esp + 4) == apc);
    CHECK(k.rd32(k.rd32(esp + 16)) == 0x11 && k.rd32(k.rd32(esp + 20)) == 0x22);   // &Arg1, &Arg2
    k.exec.ctx.gp[GP_ESP] = esp + 24;                    // the kernel routine returned (RET 20)
    k.exec.ctx.gp[GP_EAX] = 0x5555;
    default_hle_handler(k.exec, HLE_APC_RETURN, &k.heap);
    CHECK(k.exec.ctx.gp[GP_EAX] == 1 && k.mem[FS_BASE + KPCR_IRQL] == 0 && k.rd32(k.exec.ctx.gp[GP_ESP]) == RET_ADDR);
    CHECK(k.heap.kernel_apcs.empty());
    // At APC_LEVEL it stays queued (inserted again: FALSE) until the IRQL goes below.
    k.mem[FS_BASE + KPCR_IRQL] = 1;
    CHECK(k.call(118, {apc, 0, 0, 0}) == 1 && k.mem[apc + 3] == 1 && k.heap.kernel_apcs.size() == 1);
    CHECK(k.call(118, {apc, 0, 0, 0}) == 0);
    k.heap.kernel_apcs.clear();
    k.mem[apc + 3] = 0;
    hle_set_irql_pending(k.exec, 0);
    k.mem[FS_BASE + KPCR_IRQL] = 0;
    // KeInitializeInterrupt: BusInterruptLevel = Vector - 0x30, Irql, not connected, mode.
    const uint32_t intr = SCRATCH + 0x840;
    memset(k.mem + intr, 0xCC, 0x20);
    CHECK(k.call(ORD_KeInitializeInterrupt, {intr, 0x00013000u, 0x1234, 0x3E, 12, 0, 1}) == 0xDEADBEEFu && k.pops == 7);
    CHECK(k.rd32(intr + 8) == 14 && k.rd32(intr + 12) == 12 && k.mem[intr + 0x10] == 0 && k.mem[intr + 0x11] == 1 &&
          k.mem[intr + 0x12] == 0);
}

static void test_thread_priorities(Kernel& k) {
    printf("=== thread base priorities, disable boost ===\n");
    // Base priority increments and the disable-boost flag, per thread.
    const uint32_t kthread = 0x00071000u;
    CHECK(k.call(ORD_KeQueryBasePriorityThread, {kthread}) == 0 && k.pops == 1);
    CHECK(k.call(ORD_KeSetBasePriorityThread, {kthread, 2}) == 0 && k.pops == 2);
    CHECK(k.call(ORD_KeSetBasePriorityThread, {kthread, 31}) == 2);          // saturates at 16
    CHECK(k.call(ORD_KeQueryBasePriorityThread, {kthread}) == 16);
    CHECK(k.call(ORD_KeQueryBasePriorityThread, {kthread + 0x1000}) == 0);
    CHECK(k.call(ORD_KeSetDisableBoostThread, {kthread, 1}) == 0 && k.pops == 2);
    CHECK(k.call(ORD_KeSetDisableBoostThread, {kthread, 0}) == 1);
}

static void test_saved_data_dbgprint_stacks(Kernel& k) {
    printf("=== saved data address, DbgPrint, kernel stacks ===\n");
    // AvSetSavedDataAddress / AvGetSavedDataAddress.
    CHECK(k.call(ORD_AvGetSavedDataAddress, {}) == 0 && k.pops == 0);
    k.call(ORD_AvSetSavedDataAddress, {0x03C00000u});
    CHECK(k.pops == 1 && k.call(ORD_AvGetSavedDataAddress, {}) == 0x03C00000u);
    // DbgPrint formats its arguments (cdecl: nothing popped).
    const uint32_t fmt = SCRATCH + 0x780, str = SCRATCH + 0x7C0;
    const char* f = "x=%d y=%04X s=%s %%\n";
    memcpy(k.mem + fmt, f, strlen(f) + 1);
    memcpy(k.mem + str, "ok", 3);
    k.wr32(STACK + 4, fmt); k.wr32(STACK + 8, (uint32_t)-5); k.wr32(STACK + 12, 0xAB); k.wr32(STACK + 16, str);
    k.exec.ctx.gp[GP_ESP] = STACK;
    CHECK(hle_format(k.exec, fmt, 1) == "x=-5 y=00AB s=ok %\n");
    CHECK(k.call(ORD_DbgPrint, {fmt, (uint32_t)-5, 0xAB, str}) == 0 && k.pops == 0);
    // Kernel stacks, system memory and MmMapIoSpace views of RAM live in
    // the system region (0xD0000000-0xEFFFFFFF, Executor::map_system_page);
    // a stack has an unmapped guard page below it.  MmIsAddressValid says
    // no to unmapped pages there, freed pages, and the first 64 KB.
    auto valid = [&](uint32_t va) { return k.call(ORD_MmIsAddressValid, {va}); };
    const uint32_t top = k.call(ORD_MmCreateKernelStack, {0x4000, 0});
    CHECK(top >= 0xD0000000u && top < 0xF0000000u && (top & 0xFFF) == 0);
    CHECK(k.heap.allocation_size(top - 0x4000) == 0x4000);
    CHECK(valid(top - 4) == 1 && valid(top - 0x4000) == 1 && valid(top - 0x4004) == 0);
    k.wr32(k.heap.sys_page_pa(k.exec, top - 4) + 0xFFC, 0x1234ABCDu);   // its pages are taken one by one
    CHECK(memcmp(gptr(k.exec, top - 4), "\xCD\xAB\x34\x12", 4) == 0);   // the RAM behind it
    k.call(ORD_MmDeleteKernelStack, {top, top - 0x4000});
    CHECK(k.pops == 2 && k.heap.allocation_size(top - 0x4000) == 0);
    CHECK(valid(top - 4) == 0 && valid(top - 0x4000) == 0);
    CHECK(valid(0) == 0 && valid(0xFFFF) == 0 && valid(0xFD000000u) == 1);
    // A contiguous request over a stack's RAM moves the stack, its pages as
    // one run, unless a page of the run is locked; the stack keeps its data.
    {
        const uint32_t t2 = k.call(ORD_MmCreateKernelStack, {0x2000, 0});
        k.wr32(t2 - 4, 0x5A5A1234u);
        const uint32_t pa = k.heap.sys_page_pa(k.exec, t2 - 0x2000);
        CHECK(k.heap.sys_page_pa(k.exec, t2 - 0x1000) == pa + 0x1000);
        k.call(ORD_MmLockUnlockBufferPages, {t2 - 4, 4, 0});
        CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {0x1000, pa, pa + 0xFFF, 0, 0x04}) == 0);
        k.call(ORD_MmLockUnlockBufferPages, {t2 - 4, 4, 1});
        CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {0x1000, pa, pa + 0xFFF, 0, 0x04}) == (0x80000000u | pa));
        const uint32_t now = k.heap.sys_page_pa(k.exec, t2 - 0x2000);
        CHECK(now != pa && k.heap.sys_page_pa(k.exec, t2 - 0x1000) == now + 0x1000 && k.rd32(t2 - 4) == 0x5A5A1234u);
        CHECK(k.heap.pages.is_free((pa >> 12) + 1));   // the run's other page is free again
        k.call(ORD_MmFreeContiguousMemory, {0x80000000u | pa});
        k.call(ORD_MmDeleteKernelStack, {t2, t2 - 0x2000});
    }
    // Reserve pages (under the image's range) serve paged memory only once
    // no other page is free; contiguous memory takes them at once.
    {
        xbe::PhysPages& pg = k.heap.pages;
        const auto saved = pg;
        only_free(k, {0x100000u});
        pg.make_free(0x101, false, true);
        const uint32_t a = pg.take(xbe::PhysPages::SYS, xbe::PhysPages::POOL, 0);
        const uint32_t b = pg.take(xbe::PhysPages::SYS, xbe::PhysPages::POOL, 0);
        CHECK(a == 0x100 && b == 0x101 && pg.free_count == 0 && pg.reserve_count == 0);
        pg.make_free(0x101, false, true);
        CHECK(pg.find_window(1, 1, 0x101, 0x101) == 0x101 && pg.is_free(0x101));
        pg = saved;
    }
    const uint32_t sys = k.call(ORD_MmAllocateSystemMemory, {0x1001, 0x04});
    CHECK(sys >= 0xD0000000u && sys < 0xF0000000u && valid(sys) == 1 && valid(sys + 0x1FFF) == 1 && valid(sys + 0x2000) == 0);
    CHECK(k.call(ORD_MmQueryAddressProtect, {sys + 0x1000}) == 0x04);
    CHECK(k.call(ORD_MmFreeSystemMemory, {sys, 0x1001}) == 2 && valid(sys) == 0);
    CHECK(k.call(ORD_MmQueryAddressProtect, {sys}) == 0);                     // not mapped any more
    const uint32_t ro = k.call(ORD_MmAllocateSystemMemory, {0x1000, 0x02 | 0x200});
    CHECK(ro && k.call(ORD_MmQueryAddressProtect, {ro}) == (0x02 | 0x200u));
    k.call(ORD_MmFreeSystemMemory, {ro, 0x1000});
    // MmMapIoSpace: RAM gets a new view, which MmUnmapIoSpace removes; devices come back 1:1.
    const uint32_t ram = k.call(ORD_MmAllocateContiguousMemory, {0x1000}) & 0x7FFFFFFFu;
    k.wr32(ram + 0x10, 0x5A5AA5A5u);
    const uint32_t view = k.call(ORD_MmMapIoSpace, {ram + 0x10, 4, 0x04});
    CHECK(view >= 0xD0000000u && (view & 0xFFF) == 0x10 && k.pops == 3 && valid(view) == 1);
    CHECK(memcmp(gptr(k.exec, view), "\xA5\xA5\x5A\x5A", 4) == 0);
    CHECK(k.call(ORD_MmGetPhysicalAddress, {view}) == ram + 0x10);
    k.call(ORD_MmUnmapIoSpace, {view, 4});
    CHECK(k.pops == 2 && valid(view) == 0 && k.rd32(ram + 0x10) == 0x5A5AA5A5u);
    CHECK(k.call(ORD_MmMapIoSpace, {0xFD000000u, 0x1000, 0x204}) == 0xFD000000u);
    k.call(ORD_MmFreeContiguousMemory, {ram});
}

static void test_time_fields(Kernel& k) {
    printf("=== RtlTimeToTimeFields / RtlTimeFieldsToTime ===\n");
    const uint32_t tm = SCRATCH + 0x800, tf = SCRATCH + 0x810;
    // 2002-11-15 13:45:30.250, a Friday: 100 ns units since 1601.
    const uint64_t t = 126818415302500000ull;
    k.wr32(tm, (uint32_t)t); k.wr32(tm + 4, (uint32_t)(t >> 32));
    k.call(ORD_RtlTimeToTimeFields, {tm, tf});
    CHECK(k.pops == 2);
    int16_t f[8];
    memcpy(f, k.mem + tf, 16);
    CHECK(f[0] == 2002 && f[1] == 11 && f[2] == 15 && f[3] == 13 && f[4] == 45 && f[5] == 30 && f[6] == 250 && f[7] == 5);
    k.wr32(tm, 0); k.wr32(tm + 4, 0);
    CHECK(k.call(ORD_RtlTimeFieldsToTime, {tf, tm}) == 1 && k.pops == 2);
    CHECK(k.rd32(tm) == (uint32_t)t && k.rd32(tm + 4) == (uint32_t)(t >> 32));
    // A console's fields for a time near -2^63 (Xbox kernel test suite).
    const int64_t neg = -9223372036854771616LL;
    k.wr32(tm, (uint32_t)(uint64_t)neg); k.wr32(tm + 4, (uint32_t)((uint64_t)neg >> 32));
    k.call(ORD_RtlTimeToTimeFields, {tm, tf});
    memcpy(f, k.mem + tf, 16);
    CHECK(f[0] == 650 && f[1] == 5 && f[2] == 10 && f[3] == 1190 && f[4] == 14 && f[5] == 41 && f[6] == 819 && f[7] == 2);
    const uint64_t big = 9223372036854775807ull;
    k.wr32(tm, (uint32_t)big); k.wr32(tm + 4, (uint32_t)(big >> 32));
    k.call(ORD_RtlTimeToTimeFields, {tm, tf});
    memcpy(f, k.mem + tf, 16);
    CHECK(f[0] == 30828 && f[1] == 9 && f[2] == 14 && f[3] == 2 && f[4] == 48 && f[5] == 5 && f[6] == 477 && f[7] == 4);
    // The epoch is a Monday; February 29th only in leap years.
    k.wr32(tm, 0); k.wr32(tm + 4, 0);
    k.call(ORD_RtlTimeToTimeFields, {tm, tf});
    memcpy(f, k.mem + tf, 16);
    CHECK(f[0] == 1601 && f[1] == 1 && f[2] == 1 && f[7] == 1);
    const int16_t feb29[8] = { 2003, 2, 29, 0, 0, 0, 0, 0 };
    memcpy(k.mem + tf, feb29, 16);
    k.wr32(tm, 0x5A5A5A5Au);
    CHECK(k.call(ORD_RtlTimeFieldsToTime, {tf, tm}) == 0 && k.rd32(tm) == 0x5A5A5A5Au);
    const int16_t leap[8] = { 2004, 2, 29, 0, 0, 0, 0, 0 };
    memcpy(k.mem + tf, leap, 16);
    CHECK(k.call(ORD_RtlTimeFieldsToTime, {tf, tm}) == 1);
}

static void test_address_protect(Kernel& k) {
    printf("=== MmAllocateContiguousMemoryEx / MmSetAddressProtect / MmQueryAddressProtect ===\n");
    constexpr uint32_t RO = 0x02, RW = 0x04, NOCACHE = 0x200, WC = 0x400;
    // The allocation's protection is what the query returns, page by page.
    const uint32_t a = k.call(ORD_MmAllocateContiguousMemoryEx, {3 * 4096, 0, 0xFFFFFFFFu, 0, RW | WC});
    CHECK(a && k.pops == 5);
    CHECK(k.call(ORD_MmQueryAddressProtect, {a}) == (RW | WC) && k.pops == 1);
    CHECK(k.call(ORD_MmQueryAddressProtect, {a + 2 * 4096 + 5}) == (RW | WC));
    CHECK(k.call(ORD_MmQueryAddressProtect, {a + 3 * 4096}) == RW);
    CHECK(k.call(ORD_MmQueryAddressProtect, {a & 0x7FFFFFFFu}) == (RW | WC));   // the physical address
    // MmSetAddressProtect changes the pages it covers.
    k.call(ORD_MmSetAddressProtect, {a + 4096, 4096, RO | NOCACHE});
    CHECK(k.pops == 3);
    CHECK(k.call(ORD_MmQueryAddressProtect, {a}) == (RW | WC));
    CHECK(k.call(ORD_MmQueryAddressProtect, {a + 4096}) == (RO | NOCACHE));
    CHECK(k.call(ORD_MmQueryAddressProtect, {a + 2 * 4096}) == (RW | WC));
    // Invalid protections and zero sizes change nothing.
    k.call(ORD_MmSetAddressProtect, {a, 4096, RO | RW});
    k.call(ORD_MmSetAddressProtect, {a, 4096, RW | NOCACHE | WC});
    k.call(ORD_MmSetAddressProtect, {a, 4096, 0x40 /* PAGE_EXECUTE_READWRITE */});
    k.call(ORD_MmSetAddressProtect, {a, 0, RO});
    CHECK(k.call(ORD_MmQueryAddressProtect, {a}) == (RW | WC));
    // An allocation with zero bytes or an invalid protection fails.
    CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {4096, 0, 0xFFFFFFFFu, 0, 0x40}) == 0 && k.pops == 5);
    CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {4096, 0, 0xFFFFFFFFu, 0, RO | RW}) == 0);
    CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {4096, 0, 0xFFFFFFFFu, 0, RW | NOCACHE | WC}) == 0);
    CHECK(k.call(ORD_MmAllocateContiguousMemoryEx, {0, 0, 0xFFFFFFFFu, 0, RW}) == 0);
    // Freed pages forget their protection; MmAllocateContiguousMemory is read/write.
    k.call(ORD_MmFreeContiguousMemory, {a});
    CHECK(k.call(ORD_MmQueryAddressProtect, {a + 4096}) == RW);
    const uint32_t b = k.call(ORD_MmAllocateContiguousMemory, {4096});
    CHECK(b && k.call(ORD_MmQueryAddressProtect, {b}) == RW);
    k.call(ORD_MmFreeContiguousMemory, {b});
    // Device memory is uncached.
    CHECK(k.call(ORD_MmQueryAddressProtect, {0xFD000000u}) == (RW | NOCACHE));
}

static void test_virtual_memory(Kernel& k) {
    printf("=== NtAllocate/Free/Query/ProtectVirtualMemory ===\n");
    constexpr uint32_t COMMIT = 0x1000, RESERVE = 0x2000, DECOMMIT = 0x4000, RELEASE = 0x8000, RW = 0x04, RO = 0x02;
    const uint32_t pb = SCRATCH, ps = SCRATCH + 4, old = SCRATCH + 8, mbi = SCRATCH + 0x40;
    auto free_vm = [&](uint32_t base, uint32_t size, uint32_t type) {
        k.wr32(pb, base); k.wr32(ps, size);
        const uint32_t st = k.call(ORD_NtFreeVirtualMemory, {pb, ps, type});
        CHECK(k.pops == 3);
        return st;
    };
    auto query = [&](uint32_t va) {
        CHECK(k.call(ORD_NtQueryVirtualMemory, {va, mbi}) == X_STATUS_SUCCESS && k.pops == 2);
        return k.rd32(mbi + 16);   // State
    };
    // As oxkrnl's self-test (console rules, nboxkrnl 1a2b26d): a partial release.
    k.wr32(pb, 0); k.wr32(ps, 0x4000);
    CHECK(k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, COMMIT, RW}) == X_STATUS_SUCCESS && k.pops == 5);
    const uint32_t base = k.rd32(pb);
    CHECK(base && k.rd32(ps) == 0x4000);
    CHECK(free_vm(base + 0x1000, 0, RELEASE) == 0xC000009Fu);                // size 0 needs the base
    CHECK(free_vm(base + 0x1234, 0x10, RELEASE) == X_STATUS_SUCCESS);        // one page, inside
    CHECK(k.rd32(pb) == base + 0x1000 && k.rd32(ps) == 0x1000);
    CHECK(free_vm(base + 0x1000, 0x1000, DECOMMIT) == 0xC00000A0u);         // released
    CHECK(query(base + 0x1000) == 0x10000u);                                  // MEM_FREE
    CHECK(free_vm(base + 0x2000, 0x3000, DECOMMIT) == 0xC000001Au);         // past the region
    CHECK(free_vm(base + 0x2000, 0, 0x10000) == 0xC000000Du);                // bad free type
    CHECK(free_vm(base + 0x2000, 0, DECOMMIT | RELEASE) == 0xC000000Du);
    CHECK(free_vm(0x7FFF0000u, 0, RELEASE) == 0xC000000Du);                  // not a user address
    CHECK(free_vm(base, 0x7FFFF000u, RELEASE) == 0xC000000Du);
    CHECK(free_vm(base, 0, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x1000 && k.rd32(pb) == base);
    CHECK(free_vm(base + 0x2000, 0, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x2000);
    CHECK(free_vm(base + 0x2000, 0, RELEASE) == 0xC00000A0u);                // gone
    // Commit state and protection (xbox_kernel_test_suite 199, 204, 217).
    k.wr32(pb, 0); k.wr32(ps, 0x10000);
    CHECK(k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, RESERVE | COMMIT, RW}) == X_STATUS_SUCCESS);
    const uint32_t v = k.rd32(pb);
    CHECK(query(v + 0x5000) == COMMIT && k.rd32(mbi + 4) == v && k.rd32(mbi + 20) == RW && k.rd32(mbi + 24) == 0x20000u);
    k.wr32(v, 0x12345678u);
    CHECK(free_vm(v, 0x1000, DECOMMIT) == X_STATUS_SUCCESS && k.rd32(pb) == v && k.rd32(ps) == 0x1000);
    CHECK(query(v) == RESERVE && k.rd32(mbi + 12) == 0x1000 && k.rd32(mbi + 20) == 0 && k.rd32(mbi + 8) == RW);
    CHECK(query(v + 0x1000) == COMMIT && k.rd32(mbi + 12) == 0xF000);
    CHECK(k.rd32(v) == 0);                                                    // decommitted pages are zeroed
    k.wr32(pb, v); k.wr32(ps, 0x1000);
    CHECK(k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, COMMIT, RW}) == X_STATUS_SUCCESS);
    CHECK(query(v) == COMMIT && k.rd32(mbi + 12) == 0x10000);
    k.wr32(pb, v); k.wr32(ps, 0x1000);
    CHECK(k.call(ORD_NtProtectVirtualMemory, {pb, ps, RO, old}) == X_STATUS_SUCCESS && k.pops == 4 && k.rd32(old) == RW);
    k.wr32(pb, v); k.wr32(ps, 0x1000);
    CHECK(k.call(ORD_NtProtectVirtualMemory, {pb, ps, RW, old}) == X_STATUS_SUCCESS && k.rd32(old) == RO);
    k.wr32(pb, v + 0xF000); k.wr32(ps, 0x2000);
    CHECK(k.call(ORD_NtProtectVirtualMemory, {pb, ps, RW, old}) == 0xC0000018u);   // past the region
    k.wr32(pb, v + 0x2000); k.wr32(ps, 0xFFFFF000u);                         // past 4 GB (no wrap into it)
    CHECK(k.call(ORD_NtProtectVirtualMemory, {pb, ps, RO, old}) == 0xC0000018u);
    k.wr32(pb, v + 0x2000); k.wr32(ps, 0xFFFFF000u);                         // a commit past 4 GB: a new region
    CHECK(k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, COMMIT, RW}) != X_STATUS_SUCCESS || k.rd32(pb) != v + 0x2000);
    CHECK(free_vm(v, 0, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x10000);
    CHECK(query(v) == 0x10000u && k.rd32(mbi + 4) == 0 && k.rd32(mbi + 20) == 0x01);
    // A region reserved without a commit reads as reserved.
    k.wr32(pb, 0); k.wr32(ps, 0x3000);
    CHECK(k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, RESERVE, RW}) == X_STATUS_SUCCESS);
    const uint32_t r = k.rd32(pb);
    CHECK(query(r) == RESERVE && k.rd32(mbi + 12) == 0x3000);
    CHECK(free_vm(r, 0x3000, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x3000);
}

// Page-mapped user memory (XbeHeap::vm_paged): reservations take VA only,
// commits take 64 KB clusters while there are any, else scattered 4 KB pages.
static void test_paged_virtual_memory(Kernel& k) {
    printf("=== NtAllocateVirtualMemory: page-mapped regions ===\n");
    constexpr uint32_t COMMIT = 0x1000, RESERVE = 0x2000, DECOMMIT = 0x4000, RELEASE = 0x8000, RW = 0x04;
    const uint32_t pb = SCRATCH, ps = SCRATCH + 4, mbi = SCRATCH + 0x40;
    auto alloc_vm = [&](uint32_t base, uint32_t size, uint32_t type) {
        k.wr32(pb, base); k.wr32(ps, size);
        return k.call(ORD_NtAllocateVirtualMemory, {pb, 0, ps, type, RW});
    };
    auto free_vm = [&](uint32_t base, uint32_t size, uint32_t type) {
        k.wr32(pb, base); k.wr32(ps, size);
        return k.call(ORD_NtFreeVirtualMemory, {pb, ps, type});
    };
    auto query = [&](uint32_t va) {
        CHECK(k.call(ORD_NtQueryVirtualMemory, {va, mbi}) == X_STATUS_SUCCESS);
        return k.rd32(mbi + 16);
    };
    const auto saved_free = k.heap.pages;
    // An identity reservation that finds no 64 KB-aligned block (no free
    // page to move a paged one to) switches page mapping on: the
    // reservation gets a VA in the paged range.
    only_free(k, {});
    CHECK(!k.heap.vm_paged);
    CHECK(alloc_vm(0, 0x1000, RESERVE) == X_STATUS_SUCCESS);
    const uint32_t r0 = k.rd32(pb);
    CHECK(k.heap.vm_paged && r0 - USER_PAGED_BASE < USER_PAGED_SIZE && (r0 & 0xFFFF) == 0);
    CHECK(k.heap.pages.free_count == 0);   // no RAM taken
    CHECK(free_vm(r0, 0, RELEASE) == X_STATUS_SUCCESS);
    k.heap.pages = saved_free;
    // A region smaller than 64 KB takes scattered pages: nothing could use
    // the rest of a cluster.
    CHECK(alloc_vm(0, 0x3000, RESERVE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x3000);
    {
        const uint32_t small = k.rd32(pb);
        const uint64_t sc0 = k.heap.vm_scattered_pages;
        CHECK(alloc_vm(small, 0x1000, COMMIT) == X_STATUS_SUCCESS);
        CHECK(k.heap.vm_clusters.empty() && k.heap.vm_scattered_pages == sc0 + 1);
        CHECK(free_vm(small, 0, RELEASE) == X_STATUS_SUCCESS);
    }
    // Reserve 64 KB, commit the second page: where the host maps only 64 KB
    // units, a 64 KB cluster backs it; elsewhere a page, as the kernel commits.
    const bool clusters = k.exec.user_host_granule() > 0x1000;
    CHECK(alloc_vm(0, 0x10000, RESERVE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x10000);
    const uint32_t v = k.rd32(pb);
    CHECK(v - USER_PAGED_BASE < USER_PAGED_SIZE && query(v) == RESERVE);
    CHECK(k.call(ORD_MmIsAddressValid, {v + 0x1000}) == 0);
    CHECK(alloc_vm(v + 0x1000, 0x1000, COMMIT) == X_STATUS_SUCCESS);
    const uint32_t pa1 = k.call(ORD_MmGetPhysicalAddress, {v + 0x1234});
    CHECK(pa1 < RAM_SIZE && (pa1 & 0xFFF) == 0x234 && (!clusters || ((pa1 - 0x1000) & 0xFFFF) == 0x234));
    CHECK(clusters ? k.heap.vm_clusters.size() == 1 && k.heap.vm_cluster_pages == 1 && k.heap.vm_scattered_pages == 1
                   : k.heap.vm_clusters.empty() && k.heap.vm_scattered_pages == 2);
    CHECK(k.call(ORD_MmIsAddressValid, {v + 0x1000}) == 1 && k.call(ORD_MmIsAddressValid, {v}) == 0);
    CHECK(query(v + 0x1000) == COMMIT && k.rd32(mbi + 12) == 0x1000 && k.rd32(mbi + 4) == v);
    CHECK(query(v) == RESERVE);
    k.wr32(pa1, 0xA5A5A5A5u);
    uint32_t got = 0;
    CHECK(k.exec.read_guest_block(v + 0x1234, 4, &got) && got == 0xA5A5A5A5u);
    // Decommit: the cluster goes back with its last page, the VA stays.
    CHECK(free_vm(v + 0x1000, 0x1000, DECOMMIT) == X_STATUS_SUCCESS);
    CHECK(k.heap.vm_clusters.empty() && query(v + 0x1000) == RESERVE);
    CHECK(k.call(ORD_MmGetPhysicalAddress, {v + 0x1000}) == v + 0x1000);    // unmapped: not RAM
    // Without a free 64 KB cluster: scattered pages, not adjacent in RAM; a
    // block copy across them lands in both.
    only_free(k, {0x00201000u, 0x00203000u});
    CHECK(alloc_vm(v, 0x2000, COMMIT) == X_STATUS_SUCCESS);
    const uint32_t p0 = k.call(ORD_MmGetPhysicalAddress, {v}), p1 = k.call(ORD_MmGetPhysicalAddress, {v + 0x1000});
    CHECK(k.heap.vm_scattered_pages == (clusters ? 3u : 4u) && p0 != p1 && p0 + 0x1000 != p1 && p0 < RAM_SIZE && p1 < RAM_SIZE);
    const uint32_t word = 0x44332211u;
    CHECK(k.exec.write_guest_block(v + 0xFFE, 4, &word));
    CHECK(k.mem[p0 + 0xFFE] == 0x11 && k.mem[p0 + 0xFFF] == 0x22 && k.mem[p1] == 0x33 && k.mem[p1 + 1] == 0x44);
    // Kernel calls take buffers across them page by page: XcSHAUpdate over
    // 0x200 bytes straddling the two pages hashes what an identity copy does.
    {
        uint8_t data[0x200];
        for (int i = 0; i < 0x200; ++i) data[i] = uint8_t(i * 7 + 3);
        CHECK(k.exec.write_guest_block(v + 0xF00, sizeof data, data));
        const uint32_t ctx = SCRATCH + 0x200, dig = SCRATCH + 0x300, flat = SCRATCH + 0x400;
        memcpy(k.mem + flat, data, sizeof data);
        uint8_t d1[20], d2[20];
        k.call(ORD_XcSHAInit, {ctx});
        k.call(ORD_XcSHAUpdate, {ctx, v + 0xF00, sizeof data});
        k.call(ORD_XcSHAFinal, {ctx, dig});
        memcpy(d1, k.mem + dig, 20);
        k.call(ORD_XcSHAInit, {ctx});
        k.call(ORD_XcSHAUpdate, {ctx, flat, sizeof data});
        k.call(ORD_XcSHAFinal, {ctx, dig});
        memcpy(d2, k.mem + dig, 20);
        CHECK(memcmp(d1, d2, 20) == 0);
    }
    // Out of RAM: the commit fails and leaves nothing committed.
    CHECK(alloc_vm(v + 0x2000, 0x1000, COMMIT) == 0xC0000017u && query(v + 0x2000) == RESERVE);
    // Release: the pages go back to the allocator, the VA is free.
    CHECK(free_vm(v, 0, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x10000);
    CHECK(k.heap.pages.free_count == 2 && query(v) == 0x10000u);
    k.heap.pages = saved_free;
    // MEM_TOP_DOWN takes the highest free VA.
    CHECK(alloc_vm(0, 0x10000, RESERVE | 0x100000) == X_STATUS_SUCCESS);
    CHECK(k.rd32(pb) == USER_PAGED_BASE + USER_PAGED_SIZE - 0x10000);
    CHECK(free_vm(k.rd32(pb), 0, RELEASE) == X_STATUS_SUCCESS);
    // A chunk that got a scattered page while no cluster was free stays
    // scattered when clusters are free again (a cluster's 64 KB host mapping
    // would cover the scattered page).
    CHECK(alloc_vm(0, 0x10000, RESERVE) == X_STATUS_SUCCESS);
    const uint32_t sc = k.rd32(pb);
    only_free(k, {0x00205000u});
    CHECK(alloc_vm(sc, 0x1000, COMMIT) == X_STATUS_SUCCESS);
    k.heap.pages = saved_free;
    const uint64_t sc_scattered = k.heap.vm_scattered_pages;
    const size_t sc_clusters = k.heap.vm_clusters.size();
    CHECK(alloc_vm(sc + 0x1000, 0x1000, COMMIT) == X_STATUS_SUCCESS);
    CHECK(k.heap.vm_clusters.size() == sc_clusters && k.heap.vm_scattered_pages == sc_scattered + 1);
    CHECK(k.call(ORD_MmGetPhysicalAddress, {sc}) == 0x00205000u);
    CHECK(free_vm(sc, 0, RELEASE) == X_STATUS_SUCCESS);
    k.heap.pages = saved_free;
    // One reservation larger than RAM (a 128 MB heap, Half-Life 2) switches
    // page mapping on by itself; sparse commits take RAM page by page.
    k.heap.vm_paged = false;
    const uint64_t pages_before = k.heap.vm_cluster_pages + k.heap.vm_scattered_pages;
    CHECK(alloc_vm(0, 0x8000000, RESERVE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x8000000);
    const uint32_t big = k.rd32(pb);
    CHECK(k.heap.vm_paged && big - USER_PAGED_BASE < USER_PAGED_SIZE && query(big) == RESERVE);
    CHECK(alloc_vm(big, 0x1000, COMMIT) == X_STATUS_SUCCESS);
    CHECK(alloc_vm(big + 0x7FFF000, 0x1000, COMMIT) == X_STATUS_SUCCESS);
    CHECK(k.heap.vm_cluster_pages + k.heap.vm_scattered_pages - pages_before == 2);
    const uint32_t hi = 0x5A5A1234u;
    CHECK(k.exec.write_guest_block(big + 0x7FFFFFC, 4, &hi));
    got = 0;
    CHECK(k.exec.read_guest_block(big + 0x7FFFFFC, 4, &got) && got == hi);
    CHECK(query(big) == COMMIT && query(big + 0x4000000) == RESERVE && query(big + 0x7FFF000) == COMMIT);
    CHECK(free_vm(big, 0, RELEASE) == X_STATUS_SUCCESS && k.rd32(ps) == 0x8000000 && query(big) == 0x10000u);
    k.heap.vm_paged = false;
}

// XcVerifyPKCS1Signature with oxkrnl's self-test key (1024 bits, made for
// that test with Python: SHA-1 of "oxkrnl", DigestInfo, PKCS #1 v1.5).
static const uint8_t kPkcsKey[156] = {
    0x52, 0x53, 0x41, 0x31, 0x88, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x2D, 0xE3, 0xB0, 0xFD, 0x59, 0x2B, 0xAC, 0x93, 0xD6, 0x2B, 0xBD, 0x4F,
    0x40, 0xF6, 0xAF, 0x61, 0x1A, 0x03, 0x55, 0x3B, 0x58, 0x20, 0x87, 0x65, 0x00, 0x40, 0x04, 0x68,
    0xFB, 0x89, 0x6A, 0xE4, 0x51, 0xE2, 0xD7, 0x2B, 0x40, 0xE9, 0x30, 0xB9, 0x8D, 0x43, 0x99, 0x28,
    0x7A, 0x5A, 0x98, 0x19, 0xED, 0xAA, 0x45, 0xEE, 0x3C, 0xE5, 0x6C, 0xEF, 0x61, 0xE2, 0xE3, 0x45,
    0x57, 0x26, 0xA6, 0x1C, 0x40, 0x82, 0xFD, 0x36, 0x8F, 0x3D, 0x62, 0x59, 0x61, 0x87, 0x09, 0xDF,
    0x8B, 0xAD, 0x2B, 0x17, 0x6D, 0x78, 0x12, 0x1F, 0x60, 0xCD, 0xCE, 0x48, 0xAA, 0x05, 0x7F, 0x06,
    0x04, 0xD3, 0x34, 0xE1, 0x37, 0xC3, 0x20, 0x90, 0x02, 0x7D, 0x3F, 0x5F, 0xFE, 0x34, 0x1B, 0xB0,
    0xE7, 0xF0, 0xB2, 0xA5, 0x59, 0x01, 0xBC, 0x4F, 0xD8, 0xC6, 0x5A, 0xAA, 0xF3, 0x2C, 0xAB, 0x98,
    0x8F, 0xD9, 0xD6, 0xC2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t kPkcsSig[128] = {
    0xE9, 0x15, 0x1F, 0x3F, 0xFA, 0x93, 0xA7, 0x51, 0x5F, 0x5A, 0x85, 0xD5, 0xC7, 0x4E, 0xF2, 0x71,
    0xF8, 0xC0, 0x9E, 0x55, 0xF3, 0x77, 0xC5, 0x1D, 0xD8, 0xA8, 0x6C, 0x42, 0xAB, 0x57, 0x9C, 0xCC,
    0x0C, 0x78, 0xB7, 0x91, 0x82, 0x23, 0xC3, 0xC3, 0xAA, 0xB9, 0xAA, 0x1A, 0x8C, 0x9D, 0xF6, 0xF0,
    0x43, 0xD5, 0x87, 0xD8, 0xCD, 0x40, 0x4C, 0x97, 0xF1, 0x6E, 0xD7, 0x96, 0x2A, 0x79, 0xD9, 0xC4,
    0x1E, 0xE3, 0x70, 0x92, 0xDD, 0xFF, 0x54, 0xA6, 0x0E, 0x9A, 0xE6, 0x74, 0x7D, 0x13, 0xC4, 0xD3,
    0xDE, 0x3F, 0x75, 0xB3, 0x36, 0xF7, 0x3D, 0x75, 0xFF, 0x4A, 0x27, 0xE6, 0xA7, 0xE6, 0xCF, 0xF1,
    0x19, 0xB1, 0x77, 0x10, 0x77, 0x04, 0x3B, 0xC4, 0x88, 0x7A, 0x70, 0x49, 0xE8, 0x9E, 0x13, 0x8C,
    0x48, 0x0D, 0x26, 0x65, 0x09, 0x12, 0x76, 0xC9, 0xB1, 0xF5, 0x77, 0x03, 0x80, 0x90, 0x97, 0x25,
};
static const uint8_t kPkcsDigest[20] = {
    0x2E, 0xF6, 0x1C, 0xD1, 0x36, 0xB1, 0xD5, 0x4D, 0x34, 0x7D, 0xAB, 0x6B, 0x53, 0x3E, 0x6C, 0xFF,
    0xE1, 0x38, 0x41, 0x87,
};

static void test_pkcs1_verify(Kernel& k) {
    printf("=== XcVerifyPKCS1Signature / XcPKEncPublic ===\n");
    const uint32_t key = SCRATCH + 0x400, sig = SCRATCH + 0x500, dig = SCRATCH + 0x600, out = SCRATCH + 0x700;
    memcpy(k.mem + key, kPkcsKey, sizeof kPkcsKey);
    memcpy(k.mem + sig, kPkcsSig, sizeof kPkcsSig);
    memcpy(k.mem + dig, kPkcsDigest, sizeof kPkcsDigest);
    CHECK(k.call(ORD_XcVerifyPKCS1Signature, {sig, key, dig}) == 1 && k.pops == 3);
    k.mem[dig] ^= 1;
    CHECK(k.call(ORD_XcVerifyPKCS1Signature, {sig, key, dig}) == 0);     // another digest
    k.mem[dig] ^= 1;
    k.mem[sig + 5] ^= 0x10;
    CHECK(k.call(ORD_XcVerifyPKCS1Signature, {sig, key, dig}) == 0);     // an altered signature
    k.mem[sig + 5] ^= 0x10;
    // XcPKEncPublic raises the signature to the public exponent: the PKCS
    // block, the digest reversed in its low 20 bytes, over bits / 8 + 8 bytes.
    memset(k.mem + out, 0xCC, 0x100);
    memset(k.mem + sig + 128, 0, 8);
    CHECK(k.call(341 /*XcPKEncPublic*/, {key, sig, out}) == 1 && k.pops == 3);
    bool reversed = true;
    for (int i = 0; i < 20; ++i) reversed = reversed && k.mem[out + i] == kPkcsDigest[19 - i];
    CHECK(reversed && k.mem[out + 136] == 0xCC);
    // A key with a zero modulus (XePublicKeyData without the user's BIOS)
    // cannot check anything: accepted, as the HLE always did.  Not a key: refused.
    memset(k.mem + key + 20, 0, 136);
    CHECK(k.call(ORD_XcVerifyPKCS1Signature, {sig, key, dig}) == 1);
    k.mem[key] = 'X';
    CHECK(k.call(ORD_XcVerifyPKCS1Signature, {sig, key, dig}) == 0);
}

static void test_queue_threads(Kernel& k) {
    printf("=== KeRemoveQueue / KeRundownQueue: the thread's Queue ===\n");
    const uint32_t q = SCRATCH + 0xA00, q2 = SCRATCH + 0xA40, e1 = SCRATCH + 0xA80, e2 = SCRATCH + 0xA88;
    const uint32_t kthread = SCRATCH + 0xC00, timeout = SCRATCH + 0xA90;
    memset(k.mem + kthread, 0, 0x100);
    k.wr32(FS_BASE + 0x28, kthread);                     // KPCR Prcb.CurrentThread
    k.wr32(timeout, 0); k.wr32(timeout + 4, 0);
    k.call(ORD_KeInitializeQueue, {q, 1});
    k.call(ORD_KeInitializeQueue, {q2, 1});
    k.call(117, {q, e1});
    k.call(117, {q, e2});
    CHECK(k.call(136, {q, 0, timeout}) == e1);
    CHECK(k.rd32(kthread + 0x78) == q && k.rd32(q + 0x20) == kthread + 0x7C && k.rd32(kthread + 0x7C) == q + 0x20);
    CHECK(k.call(136, {q2, 0, timeout}) == 0x00000102u);            // STATUS_TIMEOUT; now q2's
    CHECK(k.rd32(kthread + 0x78) == q2 && k.rd32(q + 0x20) == q + 0x20 && k.rd32(q2 + 0x20) == kthread + 0x7C);
    k.call(136, {q, 0, timeout});                                    // back to q
    CHECK(k.call(141, {q}) == 0 && k.pops == 1);                     // nothing left after e2
    CHECK(k.rd32(kthread + 0x78) == 0 && k.rd32(q + 0x20) == q + 0x20);
    k.wr32(FS_BASE + 0x28, 0);
}

static void test_system_time_and_settings(Kernel& k) {
    printf("=== NtSetSystemTime / ExSaveNonVolatileSetting ===\n");
    const uint32_t now = SCRATCH + 0xB00, prev = SCRATCH + 0xB08, q = SCRATCH + 0xB10;
    const uint64_t t = 0x01D0000000000000ull, saved = k.heap.boot_system_time;
    memcpy(k.mem + now, &t, 8);
    systems::xbox::CmosState cmos;            // the CMOS is marked valid
    k.heap.cmos_ptr = &cmos;
    CHECK(k.call(ORD_NtSetSystemTime, {now, prev}) == 0 && k.pops == 2);
    CHECK(cmos.regs[0x10] == 0x55 && cmos.regs[0x6F] == 0xAA && cmos.regs[0x80] == 0x55 && cmos.regs[0xFF] == 0xAA);
    k.heap.cmos_ptr = nullptr;
    uint64_t p = 0, got = 0;
    memcpy(&p, k.mem + prev, 8);
    CHECK(p == saved);
    k.call(ORD_KeQuerySystemTime, {q});
    memcpy(&got, k.mem + q, 8);
    CHECK(got == t);
    memcpy(k.mem + now, &saved, 8);
    CHECK(k.call(ORD_NtSetSystemTime, {now, 0}) == 0 && k.heap.boot_system_time == saved);
    // HighPart above 0x20000000: refused, PreviousTime and the clock untouched (nboxkrnl).
    const uint64_t too_late = 0x2000000100000000ull, marker = 0x1234;
    memcpy(k.mem + now, &too_late, 8);
    memcpy(k.mem + prev, &marker, 8);
    CHECK(k.call(ORD_NtSetSystemTime, {now, prev}) == 0xC000000Du && k.heap.boot_system_time == saved);
    memcpy(&p, k.mem + prev, 8);
    CHECK(p == marker);
    const uint32_t v = SCRATCH + 0xB20;
    CHECK(k.call(ORD_ExSaveNonVolatileSetting, {0xFFFF, 4, v, 4}) == 0xC000000Du && k.pops == 4);
    CHECK(k.call(ORD_ExSaveNonVolatileSetting, {7, 4, v, 4}) == 0);
}

static void test_performance_counter(Kernel& k) {
    printf("=== KeQueryPerformanceCounter: the PM timer to the step ===\n");
    uint64_t clock = 716000ull * 5000;                  // 5000 s of device time: past 32 bits of 3.375 MHz
    k.heap.device_clock = &clock;
    auto read = [&] {
        k.call(ORD_KeQueryPerformanceCounter, {});
        return (uint64_t)k.exec.ctx.gp[GP_EDX] << 32 | k.exec.ctx.gp[GP_EAX];
    };
    k.exec.tick_counter = 0;
    const uint64_t a = read();
    CHECK(a == 3375000ull * 5000 && (a >> 32) != 0);    // 64 bits
    k.exec.tick_counter = 512;                          // half a device tick (0.7 us) on
    const uint64_t b = read();
    CHECK(b == systems::xbox::device_step_cycles(clock, 512, 3375000) && b - a >= 2 && b - a <= 3);
    CHECK(read() == b + 1);                             // the same step: one count on
    k.heap.device_clock = nullptr;
    k.exec.tick_counter = 0;
}

static void test_shutdown(Kernel& k) {
    printf("=== HalInitiateShutdown: the notification routines, then power off ===\n");
    const uint32_t head = KDATA_HalShutdownList();
    k.wr32(head, head); k.wr32(head + 4, head);
    // HAL_SHUTDOWN_REGISTRATION {NotificationRoutine, Priority, ListEntry}
    const uint32_t lo = SCRATCH + 0xC00, hi = SCRATCH + 0xC20;
    k.wr32(lo, 0x00401000u); k.wr32(lo + 4, 1);
    k.wr32(hi, 0x00402000u); k.wr32(hi + 4, 5);
    k.call(ORD_HalRegisterShutdownNotification, {lo, 1});
    k.call(ORD_HalRegisterShutdownNotification, {hi, 1});
    // The thread goes to the highest priority's routine with its frame
    // (return into the next, the registration); the last returns into
    // HLE_SHUTDOWN_RETURN.
    const uint32_t esp = STACK;
    k.wr32(esp, RET_ADDR);
    k.exec.ctx.gp[GP_ESP] = esp;
    default_hle_handler(k.exec, ORD_HalInitiateShutdown, &k.heap);
    const uint32_t e = k.exec.ctx.gp[GP_ESP];
    CHECK(k.heap.shutdown_started && !k.heap.powered_off);
    CHECK(k.exec.ctx.eip == 0x00402000u);
    CHECK(k.rd32(e) == 0x00401000u && k.rd32(e + 4) == hi);
    CHECK(k.rd32(e + 8) == hle_stub_addr(HLE_SHUTDOWN_RETURN) && k.rd32(e + 12) == lo);
    CHECK(e + 16 == esp);
    // The routines returned: SMC POWER_OFF, the machine stops.
    systems::xbox::SmbusState smbus;
    k.heap.smbus_ptr = &smbus;
    k.exec.ctx.halted = false;
    default_hle_handler(k.exec, HLE_SHUTDOWN_RETURN, &k.heap);
    CHECK(k.heap.powered_off && k.exec.ctx.halted && k.exec.ctx.eip == 0xFFFFFFFFu);
    k.heap.smbus_ptr = nullptr;
    k.heap.shutdown_started = k.heap.powered_off = false;
    k.exec.ctx.halted = false;
    k.call(ORD_HalRegisterShutdownNotification, {lo, 0});
    k.call(ORD_HalRegisterShutdownNotification, {hi, 0});
    CHECK(k.rd32(head) == head);
}

// RtlInitAnsiString / RtlInitUnicodeString / RtlCreateUnicodeString take
// virtual addresses: a string in contiguous memory (0x80000000 + its
// physical address) is measured like one in the title's memory.  FIFA 07
// keeps its save device path ("U:\\") there; an empty result made
// XGetDiskClusterSize open "" and the title report no free blocks.
static void test_string_init_contiguous(Kernel& k) {
    const bool aliases = k.exec.ctx.unpaged_aliases;
    const uint32_t ram = k.exec.ctx.ram_size;
    k.exec.ctx.unpaged_aliases = true;
    k.exec.ctx.ram_size = RAM_SIZE;
    constexpr uint32_t CONTIG = 0x80000000u;
    const uint32_t str = SCRATCH + 0x300, ansi = SCRATCH + 0x340, wide = SCRATCH + 0x380;
    memcpy(k.mem + ansi, "U:\\", 4);
    const char16_t w[] = u"E:\\a";
    memcpy(k.mem + wide, w, sizeof w);
    k.call(ORD_RtlInitAnsiString, {CONTIG | str, CONTIG | ansi});
    CHECK(k.pops == 2);
    CHECK(k.rd32(str) == (3u | 4u << 16));           // Length 3, MaximumLength 4
    CHECK(k.rd32(str + 4) == (CONTIG | ansi));       // the buffer as given
    k.call(ORD_RtlInitUnicodeString, {str, CONTIG | wide});
    CHECK(k.rd32(str) == (8u | 10u << 16));
    CHECK(k.call(ORD_RtlCreateUnicodeString, {CONTIG | str, CONTIG | wide}) == 1);
    CHECK((k.rd32(str) & 0xFFFF) == 8);
    const uint32_t copy = k.rd32(str + 4);
    CHECK(copy && memcmp(k.mem + copy, w, sizeof w) == 0);
    k.exec.ctx.unpaged_aliases = aliases;
    k.exec.ctx.ram_size = ram;
}

int main() {
    const fsys::path root = fsys::temp_directory_path() / ("xermu_hle_objects_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fsys::remove_all(root);
    fsys::create_directories(root / "dvd");
    std::ofstream(root / "dvd" / "file.bin", std::ios::binary) << "0123456789";
    fsys::create_directories(root / "dvd" / "dir");
    std::ofstream(root / "dvd" / "dir" / "aaa.bin", std::ios::binary) << "abc";
    std::ofstream(root / "dvd" / "dir" / "bbb.bin", std::ios::binary) << "defg";
    fsys::create_directories(root / "dvd" / "empty");
    {
        auto kp = std::make_unique<Kernel>();   // Executor is too large for the stack
        Kernel& k = *kp;
        k.heap.fs.configure((root / "dvd").string(), (root / "hdd").string());
        test_close_and_duplicate_events(k);
        test_file_handles(k);
        test_io_create_file(k);
        test_symbolic_links(k);
        test_query_information(k);
        test_query_directory(k);
        test_query_name_classes(k);
        test_thread_handles(k);
        test_mutants_and_signal_and_wait(k);
        test_pulse_event(k);
        test_signal_satisfies_waiters(k);
        test_very_long_timeout(k);
        test_absolute_timeout(k);
        test_suspend_count_limit(k);
        test_object_types_and_headers(k);
        test_read_write_locks(k);
        test_symbolic_link_status(k);
        test_des(k);
        test_critical_sections(k);
        test_named_objects(k);
        test_reference_counts(k);
        test_kernel_image_types(k);
        test_xe_sections(k, root / "default.xbe");
        test_dpc_and_interrupt_removal(k);
        test_interrupt_vector(k);
        test_kernel_apc(k);
        test_irql(k);
        test_thread_priorities(k);
        test_saved_data_dbgprint_stacks(k);
        test_time_fields(k);
        test_address_protect(k);
        // The console's VM rules on identity regions (XERMU_HLE_PAGED_VM=0:
        // the test reads them through RAM at their VAs), then page mapping
        // switched on by a failing identity reservation (=lazy) and used.
        k.heap.vm_paged_mode = 0;
        k.heap.vm_paged = false;
        test_virtual_memory(k);
        k.heap.vm_paged_mode = -1;
        test_paged_virtual_memory(k);
        k.heap.vm_paged_mode = 1;
        k.heap.vm_paged = true;
        test_pkcs1_verify(k);
        test_queue_threads(k);
        test_system_time_and_settings(k);
        test_performance_counter(k);
        test_shutdown(k);
        test_string_init_contiguous(k);
    }
    fsys::remove_all(root);
    test_thread_reclamation();
    test_thread_referenced_lifetime();
    test_thread_object_allocation_failure();
    printf("test_hle_objects: %s\n", g_failures ? "FAIL" : "PASS");
    return g_failures ? 1 : 0;
}
