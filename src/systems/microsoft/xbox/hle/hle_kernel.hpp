#pragma once
// ---------------------------------------------------------------------------
// hle_kernel.hpp — Xbox kernel HLE (High-Level Emulation) stubs.
//
// Implements the default INT 0x20 handler for kernel thunk ordinals,
// including memory allocation, synchronisation primitives, I/O manager,
// Rtl string/memory helpers, interlocked operations, and system threads.
// ---------------------------------------------------------------------------

#include "xbe_loader.hpp"
#include "cpu/log.hpp"
#include "hle_fs.hpp"
#include "hle_phys_pages.hpp"
#include "hle_des.hpp"
#include "../../../../../oxkrnl/include/xboxkrnl/status_dos.hpp"
#include "systems/microsoft/xbox/nvnet.hpp"
#include "systems/microsoft/xbox/smbus.hpp"
#include "systems/microsoft/xbox/chips.hpp"
#include "systems/microsoft/xbox/device_clock.hpp"
#include "chip/storage/ata/drive_mechanics.hpp"
#include "systems/microsoft/xbox/sha1.hpp"
#include "systems/microsoft/xbox/eeprom.hpp"
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <deque>
#include <map>
#include <set>
#include <vector>
#include <string>
#include <sys/stat.h>
#include <filesystem>
#include <cctype>
#include <cstdlib>
#include <ctime>

// Forward declaration for NV2A PRAMIN mapping

// Portable replacements for the MSVC-only _fseeki64/_ftelli64/_strnicmp.
namespace hle_detail {
inline int file_seek64(FILE* fp, int64_t offset, int origin) {
#ifdef _MSC_VER
    return _fseeki64(fp, offset, origin);
#else
    return fseeko(fp, (off_t)offset, origin);
#endif
}
inline int64_t file_tell64(FILE* fp) {
#ifdef _MSC_VER
    return _ftelli64(fp);
#else
    return (int64_t)ftello(fp);
#endif
}
inline int strnicmp_ascii(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int ca = std::tolower((unsigned char)a[i]);
        int cb = std::tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}
} // namespace hle_detail

namespace systems::inline microsoft::xbox { struct Nv2aState; }
#include <unordered_map>
#include <unordered_set>
#include <algorithm>



namespace xbe {

// ============================= Default HLE Handler =========================
// Handles INT 0x20 traps from kernel thunk stubs.
// Ordinal is in EAX. Guest stack has the return address from CALL [thunk].
// The stub does: MOV EAX, ordinal / INT 0x20 / RET
// So after INT 0x20 is handled, execution resumes at the RET which pops
// the caller's return address.
//
// stdcall convention: callee pops args. For HLE stubs, we read args from
// the guest stack (ESP+4, ESP+8, ...) and adjust ESP to pop them.

// ---- Guest memory access from the HLE ----
// The HLE never indexes exec.ram with a guest address: exec.ram is the
// fastmem window in fastmem mode but plain RAM in handlers mode, and the XBE
// image is remapped (Executor::set_identity_remap: its virtual addresses are
// not its physical pages, as on the real kernel).  Use:
//   gptr(exec, va)  a guest virtual address, as the CPU sees it (image,
//                   0x80000000 / 0xF0000000 views, ...): the physical RAM
//                   behind it;
//   pptr(exec, pa)  a guest physical address (devices, kernel objects keyed
//                   by hle_ram_pa);
//   GuestMem        bounds-checked reads and writes by virtual address.
// Callers bounds-check first (exec.ram_size or GuestMem::ok).
inline uint8_t* gptr(Executor& exec, uint32_t va) { return exec.phys + unpaged_alias(exec.ctx, va); }
inline uint8_t* pptr(Executor& exec, uint32_t pa) { return exec.phys + pa; }
inline uint32_t guest_mem_alias(const void* ctx, uint32_t va) {
    return unpaged_alias(*static_cast<const GuestContext*>(ctx), va);
}
inline void guest_mem_prepare(void* user, uint32_t pa, uint32_t size) {
    static_cast<Executor*>(user)->prepare_host_write(pa, size);
}
inline GuestMem guest_mem(Executor& exec) {
    return GuestMem{exec.phys, exec.ram_size, guest_mem_alias, &exec.ctx, guest_mem_prepare, &exec};
}

// A title buffer [va, va + len) as runs of physically adjacent RAM.  Pages
// of page-mapped memory (XbeHeap::vm_paged) are scattered, so a buffer
// there is not one run of RAM as gptr(exec, va) would suggest.
//   for_each_span(exec, va, len, fn)  fn(uint8_t* ram, uint32_t n) for each
//                                     run in order, until it returns false;
//                                     false if some page is not RAM
//   gok(exec, va, len)                every byte is RAM
//   gread / gwrite                    copy out of / into the buffer
template <class F>
inline bool for_each_span(Executor& exec, uint32_t va, uint32_t len, F&& fn) {
    while (len) {
        const uint32_t pa = unpaged_alias(exec.ctx, va);
        uint32_t n = std::min<uint32_t>(len, 0x1000u - (va & 0xFFFu));
        while (n < len && unpaged_alias(exec.ctx, va + n) == pa + n) n += std::min<uint32_t>(len - n, 0x1000u);
        if (pa > exec.ram_size || n > exec.ram_size - pa) return false;
        if (!fn(exec.phys + pa, n)) return true;
        va += n;
        len -= n;
    }
    return true;
}
// gin(exec, va, len): gptr(exec, va) reaches all of [va, va + len), as
// GuestMem::ok (one run of RAM), address 0 included.
inline bool gin(Executor& exec, uint32_t va, uint32_t len) {
    const uint32_t pa = unpaged_alias(exec.ctx, va);
    if (len > exec.ram_size || pa > exec.ram_size - len) return false;
    for (uint32_t off = 0x1000u - (va & 0xFFFu); off < len; off += 0x1000u)
        if (unpaged_alias(exec.ctx, va + off) != pa + off) return false;
    return true;
}
inline bool gok(Executor& exec, uint32_t va, uint32_t len) {
    if (!len) return unpaged_alias(exec.ctx, va) <= exec.ram_size;
    return for_each_span(exec, va, len, [](uint8_t*, uint32_t) { return true; });
}
// A buffer a kernel call is about to use, in the paged user range where the
// title's own page-fault handler brings pages in (Fable's demand paging,
// hle_paging.hpp): the first missing page takes its #PF at the call's stub,
// as the kernel's access would, and the call runs again after the handler's
// IRETD.  True if one was raised: the call returns at once, changing
// nothing.  Adapted from xbased's nc_kernel_resident (native/kernel/kernel.c,
// GPL-3.0-or-later).
inline bool hle_fault_in(Executor& exec, uint32_t va, uint32_t len, bool write) {
    if (!exec.hle_paging || !len) return false;
    const uint32_t last = (va + len - 1) & ~0xFFFu;
    for (uint32_t p = va & ~0xFFFu;; p += 0x1000) {
        if (p - USER_PAGED_BASE < USER_PAGED_SIZE && !exec.user_page_mapped(p) &&
            exec.hle_paging(exec.hle_paging_user, Executor::PAGE, p)) {
            exec.ctx.cr2 = p < va ? va : p;
            exec.deliver_interrupt(14, exec.ctx.eip - 7, true, write ? 2u : 0u);   // the stub: MOV EAX, ord; INT 20h
            return true;
        }
        if (p == last) return false;
    }
}
inline bool gread(Executor& exec, uint32_t va, void* dst, uint32_t len) {
    if (!gok(exec, va, len)) return false;
    auto* d = static_cast<uint8_t*>(dst);
    for_each_span(exec, va, len, [&](uint8_t* p, uint32_t n) { memcpy(d, p, n); d += n; return true; });
    return true;
}
inline bool gwrite(Executor& exec, uint32_t va, const void* src, uint32_t len) {
    if (!gok(exec, va, len)) return false;
    auto* s = static_cast<const uint8_t*>(src);
    for_each_span(exec, va, len, [&](uint8_t* p, uint32_t n) {
        exec.prepare_host_write(uint32_t(p - exec.phys), n);
        memcpy(p, s, n);
        s += n;
        return true;
    });
    return true;
}

// The physical address of a kernel object given by its VA (its identity:
// titles also address RAM through the contiguous (0x80000000) and
// 0xF0000000 views; XAPI's USB driver keeps its DPC in contiguous memory).
// Without unpaged aliases (unit tests), the views are stripped.
inline uint32_t hle_ram_pa(const GuestContext& ctx, uint32_t va) {
    if (ctx.unpaged_aliases || (ctx.sysmap && va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE) || in_user_paged(ctx, va))
        return unpaged_alias(ctx, va);
    if (va >= 0xF0000000u) return va - 0xF0000000u;
    if (va >= 0x80000000u) return va - 0x80000000u;
    return va;
}

// Helper: read a 32-bit value from guest stack at [ESP + offset]
inline uint32_t stack_arg(Executor& exec, int index) {
    // ESP points to INT return address (stub's RET addr), args start at +4
    // Actually: the CALL [thunk] pushed return address, then stub runs
    // MOV EAX,ord / INT 0x20 / RET. The INT 0x20 is handled, EIP advances
    // past it. ESP still points where it was after the CALL.
    // Stack: [ESP]=caller_return_addr, [ESP+4]=arg1, [ESP+8]=arg2, ...
    uint32_t esp = exec.ctx.gp[GP_ESP];
    uint32_t addr = esp + 4 + index * 4;
    if (!gin(exec, addr, 4)) return 0;
    uint32_t val;
    memcpy(&val, gptr(exec, addr), 4);
    return val;
}

// Helper: pop N dword args from stack (stdcall cleanup).
// The stub's RET will pop [ESP] as return address, so we move the return
// address up over the args: copy [ESP] to [ESP + n_args*4], then adjust ESP.
inline void stdcall_cleanup(Executor& exec, int n_args) {
    if (n_args <= 0) return;
    uint32_t esp = exec.ctx.gp[GP_ESP];
    // Read the return address currently at [ESP]
    uint32_t ret_addr = 0;
    if (gin(exec, esp, 4))
        memcpy(&ret_addr, gptr(exec, esp), 4);
    // Move ESP up past the args
    uint32_t new_esp = esp + 4u * n_args;
    exec.ctx.gp[GP_ESP] = new_esp;
    // Write the return address at the new [ESP] so RET pops it correctly
    if (gin(exec, new_esp, 4))
        memcpy(gptr(exec, new_esp), &ret_addr, 4);
}

} // namespace xbe
#include "hle_seh.hpp"
namespace xbe {

// Kernel time sources (see KeQueryPerformanceCounter, KeQuerySystemTime).
inline constexpr uint64_t XBOX_ACPI_FREQUENCY   = 3'375'000;            // 3.375 MHz
// The console's launch date.  Deterministic tests use it; a booted console
// uses the host's clock instead (see xbox_boot_system_time_from_host).
inline constexpr uint64_t XBOX_BOOT_SYSTEM_TIME = 0x01C16D6877FA4000ull; // 2001-11-15 00:00 UTC
// XNet's DHCP stack (and XCAT's launcher) rejects a lease when
// KeQuerySystemTime is before 2002-01-01.  A used console has its RTC set to
// the current date, so the HLE boot time follows the host clock (or
// XERMU_BOOT_TIME, in Unix seconds UTC, for reproducible runs).
inline constexpr uint64_t XBOX_MIN_SYSTEM_TIME = 0x01C1925741648000ull;  // 2002-01-01 00:00 UTC

inline uint64_t xbox_filetime_from_unix(int64_t unix_seconds) {
    return (uint64_t)(unix_seconds + 11644473600ll) * 10'000'000ull;
}

inline uint64_t xbox_boot_system_time_from_host() {
    if (const char* s = std::getenv("XERMU_BOOT_TIME")) {
        char* end = nullptr;
        const long long v = std::strtoll(s, &end, 0);
        if (end && end != s) {
            uint64_t t = xbox_filetime_from_unix((int64_t)v);
            return t < XBOX_MIN_SYSTEM_TIME ? XBOX_MIN_SYSTEM_TIME : t;
        }
    }
    const std::time_t now = std::time(nullptr);
    uint64_t t = now > 0 ? xbox_filetime_from_unix((int64_t)now) : XBOX_MIN_SYSTEM_TIME;
    return t < XBOX_MIN_SYSTEM_TIME ? XBOX_MIN_SYSTEM_TIME : t;
}

// RtlNtStatusToDosError: the Win32 error XAPI's GetLastError gives for an
// NTSTATUS, as the retail kernel maps them (oxkrnl/include/xboxkrnl/status_dos.hpp).
inline uint32_t hle_nt_status_to_dos_error(uint32_t status) { return xboxkrnl::nt_status_to_dos_error(status); }

// Named kernel ordinals used in the handler below
// Reference: https://xboxdevwiki.net/Kernel#Kernel_exports
enum KernelOrdinal : uint32_t {
    ORD_AvGetSavedDataAddress          = 1,
    ORD_AvSendTVEncoderOption          = 2,
    ORD_AvSetDisplayMode               = 3,
    ORD_AvSetSavedDataAddress          = 4,
    ORD_DbgBreakPoint                  = 5,
    ORD_DbgPrint                       = 8,
    ORD_HalReadSMCTrayState            = 9,
    ORD_ExAcquireReadWriteLockExclusive= 12,
    ORD_ExAcquireReadWriteLockShared   = 13,
    ORD_ExAllocatePool                 = 14,
    ORD_ExAllocatePoolWithTag          = 15,
    ORD_ExFreePool                     = 17,
    ORD_ExInitializeReadWriteLock      = 18,
    ORD_ExQueryPoolBlockSize           = 23,
    ORD_ExQueryNonVolatileSetting      = 24,
    ORD_ExSaveNonVolatileSetting       = 29,
    ORD_FscSetCacheSize                 = 37,
    ORD_HalGetInterruptVector          = 44,
    ORD_HalReadSMBusValue              = 45,
    ORD_HalReadWritePCISpace           = 46,
    ORD_HalRegisterShutdownNotification= 47,
    ORD_HalReturnToFirmware            = 49,
    ORD_HalWriteSMBusValue             = 50,
    ORD_InterlockedCompareExchange     = 51,
    ORD_InterlockedDecrement           = 52,
    ORD_InterlockedIncrement           = 53,
    ORD_InterlockedExchange            = 54,
    ORD_InterlockedExchangeAdd         = 55,
    ORD_IoCreateDevice                 = 65,
    ORD_IoCreateFile                   = 66,
    ORD_IoCreateSymbolicLink           = 67,
    ORD_IoDeleteDevice                 = 68,
    ORD_IoDeleteSymbolicLink           = 69,
    ORD_IoDismountVolume               = 90,
    ORD_IoDismountVolumeByName         = 91,
    ORD_KeBugCheck                     = 95,
    ORD_KeBugCheckEx                   = 96,
    ORD_KeCancelTimer                  = 97,
    ORD_KeConnectInterrupt             = 98,
    ORD_KeDelayExecutionThread         = 99,
    ORD_KeEnterCriticalRegion          = 101,
    ORD_KeGetCurrentIrql               = 103,
    ORD_KeGetCurrentThread             = 104,
    ORD_KeInitializeApc                = 105,
    ORD_KeInitializeDpc                = 107,
    ORD_KeInitializeEvent              = 108,
    ORD_KePulseEvent                   = 123,
    ORD_KeInitializeInterrupt          = 109,
    ORD_KeInitializeMutant             = 110,
    ORD_KeInitializeQueue              = 111,
    ORD_KeInitializeSemaphore          = 112,
    ORD_KeInitializeTimerEx            = 113,
    ORD_KeInsertQueueDpc               = 119,
    ORD_KeLeaveCriticalRegion          = 122,
    ORD_KeQueryPerformanceCounter      = 126,
    ORD_KeQueryPerformanceFrequency    = 127,
    ORD_KeQuerySystemTime              = 128,
    ORD_KeRaiseIrqlToDpcLevel          = 129,
    ORD_KeReleaseMutant                = 131,
    ORD_KeReleaseSemaphore             = 132,
    ORD_KeResetEvent                   = 138,
    ORD_KeSetBasePriorityThread        = 143,
    ORD_KeSetEvent                     = 145,
    ORD_KeSetTimer                     = 149,
    ORD_KeSetTimerEx                   = 150,
    ORD_KeStallExecutionProcessor      = 151,
    ORD_KeTickCount                    = 156,
    ORD_KeWaitForMultipleObjects       = 158,
    ORD_KeWaitForSingleObject          = 159,
    ORD_KfRaiseIrql                    = 160,
    ORD_KfLowerIrql                    = 161,
    ORD_KiUnlockDispatcherDatabase     = 163,
    ORD_LaunchDataPage                 = 164,
    ORD_MmAllocateContiguousMemory     = 165,
    ORD_MmAllocateContiguousMemoryEx   = 166,
    ORD_MmAllocateSystemMemory         = 167,
    ORD_MmClaimGpuInstanceMemory       = 168,
    ORD_MmCreateKernelStack            = 169,
    ORD_MmDeleteKernelStack            = 170,
    ORD_MmFreeContiguousMemory         = 171,
    ORD_MmFreeSystemMemory             = 172,
    ORD_MmGetPhysicalAddress           = 173,
    ORD_MmIsAddressValid               = 174,
    ORD_MmLockUnlockBufferPages        = 175,
    ORD_MmMapIoSpace                   = 177,
    ORD_MmPersistContiguousMemory      = 178,
    ORD_MmQueryStatistics              = 181,
    ORD_MmSetAddressProtect            = 182,
    ORD_MmUnmapIoSpace                 = 183,
    ORD_NtAllocateVirtualMemory        = 184,
    ORD_NtClearEvent                   = 186,
    ORD_NtClose                        = 187,
    ORD_NtCreateEvent                  = 189,
    ORD_NtPulseEvent                   = 205,
    ORD_NtCreateFile                   = 190,
    ORD_NtCreateMutant                 = 192,
    ORD_NtCreateSemaphore              = 193,
    ORD_NtDeviceIoControlFile           = 196,
    ORD_NtDuplicateObject              = 197,
    ORD_NtFlushBuffersFile             = 198,
    ORD_NtFreeVirtualMemory            = 199,
    ORD_NtOpenFile                     = 202,
    ORD_NtQueryInformationFile         = 211,
    ORD_NtQueryFullAttributesFile      = 210,
    ORD_NtQueryVolumeInformationFile   = 218,
    ORD_NtReadFile                     = 219,
    ORD_NtSetEvent                     = 225,
    ORD_NtSetInformationFile           = 226,
    ORD_NtWaitForSingleObject          = 233,
    ORD_NtWaitForSingleObjectEx        = 234,
    ORD_NtWaitForMultipleObjectsEx     = 235,
    ORD_NtWriteFile                    = 236,
    ORD_NtYieldExecution               = 238,
    ORD_ObReferenceObjectByHandle      = 246,
    ORD_KeQueryInterruptTime           = 125,
    ORD_KeSetDisableBoostThread        = 144,
    ORD_NtProtectVirtualMemory         = 204,
    ORD_NtQueueApcThread               = 206,
    ORD_NtUserIoApcDispatcher          = 232,
    ORD_RtlWalkFrameChain              = 319,
    ORD_IoQueryFileInformation         = 75,
    ORD_IoQueryVolumeInformation       = 76,
    ORD_ObfDereferenceObject           = 250,
    ORD_ObfReferenceObject             = 251,
    ORD_PsCreateSystemThread           = 254,
    ORD_PsCreateSystemThreadEx         = 255,
    ORD_PsTerminateSystemThread        = 258,
    ORD_RtlAnsiStringToUnicodeString   = 260,
    ORD_RtlCompareMemory               = 268,
    ORD_RtlCopyUnicodeString           = 273,
    ORD_RtlCreateUnicodeString         = 274,
    ORD_RtlEnterCriticalSection        = 277,
    ORD_RtlEnterCriticalSectionAndRegion=278,
    ORD_RtlEqualString                 = 279,
    ORD_RtlFillMemory                  = 284,
    ORD_RtlFreeAnsiString             = 286,
    ORD_RtlFreeUnicodeString          = 287,
    ORD_RtlInitAnsiString             = 289,
    ORD_RtlInitUnicodeString           = 290,
    ORD_RtlInitializeCriticalSection   = 291,
    ORD_RtlLeaveCriticalSection        = 294,
    ORD_RtlLeaveCriticalSectionAndRegion=295,
    ORD_RtlMoveMemory                  = 298,
    ORD_RtlNtStatusToDosError          = 301,
    ORD_RtlTryEnterCriticalSection     = 306,
    ORD_RtlUnicodeStringToAnsiString   = 308,
    ORD_RtlZeroMemory                  = 320,
    ORD_XboxHardwareInfo               = 322,
    ORD_XboxKrnlVersion                = 324,
    ORD_XeImageFileName                = 326,
    ORD_XeLoadSection                  = 327,
    ORD_XeUnloadSection                = 328,
    ORD_PhyGetLinkState                  = 252,
    ORD_PhyInitialize                   = 253,
    ORD_XcSHAInit                      = 335,
    ORD_XcSHAUpdate                    = 336,
    ORD_XcSHAFinal                     = 337,
    ORD_XcRC4Key                       = 338,
    ORD_XcRC4Crypt                     = 339,
    ORD_XcHMAC                         = 340,
    ORD_ExReadWriteRefurbInfo               = 25,
    ORD_ExReleaseReadWriteLock              = 28,
    ORD_IoBuildSynchronousFsdRequest        = 62,
    ORD_IoInvalidDeviceRequest              = 74,
    ORD_IoStartNextPacket                   = 81,
    ORD_IoStartPacket                       = 83,
    ORD_IoSynchronousDeviceIoControlRequest = 84,
    ORD_IoSynchronousFsdRequest             = 85,
    ORD_IofCallDriver                       = 86,
    ORD_IofCompleteRequest                  = 87,
    ORD_KeDisconnectInterrupt               = 100,
    ORD_KeQueryBasePriorityThread           = 124,
    ORD_KeRemoveQueueDpc                    = 137,
    ORD_KeRestoreFloatingPointState         = 139,
    ORD_KeSaveFloatingPointState            = 142,
    ORD_KeSynchronizeExecution              = 153,
    ORD_MmLockUnlockPhysicalPage            = 176,
    ORD_MmQueryAddressProtect               = 179,
    ORD_MmQueryAllocationSize               = 180,
    ORD_NtDeleteFile                        = 195,
    ORD_NtFsControlFile                     = 200,
    ORD_NtOpenSymbolicLinkObject            = 203,
    ORD_NtQueryDirectoryFile                = 207,
    ORD_NtQuerySymbolicLinkObject           = 215,
    ORD_NtQueryVirtualMemory                = 217,
    ORD_NtReleaseMutant                     = 221,
    ORD_NtReleaseSemaphore                  = 222,
    ORD_NtResumeThread                      = 224,
    ORD_NtSuspendThread                     = 231,
    ORD_NtSetSystemTime                     = 228,
    ORD_NtSignalAndWaitForSingleObjectEx    = 230,
    ORD_ObReferenceObjectByName             = 247,
    ORD_ObOpenObjectByName                  = 243,
    ORD_ObOpenObjectByPointer               = 244,
    ORD_ObReferenceObjectByPointer          = 248,
    ORD_RtlCompareMemoryUlong               = 269,
    ORD_RtlRaiseException                   = 302,
    ORD_RtlTimeFieldsToTime                 = 304,
    ORD_RtlTimeToTimeFields                 = 305,
    ORD_RtlUnwind                           = 312,
    ORD_RtlUpcaseUnicodeChar                = 313,
    ORD_XcVerifyPKCS1Signature              = 344,
    ORD_XcModExp                            = 345,
    ORD_HalIsResetOrShutdownPending         = 358,
    ORD_IoMarkIrpMustComplete               = 359,
    ORD_HalInitiateShutdown                 = 360,
    ORD_HalEnableSecureTrayEject            = 365,
    ORD_XcDESKeyParity                  = 346,
    ORD_XcKeyTable                      = 347,
    ORD_XcBlockCrypt                    = 348,
    ORD_XcBlockCryptCBC                 = 349,
    ORD_HalBootSMCVideoMode            = 356,
};
// write_hle_stubs() gives these x86 stubs by number.
static_assert(ORD_KeGetCurrentIrql == 103 && ORD_KeRaiseIrqlToDpcLevel == 129 &&
              ORD_KfRaiseIrql == 160 && ORD_KfLowerIrql == 161, "native HLE stubs");

// Returns the RAM address of a data export ordinal, or 0 if it's not a data
// export (kernel_export_addr() gives the address guest code sees).
inline uint32_t kernel_data_addr(uint32_t ordinal) {
    switch (ordinal) {
    case ORD_KeTickCount:       return KDATA_KeTickCount();
    case ORD_XboxHardwareInfo:  return KDATA_XboxHardwareInfo();
    case ORD_XboxKrnlVersion:   return KDATA_XboxKrnlVersion();
    case ORD_LaunchDataPage:    return KDATA_LaunchDataPage();
    case ORD_XeImageFileName:   return KDATA_XeImageFileName();
    case 40:  return KDATA_HalDiskCachePartCount();  // HalDiskCachePartitionCount
    case 41:  return KDATA_HalDiskModelNumber();     // HalDiskModelNumber
    case 42:  return KDATA_HalDiskSerialNumber();    // HalDiskSerialNumber
    case 88:  return KDATA_KdDebuggerEnabled();      // KdDebuggerEnabled
    case 89:  return KDATA_KdDebuggerNotPresent();   // KdDebuggerNotPresent
    case 120: return KDATA_KeInterruptTime();        // KeInterruptTime
    case 154: return KDATA_KeSystemTime();           // KeSystemTime
    case 157: return KDATA_KeTimeIncrement();        // KeTimeIncrement
    case 162: return KDATA_KiBugCheckData();         // KiBugCheckData
    case 356: return KDATA_HalBootSMCVideoMode();    // HalBootSMCVideoMode
    case 357: return KDATA_IdexChannelObject();      // IdexChannelObject
    case 102: return KDATA_MmGlobalData();           // MmGlobalData
    case 16:  return KDATA_ExEventObjectType();      // ExEventObjectType
    case 22:  return KDATA_ExMutantObjectType();     // ExMutantObjectType
    case 30:  return KDATA_ExSemaphoreObjectType();  // ExSemaphoreObjectType
    case 31:  return KDATA_ExTimerObjectType();      // ExTimerObjectType
    case 64:  return KDATA_IoCompletionObjectType(); // IoCompletionObjectType
    case 70:  return KDATA_IoDeviceObjectType();     // IoDeviceObjectType
    case 71:  return KDATA_IoFileObjectType();       // IoFileObjectType
    case 240: return KDATA_ObDirectoryObjectType();  // ObDirectoryObjectType
    case 245: return KDATA_ObpObjectHandleTable();   // ObpObjectHandleTable
    case 249: return KDATA_ObSymbolicLinkObjectType(); // ObSymbolicLinkObjectType
    case 259: return KDATA_PsThreadObjectType();     // PsThreadObjectType
    case 321: return KDATA_XboxEEPROMKey();          // XboxEEPROMKey
    case 323: return KDATA_XboxHDKey();              // XboxHDKey
    case 325: return KDATA_XboxSignatureKey();       // XboxSignatureKey
    case 353: return KDATA_XboxLANKey();             // XboxLANKey
    case 354: return KDATA_XboxAltSigKeys();         // XboxAlternateSignatureKeys
    case 355: return KDATA_XePublicKeyData();        // XePublicKeyData
    default:  return 0;
    }
}

// Helper: write an ANSI_STRING {Length, MaxLength, Buffer} into guest RAM.
// `str_va` is the VA of the ANSI_STRING struct (8 bytes), `buf_va` is where
// the character data lives.  Mirrors RtlInitAnsiString but runs on the host.
inline void write_guest_ansi_string(uint8_t* ram, uint32_t str_va,
                                    uint32_t buf_va, const char* text) {
    uint16_t len = (uint16_t)strlen(text);
    uint16_t max_len = len + 1;
    memcpy(ram + str_va + 0, &len, 2);
    memcpy(ram + str_va + 2, &max_len, 2);
    memcpy(ram + str_va + 4, &buf_va, 4);
    memcpy(ram + buf_va, text, len + 1);
}

// A routine the kernel calls at whatever point a thread was interrupted (an
// ISR, a DPC, an APC) starts with the direction flag clear, as compiled code
// expects (its REP MOVS/STOS run upwards); the thread's own flags come back
// when it goes on.  (Halo 2: a DirectSound DPC taken during a backward copy
// cleared its packet downwards, and its stale status pointer then pointed
// into the map path's format string.)
inline void hle_clear_direction_flag(Executor& exec) { exec.ctx.eflags &= ~0x400u; }

// The current IRQL: the KPCR's Irql byte (fs:[0x24]) of the thread `fs_base`
// (each thread has a KPCR here), and the interrupts pending at an IRQL that
// masked them (KDATA HleIrqlPending, one bit per IRQL; see write_hle_stubs).
inline uint8_t hle_irql(const Executor& exec, uint32_t fs_base) {
    if (!fs_base) return 0;
    const uint32_t pa = hle_ram_pa(exec.ctx, fs_base + KPCR_IRQL);
    return pa < exec.ram_size ? exec.phys[pa] : 0;
}
inline void hle_set_irql(Executor& exec, uint32_t fs_base, uint8_t irql) {
    if (!fs_base) return;
    const uint32_t pa = hle_ram_pa(exec.ctx, fs_base + KPCR_IRQL);
    if (pa < exec.ram_size) exec.phys[pa] = irql;
}
inline uint32_t hle_irql_pending(const Executor& exec) {
    uint32_t v = 0;
    const uint32_t pa = KDATA_HleIrqlPending();
    if (pa + 4 <= exec.ram_size) memcpy(&v, exec.phys + pa, 4);
    return v;
}
inline void hle_set_irql_pending(Executor& exec, uint32_t v) {
    const uint32_t pa = KDATA_HleIrqlPending();
    if (pa + 4 <= exec.ram_size) memcpy(exec.phys + pa, &v, 4);
}
// The pending interrupts the IRQL `irql` does not mask (those above it).
inline uint32_t hle_irql_unmasked(uint32_t pending, uint8_t irql) {
    return irql >= 31 ? 0 : pending & ~((2u << irql) - 1u);
}
// The IRQL of a connected interrupt object (KINTERRUPT.Irql, offset 0x0C),
// else what HalGetInterruptVector gives its bus level (26 - level).
inline uint8_t hle_isr_irql(const Executor& exec, uint32_t object, uint32_t level) {
    const uint32_t pa = hle_ram_pa(exec.ctx, object + 0x0C);
    const uint8_t irql = object && pa < exec.ram_size ? exec.phys[pa] : 0;
    return irql ? irql : (uint8_t)(level < 26 ? 26 - level : 1);
}

// The KPRCB's DpcRoutineActive (KPCR + 0x58): set while a DPC routine runs
// (KeIsExecutingDpc; the Xbox kernel test suite reads and writes it).
constexpr uint32_t KPCR_DPC_ROUTINE_ACTIVE = 0x58;

// OBJECT_TYPE {AllocateProcedure, FreeProcedure, CloseProcedure,
// DeleteProcedure, ParseProcedure, DefaultObject, PoolTag} and the
// OBJECT_HEADER {PointerCount, HandleCount, Type, Flags} before each object
// body this kernel allocates (ob_create_object).
namespace obtype {
constexpr uint32_t ALLOCATE = 0x00, FREE = 0x04, CLOSE = 0x08, DELETE_PROC = 0x0C, PARSE = 0x10,
                   DEFAULT_OBJECT = 0x14, POOL_TAG = 0x18;
constexpr uint32_t HEADER = 0x10, HDR_POINTER_COUNT = 0x00, HDR_HANDLE_COUNT = 0x04, HDR_TYPE = 0x08;
}

// The object type exports as a console has them (Xbox kernel test suite):
// they allocate and free through the ExAllocatePoolWithTag and ExFreePool
// exports, have the pool tags and close/delete/parse procedures it finds
// (mutants, timers, symbolic links and I/O completions a delete procedure;
// devices a parse procedure; files all three), and dispatcher objects their
// header at offset 0 as DefaultObject (files their Event, at 0x38; the
// others a kernel event, ObpDefaultObject).  This kernel calls none of the
// procedures: they point at a RET in the kernel image, only so that they are
// valid addresses (MmIsAddressValid).
inline void init_object_types(uint8_t* ram) {
    auto wr = [&](uint32_t a, uint32_t v) { memcpy(ram + a, &v, 4); };
    const uint32_t ret = hle_native_ret_addr();               // a RET in the kernel image
    const uint32_t def = hle_guest_addr(KDATA_ObpDefaultObject());
    struct T { uint32_t off, tag; bool close, del, parse; uint32_t default_object; };
    const T types[] = {
        {KDATA_OFF_ExEventObjectType,        0x76657645u, false, false, false, 0},     // 'Eve'
        {KDATA_OFF_ExMutantObjectType,       0x6174754Du, false, true,  false, 0},     // 'Muta'
        {KDATA_OFF_ExSemaphoreObjectType,    0x616D6553u, false, false, false, 0},     // 'Sema'
        {KDATA_OFF_ExTimerObjectType,        0x656D6954u, false, true,  false, 0},     // 'Time'
        {KDATA_OFF_IoCompletionObjectType,   0x706D6F43u, false, true,  false, 0},     // 'Comp'
        {KDATA_OFF_IoDeviceObjectType,       0x69766544u, false, false, true,  def},   // 'Devi'
        {KDATA_OFF_IoFileObjectType,         0x656C6946u, true,  true,  true,  0x38},  // 'File'
        {KDATA_OFF_ObDirectoryObjectType,    0x65726944u, false, false, false, def},   // 'Dire'
        {KDATA_OFF_ObSymbolicLinkObjectType, 0x626D7953u, false, true,  false, def},   // 'Symb'
        {KDATA_OFF_PsThreadObjectType,       0x65726854u, false, false, false, 0},     // 'Thre'
    };
    for (const T& t : types) {
        const uint32_t a = KDATA_BASE + t.off;
        wr(a + obtype::ALLOCATE, kernel_export_addr(15));          // ExAllocatePoolWithTag
        wr(a + obtype::FREE, kernel_export_addr(17));              // ExFreePool
        wr(a + obtype::CLOSE, t.close ? ret : 0);
        wr(a + obtype::DELETE_PROC, t.del ? ret : 0);
        wr(a + obtype::PARSE, t.parse ? ret : 0);
        wr(a + obtype::DEFAULT_OBJECT, t.default_object);
        wr(a + obtype::POOL_TAG, t.tag);
    }
    // ObpDefaultObject: a notification event, signaled.
    const uint32_t e = KDATA_ObpDefaultObject();
    wr(e, 0x00040000u);
    wr(e + 4, 1);
    wr(e + 8, hle_guest_addr(e + 8));
    wr(e + 12, hle_guest_addr(e + 8));
}

// Initialize kernel data exports in guest RAM.
// Sets up scalar values, time counters, ANSI_STRING data exports, and
// hardware info.  Object type stubs are left zeroed (valid address is enough).
inline void init_kernel_data(uint8_t* ram) {
    // Zero the entire 4KB KDATA area first
    memset(ram + KDATA_BASE, 0, KDATA_SIZE);

    // KeTickCount: start at 1
    uint32_t tick = 1;
    memcpy(ram + KDATA_KeTickCount(), &tick, 4);

    // XboxHardwareInfo: Flags=0x20 (INTERNAL_USB_HUB), GpuRevision=0xA3, McpRevision=0xD4
    uint32_t hw_flags = 0x00000020u;
    memcpy(ram + KDATA_XboxHardwareInfo(), &hw_flags, 4);
    ram[KDATA_XboxHardwareInfo() + 4] = 0xA3; // GPU revision: NV2A A3, as PMC_BOOT_0 reads (nv2a.hpp)
    ram[KDATA_XboxHardwareInfo() + 5] = 0xD4; // MCP revision (X3)

    // XboxKrnlVersion
    const uint16_t ver[4] = { HLE_KERNEL_VERSION.major, HLE_KERNEL_VERSION.minor,
                              HLE_KERNEL_VERSION.build, HLE_KERNEL_VERSION.qfe };
    memcpy(ram + KDATA_XboxKrnlVersion(), ver, 8);

    // LaunchDataPage: NULL (no launch data)
    uint32_t null_ptr = 0;
    memcpy(ram + KDATA_LaunchDataPage(), &null_ptr, 4);

    // XeImageFileName: ANSI_STRING for the running image
    write_guest_ansi_string(ram, KDATA_XeImageFileName(),
        KDATA_XeImageFileNameBuf(),
        "\\Device\\Harddisk0\\Partition2\\xboxdash.xbe");

    // HalDiskCachePartitionCount: 3 (X, Y, Z)
    uint32_t cache_parts = 3;
    memcpy(ram + KDATA_HalDiskCachePartCount(), &cache_parts, 4);

    // HalDiskModelNumber / HalDiskSerialNumber: ANSI_STRINGs
    write_guest_ansi_string(ram, KDATA_HalDiskModelNumber(),
        KDATA_HalDiskModelNumberBuf(), "XXXXXX");
    write_guest_ansi_string(ram, KDATA_HalDiskSerialNumber(),
        KDATA_HalDiskSerialNumberBuf(), "123456");

    // KdDebuggerEnabled: FALSE (0)
    ram[KDATA_KdDebuggerEnabled()] = 0;
    // KdDebuggerNotPresent: TRUE (1)
    ram[KDATA_KdDebuggerNotPresent()] = 1;

    // KeInterruptTime: KSYSTEM_TIME (LowPart, High1Time, High2Time) — start at 0
    // KeSystemTime: KSYSTEM_TIME — start at 0 (the boot sets it: hw_put_kernel_time)

    // KeTimeIncrement: 10000 (= 1ms in 100ns units, matching Xbox timer tick)
    uint32_t time_inc = 10000;
    memcpy(ram + KDATA_KeTimeIncrement(), &time_inc, 4);

    // KiBugCheckData: 5 DWORDs, all zero (no bug check)

    // HalBootSMCVideoMode: the SMC's AV pack (boot_hle reads it); 1 = HDTV
    // until then (the SMC model's default pack).
    uint32_t smc_mode = 1;
    memcpy(ram + KDATA_HalBootSMCVideoMode(), &smc_mode, 4);

    // IdexChannelObject (IDE_CHANNEL_OBJECT): zeroed but for its device
    // queue's list head (DeviceQueue at +0x24, DeviceListHead at +0x28),
    // empty as the kernel's IDE driver leaves it with no request queued.
    // Midtown Madness 3 cancels its file's I/O itself by walking that list
    // (when a Bink movie starts); with a zeroed head the walk never ended.
    // The HLE queues no IRPs there.
    {
        const uint32_t head = hle_guest_addr(KDATA_IdexChannelObject() + 0x28);
        memcpy(ram + KDATA_IdexChannelObject() + 0x28, &head, 4);
        memcpy(ram + KDATA_IdexChannelObject() + 0x2C, &head, 4);
    }
    // MmGlobalData: zeroed (not actively used)
    init_object_types(ram);
    // ObpObjectHandleTable {HandleCount, FirstFreeTableEntry,
    // NextHandleNeedingPool, RootTable (0x0C), BuiltinRootTable (0x10)}:
    // RootTable points at the built-in table (the handles themselves are
    // kept by the HLE; HandleCount by default_hle_handler).
    const uint32_t root = hle_guest_addr(KDATA_ObpObjectHandleTable() + 0x10);
    memcpy(ram + KDATA_ObpObjectHandleTable() + 0x0C, &root, 4);
    // The title's KPROCESS: empty lists, base priority 8 (NORMAL_BASE_PRIORITY,
    // as nboxkrnl has it; not measured), quantum 60 (NT's THREAD_QUANTUM).
    for (const uint32_t list : {0u, 8u}) {
        const uint32_t head = hle_guest_addr(KDATA_KProcess() + list);
        memcpy(ram + KDATA_KProcess() + list, &head, 4);
        memcpy(ram + KDATA_KProcess() + list + 4, &head, 4);
    }
    // The shutdown notification list (HalRegisterShutdownNotification): empty.
    {
        const uint32_t head = hle_guest_addr(KDATA_HalShutdownList());
        memcpy(ram + KDATA_HalShutdownList(), &head, 4);
        memcpy(ram + KDATA_HalShutdownList() + 4, &head, 4);
    }
    const uint32_t quantum = 60;
    memcpy(ram + KDATA_KProcess() + 0x14, &quantum, 4);
    ram[KDATA_KProcess() + 0x18] = 8;
    // Encryption keys: all zero (no real key data in HLE mode)
}

// XeImageFileName: the running image's Xbox object name, as the kernel
// sets it when it loads the image (\Device\CdRom0\default.xbe from the
// disc, szLaunchPath with ';' as '\' after a relaunch).  XAPI's start-up
// title update check reads it.  The buffer holds 63 characters.
inline void set_image_file_name(Executor& exec, const std::string& nt_path) {
    char text[KDATA_OFF_HalDiskCachePartCount - KDATA_OFF_XeImageFileNameBuf];
    snprintf(text, sizeof text, "%s", nt_path.c_str());
    write_guest_ansi_string(pptr(exec, 0), KDATA_XeImageFileName(), KDATA_XeImageFileNameBuf(), text);
}

// Simple bump allocator for guest heap (contiguous memory requests)
struct PendingThread {
    uint32_t start_routine;
    uint32_t start_context;
    uint32_t stack_size = 0;   // KernelStackSize (0 = default)
    uint32_t tls_size   = 0;   // TlsDataSize
    uint32_t system_routine = 0; // runs SystemRoutine(StartRoutine, StartContext) when set
    uint32_t handle     = 0;
    uint32_t stack = 0, stack_total = 0, fs = 0;   // its memory (ps_create_thread)
};

// Pending DPC (Deferred Procedure Call) from KeSetTimer/KeSetTimerEx
struct PendingDpc {
    uint32_t routine;     // PKDEFERRED_ROUTINE
    uint32_t context;     // DeferredContext
    uint32_t dpc_va;      // VA of the KDPC object (Arg1 to routine)
    uint32_t timer_va;    // SystemArgument1 (the KTIMER object for timer DPCs)
    uint32_t arg2 = 0;    // SystemArgument2
};


// A thread's suspend count stops here (NT's MAXIMUM_SUSPEND_COUNT); one more
// suspend fails with STATUS_SUSPEND_COUNT_EXCEEDED.
constexpr uint32_t HLE_MAX_SUSPEND_COUNT = 0x7F, ST_SUSPEND_COUNT_EXCEEDED = 0xC000004Au;
struct XbeHeap {
    uint32_t next_alloc;  // next free PA below contiguous_limit
    uint32_t next_high;   // next free PA in [contiguous_limit, title_ram_limit)
    // Memory a title sees (see set_ram): Mm (contiguous) allocations stay
    // below contiguous_limit, everything else may use up to title_ram_limit.
    uint32_t contiguous_limit;
    uint32_t title_ram_limit;
    uint32_t next_handle; // fake handle counter

    // GPU instance memory (set by MmClaimGpuInstanceMemory)
    uint32_t gpu_instance_base = 0;
    uint32_t gpu_instance_size = 0;
    void*    nv2a_ptr = nullptr;  // pointer to Nv2aState, set during boot
    systems::xbox::SmbusState* smbus_ptr = nullptr;   // the SMBus devices (HalRead/WriteSMBusValue)
    systems::xbox::CmosState* cmos_ptr = nullptr;     // NtSetSystemTime marks the CMOS valid
    systems::xbox::NvNetState* nvnet = nullptr;  // the NIC (PhyInitialize / PhyGetLinkState)
    const systems::xbox::XboxEeprom* eeprom = nullptr;   // the user's EEPROM, when imported
    // Report a game region the title's certificate allows when the console's
    // is not among them (BootConfig::region_follow_title; off: as a console).
    bool region_follow_title = false;
    uint32_t language = 1;                      // Language without an EEPROM (BootConfig::language; English)
    uint32_t audio_flags = 0;                   // AudioFlags without an EEPROM (BootConfig::audio_mode)
    uint32_t video_flags = 0;                   // VideoFlags without an EEPROM (BootConfig::video_flags)
    // The factory AV region (EEPROM 0x58) in effect: the video standard the
    // machine was set up with (XboxHardware::video_standard), or the
    // imported EEPROM's.  NTSC-M by default.
    uint32_t av_region = 0x00400100;
    // The NV2A's refresh rate and RASTER lines a frame (xbox_set_refresh,
    // set during boot; lines 0: by the rate): the HLE kernel sets them for
    // the mode AvSetDisplayMode sets, as it programs neither the encoder nor
    // the CRTC.
    void (*set_refresh)(void* user, uint64_t num, uint64_t den, uint32_t lines) = nullptr;
    void* set_refresh_user = nullptr;
    // The device clock (XboxHardware::device_time, ticking at
    // DEVICE_TICKS_PER_SECOND), set during boot: kernel time follows it, so
    // runs do not depend on the host's clock.
    const uint64_t* device_clock = nullptr;
    // The system time at boot (100 ns since 1601), set during boot.  The
    // default is the launch date for heap-only tests; an HLE boot uses the
    // host clock so the guest sees a plausible current date.
    uint64_t boot_system_time = XBOX_BOOT_SYSTEM_TIME;
    // The machine's copy (XboxHardware::ke_boot_system_time, which keeps
    // KeSystemTime), moved along by NtSetSystemTime; null in unit tests.
    uint64_t* hw_boot_system_time = nullptr;
    uint64_t perf_last = 0;               // last KeQueryPerformanceCounter value

    // Kernel timers set with KeSetTimer(Ex), by KTIMER address: when they
    // expire (interrupt time, 100 ns), their period (100 ns, 0 = one-shot)
    // and DPC (0 = none).  See hle_fire_timers.
    // NtSetTimerEx's APC routine runs in the setting thread (FS base) when
    // the timer expires, as TimerApcRoutine(Context, TimeLow, TimeHigh).
    struct Timer { uint64_t due = 0, period = 0; uint32_t dpc = 0, apc = 0, apc_context = 0, apc_fs = 0; };
    std::map<uint32_t, Timer> timers;
    // KeStallExecutionProcessor's busy-wait: where each stalling thread's
    // (FS base) ends on the device clock, and the ticks up to there for
    // run_step to let pass after the thread's run.
    std::unordered_map<uint32_t, uint64_t> stall_until;
    uint64_t stall_ticks = 0;
    // Timers expire on clock ticks (1 ms of interrupt time): in a pass on
    // the tick after the one a timer fell due on, which takes every timer
    // due by that tick.  Measured on the Complex 4627 kernel under Xermu: a
    // timer set just after a tick for 1, 2, 20 or 21 ms fires 2, 3, 21 or
    // 22 ticks later, and one due at 21 ms fires with one due at 20 ms on
    // tick 21.
    static constexpr uint64_t CLOCK_TICK = 10'000;   // 100 ns units
    static uint64_t tick_floor(uint64_t t) { return t - t % CLOCK_TICK; }
    static uint64_t timer_pass_at(uint64_t due) { return (due + CLOCK_TICK - 1) / CLOCK_TICK * CLOCK_TICK + CLOCK_TICK; }
    // Whether a timer pass is due at interrupt time `now` (hle_irq_check,
    // once per device tick): the earliest pass time is cached (timers_min)
    // and looked up again only once it passed.
    uint64_t timers_min = 0;
    bool timer_due(uint64_t now) {
        if (timers.empty() || now < timers_min) return false;
        uint64_t m = UINT64_MAX;
        for (const auto& [a, t] : timers) m = std::min(m, timer_pass_at(t.due));
        timers_min = m;
        return now >= m;
    }
    // Interrupt time (100 ns since boot) from the device clock.
    uint64_t interrupt_time() const;

    // Pending threads created by PsCreateSystemThread(Ex)
    std::vector<PendingThread> pending_threads;
    // Suspend counts by thread handle (CreateSuspended, NtSuspendThread,
    // NtResumeThread); the scheduler skips threads with a non-zero count.
    std::unordered_map<uint32_t, uint32_t> thread_suspend;
    // Dispatcher objects behind Nt* handles (handle -> guest address).
    // Each handle holds a reference to its object (see `refs`).
    std::unordered_map<uint32_t, uint32_t> objects;
    // Reference counts (the object header's PointerCount) of the objects
    // this kernel allocates: dispatcher objects, thread objects, FILE_OBJECT
    // stand-ins and the dummy objects of pseudo-handles.  A reference is held
    // by each handle, by each ObReferenceObjectByHandle / ByPointer /
    // ObfReferenceObject caller until its ObfDereferenceObject, by a running
    // thread for its own object and by an Nt*Wait* for the objects it waits
    // on; at zero the object is freed.  Objects the guest initialises in its
    // own memory (KeInitializeEvent, ...) are not counted.
    std::unordered_map<uint32_t, uint32_t> refs;
    // The KPCR's second KTHREAD is another guest pointer to the thread
    // object, not an uncounted allocation. Keep its mapping until every
    // handle/pointer/wait reference is gone AND the CPU has switched FS.
    std::unordered_map<uint32_t, uint32_t> thread_pointer_objects;
    std::unordered_map<uint32_t, uint32_t> thread_kpcr; // object -> FS
    std::vector<uint32_t> retired_kpcr;
    std::unordered_set<uint32_t> pinned_kpcr;
    uint64_t kpcr_allocated = 0, kpcr_reclaimed = 0;
    uint32_t reference_object(uint32_t obj) const {
        auto it = thread_pointer_objects.find(obj);
        return it == thread_pointer_objects.end() ? obj : it->second;
    }
    // A new object (from ob_create_object: after its OBJECT_HEADER), counted
    // from zero references.
    void track_object(uint32_t obj) { if (obj) refs[obj] = 0; }
    // The counts are mirrored into the OBJECT_HEADER (PointerCount at the
    // body - 0x10, HandleCount at - 0x0C), where the guest reads them
    // (Xbox kernel test suite); `ram_view` is the guest RAM default_hle_handler
    // set for the call.
    uint8_t* ram_view = nullptr;
    uint32_t ram_view_size = 0;
    // The RAM behind a kernel object's address (objects are in the system
    // region, sys_pool_alloc; `ram_ctx` is set by the first one).
    const GuestContext* ram_ctx = nullptr;
    uint32_t obj_pa(uint32_t obj) const {
        if (ram_ctx) return hle_ram_pa(*ram_ctx, obj);
        return obj >= 0x80000000u ? obj - 0x80000000u : obj;
    }
    uint8_t* object_header(uint32_t obj) const {
        const uint32_t pa = obj_pa(obj);
        return ram_view && pa >= 0x10 && pa <= ram_view_size ? ram_view + pa - 0x10 : nullptr;
    }
    void add_header_count(uint32_t obj, uint32_t off, int32_t delta) {
        if (!refs.count(obj)) return;
        if (uint8_t* h = object_header(obj)) {
            int32_t v;
            memcpy(&v, h + off, 4);
            v += delta;
            memcpy(h + off, &v, 4);
        }
    }
    void ref_object(uint32_t obj) {
        obj = reference_object(obj);
        if (auto it = refs.find(obj); it != refs.end()) {
            ++it->second;
            add_header_count(obj, 0, 1);
        }
    }
    void deref_object(uint32_t obj) {
        obj = reference_object(obj);
        auto it = refs.find(obj);
        if (it == refs.end()) return;
        add_header_count(obj, 0, -1);
        if (--it->second) return;
        if (permanent_objects.count(obj)) return;   // ObMakeTemporaryObject frees it
        refs.erase(it);
        destroy_object(obj);
    }
    // Objects inserted with OBJ_PERMANENT: kept (and their name) with no
    // handle or reference left, until ObMakeTemporaryObject.
    std::unordered_set<uint32_t> permanent_objects;
    // A handle to `obj` (a reference).
    uint32_t add_object_handle(uint32_t obj) {
        obj = reference_object(obj);
        const uint32_t h = next_handle++;
        objects[h] = obj;
        add_header_count(obj, 4, 1);
        ref_object(obj);
        return h;
    }
    // The last reference is gone: drop what refers to the object and free it.
    void destroy_object(uint32_t obj) {
        if (auto it = thread_kpcr.find(obj); it != thread_kpcr.end()) {
            retired_kpcr.push_back(it->second);
            thread_pointer_objects.erase(it->second + 0x1000);
            thread_kpcr.erase(it);
        }
        const uint32_t key = obj_pa(obj);
        thread_priority.erase(key);
        thread_abs_priority.erase(key);
        thread_disable_boost.erase(key);
        if (auto f = file_objects.find(obj); f != file_objects.end()) {
            fs.close(f->second);                    // the stand-in's own file handle
            file_objects.erase(f);
        }
        for (auto it = file_object_of.begin(); it != file_object_of.end(); )
            it = it->second == obj ? file_object_of.erase(it) : std::next(it);
        for (auto it = named_objects.begin(); it != named_objects.end(); )
            it = it->second == obj ? named_objects.erase(it) : std::next(it);
        for (auto it = thread_objects.begin(); it != thread_objects.end(); )
            it = it->second == obj ? thread_objects.erase(it) : std::next(it);
        for (auto it = pulsed.begin(); it != pulsed.end(); )
            it = it->second == obj_pa(obj) ? pulsed.erase(it) : std::next(it);
        io_completion_packets.erase(obj_pa(obj));
        timers.erase(obj_pa(obj));
        if (linked_mutants.erase(obj + 0x10))   // an owned mutant goes off its owner's list
            if (uint8_t* h = object_header(obj)) {
                uint32_t f, b;
                memcpy(&f, h + 0x20, 4);
                memcpy(&b, h + 0x24, 4);
                if (uint8_t* fh = object_header(f + 0x10)) memcpy(fh + 4, &b, 4);
                if (uint8_t* bh = object_header(b + 0x10)) memcpy(bh, &f, 4);
            }
        free(obj - 0x10);                           // after its OBJECT_HEADER (ob_create_object)
    }
    // Thread objects by the thread's own handle (the one the scheduler
    // knows), kept when the guest closes that handle: an exiting thread still
    // signals its object for waiters holding a pointer or a duplicate.
    std::unordered_map<uint32_t, uint32_t> thread_objects;
    // Duplicates of thread handles -> the thread's own handle.
    std::unordered_map<uint32_t, uint32_t> thread_aliases;
    // NtCurrentThread() and NtCurrentProcess() pseudo-handles.
    static constexpr uint32_t CURRENT_THREAD = 0xFFFFFFFEu, CURRENT_PROCESS = 0xFFFFFFFFu;
    // The thread's own handle for a thread handle, duplicate or pseudo-handle
    // (`fs_base` = the calling thread); other handles are returned as they are.
    uint32_t thread_handle(uint32_t handle, uint32_t fs_base) const {
        if (handle == CURRENT_THREAD) {
            for (const auto& [h, fs] : thread_fs) if (fs == fs_base) return h;
            return handle;
        }
        auto it = thread_aliases.find(handle);
        return it == thread_aliases.end() ? handle : it->second;
    }
    // NtDuplicateObject for dispatcher objects: a new handle to the same
    // object (0 if `handle` names none).
    uint32_t duplicate_object(uint32_t handle, uint32_t fs_base) {
        const uint32_t own = thread_handle(handle, fs_base);
        auto it = objects.find(own);
        if (it == objects.end()) return 0;
        const uint32_t h = add_object_handle(it->second);
        if (thread_objects.count(own)) thread_aliases[h] = own;
        return h;
    }
    // Named dispatcher objects (NtCreateEvent / NtCreateSemaphore /
    // NtCreateMutant with a name in their OBJECT_ATTRIBUTES), by root
    // directory and name (Xbox object names ignore case).  A name goes when
    // the object's last handle is closed (the object itself stays).
    std::map<std::pair<uint32_t, std::string>, uint32_t> named_objects;
    // Symbolic link objects opened with NtOpenSymbolicLinkObject: handle ->
    // link target.
    std::unordered_map<uint32_t, std::string> symlinks;
    // NtClose for dispatcher object and symbolic link handles.  Returns
    // false if `handle` is neither.
    // A named object's name goes with its last handle (ObpDetachNamedObject).
    bool close_object(uint32_t handle) {
        thread_aliases.erase(handle);
        const bool link = symlinks.erase(handle) > 0;
        auto it = objects.find(handle);
        if (it == objects.end()) return link;
        const uint32_t obj = it->second;
        objects.erase(it);
        add_header_count(obj, 4, -1);
        if (!named_objects.empty() && !permanent_objects.count(obj) &&
            std::none_of(objects.begin(), objects.end(), [&](const auto& o) { return o.second == obj; }))
            for (auto n = named_objects.begin(); n != named_objects.end(); )
                n = n->second == obj ? named_objects.erase(n) : std::next(n);
        deref_object(obj);
        return true;
    }
    // FILE_OBJECT stand-ins handed out by ObReferenceObjectByHandle for file
    // handles (guest address -> a file handle of the stand-in's own, open
    // while the stand-in is referenced), for the Io*Information calls; and
    // the stand-in of each open file handle.
    std::unordered_map<uint32_t, uint32_t> file_objects;
    std::unordered_map<uint32_t, uint32_t> file_object_of;
    uint32_t file_handle_of(uint32_t file_object) const {
        auto it = file_objects.find(file_object);
        return it == file_objects.end() ? 0 : it->second;
    }
    // The thread exited: its object is signaled and loses the thread's
    // reference.
    void signal_thread_object(uint8_t* ram, uint32_t ram_size, uint32_t handle) {
        // No new APC or suspend operation may find an exited thread via a
        // stale FS. Handles still hold the signaled ETHREAD normally.
        thread_fs.erase(handle);
        thread_suspend.erase(handle);
        pending_apcs.erase(handle);
        auto it = thread_objects.find(handle);
        if (it == thread_objects.end()) return;
        const uint32_t obj = it->second, pa = obj_pa(obj);
        if (uint64_t(pa) + 0x78 <= ram_size) {
            uint32_t one = 1;
            memcpy(ram + pa + 4, &one, 4);
            ram[pa + 0x2C] = 4;                     // KTHREAD State: Terminated
            ram[pa + 0x77] = 1;                     // KTHREAD HasTerminated
        }
        if (auto kp = thread_kpcr.find(obj); kp != thread_kpcr.end()) {
            const uint32_t kt = obj_pa(kp->second + 0x1000);
            if (uint64_t(kt) + 0x140 <= ram_size && uint64_t(pa) + 0x140 <= ram_size) {
                const uint32_t one = 1;
                memcpy(ram + kt + 4, &one, 4);
                ram[kt + 0x2C] = 4;
                ram[kt + 0x77] = 1;
                memcpy(ram + kt + 0x120, ram + pa + 0x120, 4);
                satisfy_waiters(ram, ram_size, kt);
            }
        }
        sync_progress = true;
        satisfy_waiters(ram, ram_size, pa);
        thread_objects.erase(it);
        deref_object(obj);
    }
    // Waits with a timeout: deadline (KeTickCount) per waiting thread (fs base).
    std::unordered_map<uint32_t, uint32_t> wait_deadline;
    // Threads (FS base) in an NtSignalAndWaitForSingleObjectEx whose signal
    // was given and whose wait is being retried.
    std::unordered_set<uint32_t> signal_and_wait;
    // Objects (physical addresses) each waiting thread (FS base) waits on,
    // while its wait retries; and the object a pulse released a thread's
    // wait with (KePulseEvent: the event is signaled for the threads
    // waiting at that moment only).
    std::unordered_map<uint32_t, std::vector<uint32_t>> waiting_on;
    std::unordered_map<uint32_t, uint32_t> pulsed;
    // The waiting threads (FS base) in the order their waits began (NT's
    // wait lists are first come, first served): a sequence number per wait,
    // from its first failed pass to its completion; and the threads whose
    // wait needs all of its objects.
    std::unordered_map<uint32_t, uint64_t> wait_order;
    uint64_t wait_seq = 0;
    std::unordered_set<uint32_t> waiting_all;
    // Whether the thread on FS base `fs` is suspended.
    bool suspended(uint32_t fs) const {
        for (const auto& [h, f] : thread_fs)
            if (f == fs) {
                const auto it = thread_suspend.find(h);
                return it != thread_suspend.end() && it->second;
            }
        return false;
    }
    // The threads waiting on the object at physical address `key`, oldest
    // wait first.  A suspended thread is not among them: on a console its
    // suspend APC took it out of its wait (it waits on its suspend semaphore
    // and waits again once resumed), so a set event goes to another waiter
    // or stays signaled.  AMF Bowling 2004 suspends a thread that waits for
    // a critical section; given the critical section, it held it suspended
    // and the other threads waited for it forever.
    std::vector<uint32_t> waiters_of(uint32_t key) const {
        std::vector<std::pair<uint64_t, uint32_t>> w;
        for (const auto& [fs, keys] : waiting_on)
            if (std::find(keys.begin(), keys.end(), key) != keys.end() && !suspended(fs)) {
                const auto o = wait_order.find(fs);
                w.push_back({o == wait_order.end() ? ~0ull : o->second, fs});
            }
        std::sort(w.begin(), w.end());
        std::vector<uint32_t> fs;
        for (const auto& e : w) fs.push_back(e.second);
        return fs;
    }
    // An object was signaled (its SignalState raised): as NT's KiWaitTest,
    // the threads waiting on it for any of their objects are satisfied now,
    // oldest wait first, while the object stays signaled: all of them for a
    // notification event or timer or a thread, one for a synchronization
    // event or timer (which is reset), one per count of a semaphore.  Each
    // completes its wait with this object when it next runs (`pulsed`),
    // whatever happens to the object meanwhile: D3D's
    // BlockUntilVerticalBlank resets the vblank event by hand before it
    // waits, so a thread that waited on it with another lost every vblank
    // the first one woke for (Kabuki Warriors).  Mutants, queues and waits
    // for all objects still complete on their next pass.
    // `increment`: the signal's priority increment, the waiter's boost
    // (unwait_increment).
    void satisfy_waiters(uint8_t* ram, uint32_t ram_size, uint32_t key, int32_t increment = 0) {
        if (waiting_on.empty() || !key || key + 8 > ram_size) return;
        const uint8_t type = ram[key];
        using namespace xboxkrnl::object_type;
        if (type != EVENT_NOTIFICATION && type != EVENT_SYNCHRONIZATION && type != SEMAPHORE &&
            type != TIMER_NOTIFICATION && type != TIMER_SYNCHRONIZATION && type != THREAD)
            return;
        int32_t state = 0;
        memcpy(&state, ram + key + 4, 4);
        for (const uint32_t fs : waiters_of(key)) {
            if (state <= 0) break;
            if (waiting_all.count(fs) || pulsed.count(fs)) continue;
            pulsed[fs] = key;
            set_unwait_increment(fs, increment);
            readied.push_back(fs);
            sync_progress = true;
            if (type == EVENT_SYNCHRONIZATION || type == TIMER_SYNCHRONIZATION) state = 0;
            else if (type == SEMAPHORE) --state;
        }
        memcpy(ram + key + 4, &state, 4);
    }
    // The objects an Nt*Wait* call holds (referenced) while it retries, by
    // thread (FS base): the wait goes on even if a handle is closed meanwhile.
    std::unordered_map<uint32_t, std::vector<uint32_t>> wait_objects;
    // User APCs queued per thread (FS base), delivered by alertable waits.
    struct Apc { uint32_t routine, context, arg2, arg3; };
    std::unordered_map<uint32_t, std::deque<Apc>> apcs;
    // APCs queued to threads not started yet, by thread handle; they move
    // to `apcs` when the thread starts.
    std::unordered_map<uint32_t, std::deque<Apc>> pending_apcs;
    // Kernel-mode APCs queued per thread (FS base): KAPC addresses, delivered
    // (hle_deliver_kernel_apc) when the thread runs below APC_LEVEL.
    std::unordered_map<uint32_t, std::deque<uint32_t>> kernel_apcs;
    // Mutants linked into their owner's KTHREAD MutantListHead (by the
    // KMUTANT's MutantListEntry address), as NT links an owned mutant.
    std::unordered_set<uint32_t> linked_mutants;
    std::unordered_map<uint32_t, uint32_t> thread_fs;   // thread handle -> FS base
    // Per thread (KTHREAD physical address): the base priority increment
    // (KeSetBasePriorityThread) and the disable-boost flag.
    std::unordered_map<uint32_t, int32_t> thread_priority;
    std::unordered_map<uint32_t, uint8_t> thread_disable_boost;
    // Interrupt service routines connected with KeConnectInterrupt, by bus
    // interrupt level (the NV2A is level 3); run_step calls them while the
    // device's interrupt is pending.
    struct Isr { uint32_t object, routine, context; };
    std::unordered_map<uint32_t, Isr> isrs;
    bool     wait_retry    = false;  // the last kernel call was a wait to retry
    uint32_t waits_done    = 0;      // waits the current step completed (its quantum is charged)
    uint32_t boosted_key   = 0;      // KeBoostPriorityThread's thread: its quantum starts afresh
    bool     yield_step    = false;  // the last kernel call yielded (a polling thread)
    uint32_t nt_yield_fs   = 0;      // the thread in NtYieldExecution (its status: see run_step)
    bool     sync_progress = false;  // an object was signaled since the scheduler looked
    uint32_t wake_fs       = 0;      // release this thread's next wait (deadlock breaker)
    uint32_t resume_handle = 0;      // thread NtResumeThread just released: run it next
    // Threads (FS bases) whose waits a signal satisfied since run_step last
    // looked: a thread that readies one of higher priority than its own
    // loses the processor at once, as NT's KiReadyThread preempts.
    std::vector<uint32_t> readied;
    // Per thread (FS base) a signal satisfied the wait of: the priority
    // increment it passed (KeSetEvent's, NtSetEvent's +1), which boosts the
    // thread to base + increment when its wait completes (KiUnwaitThread;
    // see bootstrap.hpp, hle_charge_quantum).  None for a timer.
    std::unordered_map<uint32_t, int32_t> unwait_increment;
    void set_unwait_increment(uint32_t fs, int32_t increment) {
        if (increment > 0) unwait_increment[fs] = increment;
        else if (!unwait_increment.empty()) unwait_increment.erase(fs);
    }
    uint32_t av_saved_data = 0;      // AvSetSavedDataAddress
    // The DVD tray as HalReadSMCTrayState reports it (nboxkrnl's
    // HalpTrayState / HalpTrayStateChangeCount): TRAY_UNKNOWN until read
    // from the SMC and again after each tray event; the count goes up on
    // each event (hle_smc_event).
    static constexpr uint32_t TRAY_UNKNOWN = 0xFFFFFFFFu;
    uint32_t tray_state   = TRAY_UNKNOWN;
    uint32_t tray_changes = 0;
    // HalInitiateShutdown, or the power button: the notification routines
    // are running (shutdown_started), then the SMC was told to power off.
    // The power button asks for it (shutdown_requested: run_step starts it
    // in the running thread).
    bool     shutdown_requested = false;
    bool     shutdown_started   = false;
    bool     powered_off        = false;
    // User settings ExSaveNonVolatileSetting stored (offset in the EEPROM's
    // user section -> 4 bytes): ExQueryNonVolatileSetting answers them, and
    // a relaunch keeps them (BootConfig::saved_settings).
    std::map<uint32_t, uint32_t> saved_settings;
    // MmPersistContiguousMemory: the physical pages (page numbers) a quick
    // reboot keeps, with their contents, for the next image (relaunch.hpp
    // carries them, boot_hle puts them back at the same addresses).
    std::set<uint32_t> persisted_pages;
    // The system region (0xD0000000-0xEFFFFFFF, Executor::map_system_page):
    // what the kernel maps there - system memory, kernel stacks (with an
    // unmapped guard page below), MmMapIoSpace views of RAM.  Free VA ranges
    // and, per mapping (by its first mapped page), its RAM and size.  The
    // region's first page stays unmapped (retail kernel: MmIsAddressValid).
    struct SysMapping { uint32_t pa, size, guard; bool owns_ram; };
    static constexpr uint32_t SYS_VA_FIRST = SYSTEM_VA_BASE + 0x1000;
    std::map<uint32_t, uint32_t> sys_free{{SYS_VA_FIRST, SYSTEM_VA_BASE + SYSTEM_VA_SIZE - SYS_VA_FIRST}};
    std::map<uint32_t, SysMapping> sys_maps;
    // Map [pa, pa + size) (page-aligned) at the lowest free system VA with
    // `guard` unmapped bytes below it; returns the VA of pa, 0 if none.
    // Memory of its own (owns_ram) is also mapped in the fastmem window
    // (Executor::host_map_user), where the host can: JIT code reaches it
    // directly then.  For that the VA is aligned like pa to the host's
    // granule (`align`, a power of two).
    uint32_t sys_map(Executor& exec, uint32_t pa, uint32_t size, uint32_t guard, bool owns_ram, uint32_t align = 0x1000) {
        const uint32_t va = sys_va_take(size, guard, align);
        if (!va) return 0;
        for (uint32_t off = 0; off < size; off += 0x1000) exec.map_system_page(va + off, pa + off);
        sys_maps[va] = {pa, size, guard, owns_ram};
        if (owns_ram) exec.host_map_user(va, pa, size);
        return va;
    }
    // The lowest free system VA range for `size` bytes with `guard` bytes
    // below it, aligned; 0 if none.
    uint32_t sys_va_take(uint32_t size, uint32_t guard, uint32_t align) {
        for (auto it = sys_free.begin(); it != sys_free.end(); ++it) {
            const uint32_t fa = it->first, fend = it->first + it->second;
            const uint32_t va = (fa + guard + align - 1) & ~(align - 1);
            if (va < fa || va > fend || fend - va < size) continue;
            sys_free.erase(it);
            if (va - guard > fa) sys_free[fa] = va - guard - fa;
            if (va + size < fend) sys_free[va + size] = fend - (va + size);
            return va;
        }
        return 0;
    }
    void sys_va_give(uint32_t base, uint32_t size, uint32_t guard) {
        uint32_t a = base - guard, n = size + guard;
        auto next = sys_free.find(a + n);
        if (next != sys_free.end()) { n += next->second; sys_free.erase(next); }
        auto prev = sys_free.lower_bound(a);
        if (prev != sys_free.begin() && (--prev, prev->first + prev->second == a)) {
            a = prev->first; n += prev->second; sys_free.erase(prev);
        }
        sys_free[a] = n;
    }
    // The kernel's own memory (thread stacks with an unmapped guard page
    // below, KPCRs, pool, system memory): paged pages (PhysPages, `type`
    // their busy type) mapped in the system region as the kernel's system
    // PTEs do; never the pages under the XBE image, which only the
    // contiguous view reaches.  Zeroed; returns the VA, 0 without RAM or VA.
    uint32_t sys_alloc(Executor& exec, uint32_t size, uint32_t guard, uint32_t va_align = 0x1000,
                       PhysPages::Busy type = PhysPages::SYSTEM) {
        size = (std::max<uint32_t>(size, 1) + 0xFFFu) & ~0xFFFu;
        // One page as the kernel's system PTEs get them (O(1)); more as one
        // run of RAM: the HLE's own code reaches a block through one pointer
        // (gptr), and relocation moves the run whole.  Where the host maps
        // only larger units, whole aligned units.
        const uint32_t host = uint32_t(exec.user_host_granule());
        const bool big = host > 0x1000;
        if (big) size = (size + host - 1) & ~(host - 1);
        const uint32_t run = size > 0x1000 ? pages.take_run(size >> 12, big ? host >> 12 : 1, PhysPages::SYS, type, 0)
                                           : pages.take(PhysPages::SYS, type, 0);
        if (run == PhysPages::NONE) return 0;
        const uint32_t va = sys_va_take(size, guard, big ? std::max(host, va_align) : va_align);
        if (!va) {
            for (uint32_t i = 0; i < size >> 12; ++i) pages.make_free(run + i, true, in_reserve(run + i));
            return 0;
        }
        for (uint32_t i = 0; i < size >> 12; ++i) {
            pages.va[run + i] = va + (i << 12);
            exec.map_system_page(va + (i << 12), (run + i) << 12);
        }
        memset(exec.phys + (run << 12), 0, size);
        exec.host_map_user(va, run << 12, size);
        sys_maps[va] = {run << 12, size, guard, true};
        return va;
    }
    // The RAM page under a mapped system region page.
    static uint32_t sys_page_pa(const Executor& exec, uint32_t va) {
        return exec.system_map_[(va - SYSTEM_VA_BASE) >> 12] & ~0xFFFu;
    }
    // The kernel's pool (ExAllocatePool, kernel objects, IRPs, strings) in
    // the system region as well, out of the VA = PA memory the title's
    // contiguous allocations need (Fable: a 6.8 MB one failed among the
    // small blocks spread over it).  Small blocks (16-byte units) come from
    // 64 KB chunks of sys_alloc (physically contiguous, 64 KB aligned VAs;
    // a block never spans two), larger ones are a sys_alloc of their own.
    // Chunks stay once made.  Not zeroed; 0 without memory.  free() takes
    // both back.
    static constexpr uint32_t SYS_POOL_CHUNK = 0x10000u;
    // A pool block as the retail kernel sizes it (ExQueryPoolBlockSize, kernel
    // test suite): 32-byte steps less the 8-byte header up to 0xFD8 bytes,
    // whole pages above.  ExAllocatePool takes that much, as titles use all
    // of it (a CRT's realloc on Bass Trophy Fishing 2007).
    static uint32_t pool_block_size(uint32_t size) {
        return size > 0xFD8u ? (size + 0xFFFu) & ~0xFFFu : ((std::max<uint32_t>(size, 1) + 8 + 31) & ~31u) - 8;
    }
    std::map<uint32_t, uint32_t> sys_pool_free;      // free ranges in the chunks: VA -> size
    Executor* sys_exec = nullptr;                    // (for free(): the system region's mappings)
    uint32_t sys_pool_alloc(Executor& exec, uint32_t size) {
        sys_exec = &exec;
        ram_ctx = &exec.ctx;
        const uint32_t block = (std::max<uint32_t>(size, 1) + 15u) & ~15u;
        uint32_t va = 0;
        if (block > SYS_POOL_CHUNK / 4) {
            if (!(va = sys_alloc(exec, size, 0, 0x1000, PhysPages::POOL))) return 0;
            alloc_sizes[va] = size;
            return va;
        }
        auto it = std::find_if(sys_pool_free.begin(), sys_pool_free.end(), [&](const auto& f) { return f.second >= block; });
        if (it == sys_pool_free.end()) {
            const uint32_t chunk = sys_alloc(exec, SYS_POOL_CHUNK, 0, SYS_POOL_CHUNK, PhysPages::POOL);
            if (!chunk) return 0;
            it = sys_pool_free.emplace(chunk, SYS_POOL_CHUNK).first;
        }
        va = it->first;
        const uint32_t left = it->second - block;
        sys_pool_free.erase(it);
        if (left) sys_pool_free[va + block] = left;
        alloc_sizes[va] = size;
        block_sizes[va] = block;
        return va;
    }
    // free() for the system region: a pool block or a sys_alloc mapping.
    uint32_t sys_pool_release(uint32_t va) {
        alloc_sizes.erase(va);
        auto b = block_sizes.find(va);
        if (b == block_sizes.end()) {
            const SysMapping* m = sys_mapping(va);
            if (!m || va & 0xFFFu || !m->owns_ram || !sys_exec) return 0;
            const uint32_t n = m->size;
            sys_release(*sys_exec, va);
            return n;
        }
        uint32_t a = va, n = b->second;
        const uint32_t freed = n;
        block_sizes.erase(b);
        // Merge with the free neighbours in the same chunk.
        auto next = sys_pool_free.find(a + n);
        if (next != sys_pool_free.end() && ((a + n) & (SYS_POOL_CHUNK - 1))) { n += next->second; sys_pool_free.erase(next); }
        auto prev = sys_pool_free.lower_bound(a);
        if ((a & (SYS_POOL_CHUNK - 1)) && prev != sys_pool_free.begin() && (--prev, prev->first + prev->second == a)) {
            a = prev->first; n += prev->second; sys_pool_free.erase(prev);
        }
        sys_pool_free[a] = n;
        return freed;
    }
    // Give back what sys_alloc returned (its VA and RAM); false if `va` is not one.
    bool sys_release(Executor& exec, uint32_t va) {
        SysMapping m{};
        return sys_unmap(exec, va, &m);
    }
    // At HLE/scheduler safe points: never executing another thread's guest
    // callback, and the active FS mapping is always excluded below.
    // Complex guest rundown is deliberately not invented: retain a KPCR
    // with queued kernel APCs, owned mutants/queue links or unfinished I/O.
    void reap_thread_kpcr(Executor& exec) {
        GuestMem mem = guest_mem(exec);
        for (auto it = retired_kpcr.begin(); it != retired_kpcr.end();) {
            const uint32_t fs = *it, kt = fs + 0x1000;
            if (exec.ctx.fs_base == fs) { ++it; continue; }
            const uint32_t mh = kt + 0x10;
            const bool blocked =
                (kernel_apcs.count(fs) && !kernel_apcs.at(fs).empty()) ||
                (io_completions.count(fs) && !io_completions.at(fs).empty()) ||
                (io_syncs.count(fs) && !io_syncs.at(fs).empty()) ||
                (seh.count(fs) && !seh.at(fs).empty()) ||
                (mem.rd32(mh) && mem.rd32(mh) != mh) ||
                mem.rd32(kt + 0x78) ||
                std::any_of(pending_reads.begin(), pending_reads.end(),
                            [&](const PendingRead& r) { return r.fs == fs; });
            if (blocked) {
                if (pinned_kpcr.insert(fs).second)
                    xlog::print(xlog::Level::warning,
                                "[thread-memory] retaining FS=%08X: guest rundown still required\n", fs);
                ++it;
                continue;
            }
            // A timer can outlive its setting thread, but its APC cannot be
            // delivered into a later thread that reuses this FS address.
            for (auto& [key, timer] : timers)
                if (timer.apc_fs == fs) timer.apc = timer.apc_fs = 0;
            apcs.erase(fs);
            kernel_apcs.erase(fs);
            if (auto w = wait_objects.find(fs); w != wait_objects.end()) {
                const auto held = std::move(w->second);
                wait_objects.erase(w);
                for (uint32_t obj : held) deref_object(obj);
                // deref_object can append another retired KPCR.
                it = std::find(retired_kpcr.begin(), retired_kpcr.end(), fs);
            }
            wait_deadline.erase(fs); waiting_on.erase(fs); wait_order.erase(fs);
            waiting_all.erase(fs); signal_and_wait.erase(fs); pulsed.erase(fs);
            cs_waiting.erase(fs); io_ready_at.erase(fs); stall_until.erase(fs);
            alerted.erase(fs); unwait_increment.erase(fs); exit_notified.erase(fs);
            seh.erase(fs); io_completions.erase(fs); io_syncs.erase(fs);
            readied.erase(std::remove(readied.begin(), readied.end(), fs), readied.end());
            if (wake_fs == fs) wake_fs = 0;
            if (nt_yield_fs == fs) nt_yield_fs = 0;
            const uint32_t key = hle_ram_pa(exec.ctx, kt);
            thread_priority.erase(key); thread_abs_priority.erase(key); thread_disable_boost.erase(key);
            pinned_kpcr.erase(fs);
            if (sys_release(exec, fs)) ++kpcr_reclaimed;
            it = retired_kpcr.erase(it);
        }
    }
    // The mapping whose first page is `va`'s page, or null.
    const SysMapping* sys_mapping(uint32_t va) const {
        auto it = sys_maps.find(va & ~0xFFFu);
        return it != sys_maps.end() ? &it->second : nullptr;
    }
    // Unmap the mapping at `va` (its VA range goes back, merged); false if none.
    bool sys_unmap(Executor& exec, uint32_t va, SysMapping* out = nullptr) {
        auto it = sys_maps.find(va & ~0xFFFu);
        if (it == sys_maps.end()) return false;
        const uint32_t base = it->first;
        const SysMapping m = it->second;
        sys_maps.erase(it);
        if (m.owns_ram) exec.host_unmap_user(base, m.size);
        for (uint32_t off = 0; off < m.size; off += 0x1000) {
            // Its own pages go back at the heads of their lists.
            if (m.owns_ram) {
                const uint32_t p = sys_page_pa(exec, base + off) >> 12;
                page_protect.erase(p);
                pages.make_free(p, true, in_reserve(p));
            }
            exec.unmap_system_page(base + off);
        }
        sys_va_give(base, m.size, m.guard);
        if (out) *out = m;
        return true;
    }
    // MmIsAddressValid: RAM the kernel would have mapped.  Not the first
    // 64 KB (never mapped), not a page that lies wholly in the allocator's
    // free memory (freed pages are unmapped).
    bool page_mapped(uint32_t pa) const {
        return !pages.is_free(pa >> 12);
    }
    uint32_t cs_spin_count = 0;      // back-to-back critical section calls (yield after 200)
    // Threads (FS base) waiting to enter a critical section (its address):
    // their RtlEnterCriticalSection retries the wait on its event only.
    std::unordered_map<uint32_t, uint32_t> cs_waiting;
    uint32_t fsc_cache_pages = 16;   // FscSetCacheSize / FscGetCacheSize (64 KB by default)
    // ---- Drive timing (accurate IDE timing; drive_mechanics.hpp) ----
    // The DVD drive's model: the IDE device's own (one drive for both
    // kernels); null with instant IDE timing, when reads take no time.
    systems::xbox::DvdMechanics* dvd_mech = nullptr;
    systems::xbox::HddMechanics* hdd_mech = nullptr;   // the hard disk's (hle_fs.hpp, hdd_extent)
    // The file system cache's pages of the title media (4 KB page numbers
    // from the XDVDFS partition's start), the most recently used last; at
    // most fsc_cache_pages of them.
    std::vector<uint64_t> fsc_dvd_pages;
    // Synchronous reads of the title media whose data the drive has not
    // read yet: per thread (FS base), the device time it is in.  The read
    // retries until then (hle_dvd_read).
    std::unordered_map<uint32_t, uint64_t> io_ready_at;
    // Asynchronous reads of the title media in the drive: they complete
    // (data, status block, event, APC) at ready_at (hle_complete_dvd_reads).
    struct PendingRead {
        uint64_t ready_at = 0;
        int64_t  offset = -1;
        uint32_t fs = 0, handle = 0, buf = 0, length = 0, iosb = 0, event = 0, apc = 0, apc_context = 0;
    };
    std::vector<PendingRead> pending_reads;
    // The device time the kernel's load of the launch XBE from the title
    // media is done (drive timing): no title thread runs before it.
    uint64_t boot_ready_at = 0;
    // The earliest device time after `now` a pending read waits for (~0:
    // none).  (A read that is due already: its thread is ready, or gone.)
    uint64_t next_read_ready(uint64_t now) const {
        uint64_t t = ~0ull;
        for (const auto& [fs, at] : io_ready_at) if (at > now) t = std::min(t, at);
        for (const auto& r : pending_reads) if (r.ready_at > now) t = std::min(t, r.ready_at);
        return t;
    }
    uint32_t smc_scratch = 0;        // HalWriteSMCScratchRegister
    uint32_t process_priority = 8;   // KeSetPriorityProcess
    // PsSetCreateThreadNotifyRoutine: the routines (at most 8, as nboxkrnl),
    // called on thread creation and exit (hle_call_thread_notify), and the
    // threads (fs) whose exit called them already.
    std::vector<uint32_t> thread_notify;
    std::set<uint32_t> exit_notified;
    // KeSetPriorityThread's priorities by KTHREAD physical address.
    std::unordered_map<uint32_t, uint32_t> thread_abs_priority;
    // Threads (FS base) alerted by KeAlertThread / KeAlertResumeThread: their
    // next alertable wait returns STATUS_ALERTED.
    std::unordered_set<uint32_t> alerted;
    // I/O completion objects (NtCreateIoCompletion): the queued packets by
    // object (physical address); the object's SignalState is their count.
    struct IoCompletionPacket { uint32_t key, apc_context, status, information; };
    std::unordered_map<uint32_t, std::deque<IoCompletionPacket>> io_completion_packets;
    // XcUpdateCrypto: the title's replacements of XcSHAInit (335) ..
    // XcCryptService (350), 0 = the kernel's own.
    uint32_t crypto_override[16] = {};

    // Structured exception handling in progress, per thread (FS base).
    std::unordered_map<uint32_t, SehFrames> seh;
    SehParked seh_parked;   // threads stopped on what nothing handled
    // The loaded XBE fails its own section digests (xbe_integrity.hpp): a
    // bad dump or a patch; "" when it passes.  Set at each boot.
    std::string xbe_digest_failure;
    SehFrames& seh_frames(uint32_t fs) {
        SehFrames& f = seh[fs];
        f.parked = &seh_parked;
        return f;
    }

    // The driver interface (hle_io.hpp), per thread (FS base): IofCompleteRequest
    // calls running completion routines (the IRP, the caller's ESP, EAX to
    // return), synchronous requests waiting for their driver; the IRPs the
    // kernel built; IRPs marked must-complete.
    struct IoCompletion { uint32_t irp, esp; bool set_eax; uint32_t eax; };
    std::unordered_map<uint32_t, std::vector<IoCompletion>> io_completions;
    struct IoSync { uint32_t irp = 0, block = 0, esp = 0, nargs = 0, returned_length = 0; bool pending = false; };
    std::unordered_map<uint32_t, std::vector<IoSync>> io_syncs;
    std::unordered_set<uint32_t> io_irps;
    uint32_t io_must_complete = 0;

    // Pending DPCs queued by KeSetTimer/KeSetTimerEx
    std::vector<PendingDpc> pending_dpcs;
    // run_step is calling ISRs and DPCs (XboxSystem::in_isr_phase): a DPC
    // inserted now is queued, not run at once.
    bool in_dispatch = false;
    // The thread lowered its IRQL below a pending interrupt (HLE_IRQL_LOWERED):
    // its run ended so that run_step takes the interrupt; it keeps the processor.
    bool irql_exit = false;
    // A thread's priority changed (KeSetBasePriorityThread, KeSetPriorityThread):
    // its run ended so that the scheduler sees the new priorities at once, as
    // NT reschedules then; it keeps the processor unless a ready thread of
    // higher priority is there now.
    bool priority_exit = false;
    // The wait this step retries is alertable: user APCs and alerts end it
    // (a non-alertable one, a synchronous I/O wait say, leaves them queued).
    bool wait_alertable = false;

    // Host-backed file system
    std::string xbe_directory;  // host directory containing the XBE
    std::string xbe_path;       // the XBE itself (XeLoadSection reads sections from it)
    HleFs fs;

    // HalReturnToFirmware(Reboot / QuickReboot) with a LaunchDataPage: the
    // image to start next (the frontend boots it: title_updates.hpp).
    RelaunchRequest relaunch;

    // NtAllocateVirtualMemory reservations (identity-mapped: VA = PA).  Each
    // region is one allocator block at its base.  Pages are recorded as
    // committed (with their protection) or only reserved; the memory stays
    // mapped either way (the HLE runs unpaged), a decommitted page is zeroed.
    struct VmRegion {
        uint32_t base, size;
        uint32_t alloc_protect;           // the protection the region was reserved with
        std::vector<uint32_t> page;       // per page: its protection when committed, 0 when reserved
        // A paged region (in the paged user range, see vm_paged): per page
        // the physical page committed to it, 0 when only reserved.  Empty
        // for an identity region.
        std::vector<uint32_t> pa;
        bool paged() const { return !pa.empty(); }
    };
    std::vector<VmRegion> vm_regions;
    const VmRegion* vm_find(uint32_t addr) const {
        for (auto& r : vm_regions)
            if (addr >= r.base && addr - r.base < r.size) return &r;
        return nullptr;
    }
    VmRegion* vm_find(uint32_t addr) {
        return const_cast<VmRegion*>(static_cast<const XbeHeap*>(this)->vm_find(addr));
    }
    // The region holding all of [addr, addr + size) (no wrap past 4 GB), or null.
    VmRegion* vm_holding(uint32_t addr, uint32_t size) {
        VmRegion* r = vm_find(addr);
        return r && uint64_t(addr) + size <= uint64_t(r->base) + r->size ? r : nullptr;
    }
    static void vm_set_pages(VmRegion& r, uint32_t base, uint32_t size, uint32_t protect) {
        for (uint32_t a = base; a - r.base < r.size && a - base < size; a += 0x1000) r.page[(a - r.base) >> 12] = protect;
    }
    // Release the page-aligned [base, base + size) of region `rp` (which
    // holds all of it): its pages go back to the allocator, and what is left
    // on either side stays reserved as regions of their own, each with its
    // own allocator block (as the kernel splits a VAD).
    void vm_release(const VmRegion* rp, uint32_t base, uint32_t size) {
        auto it = vm_regions.begin() + (rp - vm_regions.data());
        const VmRegion r = *it;
        vm_regions.erase(it);
        const uint32_t end = base + size, rend = r.base + r.size;
        block_sizes.erase(r.base);
        alloc_sizes.erase(r.base);
        auto keep = [&](uint32_t b, uint32_t e) {
            if (e <= b) return;
            block_sizes[b] = alloc_sizes[b] = e - b;
            VmRegion part{b, e - b, r.alloc_protect, {}, {}};
            part.page.assign(r.page.begin() + ((b - r.base) >> 12), r.page.begin() + ((e - r.base) >> 12));
            vm_regions.push_back(std::move(part));
        };
        keep(r.base, base);
        keep(end, rend);
        block_sizes[base] = alloc_sizes[base] = size;
        free(base);
    }

    // ---- Page-mapped user memory (option B1) ----
    // The HLE's shortcut maps NtAllocateVirtualMemory reservations at VA = PA,
    // so each takes its whole size of RAM as one 64 KB-aligned block.  A
    // title making many small ones (Jet Set Radio Future) runs out of such
    // blocks although the console, whose page tables put committed 4 KB
    // pages anywhere, has RAM to spare.  So page mapping is on from boot, as
    // on the console: every reservation gets a VA of its own in
    // [USER_PAGED_BASE, + USER_PAGED_SIZE) (64 KB granular, bottom-up or with
    // MEM_TOP_DOWN top-down) and takes RAM only for committed pages
    // (vm_commit, Executor::map_user_page).  XERMU_HLE_PAGED_VM=0: identity
    // regions only (the old shortcut); =lazy: identity regions until one
    // fails, page mapping from then on (identity regions made before stay).
    bool vm_paged = false;               // page mapping is on
    int  vm_paged_mode = 1;              // -1 on the first failure, 0 never, 1 from boot
    std::map<uint32_t, uint32_t> vm_va_free{{USER_PAGED_BASE, USER_PAGED_SIZE}};   // free VA ranges
    // A VA range of `size` (page multiple) for a paged reservation: with
    // `want`, there (rounded down to 64 KB) if that is free, else none (the
    // kernel's STATUS_CONFLICTING_ADDRESSES); without, the lowest (or with
    // `top_down` the highest) free 64 KB-aligned one; 0 if none.
    uint32_t vm_va_alloc(uint32_t size, uint32_t want, bool top_down) {
        auto take = [&](std::map<uint32_t, uint32_t>::iterator it, uint32_t at) {
            const uint32_t fa = it->first, fend = it->first + it->second;
            vm_va_free.erase(it);
            if (at > fa) vm_va_free[fa] = at - fa;
            if (at + size < fend) vm_va_free[at + size] = fend - (at + size);
            return at;
        };
        if (want) {
            const uint32_t at = want & ~0xFFFFu;
            auto it = vm_va_free.upper_bound(at);
            if (it != vm_va_free.begin() && (--it, at >= it->first && uint64_t(at) + size <= uint64_t(it->first) + it->second))
                return take(it, at);
            return 0;
        }
        if (top_down) {
            for (auto it = vm_va_free.rbegin(); it != vm_va_free.rend(); ++it) {
                const uint64_t end = uint64_t(it->first) + it->second;
                if (end < size) continue;
                const uint32_t at = uint32_t(end - size) & ~0xFFFFu;
                if (at >= it->first) return take(std::next(it).base(), at);
            }
            return 0;
        }
        for (auto it = vm_va_free.begin(); it != vm_va_free.end(); ++it) {
            const uint32_t at = (it->first + 0xFFFFu) & ~0xFFFFu;
            if (at >= it->first && uint64_t(at) + size <= uint64_t(it->first) + it->second) return take(it, at);
        }
        return 0;
    }
    void vm_va_release(uint32_t a, uint32_t n) {
        auto next = vm_va_free.find(a + n);
        if (next != vm_va_free.end()) { n += next->second; vm_va_free.erase(next); }
        auto prev = vm_va_free.lower_bound(a);
        if (prev != vm_va_free.begin() && (--prev, prev->first + prev->second == a)) {
            a = prev->first;
            n += prev->second;
            vm_va_free.erase(prev);
        }
        vm_va_free[a] = n;
    }
    // Physical memory behind paged regions: per 64 KB VA chunk a 64 KB-aligned
    // 64 KB cluster of RAM while one is free (so that hosts whose views are
    // 64 KB granular can map the chunk directly), else scattered 4 KB pages,
    // the physical pages under the XBE image too.
    // Clusters by VA chunk, with their count of committed pages.
    struct VmCluster { uint32_t pa, used; };
    struct VmPiece { uint32_t va, pa, len; };
    std::unordered_map<uint32_t, VmCluster> vm_clusters;
    uint64_t vm_cluster_pages = 0, vm_scattered_pages = 0;   // pages committed each way (statistics)
    // RAM taken from the allocator as no allocation of its own (the XBE
    // image's pages, VM clusters), given back in pieces of any page size.
    // RAM for the XBE image from `at` (paged; one page, or one run of
    // pages aligned to `align`); 0 if none.
    uint32_t take_ram(uint32_t size, uint32_t align, uint32_t at) {
        const uint32_t p = size <= 0x1000 ? pages.take(PhysPages::IMAGE, PhysPages::EXEC, at)
                                          : pages.take_run(size >> 12, std::max<uint32_t>(align >> 12, 1),
                                                           PhysPages::IMAGE, PhysPages::EXEC, at);
        return p == PhysPages::NONE ? 0 : p << 12;
    }
    // Paged RAM back, at the heads of the free lists.  The rest of a run
    // it takes pages from stays where it is, as runs of single pages.
    void give_ram(uint32_t pa, uint32_t size) {
        const uint32_t p0 = pa >> 12;
        if (pages.state[p0] == PhysPages::PAGED && pages.prev[p0] > 1) {
            const uint32_t first = pages.next[p0], len = pages.prev[p0];
            for (uint32_t q = first; q < first + len; ++q)
                if (pages.state[q] == PhysPages::PAGED) split_run(q, 1);
        }
        for (uint32_t o = 0; o < size; o += 0x1000) pages.make_free((pa + o) >> 12, true, in_reserve((pa + o) >> 12));
    }
    // Free pages under the XBE image's virtual range go to the reserve.
    bool in_reserve(uint32_t p) const { return p - (image_pa_lo >> 12) < ((image_pa_hi - image_pa_lo) >> 12); }
    // Committed executable, a page counts as image (the kernel's XBE
    // loader commits the image that way).
    static PhysPages::Busy vm_busy(uint32_t protect) { return protect & 0xF0u ? PhysPages::EXEC : PhysPages::VIRTUAL; }
    // Commit the uncommitted pages of [base, base + size) of paged region
    // `r`: zeroed and mapped.  False (and nothing changed) without RAM.
    bool vm_commit(Executor& exec, VmRegion& r, uint32_t base, uint32_t size, uint32_t protect) {
        std::vector<uint32_t> done;          // pages committed here, to undo
        std::vector<VmPiece> fresh;          // clusters / pages new here, to map
        for (uint32_t a = base; a - base < size; a += 0x1000) {
            uint32_t& slot = r.pa[(a - r.base) >> 12];
            if (slot) continue;
            const uint32_t chunk = a & ~0xFFFFu;
            uint32_t pa = 0;
            auto c = vm_clusters.find(chunk);
            // A chunk with scattered pages already (no cluster was free then)
            // stays scattered: a cluster's mapping would cover those pages.
            // So does one the region does not cover whole: nothing could use
            // the rest of its cluster.
            bool scattered = chunk < r.base || r.base + r.size - chunk < 0x10000u;
            if (c == vm_clusters.end() && !scattered)
                for (uint32_t q = std::max(chunk, r.base); q - chunk < 0x10000u && q - r.base < r.size; q += 0x1000)
                    if (r.pa[(q - r.base) >> 12]) { scattered = true; break; }
            // Clusters only where the host maps nothing smaller (Windows);
            // elsewhere page by page, as the kernel commits.
            if (c == vm_clusters.end() && !scattered && exec.user_host_granule() > 0x1000)
                if (const uint32_t cl = pages.take_run(16, 16, PhysPages::USER, vm_busy(protect), chunk); cl != PhysPages::NONE) {
                    c = vm_clusters.emplace(chunk, VmCluster{cl << 12, 0}).first;
                    fresh.push_back({chunk, cl << 12, 0x10000});
                }
            if (c != vm_clusters.end()) {
                pa = c->second.pa + (a & 0xF000u);
                ++c->second.used;
                ++vm_cluster_pages;
            } else if (const uint32_t p = pages.take(PhysPages::USER, vm_busy(protect), a); p != PhysPages::NONE) {
                pa = p << 12;
                ++vm_scattered_pages;
                fresh.push_back({a, pa, 0x1000});
            } else {
                for (uint32_t d : done) vm_page_free(exec, r, d);
                return false;
            }
            slot = pa;
            memset(exec.phys + pa, 0, 0x1000);
            exec.map_user_page(a, pa);
            done.push_back(a);
        }
        vm_set_pages(r, base, size, protect);
        vm_host_map(exec, fresh);
        return true;
    }
    // ---- Relocation (doc/design/memory-manager.md) ----
    // MmLockUnlockBufferPages / MmLockUnlockPhysicalPage: a locked page is
    // never moved.  Counted in steps of 2, as the kernel does.
    void lock_page(uint32_t pa, bool unlock) {
        const uint32_t p = pa >> 12;
        if (p >= pages.size() || pages.state[p] == PhysPages::CONTIG) return;
        pages.locks[p] = uint16_t(pages.locks[p] + (unlock ? -2 : 2));
    }
    // Pages [s, s + len) as a run of their own (PhysPages::next/prev).
    void split_run(uint32_t s, uint32_t len) {
        for (uint32_t q = s; q < s + len; ++q) { pages.next[q] = uint16_t(s); pages.prev[q] = uint16_t(len); }
    }
    // Kernel state keyed by an object's physical address follows the
    // object when its RAM [old, old + len) moves to `now`.
    void rekey_pa(uint32_t old, uint32_t now, uint32_t len) {
        auto moved = [&](uint32_t k) { return k - old < len ? now + (k - old) : k; };
        std::vector<std::pair<uint32_t, Timer>> t;
        for (auto it = timers.lower_bound(old); it != timers.end() && it->first - old < len;) {
            t.emplace_back(moved(it->first), it->second);
            it = timers.erase(it);
        }
        for (auto& [k, v] : t) timers[k] = v;
        for (auto& [fs, objs] : waiting_on)
            for (uint32_t& o : objs) o = moved(o);
        for (auto& [fs, o] : pulsed) o = moved(o);
        auto rekey_map = [&](auto& m) {
            using M = std::remove_reference_t<decltype(m)>;
            std::vector<typename M::value_type> kept;
            for (auto it = m.begin(); it != m.end();) {
                if (it->first - old < len) { kept.emplace_back(moved(it->first), it->second); it = m.erase(it); }
                else ++it;
            }
            for (auto& kv : kept) m.insert(kv);
        };
        rekey_map(thread_priority);
        rekey_map(thread_disable_boost);
        rekey_map(io_completion_packets);
    }
    // Move the run of paged page `p` (PhysPages::next/prev; one page for
    // the most) to free RAM: one page to a page of its colour (the next
    // colour with one, as the kernel takes it), a longer run to the lowest
    // free run.  Copied and mapped again at its virtual addresses; the old
    // pages stay as they were, for the caller.  False without free RAM.
    Executor* ram_exec = nullptr;   // the machine's executor (boot_hle)
    bool relocate(uint32_t p) {
        const uint32_t first = pages.next[p], len = pages.prev[p];
        const auto k = PhysPages::Kind(pages.kind[first]);
        const auto b = PhysPages::Busy(pages.busy[first]);
        const uint32_t at = pages.va[first], bytes = len << 12;
        uint32_t n;
        if (len == 1) {
            pages.cursor = first & 31;
            n = pages.take(k, b, at);
        } else {
            const size_t host = ram_exec ? ram_exec->user_host_granule() : 0;
            n = pages.take_run(len, host > 0x1000 ? uint32_t(host >> 12) : 1, k, b, at);
        }
        if (n == PhysPages::NONE) return false;
        const uint32_t from = first << 12, to = n << 12;
        if (Executor* e = ram_exec) {
            for (uint32_t o = 0; o < bytes; o += 0x1000)
                if (e->is_code_page(from + o)) e->code_page_written(from + o);
            memcpy(e->phys + to, e->phys + from, bytes);
            if (k == PhysPages::IMAGE) {   // granule by granule: a run's granules need not be adjacent in VA
                for (uint32_t o = 0; o < bytes; o += image.granule) {
                    const uint32_t v = pages.va[first + (o >> 12)];
                    e->unmap_image_pages(v, image.granule);
                    e->map_image_pages(v, to + o, image.granule);
                    image.chunk_pa[(v - image.va) / image.granule] = to + o;
                }
            } else if (k == PhysPages::USER) {
                VmRegion* r = const_cast<VmRegion*>(vm_find(at));
                if (len > 1)
                    if (auto c = vm_clusters.find(at); c != vm_clusters.end()) c->second.pa = to;
                e->host_unmap_user(at, bytes);
                for (uint32_t o = 0; o < bytes; o += 0x1000)
                    if (r && r->paged() && r->pa[(at + o - r->base) >> 12]) {
                        r->pa[(at + o - r->base) >> 12] = to + o;
                        e->map_user_page(at + o, to + o);
                    }
                e->host_map_user(at, to, bytes);
            } else {
                e->host_unmap_user(at, bytes);
                for (uint32_t o = 0; o < bytes; o += 0x1000) e->map_system_page(at + o, to + o);
                e->host_map_user(at, to, bytes);
                if (auto it = sys_maps.find(at); it != sys_maps.end()) it->second.pa = to;
            }
        }
        for (uint32_t i = 0; i < len; ++i)
            if (auto pp = page_protect.find(first + i); pp != page_protect.end()) {
                page_protect[n + i] = pp->second;
                page_protect.erase(pp);
            }
        rekey_pa(from, to, bytes);
        return true;
    }
    // The fast path (Executor::host_map_user) for new clusters (64 KB) and
    // scattered pages (4 KB), where the host maps that finely: runs adjacent
    // in VA and in RAM as one mapping, except with 64 KB views (Windows:
    // a view is unmapped whole).  A mapping that fails leaves its pages on
    // the table path.
    uint64_t vm_host_bytes = 0, vm_host_failed = 0;   // statistics
    void vm_host_map(Executor& exec, const std::vector<VmPiece>& fresh) {
        const size_t g = exec.user_host_granule();
        if (!g) return;
        for (size_t i = 0; i < fresh.size();) {
            const VmPiece& p = fresh[i];
            uint32_t len = p.len;
            size_t j = i + 1;
            if (g < 0x10000u)
                for (; j < fresh.size() && fresh[j].len == p.len && fresh[j].va == p.va + len && fresh[j].pa == p.pa + len; ++j)
                    len += p.len;
            if (p.len >= g) {
                if (exec.host_map_user(p.va, p.pa, len)) vm_host_bytes += len;
                else vm_host_failed += len;
            }
            i = j;
        }
    }
    // Take the RAM away from committed page `a` of paged region `r`.
    void vm_page_free(Executor& exec, VmRegion& r, uint32_t a) {
        uint32_t& slot = r.pa[(a - r.base) >> 12];
        if (!slot) return;
        exec.unmap_user_page(a);
        auto c = vm_clusters.find(a & ~0xFFFFu);
        if (c != vm_clusters.end() && slot - c->second.pa < 0x10000u) {
            if (--c->second.used == 0) {
                exec.host_unmap_user(a & ~0xFFFFu, 0x10000);
                give_ram(c->second.pa, 0x10000);
                vm_clusters.erase(c);
            }
        } else {
            exec.host_unmap_user(a, 0x1000);
            give_ram(slot, 0x1000);
        }
        slot = 0;
    }
    // Decommit the pages of [base, base + size) of paged region `r`: their
    // RAM goes back, the VA stays reserved (unmapped: it floats).
    void vm_decommit(Executor& exec, VmRegion& r, uint32_t base, uint32_t size) {
        for (uint32_t a = base; a - base < size && a - r.base < r.size; a += 0x1000) vm_page_free(exec, r, a);
        vm_set_pages(r, base, size, 0);
    }
    // Release [base, base + size) of paged region `rp`, as vm_release.
    void vm_release_paged(Executor& exec, const VmRegion* rp, uint32_t base, uint32_t size) {
        auto it = vm_regions.begin() + (rp - vm_regions.data());
        vm_decommit(exec, *it, base, size);
        const VmRegion r = std::move(*it);
        vm_regions.erase(it);
        const uint32_t end = base + size, rend = r.base + r.size;
        auto keep = [&](uint32_t b, uint32_t e) {
            if (e <= b) return;
            VmRegion part{b, e - b, r.alloc_protect, {}, {}};
            part.page.assign(r.page.begin() + ((b - r.base) >> 12), r.page.begin() + ((e - r.base) >> 12));
            part.pa.assign(r.pa.begin() + ((b - r.base) >> 12), r.pa.begin() + ((e - r.base) >> 12));
            vm_regions.push_back(std::move(part));
        };
        keep(r.base, base);
        keep(end, rend);
        vm_va_release(base, size);
    }

    // Retail Xbox RAM.  The kernel's Mm (contiguous) allocations always
    // come from the first 64 MB, which titles rely on when they derive
    // physical addresses with a 64 MB mask (Smashing Drive wrote its textures
    // over its own code when they came from above it).  On a machine with
    // more RAM (devkits, upgrades) the other allocations may use the rest,
    // unless the title asks to be limited to 64 MB (XBE_INIT_LIMIT_64MB).
    static constexpr uint32_t RETAIL_RAM_SIZE = 0x04000000u;
    static constexpr uint32_t XBE_INIT_LIMIT_64MB = 0x4u;

    static uint32_t title_ram_limit_for(uint32_t ram_size, uint32_t init_flags) {
        if (ram_size > RETAIL_RAM_SIZE && !(init_flags & XBE_INIT_LIMIT_64MB)) return ram_size;
        return std::min(ram_size, RETAIL_RAM_SIZE);
    }

    XbeHeap() : next_alloc(0x01000000u), next_high(RETAIL_RAM_SIZE),
                contiguous_limit(RETAIL_RAM_SIZE), title_ram_limit(RETAIL_RAM_SIZE),
                next_handle(0x100) {
        set_free_pages();   // until set_ram()
    }

    // NV2A instance memory: the 16 pages below the top 64 KB of the first
    // 64 MB, never handed out (MmClaimGpuInstanceMemory gives them to D3D).
    static constexpr uint32_t INSTANCE_PA = 0x03FE0000u, INSTANCE_SIZE = 0x10000u;
    // Free lists as the kernel builds them at a title's start: every page
    // from the base given to reset() up to the title's limit, ascending,
    // each at the tail of its colour's list.
    void set_free_pages() {
        pages.init(title_ram_limit >> 12);
        for (uint32_t p = next_alloc >> 12; p < pages.size(); ++p) pages.make_free(p, false, false);
        reserve_range(INSTANCE_PA, INSTANCE_SIZE);
    }

    // Size the allocator for `ram_size` bytes of guest RAM and the XBE's
    // initialization flags: memory from the base given to reset() up to the
    // title's limit is free.
    void set_ram(uint32_t ram_size, uint32_t init_flags) {
        contiguous_limit = std::min(ram_size, RETAIL_RAM_SIZE);
        title_ram_limit  = title_ram_limit_for(ram_size, init_flags);
        next_high = title_ram_limit;
        set_free_pages();
    }

    // Keep [from, RAM end) for the system (the HLE kernel image, the XBE
    // image's pages): no allocation reaches it.  After set_ram().
    void reserve_top(uint32_t from) {
        contiguous_limit = std::min(contiguous_limit, from);
        title_ram_limit  = std::min(title_ram_limit, from);
        next_high        = std::min(next_high, title_ram_limit);
        reserve_range(from, pages.size() * 0x1000u - std::min(from, pages.size() * 0x1000u));
    }

    // Keep [pa, pa + size) out of the free memory, as reserve_top, in the
    // middle of RAM.  After set_ram().
    void reserve_range(uint32_t pa, uint32_t size) {
        for (uint32_t p = pa >> 12; p < pages.size() && p < (uint64_t(pa) + size + 0xFFFu) >> 12; ++p)
            if (pages.is_free(p)) pages.take_free(p, PhysPages::FIXED);
    }

    // The physical pages under the XBE image's virtual range (the image is
    // remapped, see boot_hle), where the stock kernel has the image itself:
    // their free pages are the reserve (PhysPages), used for paged memory
    // last, so a title's contiguous claims there find them free.  alloc
    // keeps out of them unless the block is reached at 0x80000000 + PA
    // (`image_pa_ok`, contiguous_va), as an identity mapping would collide.
    void set_reserve() {
        for (uint32_t p = image_pa_lo >> 12; p < (image_pa_hi >> 12) && p < pages.size(); ++p) pages.to_reserve(p);
    }
    uint32_t image_pa_lo = 0, image_pa_hi = 0;
    // The image's own pages, as the kernel's loader gives them RAM: the
    // headers and the preloaded sections from boot, any other section while
    // XeLoadSection has it loaded (image_load / image_unload).  RAM comes
    // per granule (Executor::map_granule) of [va, + size), taken from the
    // allocator and given back whole.  Without `paged` the whole image has
    // RAM (a linear remap).
    struct ImagePages {
        uint32_t va = 0, granule = 0x1000;
        bool paged = false;
        std::vector<uint32_t> chunk_pa;   // per granule: its RAM, 0 for none
    } image;
    bool in_image_pa(uint32_t base, uint32_t size) const {
        return base < image_pa_hi && base + size > image_pa_lo;
    }
    // What a contiguous allocation at `base` is returned as.  The real kernel
    // always hands back the cached contiguous (KSEG0) alias, 0x80000000 + PA —
    // contiguous memory has no identity mapping on hardware.  Titles that only
    // dereference the pointer work either way (both views alias the same RAM
    // under unpaged_alias), but ones that round-trip it through the 0x80000000
    // bit — nxdk's allocator tags free-list pointers with it and recovers the
    // physical address via MmGetPhysicalAddress — hang in an endless free-list
    // walk unless the bit is already set here.
    uint32_t contiguous_va(uint32_t base, uint32_t size) const {
        (void)size;
        return base ? base | 0x80000000u : base;
    }

    // Contiguous memory, as the kernel's MmAllocateContiguousMemoryEx
    // (doc/design/memory-manager.md): whole pages in [min_start, max_end),
    // below the instance memory, found top-down; paged pages in the way are
    // moved (relocate), free ones leave their lists.  The image's physical
    // range only with `image_pa_ok` (see contiguous_va).  `contiguous` is
    // kept for the callers' sake: all of this memory is contiguous.
    uint32_t alloc(uint32_t size, uint32_t align = 0x1000, bool contiguous = false,
                   uint32_t max_end = 0xFFFFFFFFu, uint32_t min_start = 0, bool image_pa_ok = false) {
        (void)contiguous;
        if (!image_pa_ok && image_pa_hi) min_start = std::max(min_start, image_pa_hi);
        const uint32_t n = (std::max<uint32_t>(size, 1) + 0xFFFu) >> 12;
        const uint32_t align_pages = std::max<uint32_t>(align >> 12, 1);
        const uint32_t end = std::min({max_end, contiguous_limit, INSTANCE_PA, pages.size() << 12});
        if (end < 0x1000 || n > pages.free_count + pages.reserve_count) return 0;   // the kernel's available pages
        const uint32_t w = pages.find_window(n, align_pages, (min_start + 0xFFFu) >> 12, (end >> 12) - 1);
        if (w == PhysPages::NONE) return 0;
        for (uint32_t p = w; p < w + n; ++p)
            if (pages.is_free(p)) pages.take_free(p, PhysPages::CONTIG);
        for (uint32_t p = w; p < w + n; ++p) {
            if (pages.state[p] != PhysPages::PAGED) continue;
            // The page moves with its run; a locked page anywhere in the run,
            // or no free RAM to move it to, fails the request.  An image run
            // too long to move whole moves its granules in the window only.
            uint32_t first = pages.next[p], len = pages.prev[p];
            auto locked = [&] {
                for (uint32_t q = first; q < first + len; ++q)
                    if (pages.locks[q]) return true;
                return false;
            };
            bool moved = !locked() && relocate(p);
            if (!moved && pages.kind[first] == PhysPages::IMAGE && len > 1) {
                const uint32_t g = image.granule >> 12;
                const uint32_t a = first + (std::max(first, w) - first) / g * g;
                const uint32_t b = first + std::min(len, (std::min(first + len, w + n) - first + g - 1) / g * g);
                split_run(first, a - first);
                split_run(a, b - a);
                split_run(b, first + len - b);
                first = a;
                len = b - a;
                moved = !locked() && relocate(a);
            }
            if (!moved) {
                for (uint32_t q = w; q < w + n; ++q)
                    if (pages.state[q] == PhysPages::CONTIG) pages.make_free(q, false, in_reserve(q));
                return 0;
            }
            for (uint32_t q = first; q < first + len; ++q) {
                if (q - w < n) {
                    --pages.used_by_busy[pages.busy[q]];
                    pages.state[q] = PhysPages::CONTIG;
                } else {
                    pages.make_free(q, true, in_reserve(q));
                }
            }
        }
        const uint32_t b = w << 12;
        alloc_sizes[b] = size;
        block_sizes[b] = n << 12;
        return b;
    }

    // ---- Page protection of system memory (MmQueryAddressProtect) ----
    // PAGE_READONLY or PAGE_READWRITE with at most one of PAGE_NOCACHE and
    // PAGE_WRITECOMBINE; anything else is refused, as by nboxkrnl's
    // MiConvertPageToSystemPtePermissions (upstream b624049).
    static constexpr uint32_t X_PAGE_READONLY = 0x02, X_PAGE_READWRITE = 0x04,
                              X_PAGE_NOCACHE = 0x200, X_PAGE_WRITECOMBINE = 0x400;
    static bool valid_system_protect(uint32_t protect) {
        if (protect & ~(X_PAGE_NOCACHE | X_PAGE_WRITECOMBINE | X_PAGE_READWRITE | X_PAGE_READONLY)) return false;
        const uint32_t access = protect & (X_PAGE_READONLY | X_PAGE_READWRITE);
        const uint32_t cache = protect & (X_PAGE_NOCACHE | X_PAGE_WRITECOMBINE);
        return (access == X_PAGE_READONLY || access == X_PAGE_READWRITE) && cache != (X_PAGE_NOCACHE | X_PAGE_WRITECOMBINE);
    }
    // The protection given to MmAllocateContiguousMemoryEx or
    // MmSetAddressProtect, per physical page; pages not listed are
    // PAGE_READWRITE.  Recorded, not enforced: the HLE runs unpaged.
    std::unordered_map<uint32_t, uint32_t> page_protect;   // page number -> protection
    static uint32_t ram_alias_pa(uint32_t va) {
        if (va >= 0xF0000000u && va < 0xFD000000u) return va - 0xF0000000u;
        if (va >= 0x80000000u && va < 0xF0000000u) return va - 0x80000000u;
        return va;
    }
    void set_page_protect(uint32_t pa, uint32_t size, uint32_t protect) {
        if (!size) return;
        const uint32_t first = pa >> 12, last = uint32_t((uint64_t(pa) + size - 1) >> 12);
        for (uint32_t p = first; p <= last; ++p) {
            if (protect == X_PAGE_READWRITE) page_protect.erase(p);
            else page_protect[p] = protect;
        }
    }
    uint32_t query_page_protect(uint32_t va) const {
        if (va >= 0xFD000000u) return X_PAGE_READWRITE | X_PAGE_NOCACHE;   // devices
        auto it = page_protect.find(ram_alias_pa(va) >> 12);
        return it != page_protect.end() ? it->second : X_PAGE_READWRITE;
    }

    // Give back contiguous memory (pages at the tails of their lists, as
    // MmFreeContiguousMemory) or a system region allocation.  Unknown
    // addresses are ignored.  Returns the size of the block freed, 0 if none.
    uint32_t free(uint32_t addr) {
        if (addr - SYSTEM_VA_BASE < SYSTEM_VA_SIZE) return sys_pool_release(addr);
        if (addr >= 0xF0000000u) addr -= 0xF0000000u;
        else if (addr >= 0x80000000u) addr -= 0x80000000u;
        auto it = block_sizes.find(addr);
        if (it == block_sizes.end()) return 0;
        const uint32_t size = it->second;
        // Freed pages forget their protection.
        if (!page_protect.empty())
            for (uint32_t p = addr >> 12; (p << 12) < addr + size; ++p) page_protect.erase(p);
        block_sizes.erase(it);
        alloc_sizes.erase(addr);
        for (uint32_t p = addr >> 12; (p << 12) < addr + size; ++p) pages.make_free(p, false, in_reserve(p));
        return size;
    }
    // Free memory: its size and its largest run of whole pages (diagnostics).
    uint64_t free_bytes() const { return uint64_t(pages.free_count + pages.reserve_count) << 12; }
    std::pair<uint32_t, uint32_t> largest_free_run() const {
        uint32_t best = 0, at = 0;
        for (uint32_t p = 0, run = 0; p < pages.size(); ++p) {
            run = pages.is_free(p) ? run + 1 : 0;
            if (run > best) { best = run; at = p + 1 - run; }
        }
        return {at << 12, best << 12};
    }
    // Requested sizes of the allocations above, for MmQueryAllocationSize
    // and ExQueryPoolBlockSize, and their block sizes.
    std::unordered_map<uint32_t, uint32_t> alloc_sizes;
    std::unordered_map<uint32_t, uint32_t> block_sizes;
    PhysPages pages;                                    // the physical pages (hle_phys_pages.hpp)
    // Size of the allocation (or NtAllocateVirtualMemory region) at `base`,
    // which may be given through the 0x80000000 / 0xF0000000 RAM aliases; 0
    // if unknown.
    uint32_t allocation_size(uint32_t base) const {
        if (base - SYSTEM_VA_BASE < SYSTEM_VA_SIZE) {
            if (auto a = alloc_sizes.find(base); a != alloc_sizes.end()) return a->second;
            auto it = sys_maps.find(base);
            return it != sys_maps.end() ? it->second.size : 0;
        }
        if (base >= 0xF0000000u) base -= 0xF0000000u;
        else if (base >= 0x80000000u) base -= 0x80000000u;
        if (auto it = alloc_sizes.find(base); it != alloc_sizes.end()) return it->second;
        if (const VmRegion* r = vm_find(base); r && r->base == base) return r->size;
        return 0;
    }

    // Set up the XBE path (mounts are configured separately by boot_hle)
    void set_xbe_path(const std::string& path) {
        size_t last_sep = path.find_last_of("/\\");
        xbe_directory = (last_sep != std::string::npos) ? path.substr(0, last_sep) : ".";
        xbe_path = path;
    }

    // Non-copyable (owns FILE* handles)
    XbeHeap(const XbeHeap&) = delete;
    XbeHeap& operator=(const XbeHeap&) = delete;
    XbeHeap(XbeHeap&&) = default;
    XbeHeap& operator=(XbeHeap&&) = default;

    void reset(uint32_t heap_base = 0x01000000u) {
        fs.configure("", "");
        vm_regions.clear();
        vm_va_free = {{USER_PAGED_BASE, USER_PAGED_SIZE}};
        vm_clusters.clear();
        vm_cluster_pages = vm_scattered_pages = 0;
        vm_host_bytes = vm_host_failed = 0;
        const char* e = std::getenv("XERMU_HLE_PAGED_VM");
        vm_paged_mode = e && !strcmp(e, "0") ? 0 : e && !strcmp(e, "lazy") ? -1 : 1;
        vm_paged = vm_paged_mode == 1;
        pending_threads.clear();
        thread_suspend.clear();
        objects.clear();
        thread_objects.clear();
        thread_aliases.clear();
        named_objects.clear();
        symlinks.clear();
        file_objects.clear();
        apcs.clear();
        pending_apcs.clear();
        timers.clear();
        timers_min = 0;
        stall_ticks = 0;
        stall_until.clear();
        thread_fs.clear();
        thread_priority.clear();
        thread_disable_boost.clear();
        isrs.clear();
        wait_deadline.clear();
        seh.clear();
        io_completions.clear();
        io_syncs.clear();
        io_irps.clear();
        io_must_complete = 0;
        signal_and_wait.clear();
        waiting_on.clear();
        io_ready_at.clear();
        pending_reads.clear();
        boot_ready_at = 0;
        fsc_dvd_pages.clear();
        pulsed.clear();
        wait_order.clear();
        wait_seq = 0;
        cs_waiting.clear();
        waiting_all.clear();
        wait_objects.clear();
        refs.clear();
        thread_pointer_objects.clear();
        thread_kpcr.clear();
        retired_kpcr.clear();
        pinned_kpcr.clear();
        kpcr_allocated = kpcr_reclaimed = 0;
        linked_mutants.clear();
        permanent_objects.clear();
        kernel_apcs.clear();
        file_object_of.clear();
        wait_retry = wait_alertable = yield_step = sync_progress = in_dispatch = irql_exit = priority_exit = false;
        waits_done = boosted_key = nt_yield_fs = 0;
        wake_fs = 0;
        resume_handle = 0;
        readied.clear();
        unwait_increment.clear();
        av_saved_data = 0;
        tray_state = TRAY_UNKNOWN;
        tray_changes = 0;
        shutdown_requested = shutdown_started = powered_off = false;
        video_flags = 0;
        av_region = 0x00400100;
        saved_settings.clear();
        persisted_pages.clear();
        sys_free = {{SYS_VA_FIRST, SYSTEM_VA_BASE + SYSTEM_VA_SIZE - SYS_VA_FIRST}};
        sys_maps.clear();
        sys_pool_free.clear();
        cs_spin_count = 0;
        fsc_cache_pages = 16;
        smc_scratch = 0;
        process_priority = 8;
        thread_notify.clear();
        exit_notified.clear();
        thread_abs_priority.clear();
        alerted.clear();
        io_completion_packets.clear();
        std::fill(std::begin(crypto_override), std::end(crypto_override), 0u);
        xbe_directory.clear();
        xbe_path.clear();
        relaunch = RelaunchRequest{};
        seh_parked.clear();
        next_alloc = heap_base;
        contiguous_limit = title_ram_limit = next_high = RETAIL_RAM_SIZE;
        image_pa_lo = image_pa_hi = 0;
        image = ImagePages{};
        alloc_sizes.clear();
        block_sizes.clear();
        page_protect.clear();
        set_free_pages();   // until set_ram()
        next_handle = 0x100;
    }
};

// Helper: read an ANSI string path from guest OBJECT_ATTRIBUTES structure.
// Xbox OBJECT_ATTRIBUTES: { HANDLE RootDirectory (0), PANSI_STRING ObjectName (4),
//                            ULONG Attributes (8) } — 12 bytes.
// ANSI_STRING: { USHORT Length (0), USHORT MaxLength (2), PCHAR Buffer (4) }
inline std::string read_object_name(Executor& exec, uint32_t obj_attrs_ptr) {
    if (!gin(exec, obj_attrs_ptr, 12)) return "";
    uint32_t name_ptr = 0;
    memcpy(&name_ptr, gptr(exec, obj_attrs_ptr) + 4, 4);
    if (name_ptr == 0 || !gin(exec, name_ptr, 8)) return "";
    uint16_t len = 0;
    memcpy(&len, gptr(exec, name_ptr), 2);
    uint32_t buf_ptr = 0;
    memcpy(&buf_ptr, gptr(exec, name_ptr) + 4, 4);
    std::string name(len, '\0');
    if (buf_ptr == 0 || !gread(exec, buf_ptr, name.data(), len)) return "";
    return name;
}

// ---------------------------------------------------------------------------
// File system ordinals (host-backed, see hle_fs.hpp).
// Returns false for ordinals it does not handle.
// ---------------------------------------------------------------------------
// IoCreateSymbolicLink: links an object name (a drive letter) to a device.
// Boot uses it for the links the kernel creates itself (D:, C:, E:, Y:).
inline void io_create_symbolic_link(XbeHeap& heap, const std::string& link, const std::string& target) {
    heap.fs.create_link(link, target);
    xlog::print(xlog::Level::info, "[hle] IoCreateSymbolicLink: '%s' -> '%s'\n", link.c_str(), target.c_str());
}

// The LaunchDataPage the last image handed HalReturnToFirmware, which the
// kernel keeps across the quick reboot: copied to contiguous memory and
// published at LaunchDataPage.  False when there is no room for it.
inline bool restore_launch_data_page(XbeHeap& heap, Executor& exec, const uint8_t* data) {
    const uint32_t page = heap.alloc(LAUNCH_DATA_PAGE_SIZE, 0x1000, true, 0xFFFFFFFFu, 0, true);
    if (!page) return false;
    memcpy(pptr(exec, page), data, LAUNCH_DATA_PAGE_SIZE);
    const uint32_t va = heap.contiguous_va(page, LAUNCH_DATA_PAGE_SIZE);
    memcpy(pptr(exec, KDATA_LaunchDataPage()), &va, 4);
    return true;
}

} // namespace xbe
#include "hle_io.hpp"
namespace xbe {

// ---- Drive timing (accurate IDE timing) ----
// Reads of the title media take the DVD drive's time (drive_mechanics.hpp,
// the model the IDE device uses for a guest kernel's reads).
// ASSUMPTION (no source, not measured on a console): the retail XDVDFS
// driver reads a buffered file through the file system cache, as nboxkrnl's
// FATX driver does (fsc.cpp: 4 KB pages of the volume, the least recently
// used reused first; FscSetCacheSize(16), 64 KB, at init in mm.cpp; a miss
// reads its page from the device).  nboxkrnl's own XDVDFS reads go to the
// host without it.  Unbuffered files (FILE_NO_INTERMEDIATE_BUFFERING) are
// read from the drive directly.  False: every read goes to the drive.
constexpr bool XDVDFS_READS_THROUGH_FSCACHE = true;

// The device time at which a read of the title media issued at `now` has
// its data: the cache's missing pages (adjacent ones in one command), or
// the whole extent for an unbuffered file, read by the drive in turn.
inline uint64_t hle_dvd_drive_ready(XbeHeap& heap, const HleFs::DvdExtent& e, uint64_t now) {
    systems::xbox::DvdMechanics& drive = *heap.dvd_mech;
    constexpr uint64_t SECTOR = 2048, PAGE = 4096;
    if (e.unbuffered || !XDVDFS_READS_THROUGH_FSCACHE) {
        const uint64_t first = e.disc_offset / SECTOR, end = (e.disc_offset + e.length + SECTOR - 1) / SECTOR;
        return drive.read((uint32_t)first, (uint32_t)(end - first), now);
    }
    auto& pages = heap.fsc_dvd_pages;
    const size_t max_pages = std::max<uint32_t>(1, heap.fsc_cache_pages);
    uint64_t ready = now, run = 0, run_n = 0;
    auto flush = [&] {
        if (!run_n) return;
        ready = std::max(ready, drive.read((uint32_t)(run * (PAGE / SECTOR)), (uint32_t)(run_n * (PAGE / SECTOR)), now));
        run_n = 0;
    };
    const uint64_t last = (e.disc_offset + e.length - 1) / PAGE;
    for (uint64_t p = e.disc_offset / PAGE; p <= last; ++p) {
        if (const auto it = std::find(pages.begin(), pages.end(), p); it != pages.end()) {
            pages.erase(it);                     // a hit: now the most recently used
            pages.push_back(p);
            flush();
            continue;
        }
        if (run_n && run + run_n == p) ++run_n;
        else { flush(); run = p; run_n = 1; }
        pages.push_back(p);
        while (pages.size() > max_pages) pages.erase(pages.begin());
    }
    flush();
    return ready;
}

// Directory sectors of the title media read through the file system cache
// (a file open's path walk): the device time they are in.
inline uint64_t hle_dvd_sectors_ready(XbeHeap& heap, const std::vector<uint32_t>& sectors, uint64_t now) {
    uint64_t ready = now;
    for (const uint32_t sec : sectors) {
        HleFs::DvdExtent e;
        e.disc_offset = uint64_t(sec) * 2048;
        e.length = 2048;
        ready = std::max(ready, hle_dvd_drive_ready(heap, e, now));
    }
    return ready;
}

// Drive timing for a kernel call that reads the title media before it can
// complete: true when the calling thread has to wait (the call retries, as
// a wait does, until then).  `issue(now)` sends the reads to the drive and
// gives the device time their data is in; it is called once per call (not
// again on the retries).  False with instant IDE timing.
template <typename Issue>
inline bool hle_dvd_wait(Executor& exec, XbeHeap& heap, Issue&& issue) {
    if (!heap.dvd_mech || !heap.device_clock) return false;
    const uint32_t fsb = exec.ctx.fs_base;
    const uint64_t now = *heap.device_clock;
    auto pend = heap.io_ready_at.find(fsb);
    if (pend == heap.io_ready_at.end()) {
        const uint64_t ready = issue(now);
        if (ready <= now) return false;
        pend = heap.io_ready_at.emplace(fsb, ready).first;
    }
    if (now < pend->second) {
        exec.ctx.eip -= 7;                       // back to the start of the stub
        exec.ctx.halted = true;
        heap.wait_retry = true;
        return true;
    }
    heap.io_ready_at.erase(pend);
    return false;
}

// Read into (or write from) title buffer [buf, buf + len) of open file
// `handle` at `off` (< 0: its position), one physical run at a time
// (for_each_span); `done` the bytes moved.  A short run ends it.
// The buffer alignment the retail kernel asks of unbuffered hard disk
// transfers (kernel test suite: an odd address is refused).
constexpr uint32_t HDD_BUFFER_ALIGN = 1;

inline uint32_t hle_file_span_io(Executor& exec, HleFs& fs, bool is_read, uint32_t handle, uint32_t buf,
                                 uint32_t len, int64_t off, uint32_t& done) {
    uint32_t status = fs_status::SUCCESS;
    done = 0;
    if (!len) {
        uint8_t dummy = 0;
        return is_read ? fs.read(handle, &dummy, 0, off, done) : fs.write(handle, &dummy, 0, off, done);
    }
    for_each_span(exec, buf, len, [&](uint8_t* p, uint32_t n) {
        uint32_t got = 0;
        if (is_read) {
            // fread writes the buffer with read(2), which cannot take the
            // SMC fault of a code page (an overlay loaded over old code).
            // A read the drive completes between run() calls
            // (hle_complete_dvd_reads) is still on the CPU thread: GPU work
            // that reads the buffer runs first, as inside run().
            const uint32_t pa = uint32_t(p - exec.phys);
            if (!exec.on_cpu_thread()) exec.gpu_flush_before_store(pa, n);
            exec.prepare_host_write(pa, n);
            status = fs.read(handle, p, n, off, got);
        } else {
            status = fs.write(handle, p, n, off, got);
        }
        done += got;
        if (off >= 0) off += got;
        return status == fs_status::SUCCESS && got == n;
    });
    if (done && status == fs_status::END_OF_FILE) status = fs_status::SUCCESS;
    return status;
}

// Asynchronous reads whose data the drive has in by `now`: the data, the
// status block, the caller's event and APC, as complete_io does at once.
inline void hle_complete_dvd_reads(Executor& exec, XbeHeap& heap, uint64_t now) {
    if (heap.pending_reads.empty()) return;
    GuestMem mem = guest_mem(exec);
    for (size_t i = 0; i < heap.pending_reads.size();) {
        const XbeHeap::PendingRead r = heap.pending_reads[i];
        if (r.ready_at > now) { ++i; continue; }
        heap.pending_reads.erase(heap.pending_reads.begin() + (ptrdiff_t)i);
        uint32_t done = 0, status = fs_status::INVALID_PARAMETER;
        if (r.buf && gok(exec, r.buf, r.length))
            status = hle_file_span_io(exec, heap.fs, true, r.handle, r.buf, r.length, r.offset, done);
        mem.wr32(r.iosb, status);
        mem.wr32(r.iosb + 4, done);
        if (r.event) {
            mem.wr32(r.event + 4, 1);
            heap.satisfy_waiters(exec.phys, exec.ram_size, hle_ram_pa(exec.ctx, r.event));
        }
        if (r.apc && (status & 0xC0000000u) != 0xC0000000u)
            heap.apcs[r.fs].push_back({r.apc, r.apc_context, r.iosb, 0});
        heap.sync_progress = true;
    }
}

// The hard disk driver's IOCTL_DISK_GET_DRIVE_GEOMETRY and
// IOCTL_DISK_GET_PARTITION_INFO for partition `part` (0: the whole disk), as
// the retail kernel answers them (kernel test suite: one sector a track and a
// track a cylinder, STATUS_BUFFER_TOO_SMALL for a short buffer, the whole disk
// not a recognized partition).  False for other codes.
inline bool hle_disk_ioctl(GuestMem& mem, int part, uint32_t code, uint32_t out, uint32_t out_len,
                           uint32_t& status, uint32_t& written) {
    const uint32_t need = code == 0x00070000u ? 24 : code == 0x00074004u ? 32 : 0;
    if (!need) return false;
    written = 0;
    status = out_len < need ? 0xC0000023u : !mem.ok(out, need) ? fs_status::INVALID_PARAMETER : fs_status::SUCCESS;
    if (status) return true;
    const auto g = HleFs::partition_geometry(part);
    mem.zero(out, need);
    if (need == 24) {
        mem.wr64(out, g.length / 512);              // cylinders
        mem.wr32(out + 8, 12);                      // FixedMedia
        mem.wr32(out + 12, 1);                      // tracks per cylinder
        mem.wr32(out + 16, 1);                      // sectors per track
        mem.wr32(out + 20, 512);                    // bytes per sector
    } else {
        mem.wr64(out, g.start);
        mem.wr64(out + 8, g.length);
        mem.wr32(out + 16, (uint32_t)(g.start / 512));   // hidden sectors
        mem.wr32(out + 20, part > 0 ? (uint32_t)part : 0);
        *mem.ptr(out + 24) = 0x0C;                  // type
        *mem.ptr(out + 26) = part > 0;              // recognized
    }
    written = need;
    return true;
}

// IoSynchronousFsdRequest / IoSynchronousDeviceIoControlRequest to the raw
// disk (\Device\Harddisk0\Partition0, a device object with no driver of
// the guest's behind it): served as the disk driver answers (kernel test
// suite): sector-multiple reads and writes, a flush, the disk IOCTLs;
// STATUS_INVALID_DEVICE_REQUEST otherwise.
inline void hle_raw_disk_request(Executor& exec, XbeHeap& heap, bool ioctl) {
    GuestMem mem = guest_mem(exec);
    uint32_t status = 0xC0000010u, written = 0;
    if (ioctl) {
        hle_disk_ioctl(mem, 0, stack_arg(exec, 0), stack_arg(exec, 4), stack_arg(exec, 5), status, written);
        if (stack_arg(exec, 6)) mem.wr32(stack_arg(exec, 6), written);
    } else {
        const uint32_t major = stack_arg(exec, 0), buf = stack_arg(exec, 2), len = stack_arg(exec, 3);
        const uint32_t offp = stack_arg(exec, 4);
        const uint64_t off = offp ? (uint64_t)mem.rd32(offp) | (uint64_t)mem.rd32(offp + 4) << 32 : 0;
        if (major == io::X_IRP_MJ_READ || major == io::X_IRP_MJ_WRITE) {
            const int dev = heap.fs.resolve("\\device\\harddisk0\\partition0").device;
            status = ((off | len) & 0x1FFu) || (len && !gok(exec, buf, len)) ? fs_status::INVALID_PARAMETER : fs_status::SUCCESS;
            uint64_t at = off;
            if (!status && len) for_each_span(exec, buf, len, [&](uint8_t* p, uint32_t n) {
                if (major == io::X_IRP_MJ_READ) {
                    exec.prepare_host_write(uint32_t(p - exec.phys), n);
                    heap.fs.raw_read(dev, at, p, n);
                } else {
                    heap.fs.raw_write(dev, at, p, n);
                }
                at += n;
                return true;
            });
        } else if (major == io::X_IRP_MJ_FLUSH_BUFFERS) {
            status = fs_status::SUCCESS;
        }
    }
    exec.ctx.gp[GP_EAX] = status;
    stdcall_cleanup(exec, ioctl ? 8 : 5);
}

inline bool hle_fs_ordinal(Executor& exec, XbeHeap* heap, uint32_t ordinal) {
    using namespace fs_status;
    HleFs& fs = heap->fs;
    GuestMem mem = guest_mem(exec);
    auto arg = [&](int i) { return stack_arg(exec, i); };
    auto finish = [&](uint32_t status, int nargs) {
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, nargs);
        return true;
    };
    auto set_iosb = [&](uint32_t iosb, uint32_t status, uint32_t info) {
        mem.wr32(iosb, status);
        mem.wr32(iosb + 4, info);
    };
    // An I/O call's completion (the calls complete at once): the status
    // block, then the caller's Event signaled and its APC (ReadFileEx-style:
    // XAPI's NtUserIoApcDispatcher with the completion routine as context)
    // queued for the thread's next alertable wait, unless the call failed.
    // Args 1-3 are Event, ApcRoutine, ApcContext in all of these calls.
    auto complete_io = [&](uint32_t iosb, uint32_t status, uint32_t info, bool write_iosb = true) {
        if (write_iosb) set_iosb(iosb, status, info);
        if (auto it = heap->objects.find(arg(1)); arg(1) && it != heap->objects.end()) {
            mem.wr32(it->second + 4, 1);
            heap->satisfy_waiters(exec.phys, exec.ram_size, hle_ram_pa(exec.ctx, it->second));
        }
        if (arg(2) && (status & 0xC0000000u) != 0xC0000000u)
            heap->apcs[exec.ctx.fs_base].push_back({arg(2), arg(3), iosb, 0});
        heap->sync_progress = true;
    };
    // OBJECT_ATTRIBUTES {HANDLE RootDirectory; POBJECT_STRING ObjectName; ULONG Attributes}
    auto obj_root = [&](uint32_t oa) { return mem.rd32(oa); };
    auto obj_name = [&](uint32_t oa) { return mem.object_string(mem.rd32(oa + 4)); };
    // PLARGE_INTEGER ByteOffset: null or FILE_USE_FILE_POINTER_POSITION → -1
    auto byte_offset = [&](uint32_t p) -> int64_t {
        if (!mem.ok(p, 8)) return -1;
        uint32_t lo = mem.rd32(p), hi = mem.rd32(p + 4);
        if (hi == 0xFFFFFFFFu && lo == 0xFFFFFFFEu) return -1;
        return (int64_t)(((uint64_t)hi << 32) | lo);
    };
    auto write_times = [&](uint32_t p, const HleFs::Stat& st) {
        for (int i = 0; i < 4; ++i) mem.wr64(p + 8 * i, st.mtime);
    };

    switch (ordinal) {
    case ORD_NtCreateFile:
    case ORD_IoCreateFile:
    case ORD_NtOpenFile: {
        // NtCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        //     PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
        //     ULONG CreateDisposition, ULONG CreateOptions)
        // IoCreateFile: the same, and ULONG Options (I/O manager flags).
        // NtOpenFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        //     ULONG ShareAccess, ULONG OpenOptions)
        bool is_open = ordinal == ORD_NtOpenFile;
        uint32_t handle_ptr = arg(0), access = arg(1), oa = arg(2), iosb = arg(3);
        uint32_t disposition = is_open ? 1u : arg(7);
        uint32_t options     = is_open ? arg(5) : arg(8);
        std::string name = obj_name(oa);
        // Drive timing: the path's directory sectors on the title media.
        if (hle_dvd_wait(exec, *heap, [&](uint64_t now) {
                std::vector<uint32_t> sectors;
                if (!fs.dvd_lookup_sectors(fs.resolve(name, obj_root(oa)), sectors)) return now;
                return hle_dvd_sectors_ready(*heap, sectors, now);
            }))
            return true;
        uint32_t h = 0;
        auto r = fs.create(name, obj_root(oa), access, disposition, options, h, is_open ? arg(4) : arg(6));
        mem.wr32(handle_ptr, r.status == SUCCESS ? h : 0);
        set_iosb(iosb, r.status, r.information);
        if (r.status != SUCCESS) fs.note_failed_open(name, r.status);
        xlog::print(xlog::Level::info, "[hle] %s: '%s' disp=%u -> %s 0x%X (status 0x%08X)\n",
                is_open ? "NtOpenFile" : ordinal == ORD_IoCreateFile ? "IoCreateFile" : "NtCreateFile",
                name.c_str(), disposition, r.status == SUCCESS ? "handle" : "failed", h, r.status);
        return finish(r.status, is_open ? 6 : ordinal == ORD_IoCreateFile ? 10 : 9);
    }

    case ORD_NtClose:
        // A file, dispatcher object or symbolic link handle goes away (the
        // object stays for pointers to it).  Anything else, the
        // NtCurrentThread() / NtCurrentProcess() pseudo-handles too, is not
        // in the handle table: STATUS_INVALID_HANDLE (nboxkrnl's NtClose).
        if (fs.close(arg(0))) { heap->file_object_of.erase(arg(0)); return finish(SUCCESS, 1); }
        if (heap->close_object(arg(0))) return finish(SUCCESS, 1);
        return finish(INVALID_HANDLE, 1);

    case ORD_NtReadFile:
    case ORD_NtWriteFile: {
        // NtReadFile/NtWriteFile(HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID ApcContext,
        //     PIO_STATUS_BLOCK, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset)
        bool is_read = ordinal == ORD_NtReadFile;
        uint32_t handle = arg(0), iosb = arg(4), buf = arg(5), len = arg(6);
        if (hle_fault_in(exec, buf, len, is_read)) return true;
        int64_t off = byte_offset(arg(7));
        uint32_t done = 0, status;
        // The retail kernel's checks (kernel test suite, hard disk files): a
        // read needs read access; an unbuffered transfer, a sector-multiple
        // offset and length and an aligned buffer; a read of 0 bytes succeeds
        // without moving the position.
        if (const HleFs::Handle* f = fs.get(handle); f && !f->dir && !f->volume && fs.partition_of(*f) >= 0) {
            if (is_read && !(HleFs::share_access_of(f->access) & 1)) return finish(ACCESS_DENIED, 8);
            const uint64_t at = off >= 0 ? (uint64_t)off : f->pos;
            if (f->unbuffered && ((len | at) & 0x1FFu || (buf & HDD_BUFFER_ALIGN))) return finish(INVALID_PARAMETER, 8);
            if (is_read && !len) {
                complete_io(iosb, SUCCESS, 0);
                return finish(SUCCESS, 8);
            }
        }
        const uint32_t fsb = exec.ctx.fs_base;
        // An asynchronous read returns STATUS_PENDING and completes (data,
        // status block, event, APC) at `ready` (hle_complete_dvd_reads).
        auto pend_read = [&](uint64_t ready) {
            uint32_t event = 0;
            if (auto it = heap->objects.find(arg(1)); arg(1) && it != heap->objects.end()) {
                event = it->second;
                mem.wr32(event + 4, 0);      // NtReadFile clears the caller's event
            }
            heap->pending_reads.push_back({ready, off, fsb, handle, buf, len, iosb, event, arg(2), arg(3)});
            set_iosb(iosb, io::ST_PENDING, 0);
            return finish(io::ST_PENDING, 8);
        };
        if (is_read && (heap->dvd_mech || heap->hdd_mech) && heap->device_clock && (!len || gok(exec, buf, len))) {
            // Drive timing: a synchronous read of the title media waits for
            // the drive (the call retries, as a wait does, until the data is
            // in); an asynchronous one pends until it is.  A synchronous
            // unbuffered read of the hard disk waits for the disk; its
            // completion boosts the thread by 1 (IO_DISK_INCREMENT).
            // Measured on the Complex 4627 kernel under Xermu: 16 such reads
            // of 64 KB took about 2 ms each, an equal-priority thread ran
            // meanwhile, and the reader read priority 9 (base 8) after most.
            const uint64_t now = *heap->device_clock;
            auto pend = heap->io_ready_at.find(fsb);
            if (pend == heap->io_ready_at.end()) {
                HleFs::DvdExtent ext;
                HleFs::HddExtent hx;
                if (heap->dvd_mech && fs.dvd_extent(handle, off, len, ext)) {
                    const uint64_t ready = hle_dvd_drive_ready(*heap, ext, now);
                    if (!ext.synchronous) return pend_read(ready);
                    if (ready > now) pend = heap->io_ready_at.emplace(fsb, ready).first;
                } else if (heap->hdd_mech && fs.hdd_extent(handle, off, len, hx)) {
                    // The bus time, or the media's pace when slower, as the
                    // IDE device times a DMA read (ata_device.hpp): Ultra
                    // DMA mode 2, 60 ns a word (io_timing.hpp; the Complex
                    // 4627 kernel's reads took that, 1984 us per 64 KB).
                    constexpr uint64_t UDMA2_WORD_NS = 60;
                    const uint64_t bus = ((uint64_t)hx.count * 256 * UDMA2_WORD_NS * systems::xbox::DEVICE_TICKS_PER_SECOND +
                                          999'999'999) / 1'000'000'000;
                    const uint64_t ready =
                        now + std::max(bus, heap->hdd_mech->read_ticks(hx.lba, hx.count, HleFs::HDD_STAND_IN_SECTORS));
                    if (ready > now) {
                        pend = heap->io_ready_at.emplace(fsb, ready).first;
                        heap->set_unwait_increment(fsb, 1);
                    }
                }
            }
            if (pend != heap->io_ready_at.end()) {
                if (now < pend->second) {
                    exec.ctx.eip -= 7;               // back to the start of the stub
                    exec.ctx.halted = true;
                    heap->wait_retry = true;
                    return true;
                }
                heap->io_ready_at.erase(pend);
                ++heap->waits_done;   // (the thread waited for the drive)
            }
        }
        // An asynchronous unbuffered read of any other file (the hard disk):
        // the disk driver queues it, so it pends too and completes at the
        // next scheduling step.  (Steel Battalion: Line of Contact polls the
        // OVERLAPPED of such a ReadFile only after ERROR_IO_PENDING.)
        if (is_read && heap->device_clock && len && gok(exec, buf, len))
            if (const HleFs::Handle* f = fs.get(handle); f && f->unbuffered && !f->synchronous && !f->dir)
                return pend_read(*heap->device_clock);
        if (len && (!buf || !gok(exec, buf, len))) status = INVALID_PARAMETER;
        else status = hle_file_span_io(exec, fs, is_read, handle, buf, len, off, done);
        // A read at or past the end fails without writing the status block
        // (the retail kernel, kernel test suite).
        complete_io(iosb, status, done, !(is_read && status == END_OF_FILE));
        return finish(status, 8);
    }

    case 220:   // NtReadFileScatter / NtWriteFileGather(HANDLE, HANDLE Event, PIO_APC_ROUTINE,
    case 237: { //     PVOID ApcContext, PIO_STATUS_BLOCK, PFILE_SEGMENT_ELEMENT SegmentArray,
                //     ULONG Length, PLARGE_INTEGER ByteOffset): one page per segment
                //     (FILE_SEGMENT_ELEMENT on the Xbox: a 32-bit buffer address, as
                //     nxdk declares it; the Xbox kernel test suite passes those)
        const bool is_read = ordinal == 220;
        const uint32_t handle = arg(0), iosb = arg(4), segs = arg(5), len = arg(6);
        int64_t off = byte_offset(arg(7));
        uint32_t total = 0, status = SUCCESS;
        for (uint32_t i = 0; total < len; ++i) {
            const uint32_t page = mem.rd32(segs + 4 * i), chunk = std::min<uint32_t>(len - total, 0x1000u);
            if (!page || !gok(exec, page, chunk)) { status = INVALID_PARAMETER; break; }
            uint32_t done = 0;
            status = hle_file_span_io(exec, fs, is_read, handle, page, chunk, off, done);
            total += done;
            if (off >= 0) off += done;
            if (status != SUCCESS || done < chunk) break;
        }
        if (total && status == xboxkrnl::status::X_STATUS_END_OF_FILE) status = SUCCESS;
        complete_io(iosb, status, total);
        return finish(status, 8);
    }

    case ORD_NtFlushBuffersFile:
        // A handle that names no open file or object: STATUS_INVALID_HANDLE
        // (Xbox kernel test suite).
        if (!fs.get(arg(0)) && !heap->objects.count(arg(0))) return finish(INVALID_HANDLE, 2);
        set_iosb(arg(1), SUCCESS, 0);
        return finish(SUCCESS, 2);

    case ORD_NtQueryInformationFile:
    case ORD_IoQueryFileInformation: {
        // NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID FileInformation,
        //     ULONG Length, FILE_INFORMATION_CLASS)
        // IoQueryFileInformation(PFILE_OBJECT, FILE_INFORMATION_CLASS, ULONG Length,
        //     PVOID FileInformation, PULONG ReturnedLength)
        // NtQueryInformationFile first checks the class and the buffer
        // length against the I/O manager's table (IopQueryOperationLength),
        // then the handle; these failures leave the status block alone, as
        // do errors from the file system.
        bool io = ordinal == ORD_IoQueryFileInformation;
        uint32_t handle = io ? heap->file_handle_of(arg(0)) : arg(0);
        uint32_t iosb = io ? 0 : arg(1), info = io ? arg(3) : arg(2), len = io ? arg(2) : arg(3);
        uint32_t cls = io ? arg(1) : arg(4);
        if (io) mem.wr32(arg(4), 0);
        if (!io) {
            // Minimum lengths of the classes NtQueryInformationFile accepts
            // (Xbox structures): Basic, Standard, Internal, Ea, Name,
            // Position, Mode, Alignment, All, AlternateName, Stream,
            // NetworkOpen, AttributeTag.
            static constexpr uint8_t min_len[36] = {
                0, 0, 0, 0, 40, 24, 8, 4, 0, 8, 0, 0, 0, 0, 8, 0, 4, 4, 104, 0, 0, 8, 32,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 56, 8 };
            if (cls >= 36 || !min_len[cls]) return finish(0xC0000003u, 5);   // STATUS_INVALID_INFO_CLASS
            if (len < min_len[cls]) return finish(0xC0000004u, 5);           // STATUS_INFO_LENGTH_MISMATCH
        }
        HleFs::Handle* h = fs.get(handle);
        if (!h) return finish(INVALID_HANDLE, 5);
        HleFs::Stat st = fs.stat_handle(*h);
        uint64_t alloc = (st.size + 0x3FFF) & ~0x3FFFull;
        // The file's name on its volume ("\dir\file"), for FileNameInformation
        // and FileAllInformation: {ULONG FileNameLength; OCHAR FileName[]},
        // as much of the name as fits, STATUS_BUFFER_OVERFLOW if not all.
        const std::string name = fs.volume_path(*h);
        uint32_t status = SUCCESS;
        auto write_name = [&](uint32_t at, uint32_t room) {   // room: bytes from `at`
            const uint32_t n = std::min<uint32_t>((uint32_t)name.size(), room - 4);
            mem.wr32(at, (uint32_t)name.size());
            if (n) memcpy(gptr(exec, at + 4), name.data(), n);
            if (n < name.size()) status = 0x80000005u;           // STATUS_BUFFER_OVERFLOW
            return 4 + n;
        };
        // The fixed-size classes, written at `at`.
        auto write_fixed = [&](uint32_t c, uint32_t at) {
            switch (c) {
            case 4:  write_times(at, st); mem.wr32(at + 32, st.attributes); break;          // Basic
            case 5:  mem.wr64(at, alloc); mem.wr64(at + 8, st.size); mem.wr32(at + 16, 1);  // Standard
                     (*gptr(exec, at + 20)) = h->delete_on_close; (*gptr(exec, at + 21)) = st.dir; break;
            case 6:  mem.wr64(at, handle); break;                                              // Internal
            case 8:  mem.wr32(at, h->access); break;                                           // Access
            case 14: mem.wr64(at, h->pos); break;                                              // Position
            case 34: write_times(at, st); mem.wr64(at + 32, alloc); mem.wr64(at + 40, st.size); // NetworkOpen
                     mem.wr32(at + 48, st.attributes); break;
            case 35: mem.wr32(at, st.attributes); break;                                       // AttributeTag
            default: break;  // Ea, Mode, Alignment: zero
            }
        };
        uint32_t need = 0;
        switch (cls) {
        case 4:  need = 40; break;  // FileBasicInformation
        case 5:  need = 24; break;  // FileStandardInformation
        case 6:  need = 8;  break;  // FileInternalInformation
        case 7:  need = 4;  break;  // FileEaInformation
        case 9:  need = 8;  break;  // FileNameInformation (and the name)
        case 14: need = 8;  break;  // FilePositionInformation
        case 16: need = 4;  break;  // FileModeInformation
        case 17: need = 4;  break;  // FileAlignmentInformation
        case 18: need = 104; break; // FileAllInformation (and the name)
        case 34: need = 56; break;  // FileNetworkOpenInformation
        case 35: need = 8;  break;  // FileAttributeTagInformation
        default: need = 0;  break;  // FATX has no short names (21) or streams (22)
        }
        // FATX answers only Internal and NetworkOpen itself (the I/O manager
        // Position, Mode and Alignment); it rejects Basic, Standard, Ea,
        // Name, All and AttributeTag (the retail kernel, kernel suite 211).
        // The title media keeps the full set (not checked on a console).
        const bool fatx = fs.device_partition(h->device) >= 0;
        if (fatx && (cls == 4 || cls == 5 || cls == 7 || cls == 9 || cls == 18 || cls == 35)) need = 0;
        if (need == 0) {
            if (!fatx) xlog::print(xlog::Level::warning, "[hle] NtQueryInformationFile: class %u not supported\n", cls);
            return finish(INVALID_PARAMETER, 5);
        }
        if (len < need || !mem.ok(info, len)) return finish(INVALID_PARAMETER, 5);
        mem.zero(info, need);
        uint32_t written = need;
        if (cls == 9) {
            written = write_name(info, len);
        } else if (cls == 18) {
            // Basic, Standard, Internal, Ea, Access, Position, Mode,
            // Alignment, then the name.
            static constexpr uint32_t part[8][2] = { {4, 0}, {5, 40}, {6, 64}, {7, 72}, {8, 76},
                                                     {14, 80}, {16, 88}, {17, 92} };
            for (const auto& pt : part) write_fixed(pt[0], info + pt[1]);
            written = 96 + write_name(info + 96, len - 96);
        } else {
            write_fixed(cls, info);
        }
        set_iosb(iosb, status, written);
        if (io) mem.wr32(arg(4), written);
        return finish(status, 5);
    }

    case ORD_NtSetInformationFile: {
        // (HANDLE, PIO_STATUS_BLOCK, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS)
        uint32_t handle = arg(0), iosb = arg(1), info = arg(2), cls = arg(4);
        HleFs::Handle* h = fs.get(handle);
        uint32_t status = SUCCESS;
        if (!h) status = INVALID_HANDLE;
        else switch (cls) {
        case 4:  break;                                                  // FileBasicInformation: times/attributes
        case 10: {                                                       // FileRenameInformation
            bool replace = mem.ok(info, 1) && (*gptr(exec, info)) != 0;
            std::string to = mem.object_string(info + 8);
            status = fs.rename(*h, to, mem.rd32(info + 4), replace);
            xlog::print(xlog::Level::info, "[hle] rename '%s' -> '%s': 0x%08X\n", h->host.c_str(), to.c_str(), status);
            break;
        }
        case 13: h->delete_on_close = mem.ok(info, 1) && (*gptr(exec, info)) != 0; break; // FileDispositionInformation
        case 14: if (mem.ok(info, 8)) { uint64_t p; memcpy(&p, gptr(exec, info), 8); h->pos = p; } break;
        case 19: break;                                                  // FileAllocationInformation
        case 20: if (mem.ok(info, 8)) { uint64_t e; memcpy(&e, gptr(exec, info), 8); status = fs.set_end_of_file(*h, e); } break;
        default:
            xlog::print(xlog::Level::warning, "[hle] NtSetInformationFile: class %u ignored\n", cls);
            break;
        }
        set_iosb(iosb, status, 0);
        return finish(status, 5);
    }

    case ORD_NtQueryVolumeInformationFile:
    case ORD_IoQueryVolumeInformation: {
        // NtQueryVolumeInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID FsInformation,
        //     ULONG Length, FS_INFORMATION_CLASS)
        // IoQueryVolumeInformation(PFILE_OBJECT, FS_INFORMATION_CLASS, ULONG Length,
        //     PVOID FsInformation, PULONG ReturnedLength)
        // The class and the buffer length are checked first (the I/O
        // manager's IopValidFsInformationQueries), then the handle; these
        // failures, and the file system's errors, leave the status block
        // alone.  The file system then answers like FATX (nboxkrnl's
        // FatxIrpQueryVolumeInformation), or like the DVD's for the title
        // media: 2048-byte sectors, nothing free.
        bool io = ordinal == ORD_IoQueryVolumeInformation;
        uint32_t handle = io ? heap->file_handle_of(arg(0)) : arg(0);
        uint32_t iosb = io ? 0 : arg(1), info = io ? arg(3) : arg(2), len = io ? arg(2) : arg(3);
        uint32_t cls = io ? arg(1) : arg(4);
        if (io) mem.wr32(arg(4), 0);
        // Minimum lengths: Volume, (Label), Size, Device, Attribute, Control,
        // FullSize, ObjectId (Xbox structure sizes).
        static constexpr uint8_t min_len[9] = { 0, 24, 0, 24, 8, 16, 48, 32, 64 };
        if (!io) {
            if (cls >= 9 || !min_len[cls]) return finish(0xC0000003u, 5);   // STATUS_INVALID_INFO_CLASS
            if (len < min_len[cls]) return finish(0xC0000004u, 5);          // STATUS_INFO_LENGTH_MISMATCH
        }
        HleFs::Handle* h = fs.get(handle);
        if (!h) return finish(INVALID_HANDLE, 5);
        if (!mem.ok(info, len)) return finish(INVALID_PARAMETER, 5);
        const int part = fs.device_partition(h->device);
        const bool cdrom = part < 0;
        // An Xbox game disc's data area: 3,820,880 sectors of 2048 bytes.
        constexpr uint64_t DVD_SECTORS = 3820880;
        uint32_t status = SUCCESS, written = 0;
        mem.zero(info, len);
        switch (cls) {
        case 1:  // FileFsVolumeInformation: no label
            if (len < 17) { status = INVALID_PARAMETER; break; }
            mem.wr32(info + 8, 0x12345678u + (uint32_t)part);  // VolumeSerialNumber
            written = 17;                                      // offsetof(VolumeLabel)
            break;
        case 7:  // FileFsFullSizeInformation: not answered by FATX (the retail kernel)
            if (!cdrom) {
                status = INVALID_PARAMETER;
                break;
            }
            [[fallthrough]];
        case 3:  // FileFsSizeInformation
            // FATX clusters (16 KB unless the partition was formatted
            // otherwise): XAPI's utility drive mount checks
            // SectorsPerAllocationUnit * BytesPerSector against the
            // cluster size the XBE asks for.
            if (len < (cls == 3 ? 24u : 32u)) { status = INVALID_PARAMETER; break; }
            {
                uint32_t spc = cdrom ? 1u : fs.cluster_sectors(part > 0 ? part : 1);
                uint32_t sector = cdrom ? 2048u : 512u;
                uint64_t units = cdrom ? DVD_SECTORS
                                       : HleFs::partition_geometry(part > 0 ? part : 1).length / (spc * 512ull);
                uint64_t avail = cdrom ? 0 : units / 2;
                mem.wr64(info, units);
                mem.wr64(info + 8, avail);
                uint32_t o = 16;
                if (cls == 7) { mem.wr64(info + 16, avail); o = 24; }
                mem.wr32(info + o, spc);         // sectors per allocation unit
                mem.wr32(info + o + 4, sector);  // bytes per sector
                written = o + 8;
            }
            break;
        case 4:  // FileFsDeviceInformation {DeviceType, Characteristics}
            if (len < 8) { status = INVALID_PARAMETER; break; }
            mem.wr32(info, cdrom ? 0x02u /*FILE_DEVICE_CD_ROM*/ : 0x07u /*FILE_DEVICE_DISK*/);
            mem.wr32(info + 4, cdrom ? 0x03u /*FILE_REMOVABLE_MEDIA | FILE_READ_ONLY_DEVICE*/ : 0u);
            written = 8;
            break;
        case 5:  // FileFsAttributeInformation: the name in ANSI (OCHAR)
            if (len < 12) { status = INVALID_PARAMETER; break; }
            mem.wr32(info + 4, 42);                              // MaximumComponentNameLength
            mem.wr32(info + 8, 4);                               // FileSystemNameLength
            if (len < 16) { status = 0x80000005u; written = 12; break; }  // STATUS_BUFFER_OVERFLOW
            // The title media as a game disc's file system names itself
            // (GDFX; not checked on a console).  Conker: Live and Reloaded
            // polls GetVolumeInformation("D:\") until the name is GDFX, FATX
            // or UDFX.
            memcpy(gptr(exec, info + 12), cdrom ? "GDFX" : "FATX", 4);
            written = 16;
            break;
        default:
            xlog::print(xlog::Level::warning, "[hle] NtQueryVolumeInformationFile: class %u not supported\n", cls);
            status = INVALID_PARAMETER;
            break;
        }
        if ((status & 0xC0000000u) != 0xC0000000u) set_iosb(iosb, status, written);
        if (io) mem.wr32(arg(4), written);
        return finish(status, 5);
    }

    case ORD_NtQueryFullAttributesFile: {
        // (POBJECT_ATTRIBUTES, PFILE_NETWORK_OPEN_INFORMATION)
        uint32_t oa = arg(0), info = arg(1);
        std::string name = obj_name(oa);
        auto r = fs.resolve(name, obj_root(oa));
        // Drive timing: the path's directory sectors on the title media.
        if (hle_dvd_wait(exec, *heap, [&](uint64_t now) {
                std::vector<uint32_t> sectors;
                if (!fs.dvd_lookup_sectors(r, sectors)) return now;
                return hle_dvd_sectors_ready(*heap, sectors, now);
            }))
            return true;
        HleFs::Stat st;
        if (r.device >= 0 && !r.host.empty() && !fs.title_update_hidden(r))
            st = fs.stat_host(r.host, fs.device_read_only(r.device));
        if (!st.exists) {
            // As a file system's lookup fails (NT, FATX): a missing name in an
            // existing directory is STATUS_OBJECT_NAME_NOT_FOUND
            // (GetFileAttributes: ERROR_FILE_NOT_FOUND), a missing directory
            // on the way STATUS_OBJECT_PATH_NOT_FOUND (ERROR_PATH_NOT_FOUND).
            // Conker: Live and Reloaded creates the parents of a utility-drive
            // directory only when told the path is missing.
            // An unmapped device keeps the name-not-found answer.
            bool parent_ok = true;
            if (r.device >= 0 && !r.host.empty()) {
                const size_t slash = r.host.find_last_of('/');
                parent_ok = slash != std::string::npos &&
                            fs.stat_host(r.host.substr(0, slash), fs.device_read_only(r.device)).dir;
            }
            fs.note_failed_open(name, parent_ok ? OBJECT_NAME_NOT_FOUND : 0xC000003Au);
            xlog::print(xlog::Level::warning, "[hle] NtQueryFullAttributesFile: '%s' -> not found%s\n", name.c_str(),
                        parent_ok ? "" : " (path)");
            return finish(parent_ok ? OBJECT_NAME_NOT_FOUND : 0xC000003Au, 2);   // OBJECT_PATH_NOT_FOUND
        }
        if (mem.ok(info, 56)) {
            mem.zero(info, 56);
            write_times(info, st);
            mem.wr64(info + 32, (st.size + 0x3FFF) & ~0x3FFFull);
            mem.wr64(info + 40, st.size);
            mem.wr32(info + 48, st.attributes);
        }
        return finish(SUCCESS, 2);
    }

    case ORD_NtQueryDirectoryFile: {
        // (HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID ApcContext, PIO_STATUS_BLOCK,
        //  PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS,
        //  POBJECT_STRING FileMask, BOOLEAN RestartScan) — one entry per call.
        uint32_t handle = arg(0), iosb = arg(4), info = arg(5), len = arg(6), cls = arg(7);
        std::string mask = mem.ok(arg(8), 8) ? mem.object_string(arg(8)) : "";
        bool restart = (arg(9) & 0xFF) != 0;
        HleFs::Handle* h = fs.get(handle);
        uint32_t status = SUCCESS, written = 0;
        std::string name;
        HleFs::Stat st;
        if (!h || !h->dir) status = INVALID_HANDLE;
        else if (cls != 1 && cls != 2 && cls != 3) {
            xlog::print(xlog::Level::warning, "[hle] NtQueryDirectoryFile: class %u not supported\n", cls);
            status = INVALID_PARAMETER;
        } else if (const bool initial = restart || !h->enumerated; !fs.next_dir_entry(*h, mask, restart, name, st)) {
            // As NT file systems answer (oxkrnl's FATX driver too; not checked
            // on a console): the first query of a scan that finds no matching
            // name fails with STATUS_NO_SUCH_FILE (FindFirstFile:
            // ERROR_FILE_NOT_FOUND), a later one ends the scan with
            // STATUS_NO_MORE_FILES.  MotoGP 3
            // probes for its utility-drive copies with FindFirstFile; given
            // NO_MORE_FILES it probed for sounds.ark about 20 times.  An
            // empty directory keeps STATUS_OBJECT_NAME_NOT_FOUND.
            if (h->entries.empty()) status = OBJECT_NAME_NOT_FOUND;
            else status = initial ? 0xC000000Fu : NO_MORE_FILES;   // STATUS_NO_SUCH_FILE
        } else {
            // FILE_DIRECTORY_INFORMATION; Full adds EaSize (4), Both adds
            // EaSize + ShortNameLength/ShortName (1 + 1 + 24).
            // An entry that does not fit is not consumed: the fixed part
            // (with the whole name's length) and as much of the name as
            // fits are returned with STATUS_BUFFER_OVERFLOW, and the next
            // call returns the entry again.
            uint32_t hdr = cls == 1 ? 0x40u : cls == 2 ? 0x44u : 0x5Eu;
            uint32_t need = hdr + (uint32_t)name.size();
            if (len < hdr || !mem.ok(info, std::min(len, need))) {
                status = 0x80000005u;                   // STATUS_BUFFER_OVERFLOW
                h->next_entry--;
            } else {
                mem.zero(info, hdr);
                write_times(info + 8, st);
                mem.wr64(info + 0x28, st.size);
                mem.wr64(info + 0x30, (st.size + 0x3FFF) & ~0x3FFFull);
                mem.wr32(info + 0x38, st.attributes);
                mem.wr32(info + 0x3C, (uint32_t)name.size());
                written = std::min(len, need);
                memcpy(gptr(exec, info + hdr), name.data(), written - hdr);
                if (written < need) { status = 0x80000005u; h->next_entry--; }
            }
        }
        complete_io(iosb, status, written);
        return finish(status, 10);
    }

    case ORD_NtDeleteFile: {
        uint32_t oa = arg(0);
        std::string name = obj_name(oa);
        uint32_t status = fs.remove_path(name, obj_root(oa));
        xlog::print(xlog::Level::info, "[hle] NtDeleteFile: '%s' -> 0x%08X\n", name.c_str(), status);
        return finish(status, 1);
    }

    case ORD_NtDeviceIoControlFile:
    case ORD_NtFsControlFile: {
        // (HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID ApcContext, PIO_STATUS_BLOCK,
        //  ULONG IoControlCode, PVOID InputBuffer, ULONG InputLength,
        //  PVOID OutputBuffer, ULONG OutputLength)
        uint32_t handle = arg(0), iosb = arg(4), code = arg(5), out = arg(8), out_len = arg(9);
        HleFs::Handle* h = fs.get(handle);
        // A handle that names no open file or object: STATUS_INVALID_HANDLE,
        // the status block left alone (Xbox kernel test suite).
        if (!h && !heap->objects.count(handle)) return finish(INVALID_HANDLE, 10);
        // A code for no device type the console's drivers serve (CD-ROM 2,
        // controller/SCSI 4, disk 7, file system 9, mass storage 0x2D, DVD
        // 0x33): STATUS_INVALID_DEVICE_REQUEST, as a driver's dispatch routine
        // answers a code it does not know (Xbox kernel test suite: 0xDEADBEEF).
        // Codes of those types that are not modelled still succeed.
        const uint32_t dev_type = code >> 16;
        if (dev_type != 0x02 && dev_type != 0x04 && dev_type != 0x07 && dev_type != 0x09 &&
            dev_type != 0x2D && dev_type != 0x33)
            return finish(0xC0000010u, 10);   // an error completion: no status block, no event (NT)
        int part = h ? fs.device_partition(h->device) : -1;
        uint32_t status = SUCCESS, written = 0;
        if (ordinal != ORD_NtDeviceIoControlFile || !hle_disk_ioctl(mem, part, code, out, out_len, status, written))
            xlog::print(xlog::Level::info, "[hle] %s: code 0x%08X on handle 0x%X (partition %d) -> success\n",
                    ordinal == ORD_NtFsControlFile ? "NtFsControlFile" : "NtDeviceIoControlFile",
                    code, handle, part);
        complete_io(iosb, status, written);
        return finish(status, 10);
    }

    case ORD_IoCreateSymbolicLink: {
        // (POBJECT_STRING SymbolicLinkName, POBJECT_STRING DeviceName)
        // As a console checks the names (Xbox kernel test suite): the target
        // must be an absolute name of an existing object (a device, a path
        // that exists on one, a named object, a link), else
        // STATUS_INVALID_PARAMETER, or STATUS_OBJECT_NAME_NOT_FOUND for a
        // path inside a device that does not exist; the link's name must be
        // absolute (STATUS_OBJECT_NAME_INVALID), in an object directory
        // (STATUS_OBJECT_PATH_NOT_FOUND: "\Device\Harddisk0" is not one)
        // and new (STATUS_OBJECT_NAME_COLLISION).  No name (a null pointer)
        // makes an unnamed link: success, nothing to resolve.
        auto lower_str = [](std::string v) { for (auto& c : v) c = (char)tolower((unsigned char)c); return v; };
        const std::string target = arg(1) && mem.rd32(arg(1) + 4) ? mem.object_string(arg(1)) : std::string();
        if (target.empty() || target[0] != '\\') return finish(0xC000000Du, 2);       // INVALID_PARAMETER
        {
            std::string t = target;
            while (t.size() > 1 && t.back() == '\\') t.pop_back();
            static const char* const dirs[] = {"\\", "\\??", "\\device", "\\win32namedobjects"};
            const std::string lt = lower_str(t);
            const bool named = heap->named_objects.count({0, lt}) > 0 ||
                               std::any_of(std::begin(dirs), std::end(dirs), [&](const char* d) { return lt == d; });
            if (!named) {
                const HleFs::Resolved r = fs.resolve(target);
                if (r.device < 0) return finish(0xC000000Du, 2);
                if (!r.volume && !r.host.empty() && !fs.stat_host(r.host, false).exists)
                    return finish(OBJECT_NAME_NOT_FOUND, 2);
            }
        }
        if (!arg(0)) return finish(SUCCESS, 2);
        const std::string link = mem.rd32(arg(0) + 4) ? mem.object_string(arg(0)) : std::string();
        if (link.empty() || link[0] != '\\') return finish(0xC0000033u, 2);           // OBJECT_NAME_INVALID
        const std::string parent = lower_str(link.substr(0, link.find_last_of('\\')));
        if (!parent.empty() && parent != "\\??" && parent != "\\device" && parent != "\\win32namedobjects")
            return finish(0xC000003Au, 2);                                              // OBJECT_PATH_NOT_FOUND
        if (fs.has_link(link)) return finish(0xC0000035u, 2);                          // OBJECT_NAME_COLLISION
        io_create_symbolic_link(*heap, link, target);
        return finish(SUCCESS, 2);
    }

    case ORD_IoDeleteSymbolicLink: {
        const std::string link = arg(0) && mem.rd32(arg(0) + 4) ? mem.object_string(arg(0)) : std::string();
        if (link.empty()) return finish(0xC0000033u, 1);                               // OBJECT_NAME_INVALID
        bool found = fs.delete_link(link);
        return finish(found ? SUCCESS : OBJECT_NAME_NOT_FOUND, 1);
    }

    default:
        return false;
    }
}

// ---------------------------------------------------------------------------
// Dispatcher objects and waits.
//
// Events, semaphores, mutants and thread objects are DISPATCHER_HEADERs in
// guest memory ({UCHAR Type; UCHAR Absolute, Size, Inserted; LONG
// SignalState; LIST_ENTRY WaitListHead}); Nt* handles map to them.  A wait
// on an unsignaled object yields and re-executes the kernel stub, so the
// thread retries when it is next scheduled: until the object is signaled,
// the timeout (KeTickCount) passes, or the scheduler finds every thread
// waiting and releases the main thread (see run_step) -- the stand-in for
// events only hardware signals here (vblank, GPU, audio).
// ---------------------------------------------------------------------------
namespace hle_sync {
using namespace xboxkrnl::object_type;   // EVENT_NOTIFICATION, MUTANT, ...
using xboxkrnl::status::X_STATUS_TIMEOUT;
using xboxkrnl::status::X_STATUS_INVALID_HANDLE;
using xboxkrnl::status::X_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
using xboxkrnl::status::X_STATUS_INVALID_PARAMETER;
using xboxkrnl::status::X_STATUS_MUTANT_NOT_OWNED;
// Directory objects (NtCreateDirectoryObject): no dispatcher type.
constexpr uint8_t OB_DIRECTORY = 0x7F;
}

// KeInitialize*'s common part: a dispatcher header (type, size in dwords,
// signal state) with an empty wait list.
inline void ke_initialize_dispatcher_header(Executor& exec, uint32_t obj, uint8_t type, uint8_t size_dw,
                                            int32_t state) {
    namespace dh = xboxkrnl::dispatcher_header;
    GuestMem mem = guest_mem(exec);
    if (!mem.ok(obj, dh::BYTES)) return;
    uint8_t* p = gptr(exec, obj);
    p[dh::TYPE] = type; p[dh::SIZE] = size_dw;   // Absolute, Inserted stay (the retail kernel, kernel test suite)
    mem.wr32(obj + dh::SIGNAL_STATE, (uint32_t)state);
    mem.wr32(obj + dh::WAIT_LIST_HEAD, obj + dh::WAIT_LIST_HEAD);
    mem.wr32(obj + dh::WAIT_LIST_HEAD + 4, obj + dh::WAIT_LIST_HEAD);
}

// ObCreateObject: zeroed kernel memory for a new object of type `type` (an
// object type export as the guest holds it), after its OBJECT_HEADER, which
// names the type (the Xbox kernel test suite reads it at the body - 8);
// counted from zero references (ObInsertObject's handle adds one; the
// counts are kept in XbeHeap::refs, not in the header).  0 when memory ran
// out.
inline uint32_t ob_create_object(XbeHeap& heap, Executor& exec, uint32_t size, uint32_t type) {
    const uint32_t block = heap.sys_pool_alloc(exec, size + obtype::HEADER);
    if (!block) return 0;
    memset(gptr(exec, block), 0, size + obtype::HEADER);
    memcpy(gptr(exec, block + obtype::HDR_TYPE), &type, 4);
    const uint32_t obj = block + obtype::HEADER;
    heap.track_object(obj);
    return obj;
}
// The guest address of the object type export at KDATA offset `off`.
inline uint32_t ob_type_export(uint32_t off) { return hle_guest_addr(KDATA_BASE + off); }

// KeInitializeTimerEx's work: an unset, unsignaled notification (0) or
// synchronization (1) timer.  KTIMER: Header (Type, Absolute, Size,
// Inserted; SignalState; WaitListHead), DueTime (0x10), TimerListEntry
// (0x18), Dpc (0x20), Period (0x24).
inline void ke_initialize_timer(Executor& exec, XbeHeap& heap, uint32_t timer_va, uint32_t type) {
    const uint32_t timer = hle_ram_pa(exec.ctx, timer_va);
    heap.timers.erase(timer);
    if (!timer || !gin(exec, timer_va, xboxkrnl::ktimer::BYTES)) return;
    // Type, Size, Inserted = 0, SignalState 0, the wait list, DueTime and Period
    // 0; Absolute, TimerListEntry and Dpc stay as they were (the retail
    // kernel, kernel test suite).
    uint8_t* t = pptr(exec, timer);
    t[0] = (uint8_t)(xboxkrnl::object_type::TIMER_NOTIFICATION + (type & 1));
    t[2] = xboxkrnl::ktimer::BYTES / 4;
    t[3] = 0;
    const uint32_t wl = timer_va + xboxkrnl::dispatcher_header::WAIT_LIST_HEAD, zero = 0;
    memcpy(t + 4, &zero, 4);
    memcpy(t + 8, &wl, 4);  memcpy(t + 12, &wl, 4);
    memcpy(t + 0x10, &zero, 4); memcpy(t + 0x14, &zero, 4);   // DueTime
    memcpy(t + 0x24, &zero, 4);                                // Period
}

// KeSetTimerEx's work: DueTime < 0 is relative (100 ns), else an absolute
// system time; Period in ms (0 = one-shot).  The timer is unsignaled until
// it expires (hle_fire_timers).  Returns whether it was already set.
inline bool ke_set_timer(Executor& exec, XbeHeap& heap, uint32_t timer_va, int64_t due_in, uint32_t period_ms,
                         uint32_t dpc, uint32_t apc = 0, uint32_t apc_context = 0) {
    const uint32_t timer = hle_ram_pa(exec.ctx, timer_va);
    const uint64_t now = heap.interrupt_time();
    uint64_t due;
    if (due_in < 0) due = XbeHeap::tick_floor(now) + (uint64_t)(-due_in);   // from the last tick, as the kernel's interrupt time
    else due = (uint64_t)due_in > heap.boot_system_time ? (uint64_t)due_in - heap.boot_system_time : 0;
    const bool was = heap.timers.erase(timer) > 0;
    heap.timers[timer] = XbeHeap::Timer{due, (uint64_t)period_ms * 10'000ull, dpc, apc, apc_context,
                                        apc ? exec.ctx.fs_base : 0};
    heap.timers_min = std::min(heap.timers_min, XbeHeap::timer_pass_at(due));
    if (timer && gin(exec, timer_va, xboxkrnl::ktimer::BYTES)) {
        const uint32_t zero = 0, lo = (uint32_t)due, hi = (uint32_t)(due >> 32);
        (*pptr(exec, timer + 3)) = 1;                            // Inserted
        memcpy(pptr(exec, timer) + 4, &zero, 4);                 // SignalState
        memcpy(pptr(exec, timer) + xboxkrnl::ktimer::DUE_TIME, &lo, 4);
        memcpy(pptr(exec, timer) + xboxkrnl::ktimer::DUE_TIME + 4, &hi, 4);
        memcpy(pptr(exec, timer) + xboxkrnl::ktimer::DPC, &dpc, 4);
        memcpy(pptr(exec, timer) + xboxkrnl::ktimer::PERIOD, &period_ms, 4);
    }
    return was;
}

// KeCancelTimer's work: whether the timer was set.
inline bool ke_cancel_timer(Executor& exec, XbeHeap& heap, uint32_t timer_va) {
    const uint32_t timer = hle_ram_pa(exec.ctx, timer_va);
    const bool was = heap.timers.erase(timer) > 0;
    if (timer && gin(exec, timer_va, 4)) (*pptr(exec, timer + 3)) = 0;   // Inserted
    return was;
}

// KQUEUE {Header; LIST_ENTRY EntryListHead (0x10); ULONG CurrentCount;
// ULONG MaximumCount; LIST_ENTRY ThreadListHead (0x20)}: the header's
// SignalState counts the entries.
namespace kqueue {
constexpr uint32_t ENTRY_LIST = 0x10, CURRENT_COUNT = 0x18, MAXIMUM_COUNT = 0x1C, THREAD_LIST = 0x20, BYTES = 0x28;
}
// KTHREAD Queue (PKQUEUE) and QueueListEntry (the Xbox KTHREAD layout).
constexpr uint32_t KTHREAD_QUEUE = 0x78, KTHREAD_QUEUE_LIST = 0x7C;
inline void ke_initialize_queue(Executor& exec, uint32_t q, uint32_t count) {
    ke_initialize_dispatcher_header(exec, q, xboxkrnl::object_type::QUEUE, kqueue::BYTES / 4, 0);
    GuestMem mem = guest_mem(exec);
    mem.wr32(q + kqueue::ENTRY_LIST, q + kqueue::ENTRY_LIST);
    mem.wr32(q + kqueue::ENTRY_LIST + 4, q + kqueue::ENTRY_LIST);
    mem.wr32(q + kqueue::CURRENT_COUNT, 0);
    mem.wr32(q + kqueue::MAXIMUM_COUNT, count ? count : 1);
    mem.wr32(q + kqueue::THREAD_LIST, q + kqueue::THREAD_LIST);
    mem.wr32(q + kqueue::THREAD_LIST + 4, q + kqueue::THREAD_LIST);
}

inline bool ob_type_matches(Executor& exec, const XbeHeap& heap, uint32_t obj, uint32_t type);

inline bool hle_sync_ordinal(Executor& exec, XbeHeap* heap, uint32_t ordinal) {
    using namespace hle_sync;
    GuestMem mem = guest_mem(exec);
    auto arg = [&](int i) { return stack_arg(exec, i); };
    auto finish = [&](uint32_t status, int nargs) {
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, nargs);
        return true;
    };
    auto type_of  = [&](uint32_t obj) { return mem.ok(obj, 1) ? (*gptr(exec, obj)) : (uint8_t)0xFF; };
    auto signal   = [&](uint32_t obj) { return (int32_t)mem.rd32(obj + 4); };
    auto set_sig  = [&](uint32_t obj, int32_t v) { mem.wr32(obj + 4, (uint32_t)v); };
    auto current_kthread = [&]() { return exec.ctx.fs_base ? mem.rd32(exec.ctx.fs_base + xboxkrnl::kpcr::CURRENT_THREAD) : 0u; };
    // An owned mutant is linked at the tail of its owner's MutantListHead
    // (KTHREAD + 0x10) through its MutantListEntry (KMUTANT + 0x10), and
    // unlinked when it is freed, as NT keeps them.
    auto mutant_link = [&](uint32_t m, uint32_t thread) {
        const uint32_t entry = m + 0x10, head = thread + 0x10;
        if (!thread || !mem.ok(entry, 8) || !mem.ok(head, 8)) return;
        if (!mem.rd32(head)) { mem.wr32(head, head); mem.wr32(head + 4, head); }
        const uint32_t tail = mem.rd32(head + 4);
        if (!mem.ok(tail, 8)) return;
        mem.wr32(entry, head);
        mem.wr32(entry + 4, tail);
        mem.wr32(tail, entry);
        mem.wr32(head + 4, entry);
        heap->linked_mutants.insert(entry);
    };
    auto mutant_unlink = [&](uint32_t m) {
        const uint32_t entry = m + 0x10;
        if (!heap->linked_mutants.erase(entry)) return;
        const uint32_t f = mem.rd32(entry), b = mem.rd32(entry + 4);
        if (mem.ok(f, 8) && mem.ok(b, 8)) { mem.wr32(b, f); mem.wr32(f + 4, b); }
    };
    // ExRaiseStatus(code) from the export (a noncontinuable exception at its
    // return address, its `nargs` stdcall arguments popped), as NT's
    // KeReleaseMutant and KeReleaseSemaphore raise after unlocking.
    auto raise_status = [&](uint32_t code, int nargs) {
        const uint32_t esp = exec.ctx.gp[GP_ESP], ret = mem.rd32(esp);
        seh_raise(exec, heap->seh_frames(exec.ctx.fs_base), 0, code, seh::NONCONTINUABLE, ret, 0, nullptr, ret,
                  esp + 4 + 4 * nargs);
        return true;
    };
    auto init_header = [&](uint32_t obj, uint8_t type, uint8_t size_dw, int32_t state) {
        ke_initialize_dispatcher_header(exec, obj, type, size_dw, state);
    };
    auto new_object = [&](uint32_t size, uint32_t type) { return ob_create_object(*heap, exec, size, type); };
    // The object type export of a kind of object create_object makes.
    auto type_of_kind = [&](uint8_t kind) {
        switch (kind) {
        case MUTANT:             return ob_type_export(KDATA_OFF_ExMutantObjectType);
        case SEMAPHORE:          return ob_type_export(KDATA_OFF_ExSemaphoreObjectType);
        case TIMER_NOTIFICATION: return ob_type_export(KDATA_OFF_ExTimerObjectType);
        case QUEUE:              return ob_type_export(KDATA_OFF_IoCompletionObjectType);
        case OB_DIRECTORY:       return ob_type_export(KDATA_OFF_ObDirectoryObjectType);
        default:                 return ob_type_export(KDATA_OFF_ExEventObjectType);
        }
    };
    auto add_handle = [&](uint32_t handle_ptr, uint32_t obj) {
        const uint32_t h = heap->add_object_handle(obj);
        mem.wr32(handle_ptr, h);
        return h;
    };
    // An Nt*Wait* call: the objects behind its handles are referenced on its
    // first pass and held while it retries (a handle closed meanwhile does
    // not end the wait), and released when the call completes.
    auto held_objects = [&](std::vector<uint32_t> objs) {
        auto it = heap->wait_objects.find(exec.ctx.fs_base);
        if (it != heap->wait_objects.end()) return it->second;
        for (uint32_t o : objs) heap->ref_object(o);
        heap->wait_objects[exec.ctx.fs_base] = objs;
        return objs;
    };
    auto release_if_done = [&](uint32_t retry_eip) {
        if (exec.ctx.eip == retry_eip) return;
        auto it = heap->wait_objects.find(exec.ctx.fs_base);
        if (it == heap->wait_objects.end()) return;
        std::vector<uint32_t> objs = std::move(it->second);
        heap->wait_objects.erase(it);
        for (uint32_t o : objs) heap->deref_object(o);
    };
    auto object_of = [&](uint32_t handle) -> uint32_t {
        auto it = heap->objects.find(handle);
        return it == heap->objects.end() ? 0 : it->second;
    };
    // Object names: OBJECT_ATTRIBUTES {HANDLE RootDirectory; POBJECT_STRING
    // ObjectName; ULONG Attributes}.  A name is absolute (starts with '\')
    // without a root, relative with one (ObWin32NamedObjectsDirectory(),
    // (HANDLE)-4, for XAPI's CreateEvent etc.).
    struct ObjName { uint32_t status; std::pair<uint32_t, std::string> key; };
    auto object_name = [&](uint32_t oa) -> ObjName {
        if (!oa || !mem.rd32(oa + 4)) return { 0, {} };
        const uint32_t root = mem.rd32(oa);
        std::string name = mem.object_string(mem.rd32(oa + 4));
        if (name.empty() || (root != 0) == (name[0] == '\\'))
            return { 0xC0000033u, {} };                  // STATUS_OBJECT_NAME_INVALID
        for (auto& c : name) c = (char)tolower((unsigned char)c);
        return { 0, { root, name } };
    };
    // The object of a name: a named object, or one of the kernel's own
    // directories, which exist from boot (made on first use); 0 if none.
    auto lookup_name = [&](const std::pair<uint32_t, std::string>& key) -> uint32_t {
        if (auto it = heap->named_objects.find(key); it != heap->named_objects.end()) return it->second;
        if (!key.first && key.second == "\\device\\harddisk0\\partition0") {   // the raw disk (retail kernel)
            const uint32_t dev = io_new_device(exec, *heap, 0, 0, key.second, 0x07, false, true);
            if (dev) heap->permanent_objects.insert(dev);
            return dev;
        }
        static const char* const builtin[] = {"\\", "\\??", "\\device", "\\win32namedobjects"};
        if (key.first || std::none_of(std::begin(builtin), std::end(builtin),
                                      [&](const char* b) { return key.second == b; }))
            return 0;
        const uint32_t obj = ob_create_object(*heap, exec, 16, ob_type_export(KDATA_OFF_ObDirectoryObjectType));
        if (!obj) return 0;
        mem.wr32(obj, OB_DIRECTORY);
        heap->ref_object(obj);                              // permanent
        heap->permanent_objects.insert(obj);
        heap->named_objects.emplace(key, obj);
        return obj;
    };
    // The kind of object, for name lookups: events of either type are one.
    auto kind_of = [&](uint32_t obj) {
        const uint8_t t = type_of(obj);
        return t == EVENT_SYNCHRONIZATION ? EVENT_NOTIFICATION : t == TIMER_SYNCHRONIZATION ? TIMER_NOTIFICATION : t;
    };
    // Create a dispatcher object with `make(obj)`, or open the object of
    // that name: STATUS_OBJECT_NAME_EXISTS with OBJ_OPENIF (0x80),
    // STATUS_OBJECT_NAME_COLLISION without it, STATUS_OBJECT_TYPE_MISMATCH
    // for another kind of object (ObInsertObject).
    auto create_object = [&](uint32_t handle_ptr, uint32_t oa, uint32_t size, uint8_t kind,
                             int nargs, auto make) {
        const ObjName n = object_name(oa);
        if (n.status) return finish(n.status, nargs);
        const bool named = !n.key.second.empty();
        if (named) {
            if (auto it = heap->named_objects.find(n.key); it != heap->named_objects.end()) {
                if (kind_of(it->second) != kind) return finish(0xC0000024u, nargs);  // TYPE_MISMATCH
                if (!(mem.rd32(oa + 8) & 0x80u)) return finish(0xC0000035u, nargs); // NAME_COLLISION
                add_handle(handle_ptr, it->second);
                return finish(0x40000000u, nargs);                                    // NAME_EXISTS
            }
        }
        uint32_t obj = new_object(size, type_of_kind(kind));
        if (!obj) return finish(0xC0000017u, nargs);
        make(obj);
        if (named) heap->named_objects[n.key] = obj;
        add_handle(handle_ptr, obj);
        return finish(0, nargs);
    };
    // Mutants are signaled when free or owned by the waiting thread.
    auto satisfied = [&](uint32_t obj) {
        if (type_of(obj) == MUTANT)
            return signal(obj) > 0 || mem.rd32(obj + xboxkrnl::kmutant::OWNER_THREAD) == current_kthread();
        return signal(obj) > 0;
    };
    auto consume = [&](uint32_t obj) {
        switch (type_of(obj)) {
        case EVENT_SYNCHRONIZATION: case TIMER_SYNCHRONIZATION: set_sig(obj, 0); break;
        case SEMAPHORE: set_sig(obj, signal(obj) - 1); break;
        case MUTANT:
            if (signal(obj) > 0) mutant_link(obj, current_kthread());
            set_sig(obj, signal(obj) - 1);
            mem.wr32(obj + xboxkrnl::kmutant::OWNER_THREAD, current_kthread());
            break;
        default: break;
        }
    };
    // Wait on objects; `timeout_ptr` = PLARGE_INTEGER (null = forever).
    // Returns true when the call completes (EAX = status).
    // Alertable waits run one queued user APC: the wait's arguments are
    // popped and the APC routine is called (stdcall: context, arg2, arg3)
    // with the trampoline stub (pseudo-ordinal 0) as its return address,
    // which completes the wait with STATUS_USER_APC.
    auto push = [&](uint32_t v) {
        exec.ctx.gp[GP_ESP] -= 4;
        mem.wr32(exec.ctx.gp[GP_ESP], v);
    };
    auto deliver_apc = [&](int nargs) {
        auto it = heap->apcs.find(exec.ctx.fs_base);
        if (it == heap->apcs.end() || it->second.empty()) return false;
        XbeHeap::Apc a = it->second.front();
        it->second.pop_front();
        stdcall_cleanup(exec, nargs);             // [ESP] = the wait's return address
        push(a.arg3); push(a.arg2); push(a.context);
        push(hle_stub_addr(0));                   // the APC routine returns here
        exec.ctx.eip = a.routine;
        heap->wait_deadline.erase(exec.ctx.fs_base);
        return true;
    };
    auto obj_key = [&](uint32_t obj) { return hle_ram_pa(exec.ctx, obj); };
    // The object was signaled: its waiters are satisfied now (KiWaitTest).
    // A thread (not a DPC) below DISPATCH_LEVEL that readies a waiting
    // thread stops after this call: run_step lets the scheduler choose
    // (it keeps the processor unless that thread's priority is higher).
    auto wake = [&](uint32_t obj, int32_t increment = 0) {
        const size_t before = heap->readied.size();
        heap->satisfy_waiters(exec.phys, exec.ram_size, obj_key(obj), increment);
        if (heap->readied.size() > before && !heap->in_dispatch && hle_irql(exec, exec.ctx.fs_base) < 2)
            exec.ctx.halted = true;
    };
    auto wait_pass = [&](const std::vector<uint32_t>& objs, bool wait_all, uint32_t timeout_ptr, int nargs,
                         bool alertable) {
        const uint32_t fs = exec.ctx.fs_base;
        heap->waiting_on.erase(fs);
        heap->waiting_all.erase(fs);
        // An event pulsed while this thread waited on it (its retry has not
        // seen it signaled): satisfied once, nothing to consume.
        uint32_t pulse = 0;
        if (auto it = heap->pulsed.find(fs); it != heap->pulsed.end()) { pulse = it->second; heap->pulsed.erase(it); }
        if (pulse && !wait_all)   // the pulse ended the wait before any APC could run
            for (size_t i = 0; i < objs.size(); ++i)
                if (objs[i] && obj_key(objs[i]) == pulse) { heap->wait_deadline.erase(fs); return finish((uint32_t)i, nargs); }
        if (alertable && deliver_apc(nargs)) return true;
        if (alertable && heap->alerted.erase(fs)) {          // KeAlertThread
            heap->wait_deadline.erase(fs);
            return finish(xboxkrnl::status::X_STATUS_ALERTED, nargs);
        }
        bool all = true;
        for (size_t i = 0; i < objs.size(); ++i) {
            if (!objs[i]) return finish(X_STATUS_INVALID_HANDLE, nargs);
            const bool by_pulse = pulse && obj_key(objs[i]) == pulse;
            if (by_pulse || satisfied(objs[i])) {
                if (!wait_all) {
                    if (!by_pulse) consume(objs[i]);
                    heap->wait_deadline.erase(fs);
                    return finish((uint32_t)i, nargs);
                }
            } else all = false;
        }
        if (wait_all && all) {
            for (uint32_t o : objs) if (!(pulse && obj_key(o) == pulse)) consume(o);
            heap->wait_deadline.erase(fs);
            return finish(0, nargs);
        }
        uint32_t now = mem.rd32(KDATA_KeTickCount());
        bool timed_out = false;
        if (timeout_ptr) {
            int64_t t = (int64_t)(((uint64_t)mem.rd32(timeout_ptr + 4) << 32) | mem.rd32(timeout_ptr));
            if (t >= 0) {
                // Absolute deadlines use the same 100 ns epoch as KeQuerySystemTime.
                // A positive future value is a blocking wait. Treating it as
                // a poll makes timed condition variables spin at full priority.
                const uint64_t system_now = heap->boot_system_time + heap->interrupt_time();
                timed_out = t == 0 || uint64_t(t) <= system_now;
                if (!timed_out) {
                    // The scheduler uses wrapping 32-bit millisecond ticks.
                    // Recheck system time on retry, including after a clock change.
                    const uint64_t remaining = uint64_t(t) - system_now;
                    const uint64_t ms = (remaining - 1) / 10000 + 1;
                    heap->wait_deadline[fs] = now + uint32_t(std::min<uint64_t>(ms, 0x7fffffff));
                }
            } else if ((0ull - uint64_t(t)) / 10000 >= 0x7FFFFFFF) {
                // Longer than KeTickCount can count to (24.8 days, e.g.
                // INFINITE ms as a relative time, as the Xbox kernel test
                // suite waits for its threads): no deadline.  The 32-bit
                // deadline wrapped and the wait timed out at once.
            } else {
                auto it = heap->wait_deadline.find(exec.ctx.fs_base);
                // As a timer (XbeHeap::timer_pass_at): due a whole number
                // of ticks after this one, rounded up, it ends one tick later.
                if (it == heap->wait_deadline.end())
                    heap->wait_deadline[exec.ctx.fs_base] = now + (uint32_t)((-t + 9'999) / 10'000) + 1;
                else if ((int32_t)(now - it->second) >= 0) timed_out = true;
            }
        }
        if (heap->wake_fs && heap->wake_fs == exec.ctx.fs_base) {
            // Released by the scheduler: every thread was waiting.
            heap->wake_fs = 0;
            heap->wait_deadline.erase(exec.ctx.fs_base);
            if (timeout_ptr) return finish(X_STATUS_TIMEOUT, nargs);
            if (!objs.empty()) consume(objs[0]);
            return finish(0, nargs);
        }
        if (timed_out) {
            heap->wait_deadline.erase(exec.ctx.fs_base);
            return finish(X_STATUS_TIMEOUT, nargs);
        }
        // Retry later: back to the start of the stub (MOV EAX, ord; INT; RET).
        auto& on = heap->waiting_on[fs];
        for (uint32_t o : objs) on.push_back(obj_key(o));
        if (wait_all) heap->waiting_all.insert(fs);
        heap->wait_order.try_emplace(fs, ++heap->wait_seq);
        exec.ctx.eip -= 7;
        exec.ctx.halted = true;
        heap->wait_retry = true;
        return true;
    };
    auto wait = [&](const std::vector<uint32_t>& objs, bool wait_all, uint32_t timeout_ptr, int nargs,
                    bool alertable = false) {
        wait_pass(objs, wait_all, timeout_ptr, nargs, alertable);
        heap->wait_alertable = alertable;
        if (!heap->waiting_on.count(exec.ctx.fs_base)) {   // completed
            heap->wait_order.erase(exec.ctx.fs_base);
            ++heap->waits_done;
        }
        return true;
    };
    // KePulseEvent / NtPulseEvent: release the threads waiting on the event
    // now (one for a synchronization event), then leave it not signaled.
    // Returns the previous state.
    // The threads it releases are readied as by a set (wake).
    auto pulse_event = [&](uint32_t obj, int32_t increment) {
        const int32_t prev = signal(obj);
        if (prev <= 0) {
            const uint32_t key = obj_key(obj);
            const bool one = type_of(obj) == EVENT_SYNCHRONIZATION;
            const size_t before = heap->readied.size();
            for (uint32_t fs : heap->waiters_of(key)) {   // the oldest wait first
                heap->pulsed[fs] = key;
                heap->set_unwait_increment(fs, increment);
                heap->readied.push_back(fs);
                heap->sync_progress = true;
                if (one) break;
            }
            if (heap->readied.size() > before && !heap->in_dispatch && hle_irql(exec, exec.ctx.fs_base) < 2)
                exec.ctx.halted = true;
        }
        set_sig(obj, 0);
        return prev;
    };

    switch (ordinal) {
    // ---- object initialisation ----
    case ORD_KeInitializeEvent:     // (PRKEVENT, EVENT_TYPE, BOOLEAN SignalState)
        init_header(arg(0), arg(1) ? EVENT_SYNCHRONIZATION : EVENT_NOTIFICATION, 4, arg(2) & 0xFF);
        return finish(0, 3);
    case ORD_KeInitializeSemaphore: // (PRKSEMAPHORE, LONG Count, LONG Limit)
        init_header(arg(0), SEMAPHORE, 5, (int32_t)arg(1));
        mem.wr32(arg(0) + 16, arg(2));
        return finish(0, 3);
    case ORD_KeInitializeMutant: {  // (PRKMUTANT, BOOLEAN InitialOwner)
        // Owned: linked into the current thread's mutant list.  Unowned: its
        // MutantListEntry is left alone; the owner and Abandoned cleared.
        bool owned = arg(1) & 0xFF;
        heap->linked_mutants.erase(arg(0) + 0x10);
        init_header(arg(0), MUTANT, 8, owned ? 0 : 1);
        mem.wr32(arg(0) + xboxkrnl::kmutant::OWNER_THREAD, owned ? current_kthread() : 0);
        if (mem.ok(arg(0) + xboxkrnl::kmutant::ABANDONED, 1)) mem.ptr(arg(0) + xboxkrnl::kmutant::ABANDONED)[0] = 0;
        if (owned) mutant_link(arg(0), current_kthread());
        return finish(0, 2);
    }

    // ---- critical sections and regions ----
    // RTL_CRITICAL_SECTION on the Xbox: a synchronization KEVENT (0x00),
    // LockCount (0x10, -1 when free), RecursionCount (0x14), OwningThread
    // (0x18, the owner's KTHREAD).  A thread that finds it owned by another
    // waits on the event, which the owner's last leave sets (the threads
    // switch in kernel calls only, but one that waits while it holds a
    // critical section lets the others run).  The critical region count is
    // the KTHREAD's KernelApcDisable (0x68).  Xbox kernel test suite.
    case ORD_RtlInitializeCriticalSection: {
        const uint32_t cs = arg(0);
        init_header(cs, EVENT_SYNCHRONIZATION, 4, 0);
        mem.wr32(cs + 0x10, 0xFFFFFFFFu);
        mem.wr32(cs + 0x14, 0);
        mem.wr32(cs + 0x18, 0);
        return finish(0, 1);
    }
    case ORD_RtlEnterCriticalSection:
    case ORD_RtlEnterCriticalSectionAndRegion: {
        const uint32_t cs = arg(0), fs = exec.ctx.fs_base, me = current_kthread();
        const uint32_t retry_eip = exec.ctx.eip - 7;
        auto own = [&] { mem.wr32(cs + 0x18, me); mem.wr32(cs + 0x14, 1); };
        if (auto w = heap->cs_waiting.find(fs); w != heap->cs_waiting.end() && w->second == cs) {
            wait({cs}, false, 0, 1);                       // still waiting for the owner to leave
            if (exec.ctx.eip != retry_eip) { heap->cs_waiting.erase(fs); own(); }
            return true;
        }
        if (ordinal == ORD_RtlEnterCriticalSectionAndRegion && me) mem.wr32(me + 0x68, mem.rd32(me + 0x68) - 1);
        const int32_t lock = (int32_t)mem.rd32(cs + 0x10) + 1;
        mem.wr32(cs + 0x10, (uint32_t)lock);
        if (lock == 0) { own(); return finish(0, 1); }
        if (mem.rd32(cs + 0x18) == me) { mem.wr32(cs + 0x14, mem.rd32(cs + 0x14) + 1); return finish(0, 1); }
        heap->cs_waiting[fs] = cs;
        wait({cs}, false, 0, 1);
        if (exec.ctx.eip != retry_eip) { heap->cs_waiting.erase(fs); own(); }
        return true;
    }
    case ORD_RtlTryEnterCriticalSection: {
        const uint32_t cs = arg(0), me = current_kthread();
        if ((int32_t)mem.rd32(cs + 0x10) == -1) {
            mem.wr32(cs + 0x10, 0); mem.wr32(cs + 0x18, me); mem.wr32(cs + 0x14, 1);
            return finish(1, 1);
        }
        if (mem.rd32(cs + 0x18) == me) {
            mem.wr32(cs + 0x10, mem.rd32(cs + 0x10) + 1); mem.wr32(cs + 0x14, mem.rd32(cs + 0x14) + 1);
            return finish(1, 1);
        }
        return finish(0, 1);
    }
    case ORD_RtlLeaveCriticalSection:
    case ORD_RtlLeaveCriticalSectionAndRegion: {
        const uint32_t cs = arg(0);
        const int32_t rec = (int32_t)mem.rd32(cs + 0x14) - 1;
        mem.wr32(cs + 0x14, (uint32_t)rec);
        const int32_t lock = (int32_t)mem.rd32(cs + 0x10) - 1;
        mem.wr32(cs + 0x10, (uint32_t)lock);
        if (rec == 0) {
            mem.wr32(cs + 0x18, 0);
            if (lock >= 0) {                                 // a thread waits to enter
                set_sig(cs, 1);
                heap->sync_progress = true;
                wake(cs);
            }
        }
        if (ordinal == ORD_RtlLeaveCriticalSectionAndRegion && rec == 0)   // the region ends with the last leave
            if (const uint32_t me = current_kthread()) mem.wr32(me + 0x68, mem.rd32(me + 0x68) + 1);
        return finish(0, 1);
    }
    // ---- read/write locks ----
    // ERWLOCK: LockCount (0x00, -1 when free), WritersWaitingCount (0x04),
    // ReadersWaitingCount (0x08), ReadersEntryCount (0x0C), WriterEvent
    // (0x10, a synchronization KEVENT), ReaderSemaphore (0x20, a KSEMAPHORE).
    // NT's algorithm: a writer that finds the lock taken waits on the event,
    // readers wait on the semaphore while a writer holds or waits for it; the
    // last release hands the lock to the waiting readers, else to a writer.
    // A thread that waits retries the wait only (cs_waiting holds the object
    // it waits on).  The counts are what the Xbox kernel test suite reads.
    case ORD_ExInitializeReadWriteLock: {
        const uint32_t l = arg(0);
        mem.wr32(l, 0xFFFFFFFFu);
        mem.wr32(l + 4, 0); mem.wr32(l + 8, 0); mem.wr32(l + 12, 0);
        init_header(l + 0x10, EVENT_SYNCHRONIZATION, 4, 0);
        init_header(l + 0x20, SEMAPHORE, 5, 0);
        mem.wr32(l + 0x30, 0x7FFFFFFFu);
        return finish(0, 1);
    }
    case ORD_ExAcquireReadWriteLockExclusive:
    case ORD_ExAcquireReadWriteLockShared: {
        const uint32_t l = arg(0), fs = exec.ctx.fs_base;
        const bool exclusive = ordinal == ORD_ExAcquireReadWriteLockExclusive;
        const uint32_t obj = exclusive ? l + 0x10 : l + 0x20;
        if (auto w = heap->cs_waiting.find(fs); w != heap->cs_waiting.end() && w->second == obj) {
            wait({obj}, false, 0, 1);                      // still waiting
            if (!heap->waiting_on.count(fs)) heap->cs_waiting.erase(fs);
            return true;
        }
        const bool must_wait = exclusive || mem.rd32(l + 12) == 0 || mem.rd32(l + 4) != 0;
        const int32_t lock = (int32_t)mem.rd32(l) + 1;
        mem.wr32(l, (uint32_t)lock);
        if (lock == 0 || !must_wait) {
            if (!exclusive) mem.wr32(l + 12, mem.rd32(l + 12) + 1);   // ReadersEntryCount
            return finish(0, 1);
        }
        const uint32_t waiting = exclusive ? l + 4 : l + 8;
        mem.wr32(waiting, mem.rd32(waiting) + 1);
        heap->cs_waiting[fs] = obj;
        wait({obj}, false, 0, 1);
        if (!heap->waiting_on.count(fs)) heap->cs_waiting.erase(fs);
        return true;
    }
    case ORD_ExReleaseReadWriteLock: {
        const uint32_t l = arg(0);
        const int32_t lock = (int32_t)mem.rd32(l) - 1;
        mem.wr32(l, (uint32_t)lock);
        if (lock == -1) { mem.wr32(l + 12, 0); return finish(0, 1); }
        const uint32_t entries = mem.rd32(l + 12);
        if (entries == 0) {
            if (const uint32_t readers = mem.rd32(l + 8)) {   // the waiting readers enter
                mem.wr32(l + 12, readers);
                mem.wr32(l + 8, 0);
                set_sig(l + 0x20, signal(l + 0x20) + (int32_t)readers);
                heap->sync_progress = true;
                wake(l + 0x20);
                return finish(0, 1);
            }
        } else {
            mem.wr32(l + 12, entries - 1);
            if (entries - 1 != 0) return finish(0, 1);
        }
        mem.wr32(l + 4, mem.rd32(l + 4) - 1);                 // a waiting writer enters
        set_sig(l + 0x10, 1);
        heap->sync_progress = true;
        wake(l + 0x10);
        return finish(0, 1);
    }

    case ORD_KeEnterCriticalRegion:
    case ORD_KeLeaveCriticalRegion:
        if (const uint32_t me = current_kthread())
            mem.wr32(me + 0x68, mem.rd32(me + 0x68) + (ordinal == ORD_KeEnterCriticalRegion ? 0xFFFFFFFFu : 1u));
        return true;

    // ---- Ke* signalling ----
    case ORD_KeSetEvent: {          // LONG (PRKEVENT, KPRIORITY, BOOLEAN Wait)
        int32_t prev = signal(arg(0));
        set_sig(arg(0), 1);
        heap->sync_progress = true;
        wake(arg(0), (int32_t)arg(1));
        return finish((uint32_t)prev, 3);
    }
    case ORD_KePulseEvent:          // LONG (PRKEVENT, KPRIORITY, BOOLEAN Wait)
        return finish((uint32_t)pulse_event(arg(0), (int32_t)arg(1)), 3);
    case ORD_KeResetEvent: {        // LONG (PRKEVENT)
        int32_t prev = signal(arg(0));
        set_sig(arg(0), 0);
        return finish((uint32_t)prev, 1);
    }
    case ORD_KeReleaseSemaphore: {  // LONG (PRKSEMAPHORE, KPRIORITY, LONG Adjustment, BOOLEAN Wait)
        // Past the limit (KSEMAPHORE + 0x10), or overflowing: the count is
        // left alone and STATUS_SEMAPHORE_LIMIT_EXCEEDED raised.
        int32_t prev = signal(arg(0));
        const int32_t limit = (int32_t)mem.rd32(arg(0) + 16), adj = (int32_t)arg(2);
        if ((int64_t)prev + adj > limit || (int64_t)prev + adj < prev) return raise_status(X_STATUS_SEMAPHORE_LIMIT_EXCEEDED, 4);
        set_sig(arg(0), prev + (int32_t)arg(2));
        heap->sync_progress = true;
        wake(arg(0), (int32_t)arg(1));
        return finish((uint32_t)prev, 4);
    }
    case ORD_KeReleaseMutant: {     // LONG (PRKMUTANT, KPRIORITY, BOOLEAN Abandoned, BOOLEAN Wait)
        // Released by a thread that does not own it (and not abandoned):
        // the state is left alone and STATUS_MUTANT_NOT_OWNED raised.
        int32_t prev = signal(arg(0));
        if (!(arg(2) & 0xFF) && mem.rd32(arg(0) + xboxkrnl::kmutant::OWNER_THREAD) != current_kthread())
            return raise_status(X_STATUS_MUTANT_NOT_OWNED, 4);
        set_sig(arg(0), prev + 1);
        if (prev + 1 > 0) {
            mutant_unlink(arg(0));
            mem.wr32(arg(0) + xboxkrnl::kmutant::OWNER_THREAD, 0);
        }
        heap->sync_progress = true;
        return finish((uint32_t)prev, 4);
    }

    // ---- Nt* objects ----
    case ORD_NtCreateEvent: {       // (PHANDLE, POBJECT_ATTRIBUTES, EVENT_TYPE, BOOLEAN InitialState)
        const uint8_t type = arg(2) ? EVENT_SYNCHRONIZATION : EVENT_NOTIFICATION;
        const int32_t state = arg(3) & 0xFF;
        return create_object(arg(0), arg(1), 16, EVENT_NOTIFICATION, 4,
                             [&](uint32_t obj) { init_header(obj, type, 4, state); });
    }
    case ORD_NtCreateSemaphore: {   // (PHANDLE, POBJECT_ATTRIBUTES, LONG InitialCount, LONG MaximumCount)
        const uint32_t count = arg(2), limit = arg(3);
        if ((int32_t)limit <= 0 || (int32_t)count < 0 || (int32_t)count > (int32_t)limit)
            return finish(X_STATUS_INVALID_PARAMETER, 4);
        return create_object(arg(0), arg(1), 20, SEMAPHORE, 4, [&](uint32_t obj) {
            init_header(obj, SEMAPHORE, 5, (int32_t)count);
            mem.wr32(obj + 16, limit);
        });
    }
    case ORD_NtCreateMutant: {      // (PHANDLE, POBJECT_ATTRIBUTES, BOOLEAN InitialOwner)
        const bool owned = arg(2) & 0xFF;
        return create_object(arg(0), arg(1), 32, MUTANT, 3, [&](uint32_t obj) {
            init_header(obj, MUTANT, 8, owned ? 0 : 1);
            mem.wr32(obj + xboxkrnl::kmutant::OWNER_THREAD, owned ? current_kthread() : 0);
            if (owned) mutant_link(obj, current_kthread());
        });
    }
    case ORD_ObOpenObjectByName: {  // (POBJECT_ATTRIBUTES, POBJECT_TYPE, PVOID ParseContext, PHANDLE)
        // XAPI's OpenEvent, OpenSemaphore, OpenMutex: a handle to a named
        // dispatcher object of the type asked for (the kernel's
        // Ex*ObjectType exports; null for any).
        mem.wr32(arg(3), 0);
        const ObjName n = object_name(arg(0));
        if (n.status || n.key.second.empty()) return finish(n.status ? n.status : 0xC0000033u, 4);
        const uint32_t obj = lookup_name(n.key);
        if (!obj) return finish(0xC0000034u, 4);                // NAME_NOT_FOUND
        if (!ob_type_matches(exec, *heap, obj, arg(1))) return finish(0xC0000024u, 4);  // TYPE_MISMATCH
        add_handle(arg(3), obj);
        return finish(0, 4);
    }
    case ORD_ObReferenceObjectByName: {
        // NTSTATUS ObReferenceObjectByName(POBJECT_STRING ObjectName, ULONG
        // Attributes, POBJECT_TYPE, PVOID ParseContext, PVOID* Object): a
        // reference to the object of that (absolute) name, of the type asked
        // for (null for any).
        mem.wr32(arg(4), 0);
        std::string name = arg(0) ? mem.object_string(arg(0)) : std::string();
        if (name.empty() || name[0] != '\\') return finish(0xC0000033u, 5);   // NAME_INVALID
        for (auto& c : name) c = (char)tolower((unsigned char)c);
        const uint32_t obj = lookup_name({0, name});
        if (!obj) return finish(0xC0000034u, 5);                // NAME_NOT_FOUND
        if (!ob_type_matches(exec, *heap, obj, arg(2))) return finish(0xC0000024u, 5);   // TYPE_MISMATCH
        heap->ref_object(obj);
        mem.wr32(arg(4), obj);
        return finish(0, 5);
    }
    case ORD_NtSetEvent:            // (HANDLE, PLONG PreviousState)
    case ORD_NtPulseEvent: {
        uint32_t obj = object_of(arg(0));
        if (!obj) return finish(X_STATUS_INVALID_HANDLE, 2);
        if (ordinal == ORD_NtPulseEvent) {
            mem.wr32(arg(1), (uint32_t)pulse_event(obj, 1));   // NT's EVENT_INCREMENT (not measured)
            return finish(0, 2);
        }
        mem.wr32(arg(1), (uint32_t)signal(obj));
        set_sig(obj, 1);
        heap->sync_progress = true;
        wake(obj, 1);   // EVENT_INCREMENT: measured +1 on the Complex 4627 kernel under Xermu
        return finish(0, 2);
    }
    case ORD_NtClearEvent: {        // (HANDLE)
        uint32_t obj = object_of(arg(0));
        if (!obj) return finish(X_STATUS_INVALID_HANDLE, 1);
        set_sig(obj, 0);
        return finish(0, 1);
    }
    case ORD_NtReleaseSemaphore: {  // (HANDLE, LONG ReleaseCount, PLONG PreviousCount)
        if ((int32_t)arg(1) <= 0) return finish(X_STATUS_INVALID_PARAMETER, 3);
        uint32_t obj = object_of(arg(0));
        if (!obj) return finish(X_STATUS_INVALID_HANDLE, 3);
        int32_t prev = signal(obj), limit = (int32_t)mem.rd32(obj + 16);
        if (prev + (int32_t)arg(1) > limit) return finish(X_STATUS_SEMAPHORE_LIMIT_EXCEEDED, 3);
        set_sig(obj, prev + (int32_t)arg(1));
        mem.wr32(arg(2), (uint32_t)prev);
        heap->sync_progress = true;
        wake(obj, 1);   // NT's SEMAPHORE_INCREMENT (not measured)
        return finish(0, 3);
    }
    case ORD_NtReleaseMutant: {     // (HANDLE, PLONG PreviousCount)
        uint32_t obj = object_of(arg(0));
        if (!obj) return finish(X_STATUS_INVALID_HANDLE, 2);
        // Only the owning thread releases a mutant (a free one has no owner).
        if (signal(obj) > 0 || mem.rd32(obj + xboxkrnl::kmutant::OWNER_THREAD) != current_kthread())
            return finish(X_STATUS_MUTANT_NOT_OWNED, 2);
        int32_t prev = signal(obj);
        set_sig(obj, prev + 1);
        if (prev + 1 > 0) {
            mutant_unlink(obj);
            mem.wr32(obj + xboxkrnl::kmutant::OWNER_THREAD, 0);
        }
        mem.wr32(arg(1), (uint32_t)prev);
        heap->sync_progress = true;
        return finish(0, 2);
    }

    // ---- user APCs ----
    case 0:  // APC trampoline (see deliver_apc): the wait returns STATUS_USER_APC
        exec.ctx.gp[GP_EAX] = 0x000000C0u;
        return true;
    case ORD_NtUserIoApcDispatcher: {
        // VOID NtUserIoApcDispatcher(PVOID ApcContext, PIO_STATUS_BLOCK, ULONG Reserved):
        // calls the completion routine XAPI passed as context,
        // CompletionRoutine(DWORD ErrorCode, DWORD Bytes, LPOVERLAPPED), where
        // the OVERLAPPED starts with the IO_STATUS_BLOCK.
        uint32_t routine = arg(0), iosb = arg(1);
        uint32_t status = mem.rd32(iosb), bytes = mem.rd32(iosb + 4);
        uint32_t error = hle_nt_status_to_dos_error(status);
        stdcall_cleanup(exec, 3);
        uint32_t ret = mem.rd32(exec.ctx.gp[GP_ESP]);
        exec.ctx.gp[GP_ESP] += 4;
        push(iosb); push(bytes); push(error); push(ret);
        exec.ctx.eip = routine;
        return true;
    }
    case ORD_KeDelayExecutionThread: {
        // NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE, BOOLEAN Alertable, PLARGE_INTEGER Interval)
        // Sleeps until the interval passes (KeTickCount), or runs a queued
        // APC when alertable; a zero interval just yields.
        if ((arg(1) & 0xFF) && deliver_apc(3)) return true;
        uint32_t interval = arg(2);
        int64_t t = mem.ok(interval, 8)
            ? (int64_t)(((uint64_t)mem.rd32(interval + 4) << 32) | mem.rd32(interval)) : 0;
        if (t >= 0) {                        // zero or absolute: yield once
            exec.ctx.halted = true;
            heap->yield_step = true;
            return finish(0, 3);
        }
        uint32_t st = wait({}, false, interval, 3, (arg(1) & 0xFF) != 0);
        if (exec.ctx.gp[GP_EAX] == X_STATUS_TIMEOUT && !heap->wait_retry) exec.ctx.gp[GP_EAX] = 0;
        return st;
    }

    // ---- waits ----
    case ORD_KeWaitForSingleObject: // (PVOID Object, WaitReason, WaitMode, Alertable, PLARGE_INTEGER)
        return wait({arg(0)}, false, arg(4), 5, (arg(3) & 0xFF) != 0);
    case ORD_KeWaitForMultipleObjects: { // (Count, PVOID Object[], WAIT_TYPE, Reason, Mode, Alertable, Timeout, WaitBlocks)
        std::vector<uint32_t> objs;
        for (uint32_t i = 0; i < std::min<uint32_t>(arg(0), 64); ++i) objs.push_back(mem.rd32(arg(1) + 4 * i));
        return wait(objs, arg(2) == 0, arg(6), 8, (arg(5) & 0xFF) != 0);
    }
    case ORD_NtWaitForSingleObject:   // (HANDLE, BOOLEAN Alertable, PLARGE_INTEGER)
    case ORD_NtWaitForSingleObjectEx: { // (HANDLE, WaitMode, BOOLEAN Alertable, PLARGE_INTEGER)
        bool ex = ordinal == ORD_NtWaitForSingleObjectEx;
        uint32_t h = arg(0), obj = object_of(h);
        if (!obj && !heap->wait_objects.count(exec.ctx.fs_base) && heap->fs.is_file_handle(h)) {
            // A file is signaled when no read of it is in the drive (NT
            // signals the file object when a request without an event
            // completes; drive timing, hle_complete_dvd_reads).
            const bool busy = std::any_of(heap->pending_reads.begin(), heap->pending_reads.end(),
                                          [&](const XbeHeap::PendingRead& r) { return r.handle == h; });
            if (!busy) return finish(0, ex ? 4 : 3);
            exec.ctx.eip -= 7;                       // retry once the read completed
            exec.ctx.halted = true;
            heap->wait_retry = true;
            return true;
        }
        const uint32_t retry_eip = exec.ctx.eip - 7;
        wait(held_objects({obj}), false, arg(ex ? 3 : 2), ex ? 4 : 3, (arg(ex ? 2 : 1) & 0xFF) != 0);
        release_if_done(retry_eip);
        return true;
    }
    case ORD_NtSignalAndWaitForSingleObjectEx: {
        // (HANDLE SignalHandle, HANDLE WaitHandle, WaitMode, BOOLEAN Alertable, PLARGE_INTEGER)
        // Signals one object (sets an event, releases a semaphore or an
        // owned mutant) and waits on the other.  A wait that has to retry
        // re-executes the call: the signal is given on the first pass only.
        const uint32_t fs = exec.ctx.fs_base;
        uint32_t sig = object_of(arg(0)), obj = object_of(arg(1));
        if (heap->wait_objects.count(fs)) sig = obj = heap->wait_objects[fs][0];  // retrying: held
        if (!sig || !obj) return finish(X_STATUS_INVALID_HANDLE, 5);
        if (!heap->signal_and_wait.count(fs)) {
            switch (type_of(sig)) {
            case EVENT_NOTIFICATION: case EVENT_SYNCHRONIZATION:
                set_sig(sig, 1);
                break;
            case SEMAPHORE: {
                int32_t prev = signal(sig), limit = (int32_t)mem.rd32(sig + 16);
                if (limit > 0 && prev + 1 > limit) return finish(X_STATUS_SEMAPHORE_LIMIT_EXCEEDED, 5);
                set_sig(sig, prev + 1);
                break;
            }
            case MUTANT:
                if (signal(sig) > 0 || mem.rd32(sig + xboxkrnl::kmutant::OWNER_THREAD) != current_kthread())
                    return finish(X_STATUS_MUTANT_NOT_OWNED, 5);
                set_sig(sig, signal(sig) + 1);
                if (signal(sig) > 0) { mutant_unlink(sig); mem.wr32(sig + xboxkrnl::kmutant::OWNER_THREAD, 0); }
                break;
            default:
                return finish(0xC0000024u, 5);          // STATUS_OBJECT_TYPE_MISMATCH
            }
            heap->sync_progress = true;
            wake(sig);
            heap->signal_and_wait.insert(fs);
        }
        const uint32_t retry_eip = exec.ctx.eip - 7;
        wait(held_objects({obj}), false, arg(4), 5, (arg(3) & 0xFF) != 0);
        if (exec.ctx.eip != retry_eip) heap->signal_and_wait.erase(fs);  // the call completed
        release_if_done(retry_eip);
        return true;
    }
    // ---- kernel queues (KQUEUE in guest memory) ----
    case 116:   // LONG KeInsertHeadQueue(PRKQUEUE, PLIST_ENTRY)
    case 117: { // LONG KeInsertQueue(PRKQUEUE, PLIST_ENTRY): the previous count
        const uint32_t q = arg(0), entry = arg(1), head = q + kqueue::ENTRY_LIST;
        const int32_t prev = signal(q);
        const uint32_t before = ordinal == 116 ? mem.rd32(head) : head;
        const uint32_t after = mem.rd32(before + 4);
        mem.wr32(entry, before); mem.wr32(entry + 4, after);
        mem.wr32(after, entry);  mem.wr32(before + 4, entry);
        set_sig(q, prev + 1);
        heap->sync_progress = true;
        return finish((uint32_t)prev, 2);
    }
    case 136: { // PLIST_ENTRY KeRemoveQueue(PRKQUEUE, KPROCESSOR_MODE, PLARGE_INTEGER Timeout):
                // the first entry, or STATUS_TIMEOUT / STATUS_USER_APC as the pointer.
                // The thread becomes the queue's (KTHREAD Queue, its QueueListEntry
                // on the queue's thread list), leaving any other queue.
        const uint32_t q = arg(0), head = q + kqueue::ENTRY_LIST;
        if (const uint32_t t = current_kthread(); t && mem.ok(t, KTHREAD_QUEUE_LIST + 8) &&
                                                  mem.rd32(t + KTHREAD_QUEUE) != q) {
            const uint32_t link = t + KTHREAD_QUEUE_LIST;
            if (mem.rd32(t + KTHREAD_QUEUE)) {                          // off the old queue's list
                const uint32_t f = mem.rd32(link), b = mem.rd32(link + 4);
                if (mem.ok(f, 8) && mem.ok(b, 8)) { mem.wr32(b, f); mem.wr32(f + 4, b); }
            }
            const uint32_t tl = q + kqueue::THREAD_LIST, last = mem.rd32(tl + 4);
            mem.wr32(t + KTHREAD_QUEUE, q);
            if (mem.ok(last, 8)) {
                mem.wr32(link, tl); mem.wr32(link + 4, last);
                mem.wr32(last, link); mem.wr32(tl + 4, link);
            }
        }
        const uint32_t retry_eip = exec.ctx.eip - 7;
        wait({q}, false, arg(2), 3, false);
        if (exec.ctx.eip == retry_eip || exec.ctx.gp[GP_EAX] != 0) return true;
        const uint32_t first = mem.rd32(head);
        if (!first || first == head) { exec.ctx.gp[GP_EAX] = X_STATUS_TIMEOUT; return true; }
        const uint32_t next = mem.rd32(first);
        mem.wr32(head, next); mem.wr32(next + 4, head);
        set_sig(q, std::max(0, signal(q) - 1));
        exec.ctx.gp[GP_EAX] = first;
        return true;
    }
    case 141: { // PLIST_ENTRY KeRundownQueue(PRKQUEUE): the entries, unlinked from the head (NULL: none)
        const uint32_t q = arg(0), head = q + kqueue::ENTRY_LIST;
        const uint32_t first = mem.rd32(head), last = mem.rd32(head + 4);
        uint32_t ret = 0;
        if (first && first != head) {
            mem.wr32(last, first); mem.wr32(first + 4, last);   // a ring of the entries alone
            ret = first;
        }
        mem.wr32(head, head); mem.wr32(head + 4, head);
        set_sig(q, 0);
        // Its threads leave it.
        const uint32_t tl = q + kqueue::THREAD_LIST;
        for (uint32_t e = mem.rd32(tl), n = 0; e && e != tl && mem.ok(e, 8) && n < 4096; ++n) {
            const uint32_t next = mem.rd32(e);
            mem.wr32(e - KTHREAD_QUEUE_LIST + KTHREAD_QUEUE, 0);
            mem.wr32(e, 0); mem.wr32(e + 4, 0);
            e = next;
        }
        mem.wr32(tl, tl); mem.wr32(tl + 4, tl);
        return finish(ret, 1);
    }

    // ---- Nt timers ----
    case 194: { // NTSTATUS NtCreateTimer(PHANDLE, POBJECT_ATTRIBUTES, TIMER_TYPE)
        const uint32_t type = arg(2);
        if (type > 1) return finish(xboxkrnl::status::X_STATUS_INVALID_PARAMETER, 3);
        return create_object(arg(0), arg(1), xboxkrnl::ktimer::BYTES, TIMER_NOTIFICATION, 3,
                             [&](uint32_t obj) { ke_initialize_timer(exec, *heap, obj, type); });
    }
    case 229: { // NTSTATUS NtSetTimerEx(HANDLE, PLARGE_INTEGER DueTime, PTIMER_APC_ROUTINE, KPROCESSOR_MODE,
                //     PVOID TimerContext, BOOLEAN ResumeTimer, LONG Period, PBOOLEAN PreviousState)
        const uint32_t obj = object_of(arg(0));
        if (!obj || kind_of(obj) != TIMER_NOTIFICATION) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 8);
        if (!mem.ok(arg(1), 8) || (int32_t)arg(6) < 0) return finish(xboxkrnl::status::X_STATUS_INVALID_PARAMETER, 8);
        const int32_t prev = signal(obj);
        const int64_t due = (int64_t)(((uint64_t)mem.rd32(arg(1) + 4) << 32) | mem.rd32(arg(1)));
        ke_set_timer(exec, *heap, obj, due, arg(6), 0, arg(2), arg(4));
        if (mem.ok(arg(7), 1)) mem.ptr(arg(7))[0] = prev > 0;
        return finish(0, 8);
    }
    case 185: { // NTSTATUS NtCancelTimer(HANDLE, PBOOLEAN CurrentState)
        const uint32_t obj = object_of(arg(0));
        if (!obj || kind_of(obj) != TIMER_NOTIFICATION) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        ke_cancel_timer(exec, *heap, obj);
        if (mem.ok(arg(1), 1)) mem.ptr(arg(1))[0] = signal(obj) > 0;
        return finish(0, 2);
    }
    case 216: { // NTSTATUS NtQueryTimer(HANDLE, PTIMER_BASIC_INFORMATION {LARGE_INTEGER RemainingTime; BOOLEAN TimerState})
        const uint32_t obj = object_of(arg(0));
        if (!obj || kind_of(obj) != TIMER_NOTIFICATION) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        uint64_t remaining = 0;
        if (auto it = heap->timers.find(hle_ram_pa(exec.ctx, obj)); it != heap->timers.end()) {
            const uint64_t now = heap->interrupt_time();
            remaining = it->second.due > now ? it->second.due - now : 0;
        }
        mem.wr64(arg(1), remaining);
        if (mem.ok(arg(1) + 8, 1)) mem.ptr(arg(1) + 8)[0] = signal(obj) > 0;
        return finish(0, 2);
    }

    // ---- object queries ----
    case 209: { // NTSTATUS NtQueryEvent(HANDLE, PEVENT_BASIC_INFORMATION {EVENT_TYPE EventType; LONG EventState})
        const uint32_t obj = object_of(arg(0));
        if (!obj || kind_of(obj) != EVENT_NOTIFICATION) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        mem.wr32(arg(1), type_of(obj) == EVENT_SYNCHRONIZATION ? 1 : 0);
        mem.wr32(arg(1) + 4, (uint32_t)signal(obj));
        return finish(0, 2);
    }
    case 213: { // NTSTATUS NtQueryMutant(HANDLE, PMUTANT_BASIC_INFORMATION {LONG CurrentCount;
                //     BOOLEAN OwnedByCaller; BOOLEAN AbandonedState})
        const uint32_t obj = object_of(arg(0));
        if (!obj || type_of(obj) != MUTANT) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        mem.wr32(arg(1), (uint32_t)signal(obj));
        if (mem.ok(arg(1) + 4, 2)) {
            mem.ptr(arg(1) + 4)[0] = signal(obj) <= 0 && mem.rd32(obj + xboxkrnl::kmutant::OWNER_THREAD) == current_kthread();
            mem.ptr(arg(1) + 4)[1] = mem.ok(obj + xboxkrnl::kmutant::ABANDONED, 1) ? mem.ptr(obj + xboxkrnl::kmutant::ABANDONED)[0] : 0;
        }
        return finish(0, 2);
    }
    case 214: { // NTSTATUS NtQuerySemaphore(HANDLE, PSEMAPHORE_BASIC_INFORMATION {LONG CurrentCount; LONG MaximumCount})
        const uint32_t obj = object_of(arg(0));
        if (!obj || type_of(obj) != SEMAPHORE) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        mem.wr32(arg(1), (uint32_t)signal(obj));
        mem.wr32(arg(1) + 4, mem.rd32(obj + 16));
        return finish(0, 2);
    }

    // ---- I/O completion objects (a KQUEUE header; the packets kept by the kernel) ----
    case 191: { // NTSTATUS NtCreateIoCompletion(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG Count)
        const uint32_t count = arg(3);
        return create_object(arg(0), arg(2), kqueue::BYTES, QUEUE, 4,
                             [&](uint32_t obj) { ke_initialize_queue(exec, obj, count); });
    }
    case 227:   // NTSTATUS NtSetIoCompletion(HANDLE, PVOID KeyContext, PVOID ApcContext, NTSTATUS, ULONG_PTR Information)
    case 79: {  // NTSTATUS IoSetIoCompletion(PVOID IoCompletion, PVOID KeyContext, PVOID ApcContext, NTSTATUS, ULONG_PTR)
        const uint32_t obj = ordinal == 79 ? arg(0) : object_of(arg(0));
        if (!obj || type_of(obj) != QUEUE) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 5);
        heap->io_completion_packets[obj_key(obj)].push_back({arg(1), arg(2), arg(3), arg(4)});
        set_sig(obj, signal(obj) + 1);
        heap->sync_progress = true;
        return finish(0, 5);
    }
    case 212: { // NTSTATUS NtQueryIoCompletion(HANDLE, PIO_COMPLETION_BASIC_INFORMATION {LONG Depth})
        const uint32_t obj = object_of(arg(0));
        if (!obj || type_of(obj) != QUEUE) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 2);
        mem.wr32(arg(1), (uint32_t)signal(obj));
        return finish(0, 2);
    }
    case 223: { // NTSTATUS NtRemoveIoCompletion(HANDLE, PVOID* KeyContext, PVOID* ApcContext,
                //     PIO_STATUS_BLOCK, PLARGE_INTEGER Timeout)
        const uint32_t fs = exec.ctx.fs_base;
        uint32_t obj = object_of(arg(0));
        if (heap->wait_objects.count(fs)) obj = heap->wait_objects[fs][0];   // retrying: held
        if (!obj || type_of(obj) != QUEUE) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 5);
        const uint32_t key_out = arg(1), ctx_out = arg(2), iosb = arg(3);
        const uint32_t retry_eip = exec.ctx.eip - 7;
        wait(held_objects({obj}), false, arg(4), 5, false);
        const bool done = exec.ctx.eip != retry_eip;
        if (done && exec.ctx.gp[GP_EAX] == 0) {
            auto& packets = heap->io_completion_packets[obj_key(obj)];
            if (!packets.empty()) {
                const XbeHeap::IoCompletionPacket pk = packets.front();
                packets.pop_front();
                set_sig(obj, std::max(0, signal(obj) - 1));
                mem.wr32(key_out, pk.key);
                mem.wr32(ctx_out, pk.apc_context);
                mem.wr32(iosb, pk.status);
                mem.wr32(iosb + 4, pk.information);
            } else {
                exec.ctx.gp[GP_EAX] = X_STATUS_TIMEOUT;
            }
        }
        release_if_done(retry_eip);
        return true;
    }

    // ---- directory objects ----
    case 188: { // NTSTATUS NtCreateDirectoryObject(PHANDLE, POBJECT_ATTRIBUTES)
        return create_object(arg(0), arg(1), 16, OB_DIRECTORY, 2,
                             [&](uint32_t obj) { mem.wr32(obj, OB_DIRECTORY); });
    }
    case 201: { // NTSTATUS NtOpenDirectoryObject(PHANDLE, POBJECT_ATTRIBUTES)
        mem.wr32(arg(0), 0);
        ObjName n = object_name(arg(1));
        // No name: the root directory itself, ObDosDevicesDirectory() (-3) or
        // ObWin32NamedObjectsDirectory() (-4) (Xbox kernel test suite).
        if (!n.status && n.key.second.empty() && arg(1) && !mem.rd32(arg(1) + 4)) {
            const uint32_t root = mem.rd32(arg(1));
            if (root == 0xFFFFFFFDu) n.key = {0, "\\??"};
            else if (root == 0xFFFFFFFCu) n.key = {0, "\\win32namedobjects"};
        }
        if (n.status || n.key.second.empty()) return finish(n.status ? n.status : 0xC0000033u, 2);
        const uint32_t obj = lookup_name(n.key);
        if (!obj) return finish(0xC0000034u, 2);                // NAME_NOT_FOUND
        if (kind_of(obj) != OB_DIRECTORY) return finish(0xC0000024u, 2);
        add_handle(arg(0), obj);
        return finish(0, 2);
    }
    case 208: { // NTSTATUS NtQueryDirectoryObject(HANDLE, PVOID Buffer, ULONG Length, BOOLEAN RestartScan,
                //     PULONG Context, PULONG ReturnLength): one entry per call, the
                //     Context-th of the directory's named objects (its built-in
                //     subdirectories first, then by name): OBJECT_DIRECTORY_INFORMATION
                //     {OBJECT_STRING Name, ULONG Type (the type's pool tag)} and
                //     the name after it; STATUS_NO_MORE_ENTRIES past the last.
        const uint32_t obj = object_of(arg(0));
        if (!obj || kind_of(obj) != OB_DIRECTORY) return finish(obj ? 0xC0000024u : X_STATUS_INVALID_HANDLE, 6);
        std::string dir;
        for (const auto& [key, o] : heap->named_objects)
            if (o == obj && !key.first) { dir = key.second; break; }
        // The entries: names directly in the directory.
        std::vector<std::pair<std::string, uint32_t>> entries;   // leaf name, object (0: built-in directory)
        if (dir == "\\")
            for (const char* b : {"??", "Device", "Win32NamedObjects"}) entries.push_back({b, 0});
        const std::string prefix = dir == "\\" ? dir : dir + "\\";
        for (const auto& [key, o] : heap->named_objects) {
            if (key.first || key.second.size() <= prefix.size() || key.second.compare(0, prefix.size(), prefix) != 0) continue;
            const std::string leaf = key.second.substr(prefix.size());
            if (leaf.find('\\') != std::string::npos) continue;
            if (std::any_of(entries.begin(), entries.end(), [&](const auto& e) {
                    std::string l = e.first; for (auto& c : l) c = (char)tolower((unsigned char)c); return l == leaf; }))
                continue;
            entries.push_back({leaf, o});
        }
        const uint32_t ctx_ptr = arg(4), len = arg(2), buf = arg(1);
        uint32_t index = (arg(3) & 0xFF) ? 0 : (mem.ok(ctx_ptr, 4) ? mem.rd32(ctx_ptr) : 0);
        if (arg(5)) mem.wr32(arg(5), 0);
        if (index >= entries.size()) return finish(xboxkrnl::status::X_STATUS_NO_MORE_ENTRIES, 6);
        const auto& [leaf, o] = entries[index];
        const uint32_t need = 12 + uint32_t(leaf.size()) + 1;
        if (len < need || !mem.ok(buf, need)) return finish(0xC0000023u, 6);   // STATUS_BUFFER_TOO_SMALL
        uint32_t tag = 0x65726944u;                                     // 'Dire'
        if (o && mem.ok(o - obtype::HEADER + obtype::HDR_TYPE, 4)) {
            const uint32_t type = mem.rd32(o - obtype::HEADER + obtype::HDR_TYPE);
            if (mem.ok(type + obtype::POOL_TAG, 4)) tag = mem.rd32(type + obtype::POOL_TAG);
        }
        mem.wr32(buf, uint32_t(leaf.size()) | uint32_t(leaf.size() + 1) << 16);
        mem.wr32(buf + 4, buf + 12);
        mem.wr32(buf + 8, tag);
        memcpy(mem.ptr(buf + 12), leaf.c_str(), leaf.size() + 1);
        if (mem.ok(ctx_ptr, 4)) mem.wr32(ctx_ptr, index + 1);
        if (arg(5)) mem.wr32(arg(5), need);
        return finish(0, 6);
    }

    // ---- the object manager ----
    case 239: { // NTSTATUS ObCreateObject(POBJECT_TYPE, POBJECT_ATTRIBUTES, ULONG ObjectBodySize, PVOID* Object)
        const uint32_t obj = new_object(std::max<uint32_t>(arg(2), 4), arg(0));
        mem.wr32(arg(3), obj);
        return finish(obj ? 0 : 0xC0000017u, 4);
    }
    case 241: { // NTSTATUS ObInsertObject(PVOID Object, POBJECT_ATTRIBUTES, ULONG ObjectPointerBias, PHANDLE)
        const uint32_t obj = arg(0);
        const ObjName n = object_name(arg(1));
        if (n.status) return finish(n.status, 4);
        if (!n.key.second.empty()) {
            if (heap->named_objects.count(n.key)) return finish(0xC0000035u, 4);   // NAME_COLLISION
            heap->named_objects[n.key] = obj;
        }
        if (arg(1) && (mem.rd32(arg(1) + 8) & 0x10)) heap->permanent_objects.insert(obj);   // OBJ_PERMANENT
        for (uint32_t i = 0; i < arg(2); ++i) heap->ref_object(obj);
        if (arg(3)) add_handle(arg(3), obj);
        return finish(0, 4);
    }
    case 242: { // VOID ObMakeTemporaryObject(PVOID Object): its name goes
        // and it is no longer permanent: freed with its last reference.
        const uint32_t obj = arg(0);
        for (auto it = heap->named_objects.begin(); it != heap->named_objects.end(); )
            it = it->second == obj ? heap->named_objects.erase(it) : std::next(it);
        if (heap->permanent_objects.erase(obj))
            if (auto r = heap->refs.find(obj); r != heap->refs.end() && r->second == 0) {
                heap->refs.erase(r);
                heap->destroy_object(obj);
            }
        return finish(0, 1);
    }
    case 146: { // VOID KeSetEventBoostPriority(PRKEVENT, PRKTHREAD* Thread)
        set_sig(arg(0), 1);
        heap->sync_progress = true;
        wake(arg(0));
        return finish(0, 2);
    }

    case ORD_NtWaitForMultipleObjectsEx: { // (Count, HANDLE*, WAIT_TYPE, WaitMode, Alertable, PLARGE_INTEGER)
        std::vector<uint32_t> objs;
        for (uint32_t i = 0; i < std::min<uint32_t>(arg(0), 64); ++i) objs.push_back(object_of(mem.rd32(arg(1) + 4 * i)));
        const uint32_t retry_eip = exec.ctx.eip - 7;
        wait(held_objects(objs), arg(2) == 0, arg(5), 6, (arg(4) & 0xFF) != 0);
        release_if_done(retry_eip);
        return true;
    }
    default:
        return false;
    }
}

inline uint64_t XbeHeap::interrupt_time() const {
    if (!device_clock) return 0;
    const uint64_t t = *device_clock, hz = systems::xbox::DEVICE_TICKS_PER_SECOND;
    return (t / hz) * 10'000'000ull + (t % hz) * 10'000'000ull / hz;
}

// Expire the kernel timers that are due (run_step, before the DPCs run):
// signal each, queue its DPC (SystemArgument1/2 = the system time, as the
// kernel passes), and set a periodic one again (or take a one-shot off).
inline void hle_fire_timers(XbeHeap& heap, uint8_t* ram, uint32_t ram_size, uint64_t boot_system_time,
                            const GuestContext& ctx = GuestContext{}) {
    const uint64_t now = heap.interrupt_time();
    if (!heap.timer_due(now)) return;
    const uint64_t pass = XbeHeap::tick_floor(now);   // the timers due by this tick
    for (auto it = heap.timers.begin(); it != heap.timers.end();) {
        const uint32_t timer = it->first;
        XbeHeap::Timer& t = it->second;
        if (t.due > pass) { ++it; continue; }
        const int32_t one = 1;
        if (timer + 8 <= ram_size) memcpy(ram + timer + 4, &one, 4);   // SignalState
        heap.sync_progress = true;
        heap.satisfy_waiters(ram, ram_size, timer);
        if (t.apc) {
            const uint64_t st = boot_system_time + now;
            heap.apcs[t.apc_fs].push_back({t.apc, t.apc_context, (uint32_t)st, (uint32_t)(st >> 32)});
        }
        const uint32_t dpc = hle_ram_pa(ctx, t.dpc);
        if (t.dpc && dpc + xboxkrnl::kdpc::BYTES <= ram_size) {
            uint32_t routine = 0, context = 0;
            memcpy(&routine, ram + dpc + xboxkrnl::kdpc::DEFERRED_ROUTINE, 4);
            memcpy(&context, ram + dpc + xboxkrnl::kdpc::DEFERRED_CONTEXT, 4);
            bool queued = ram[dpc + 2] != 0;                         // Inserted
            for (const auto& d : heap.pending_dpcs) queued |= hle_ram_pa(ctx, d.dpc_va) == dpc;
            const uint64_t st = boot_system_time + now;
            if (routine && !queued) {
                heap.pending_dpcs.push_back({routine, context, t.dpc, (uint32_t)st, (uint32_t)(st >> 32)});
                ram[dpc + 2] = 1;
            }
        }
        if (t.period) {
            t.due += t.period;
            if (t.due <= pass) t.due = pass + t.period;
            ++it;
        } else {
            if (timer + 4 <= ram_size) ram[timer + 3] = 0;              // Inserted
            it = heap.timers.erase(it);
        }
    }
}

// PsCreateSystemThreadEx's work, for the handlers and the boot (the
// title's main thread is a system thread too): a thread handle and its
// thread object, suspended if asked, queued for the scheduler (run_step),
// which gives it its stack, KPCR and TLS.  Returns the handle.
namespace kth {
constexpr uint32_t ALERTED = 0x2D, SATURATION = 0x31, PRIORITY = 0x32, APC_STATE = 0x34, PROCESS = 0x44,
                   APC_QUEUEABLE = 0x4B, QUANTUM = 0x6C, BASE_PRIORITY = 0x70, DISABLE_BOOST = 0x73;
// ETHREAD UniqueThread: the thread's id, as PsCreateSystemThread(Ex) returns
// it; XAPI's GetCurrentThreadId reads it from KPCR.PrcbData.CurrentThread.
constexpr uint32_t UNIQUE_THREAD = 0x12C;
}
// The KTHREAD a thread's KPCR names (KPCR.PrcbData.CurrentThread), in the
// KPCR's second page (setup_kpcr).
constexpr uint32_t HLE_KPCR_KTHREAD = 0x1000;
inline void init_kthread_fields(Executor& exec, uint32_t kthread);   // below

// Run the thread notify routines (PsSetCreateThreadNotifyRoutine) with
// (Thread, ThreadId, Create) before the kernel stub's RET goes on: their
// frames are chained on the stack below ESP (each NTAPI routine pops its
// arguments and returns into the next), the last returns to `last_ret`
// with ESP where it is now.  nboxkrnl calls them in the creating thread
// (after the thread object is inserted) and in the exiting one.
inline void hle_call_thread_notify(Executor& exec, XbeHeap& heap, uint32_t ethread, uint32_t tid, bool create,
                                   uint32_t last_ret) {
    if (heap.thread_notify.empty()) return;
    GuestMem mem = guest_mem(exec);
    uint32_t esp = exec.ctx.gp[GP_ESP], ret = last_ret;
    for (size_t i = heap.thread_notify.size(); i-- > 0;) {
        esp -= 16;
        mem.wr32(esp, ret); mem.wr32(esp + 4, ethread); mem.wr32(esp + 8, tid); mem.wr32(esp + 12, create ? 1u : 0u);
        ret = heap.thread_notify[i];
    }
    esp -= 4;
    mem.wr32(esp, ret);                                          // the stub's RET enters the first
    exec.ctx.gp[GP_ESP] = esp;
}

// A thread's memory, taken when it is created, as the kernel's
// MmCreateKernelStack: its stack (with the FX save area and TLS data, an
// unmapped guard page below) and its KPCR + KTHREAD, in the system region
// (XbeHeap::sys_alloc).  False (nothing taken) without the memory.
// KernelStackSize as the kernel takes it: rounded up to pages, at least
// KERNEL_STACK_SIZE (12 KB; PsCreateSystemThread passes that).
inline uint32_t ps_kernel_stack_size(const PendingThread& t) {
    return std::max<uint32_t>((t.stack_size + 0xFFFu) & ~0xFFFu, 0x3000u);
}

inline bool ps_alloc_thread(XbeHeap& heap, Executor& exec, PendingThread& t) {
    t.stack_total = (ps_kernel_stack_size(t) + 0x210 + t.tls_size + 0xFFF) & ~0xFFFu;
    t.stack = heap.sys_alloc(exec, t.stack_total, 0x1000, 0x1000, PhysPages::STACK);
    t.fs = t.stack ? heap.sys_alloc(exec, 0x2000, 0) : 0;
    if (!t.fs && t.stack) heap.sys_release(exec, t.stack);
    return t.fs != 0;
}

// A new thread, queued for the scheduler; its handle, 0 without the memory
// for it (PsCreateSystemThreadEx: STATUS_INSUFFICIENT_RESOURCES).
inline uint32_t ps_create_thread(XbeHeap& heap, Executor& exec, PendingThread t, bool suspended) {
    heap.reap_thread_kpcr(exec);
    if (!ps_alloc_thread(heap, exec, t)) return 0;
    // The thread object: signaled when the thread exits; referenced by
    // its handle and by the running thread.
    // ETHREAD-sized (0x140): XAPI's GetExitCodeThread reads it (HasTerminated
    // 0x77, ExitStatus 0x120, set when the thread exits).
    const uint32_t obj = ob_create_object(heap, exec, 0x140, ob_type_export(KDATA_OFF_PsThreadObjectType));
    if (obj) {
        ke_initialize_dispatcher_header(exec, obj, xboxkrnl::object_type::THREAD,
                                        xboxkrnl::dispatcher_header::BYTES / 4, 0);
        init_kthread_fields(exec, obj);
        // A new thread starts at its process's priority: entries an ended
        // thread left at the address of this object or of the KTHREAD in
        // this KPCR go (the scheduler and KeSetPriorityThread /
        // KeSetBasePriorityThread / KeQueryBasePriorityThread read them).
        for (const uint32_t k : {obj, t.fs + HLE_KPCR_KTHREAD}) {
            const uint32_t pa = hle_ram_pa(exec.ctx, k);
            heap.thread_priority.erase(pa);
            heap.thread_abs_priority.erase(pa);
            heap.thread_disable_boost.erase(pa);
        }
        heap.ref_object(obj);
        t.handle = heap.add_object_handle(obj);
        heap.thread_objects[t.handle] = obj;
        heap.thread_kpcr[obj] = t.fs;
        heap.thread_pointer_objects[t.fs + HLE_KPCR_KTHREAD] = obj;
        ++heap.kpcr_allocated;
        guest_mem(exec).wr32(obj + kth::UNIQUE_THREAD, t.handle);
    } else {
        heap.sys_release(exec, t.fs);
        heap.sys_release(exec, t.stack);
        return 0;
    }
    if (suspended) heap.thread_suspend[t.handle] = 1;
    heap.pending_threads.push_back(t);
    return t.handle;
}

// PsCreateSystemThread(Ex) without the memory for the thread.
inline bool ps_create_failed(Executor& exec, int nargs) {
    xlog::print(xlog::Level::warning, "[hle] PsCreateSystemThread: no memory for the thread\n");
    exec.ctx.gp[GP_EAX] = 0xC000009Au;   // STATUS_INSUFFICIENT_RESOURCES
    stdcall_cleanup(exec, nargs);
    return true;
}

// A KTHREAD's fields the guest reads (Xbox kernel test suite): Alerted
// (0x2D), Saturation (0x31), Priority (0x32), ApcState (0x34: ApcListHead[2],
// Process at 0x44, ApcQueueable 0x4B), BasePriority (0x70), DisableBoost
// (0x73), HasTerminated (0x77): a normal thread of the title's process.
inline void init_kthread_fields(Executor& exec, uint32_t kthread) {
    GuestMem mem = guest_mem(exec);
    if (!mem.ok(kthread, 0x80)) return;
    mem.ptr(kthread + kth::PRIORITY)[0] = 8;
    mem.ptr(kthread + kth::BASE_PRIORITY)[0] = 8;
    mem.wr32(kthread + kth::QUANTUM, 60);   // the process's ThreadQuantum (measured: a new thread's reads 60)
    for (const uint32_t list : {kth::APC_STATE, kth::APC_STATE + 8}) {
        mem.wr32(kthread + list, kthread + list);
        mem.wr32(kthread + list + 4, kthread + list);
    }
    mem.wr32(kthread + kth::PROCESS, hle_guest_addr(KDATA_KProcess()));
    mem.ptr(kthread + kth::APC_QUEUEABLE)[0] = 1;
}

// A thread's priorities from its entries (key: hle_thread_key's): the base
// is the process's normal 8 plus KeSetBasePriorityThread's increment, kept
// within 1-15 and saturated to 15 / 1 at +-16; the current priority is
// KeSetPriorityThread's, else the base.
struct HlePriority { int priority, base, saturation; };
inline HlePriority hle_priority_of(const XbeHeap& heap, uint32_t key) {
    int inc = 0;
    if (auto it = heap.thread_priority.find(key); key && it != heap.thread_priority.end()) inc = it->second;
    HlePriority p;
    p.saturation = inc >= 16 ? 1 : inc <= -16 ? -1 : 0;
    p.base = inc >= 16 ? 15 : inc <= -16 ? 1 : std::clamp(8 + inc, 1, 15);
    p.priority = p.base;
    if (auto it = heap.thread_abs_priority.find(key); key && it != heap.thread_abs_priority.end())
        p.priority = std::clamp<int>((int)it->second, 0, 31);
    return p;
}

// Priority, BasePriority and Saturation into the KTHREADs the guest reads
// for thread `handle`: its object's and, once it runs, the one its KPCR
// names (KeGetCurrentThread).  Measured on the Complex 4627 kernel under
// Xermu: both read the thread's current priority after
// KeSetBasePriorityThread / KeSetPriorityThread.
inline void hle_store_priority_fields(Executor& exec, const XbeHeap& heap, uint32_t handle) {
    auto obj = heap.thread_objects.find(handle);
    if (obj == heap.thread_objects.end()) return;
    const HlePriority p = hle_priority_of(heap, hle_ram_pa(exec.ctx, obj->second));
    GuestMem mem = guest_mem(exec);
    uint32_t threads[2] = {obj->second, 0};
    if (auto fs = heap.thread_fs.find(handle); fs != heap.thread_fs.end() && fs->second) threads[1] = fs->second + HLE_KPCR_KTHREAD;
    for (const uint32_t k : threads) {
        if (!k || !mem.ok(k, 0x80)) continue;
        mem.ptr(k + kth::PRIORITY)[0] = (uint8_t)p.priority;
        mem.ptr(k + kth::BASE_PRIORITY)[0] = (uint8_t)p.base;
        mem.ptr(k + kth::SATURATION)[0] = (uint8_t)p.saturation;
    }
}

// ---------------------------------------------------------------------------
// setup_kpcr — initialise a minimal KPCR + KTHREAD at the given FS base.
// ---------------------------------------------------------------------------
inline void setup_kpcr(Executor& exec, uint32_t fs_base, uint32_t stack_top) {
    uint32_t kthread_base = fs_base + HLE_KPCR_KTHREAD;
    memset(gptr(exec, fs_base), 0, 0x2000);

    namespace kpcr = xboxkrnl::kpcr;
    uint32_t neg1 = 0xFFFFFFFF;
    memcpy(gptr(exec, fs_base) + kpcr::EXCEPTION_LIST, &neg1, 4);
    memcpy(gptr(exec, fs_base) + kpcr::STACK_BASE, &stack_top, 4);
    uint32_t stack_limit = stack_top - 0x10000;
    memcpy(gptr(exec, fs_base) + kpcr::STACK_LIMIT, &stack_limit, 4);
    memcpy(gptr(exec, fs_base) + kpcr::NT_TIB_SELF, &fs_base, 4);
    memcpy(gptr(exec, fs_base) + kpcr::SELF_PCR, &fs_base, 4);
    uint32_t prcb = fs_base + kpcr::PRCB_DATA;              // the KPRCB is inside the KPCR
    memcpy(gptr(exec, fs_base) + kpcr::PRCB, &prcb, 4);
    memcpy(gptr(exec, fs_base) + kpcr::CURRENT_THREAD, &kthread_base, 4);
    ke_initialize_dispatcher_header(exec, kthread_base, xboxkrnl::object_type::THREAD,
                                    xboxkrnl::dispatcher_header::BYTES / 4, 0);
    const uint32_t mutants = kthread_base + 0x10;                  // KTHREAD MutantListHead: empty
    memcpy(gptr(exec, mutants), &mutants, 4);
    memcpy(gptr(exec, mutants) + 4, &mutants, 4);
    init_kthread_fields(exec, kthread_base);

    uint32_t tls_data = kthread_base + 0x200;
    memcpy(gptr(exec, kthread_base) + xboxkrnl::kthread::TLS_DATA, &tls_data, 4);
    memset(gptr(exec, kthread_base) + 0x200, 0, 0x100);
}

// ---------------------------------------------------------------------------
// TLS data size the kernel reserves for the title's threads (as the real
// kernel computes it for the main thread from the XBE TLS directory).
// ---------------------------------------------------------------------------
inline uint32_t xbe_tls_data_size(Executor& exec, uint32_t tls_dir) {
    if (tls_dir == 0 || !gin(exec, tls_dir, sizeof(TlsDirectory))) return 0;
    TlsDirectory tls;
    memcpy(&tls, gptr(exec, tls_dir), sizeof(tls));
    uint32_t raw = tls.raw_data_end > tls.raw_data_start ? tls.raw_data_end - tls.raw_data_start : 0;
    return ((raw + tls.size_of_zero_fill + 15) & ~15u) + 4;
}

// ---------------------------------------------------------------------------
// init_thread — KPCR + KTHREAD (at fs_base, 8 KB) and the TLS block of a
// thread whose stack ends at stack_top.  Returns the initial ESP.
//
// Layout below stack_top, as the Xbox kernel builds it: the FX save area
// (0x210 bytes), then TlsData.  KPCR.NtTib.StackBase points just above
// TlsData: compiled TLS accesses read [StackBase + _tls_index * 4] with a
// negative index (set by XAPI) to reach TlsData[0], which points at the
// thread's copy of the TLS template (TlsData + 4).
// ---------------------------------------------------------------------------
inline uint32_t init_thread(Executor& exec, uint32_t fs_base, uint32_t stack_top,
                            uint32_t stack_size, uint32_t tls_size, uint32_t tls_dir) {
    constexpr uint32_t FX_SAVE_AREA = 0x210;
    uint32_t tib_stack_base = stack_top - FX_SAVE_AREA;
    tls_size = (tls_size + 3) & ~3u;
    uint32_t tls_data = tib_stack_base - tls_size;
    setup_kpcr(exec, fs_base, tib_stack_base);
    memset(gptr(exec, tls_data), 0, stack_top - tls_data);

    uint32_t kthread = fs_base + HLE_KPCR_KTHREAD;
    uint32_t stack_limit = stack_top - stack_size;
    memcpy(gptr(exec, fs_base) + xboxkrnl::kpcr::STACK_LIMIT, &stack_limit, 4);
    memcpy(gptr(exec, kthread) + xboxkrnl::kthread::STACK_BASE, &stack_top, 4);
    memcpy(gptr(exec, kthread) + xboxkrnl::kthread::STACK_LIMIT, &stack_limit, 4);
    uint32_t tls_ptr = tls_size ? tls_data : 0;
    memcpy(gptr(exec, kthread) + xboxkrnl::kthread::TLS_DATA, &tls_ptr, 4);
    if (tls_size >= 4) {
        uint32_t data = tls_data + 4;
        memcpy(gptr(exec, tls_data), &data, 4);            // TlsData[0] → the copy
        TlsDirectory tls {};
        if (tls_dir && gin(exec, tls_dir, sizeof(tls)))
            memcpy(&tls, gptr(exec, tls_dir), sizeof(tls));
        uint32_t raw = tls.raw_data_end > tls.raw_data_start ? tls.raw_data_end - tls.raw_data_start : 0;
        raw = std::min(raw, tls_size - 4);
        if (raw && gin(exec, tls.raw_data_start, raw))
            memmove(gptr(exec, data), gptr(exec, tls.raw_data_start), raw);
    }
    return tls_data;
}

// The environment the kernel builds for a thread when it first runs it:
// its stack (with the FX save area and TLS data at its top), a KPCR +
// KTHREAD of its own, and a frame that calls SystemRoutine(StartRoutine,
// StartContext) or StartRoutine(StartContext), returning into
// PsTerminateSystemThread.
struct ThreadStart { uint32_t esp = 0, eip = 0, fs_base = 0; };

inline ThreadStart ps_start_thread(XbeHeap& heap, Executor& exec, const PendingThread& t, uint32_t tls_dir) {
    const uint32_t fs = t.fs;
    uint32_t esp = init_thread(exec, fs, t.stack + t.stack_total, ps_kernel_stack_size(t),
                               t.tls_size, tls_dir);
    // The thread's id (the one PsCreateSystemThread(Ex) returned) in the
    // KTHREAD its KPCR names.  Black compares GetCurrentThreadId with the
    // ids CreateThread gave it to choose its render thread's memory arena.
    // With every id 0 it fell back to malloc for 4.9 MB, which failed, and
    // it stayed on its LOADING screen.
    guest_mem(exec).wr32(fs + HLE_KPCR_KTHREAD + kth::UNIQUE_THREAD, t.handle);
    auto push = [&](uint32_t v) {
        esp -= 4;
        gwrite(exec, esp, &v, 4);
    };
    push(t.start_context);
    if (t.system_routine) push(t.start_routine);
    push(hle_stub_addr(ORD_PsTerminateSystemThread));

    heap.thread_fs[t.handle] = fs;
    hle_store_priority_fields(exec, heap, t.handle);   // the priorities set before it ran
    if (auto pa = heap.pending_apcs.find(t.handle); pa != heap.pending_apcs.end()) {
        heap.apcs[fs] = std::move(pa->second);
        heap.pending_apcs.erase(pa);
    }
    return {esp, t.system_routine ? t.system_routine : t.start_routine, fs};
}

// ---- The XBE image's pages (XbeHeap::ImagePages) ----
struct ImageRange { uint32_t va, size; };
inline int xe_image_page_mapped(Executor& exec, uint32_t va);

// Set up the image's pages for [va, va + size) (64 KB aligned), none with
// RAM: paged as the executor's remap is.
inline void image_pages_init(XbeHeap& heap, const Executor& exec, uint32_t va, uint32_t size) {
    XbeHeap::ImagePages& im = heap.image;
    im.va = va;
    im.paged = exec.image_paged();
    im.granule = exec.map_granule();
    im.chunk_pa.assign(im.paged ? (size + im.granule - 1) / im.granule : 0, 0);
}

// The granules [first, last) holding [r.va, r.va + r.size); false if none.
inline bool image_chunk_span(const XbeHeap::ImagePages& im, ImageRange r, uint32_t& first, uint32_t& last) {
    if (!r.size || r.va < im.va) return false;
    first = (r.va - im.va) / im.granule;
    last = uint32_t(std::min<uint64_t>(im.chunk_pa.size(), (uint64_t(r.va - im.va) + r.size + im.granule - 1) / im.granule));
    return first < last;
}

// Map granules [c, c + n) of the image onto RAM [pa, + n granules), zeroed.
inline void image_map_chunks(Executor& exec, XbeHeap::ImagePages& im, uint32_t c, uint32_t n, uint32_t pa) {
    for (uint32_t i = 0; i < n; ++i) im.chunk_pa[c + i] = pa + i * im.granule;
    memset(exec.phys + pa, 0, size_t(n) * im.granule);
    exec.map_image_pages(im.va + c * im.granule, pa, n * im.granule);
}

// Give the image's pages of `ranges` RAM (zeroed) where they have none: one
// block for all if there is one (one host mapping per run), else one block
// per granule.  False (nothing changed) without RAM.
inline bool image_load(Executor& exec, XbeHeap& heap, const std::vector<ImageRange>& ranges) {
    XbeHeap::ImagePages& im = heap.image;
    if (!im.paged) return true;
    std::vector<uint32_t> need;
    uint32_t first, last;
    for (ImageRange r : ranges)
        if (image_chunk_span(im, r, first, last))
            for (uint32_t c = first; c < last; ++c)
                if (!im.chunk_pa[c]) need.push_back(c);
    std::sort(need.begin(), need.end());
    need.erase(std::unique(need.begin(), need.end()), need.end());
    if (need.empty()) return true;
    // One run for all (the HLE reaches the image's blocks through one host
    // pointer: gptr), its pages taking the granules' addresses; else
    // granule by granule.  Runs adjacent in VA and in RAM map as one.
    const uint32_t g = im.granule;
    std::vector<uint32_t> pas;
    if (const uint32_t pa = heap.take_ram(uint32_t(need.size()) * g, g, im.va + need[0] * g)) {
        for (size_t i = 0; i < need.size(); ++i) {
            pas.push_back(pa + uint32_t(i) * g);
            for (uint32_t o = 0; o < g; o += 0x1000) heap.pages.va[(pa + uint32_t(i) * g + o) >> 12] = im.va + need[i] * g + o;
        }
    }
    for (size_t i = pas.size(); i < need.size(); ++i) {
        const uint32_t pa = heap.take_ram(g, g, im.va + need[i] * g);
        if (!pa) {
            for (uint32_t p : pas) heap.give_ram(p, g);
            return false;
        }
        pas.push_back(pa);
    }
    for (size_t i = 0; i < need.size();) {
        size_t j = i + 1;
        while (j < need.size() && need[j] == need[j - 1] + 1 && pas[j] == pas[j - 1] + g) ++j;
        image_map_chunks(exec, im, need[i], uint32_t(j - i), pas[i]);
        i = j;
    }
    return true;
}

// After a section's last XeUnloadSection: the granules of `r` none of whose
// pages is mapped any more (xe_image_page_mapped: the head and tail pages
// stay while their shared counts are nonzero, as nboxkrnl's decommit
// leaves them) give their RAM back, contents and all.
inline void image_unload(Executor& exec, XbeHeap& heap, ImageRange r) {
    XbeHeap::ImagePages& im = heap.image;
    uint32_t first, last;
    if (!im.paged || !image_chunk_span(im, r, first, last)) return;
    const uint32_t g = im.granule;
    auto unused = [&](uint32_t c) {
        if (!im.chunk_pa[c]) return false;
        for (uint32_t o = 0; o < g; o += 0x1000)
            if (xe_image_page_mapped(exec, im.va + c * g + o) == 1) return false;
        return true;
    };
    for (uint32_t c = first; c < last;) {
        if (!unused(c)) { ++c; continue; }
        uint32_t n = 1;
        while (c + n < last && unused(c + n)) ++n;
        exec.unmap_image_pages(im.va + c * g, n * g);
        for (uint32_t i = c; i < c + n; ++i) {
            heap.give_ram(im.chunk_pa[i], g);
            im.chunk_pa[i] = 0;
        }
        c += n;
    }
}

// XBE sections (XBEIMAGE_SECTION in the image header: Flags, VirtualAddress,
// VirtualSize, FileAddress, FileSize, SectionName, SectionReferenceCount,
// HeadReferenceCount*, TailReferenceCount* (USHORT), ...).  A section's
// first XeLoadSection reads it afresh from the XBE: zeroed, then its file
// data (titles keep overlay sections at the same address and switch between
// them); later loads only count.  The section's pages get RAM at its first
// load and give it back when no loaded section shares them any more
// (image_load / image_unload; nboxkrnl and Cxbx-Reloaded decommit them at
// the last XeUnloadSection).  The loader counts the preloaded sections as
// loaded once.  nboxkrnl's XeLoadSection.
inline uint32_t xe_load_section(Executor& exec, XbeHeap& heap, uint32_t sec) {
    GuestMem mem = guest_mem(exec);
    if (!mem.ok(sec, 0x24)) return 0xC000000Du;             // STATUS_INVALID_PARAMETER
    const uint32_t count = mem.rd32(sec + 0x18);
    if (count == 0) {
        const uint32_t va = mem.rd32(sec + 4), vsize = mem.rd32(sec + 8);
        const uint32_t raw = mem.rd32(sec + 0x0C), rsize = std::min(mem.rd32(sec + 0x10), vsize);
        std::vector<uint8_t> data(vsize, 0);
        bool ok;
        XisoImage::Entry e;
        if (heap.fs.image_entry(heap.xbe_path, e)) {        // booted from an XISO
            ok = e.size >= raw && e.size - raw >= rsize && heap.fs.dvd_image()->read(e, raw, data.data(), rsize) == rsize;
        } else {
            FILE* f = heap.xbe_path.empty() ? nullptr : fopen(heap.xbe_path.c_str(), "rb");
            if (!f) return 0xC0000034u;                     // STATUS_OBJECT_NAME_NOT_FOUND
            ok = fseek(f, (long)raw, SEEK_SET) == 0 && fread(data.data(), 1, rsize, f) == rsize;
            fclose(f);
        }
        if (!ok) return 0xC0000102u;                        // STATUS_FILE_CORRUPT_ERROR
        if (!image_load(exec, heap, {{va, vsize}})) return 0xC0000017u;   // STATUS_NO_MEMORY
        char name[9] = {};
        for (uint32_t i = 0, n = mem.rd32(sec + 0x14); i < 8 && mem.ok(n + i, 1) && *mem.ptr(n + i); ++i) name[i] = char(*mem.ptr(n + i));
        xlog::print(xlog::Level::info, "[hle] XeLoadSection %s: %08X+%X\n", name, va, vsize);
        // Page by page: the image's pages need not be contiguous in RAM.
        for (uint32_t off = 0; off < vsize; ) {
            const uint32_t n = std::min(vsize - off, 0x1000u - ((va + off) & 0xFFFu));
            if (!mem.ok(va + off, n)) { image_unload(exec, heap, {va, vsize}); return 0xC000000Du; }
            // New code: drop the page's traces (and its write protection) first.
            exec.code_page_written((uint32_t)(mem.ptr(va + off) - exec.phys) & ~0xFFFu);
            memcpy(mem.ptr(va + off), data.data() + off, n);
            off += n;
        }
        for (uint32_t at : { mem.rd32(sec + 0x1C), mem.rd32(sec + 0x20) })   // head and tail pages
            if (mem.ok(at, 2)) { uint16_t c = mem.rd16(at); ++c; memcpy(mem.ptr(at), &c, 2); }
    }
    mem.wr32(sec + 0x18, count + 1);
    return 0;
}

// Whether the XBE image's page holding `va` is mapped, as the kernel's
// section loading leaves it: a page of a section is while the section is
// loaded (XBE_SECTION_HEADER reference count), its first and last pages
// while their shared head / tail reference counts are nonzero.  Pages in no
// section (the headers) are; -1 for an address outside the image.
inline int xe_image_page_mapped(Executor& exec, uint32_t va) {
    GuestMem mem = guest_mem(exec);
    constexpr uint32_t HDR = 0x10000u;                       // the image header, at the base
    if (!mem.ok(HDR, 0x124) || mem.rd32(HDR) != 0x48454258u) return -1;   // "XBEH"
    const uint32_t base = mem.rd32(HDR + 0x104), size = mem.rd32(HDR + 0x10C);
    if (va - base >= size) return -1;
    const uint32_t n = mem.rd32(HDR + 0x11C), hdrs = mem.rd32(HDR + 0x120), page = va & ~0xFFFu;
    for (uint32_t i = 0; i < n && i < 1024; ++i) {
        const uint32_t sec = hdrs + i * 0x38;
        if (!mem.ok(sec, 0x24)) break;
        const uint32_t sva = mem.rd32(sec + 4), vsize = mem.rd32(sec + 8);
        if (!vsize || va - sva >= vsize) continue;
        const uint32_t first = sva & ~0xFFFu, last = (sva + vsize - 1) & ~0xFFFu;
        uint32_t ref = mem.rd32(sec + 0x18);
        if (page == first && mem.ok(mem.rd32(sec + 0x1C), 2)) ref = mem.rd16(mem.rd32(sec + 0x1C));
        else if (page == last && mem.ok(mem.rd32(sec + 0x20), 2)) ref = mem.rd16(mem.rd32(sec + 0x20));
        return ref ? 1 : 0;
    }
    return 1;
}

inline uint32_t xe_unload_section(Executor& exec, XbeHeap& heap, uint32_t sec) {
    GuestMem mem = guest_mem(exec);
    if (!mem.ok(sec, 0x24)) return 0xC000000Du;
    const uint32_t count = mem.rd32(sec + 0x18);
    if (count == 0) return 0xC000000Du;                     // not loaded: STATUS_INVALID_PARAMETER
    mem.wr32(sec + 0x18, count - 1);
    if (count == 1) {
        for (uint32_t at : { mem.rd32(sec + 0x1C), mem.rd32(sec + 0x20) })
            if (mem.ok(at, 2)) { uint16_t c = mem.rd16(at); if (c) --c; memcpy(mem.ptr(at), &c, 2); }
        image_unload(exec, heap, {mem.rd32(sec + 4), mem.rd32(sec + 8)});
    }
    return 0;
}

// printf-style formatting of a guest format string and its cdecl arguments
// (stack argument `first` onwards), for DbgPrint: %d %i %u %x %X %o %p %c
// %s %%, with flags, width, precision and the l / h / ll / I64 sizes.
// The arguments are the dwords at `args_va` (the stack, or a va_list).
inline std::string hle_format_at(Executor& exec, uint32_t fmt_va, uint32_t args_va) {
    GuestMem mem = guest_mem(exec);
    std::string out;
    uint32_t argp = args_va;
    auto next = [&] { const uint32_t v = mem.rd32(argp); argp += 4; return v; };
    for (uint32_t p = fmt_va; mem.ok(p, 1) && out.size() < 4096; ++p) {
        char c = (char)*mem.ptr(p);
        if (!c) break;
        if (c != '%') { out += c; continue; }
        std::string spec = "%";
        for (++p; mem.ok(p, 1); ++p) {          // flags, width, precision
            c = (char)*mem.ptr(p);
            if (c == '*') { spec += std::to_string((int32_t)next()); continue; }
            if (!strchr("-+ #0123456789.", c)) break;
            spec += c;
        }
        bool wide = false, spec_wide = false;
        while (mem.ok(p, 1) && strchr("lhILw6", (char)*mem.ptr(p))) {    // sizes
            if (*mem.ptr(p) == 'w' || *mem.ptr(p) == 'l') spec_wide = true;
            if (*mem.ptr(p) == 'l' && mem.ok(p + 1, 1) && *mem.ptr(p + 1) == 'l') wide = true;
            if (*mem.ptr(p) == 'I' && mem.ok(p + 2, 2) && *mem.ptr(p + 1) == '6') { wide = true; p += 2; }
            ++p;
        }
        if (!mem.ok(p, 1)) break;
        c = (char)*mem.ptr(p);
        char buf[512];
        switch (c) {
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': {
            uint64_t v = next();
            if (wide) v |= (uint64_t)next() << 32;
            const bool sign = c == 'd' || c == 'i';
            const std::string f = spec + "ll" + c;
            if (sign) snprintf(buf, sizeof buf, f.c_str(), wide ? (long long)v : (long long)(int32_t)v);
            else      snprintf(buf, sizeof buf, f.c_str(), (unsigned long long)v);
            out += buf;
            break;
        }
        case 'p': snprintf(buf, sizeof buf, "%08X", next()); out += buf; break;
        case 'c': out += (char)next(); break;
        case 's': case 'S': {
            // %s: ANSI (%ls / %ws / %S: UTF-16, narrowed)
            const bool wstr = c == 'S' || spec_wide;
            uint32_t sp = next();
            std::string str = "(null)";
            if (sp && wstr) {
                str.clear();
                for (uint32_t q = sp; mem.ok(q, 2) && mem.rd16(q) && str.size() < 512; q += 2) {
                    const uint16_t w = mem.rd16(q);
                    str += w < 0x100 ? (char)w : '?';
                }
            } else if (sp) { str.clear(); for (uint32_t q = sp; mem.ok(q, 1) && *mem.ptr(q) && str.size() < 512; ++q) str += (char)*mem.ptr(q); }
            snprintf(buf, sizeof buf, (spec + "s").c_str(), str.c_str());
            out += buf;
            break;
        }
        case '%': out += '%'; break;
        default: out += spec; out += c; break;
        }
    }
    return out;
}

// The arguments from stack argument `first` on (cdecl variadic calls).
inline std::string hle_format(Executor& exec, uint32_t fmt_va, int first) {
    return hle_format_at(exec, fmt_va, exec.ctx.gp[GP_ESP] + 4 + 4 * (uint32_t)first);
}

// Days since 1970-01-01 of a proleptic Gregorian date, and back (Howard
// Hinnant's algorithms), for the Rtl time conversions.
inline int64_t hle_days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
inline void hle_civil_from_days(int64_t z, int& y, int& m, int& d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    d = (int)(doy - (153 * mp + 2) / 5 + 1);
    m = (int)(mp < 10 ? mp + 3 : mp - 9);
    y = (int)(yoe + era * 400 + (m <= 2));
}

// RtlExtendedMagicDivide: the high 64 bits of |a| * magic, shifted, with
// a's sign.
inline int64_t hle_magic_divide(int64_t a, uint64_t magic, unsigned shift) {
    const uint64_t ua = a < 0 ? 0 - (uint64_t)a : (uint64_t)a;
    const uint64_t ah = ua >> 32, al = ua & 0xFFFFFFFFu, bh = magic >> 32, bl = magic & 0xFFFFFFFFu;
    const uint64_t ahbl = ah * bl, albh = al * bh;
    uint64_t q = ah * bh + (ahbl >> 32) + (albh >> 32) +
                 (((ahbl & 0xFFFFFFFFu) + (albh & 0xFFFFFFFFu) + ((al * bl) >> 32)) >> 32);
    q >>= shift & 63;
    return a < 0 ? (int64_t)(0 - q) : (int64_t)q;
}

// RtlTimeToTimeFields' arithmetic as a console does it (Xbox kernel test
// suite): milliseconds and days by RtlExtendedMagicDivide (by 10000 and by
// 86400000), only the days' low 32 bits kept, the hours not reduced modulo
// 24, then the date from the day count (years counted from March).  Equal
// to plain division for times in range; out-of-range times (negative, or
// near the 64-bit limit) give the console's odd fields (a negative time
// near -2^63: year 650, hour 1190).  TIME_FIELDS: Year, Month, Day, Hour,
// Minute, Second, Milliseconds, Weekday (0 = Sunday).
inline void hle_time_to_time_fields(int64_t t, int16_t f[8]) {
    int64_t ms = hle_magic_divide(t, 0xD1B71758E219652CULL, 13);
    int64_t days = (uint32_t)hle_magic_divide(ms, 0xC6D750EBFA67B90EULL, 26);
    ms -= days * 86'400'000LL;
    const uint32_t lo = (uint32_t)ms;
    f[6] = (int16_t)(lo % 1000);
    uint32_t rest = lo / 1000;
    f[5] = (int16_t)(rest % 60);
    rest /= 60;
    f[4] = (int16_t)(rest % 60);
    f[3] = (int16_t)(rest / 60);
    f[7] = (int16_t)((1 + days) % 7);
    const int64_t cleaps = (3 * ((4 * days + 1227) / (365 * 400 + 97)) + 3) / 4;
    days += 28188 + cleaps;
    const int64_t years = (20 * days - 2442) / (5 * (365 * 4 + 1));
    const int64_t yearday = days - (years * (365 * 4 + 1)) / 4;
    const int64_t months = (64 * yearday) / 1959;
    f[1] = (int16_t)(months < 14 ? months - 1 : months - 13);
    f[0] = (int16_t)(months < 14 ? years + 1524 : years + 1525);
    f[2] = (int16_t)(yearday - (1959 * months) / 64);
}

// Whether `obj` is of the object type `type` points to (one of the kernel's
// object type exports; null: any type).
// `type` is an object type export as the guest holds it (a kernel address
// when there is a kernel image): compare its RAM address.
inline bool ob_type_matches(Executor& exec, const XbeHeap& heap, uint32_t obj, uint32_t type) {
    obj = heap.reference_object(obj);
    if (!type) return true;
    type = hle_ram_addr(type);
    GuestMem mem = guest_mem(exec);
    if (heap.refs.count(obj) && mem.ok(obj - obtype::HEADER, obtype::HEADER))   // its OBJECT_HEADER names it
        return hle_ram_addr(mem.rd32(obj - obtype::HEADER + obtype::HDR_TYPE)) == type;
    if (heap.file_objects.count(obj)) return type == KDATA_BASE + KDATA_OFF_IoFileObjectType;
    if (!mem.ok(obj, 1)) return false;
    const uint8_t t = *mem.ptr(obj);              // DISPATCHER_HEADER Type
    if (type == KDATA_BASE + KDATA_OFF_ExEventObjectType)     return t == 0 || t == 1;
    if (type == KDATA_BASE + KDATA_OFF_ExMutantObjectType)    return t == 2;
    if (type == KDATA_BASE + KDATA_OFF_ExSemaphoreObjectType) return t == 5;
    if (type == KDATA_BASE + KDATA_OFF_PsThreadObjectType)    return t == 6;
    if (type == KDATA_BASE + KDATA_OFF_ExTimerObjectType)     return t == 8 || t == 9;
    return false;
}

// One HalReadSMBusValue/HalWriteSMBusValue transaction on the SMBus device
// model, made through its host controller registers as the kernel's HAL
// makes it: address (8-bit, read bit set or clear by the call), command,
// data, a byte or word cycle, then the status.  0 or STATUS_IO_DEVICE_ERROR
// (no acknowledge: a device not on this board).  The HLE takes no SMBus
// interrupt, so the model's IRQ 11 stays off for the transaction.
inline uint32_t hle_smbus_transact(systems::xbox::SmbusState* s, uint8_t address, uint8_t command, bool word, bool write,
                                   uint32_t* value) {
    constexpr uint32_t STATUS_IO_DEVICE_ERROR = 0xC0000185u;
    if (!s) return STATUS_IO_DEVICE_ERROR;
    namespace sm = chip::mcpx_smbus;
    const systems::xbox::IrqLine irq = s->irq;
    s->irq = {};
    systems::xbox::SmbusState::io_write(sm::STATUS, 0xFF, 1, s);
    systems::xbox::SmbusState::io_write(sm::ADDRESS, (uint8_t)((address & 0xFE) | (write ? 0 : 1)), 1, s);
    systems::xbox::SmbusState::io_write(sm::COMMAND, command, 1, s);
    systems::xbox::SmbusState::io_write(sm::DATA, write ? *value & 0xFFFF : 0, 2, s);
    systems::xbox::SmbusState::io_write(sm::CONTROL, (word ? sm::GE_RW_WORD : sm::GE_RW_BYTE) | sm::GE_HOST_STC, 1, s);
    const uint32_t st = systems::xbox::SmbusState::io_read(sm::STATUS, 1, s);
    uint32_t status = 0;
    if (!(st & sm::STAT_DONE) || (st & sm::STAT_PRERR)) status = STATUS_IO_DEVICE_ERROR;
    else if (!write) *value = systems::xbox::SmbusState::io_read(sm::DATA, word ? 2 : 1, s);
    systems::xbox::SmbusState::io_write(sm::STATUS, st, 1, s);
    s->irq = irq;
    return status;
}

// The EEPROM user section (XBOX_USER_SETTINGS, 0x60 bytes from its
// checksum) ExQueryNonVolatileSetting answers from: the user's imported
// EEPROM's, else built-in defaults (English, NTSC, stereo unless the audio
// mode says otherwise, no parental limits, DVD region 1), with the settings
// ExSaveNonVolatileSetting stored since.  XC index -> offset (names and
// dates are 4 bytes).
inline constexpr uint8_t HLE_USER_SETTING_OFF[0x13] = {
    0x04, 0x08, 0x18, 0x28, 0x0C, 0x1C, 0x2C, 0x30, 0x34, 0x38,
    0x3C, 0x40, 0x44, 0x48, 0x4C, 0x50, 0x54, 0x58, 0x5C };
inline void hle_user_settings(const XbeHeap& heap, uint8_t user[0x60]) {
    memset(user, 0, 0x60);
    auto put32 = [&](uint32_t off, uint32_t v) { memcpy(user + off, &v, 4); };
    put32(0x30, heap.language);      // Language: English unless BootConfig::language
    put32(0x34, heap.video_flags);   // VideoFlags: XDK defaults unless BootConfig::video_flags
    put32(0x38, heap.audio_flags);   // AudioFlags
    put32(0x5C, 1);                  // DvdRegion 1
    if (heap.eeprom && heap.eeprom->imported) memcpy(user, heap.eeprom->user(), 0x60);
    for (const auto& [off, v] : heap.saved_settings) put32(off, v);
}
// ExSaveNonVolatileSetting of one user setting (its offset in the user
// section): kept for the query and the next image (a relaunch carries
// saved_settings), and written to the SMBus EEPROM with its checksum (the
// audio output reads AudioFlags there, a guest kernel the whole EEPROM).
inline void hle_save_user_setting(XbeHeap& heap, uint32_t off, uint32_t v) {
    heap.saved_settings[off] = v;
    if (!heap.smbus_ptr) return;
    uint8_t* raw = heap.smbus_ptr->eeprom.data;
    memcpy(raw + systems::xbox::XboxEeprom::USER + off, &v, 4);
    const uint32_t sum = systems::xbox::XboxEeprom::checksum(raw + systems::xbox::XboxEeprom::USER + 4, 0x5C);
    memcpy(raw + systems::xbox::XboxEeprom::USER, &sum, 4);
}

// AvSendTVEncoderOption(AV_QUERY_AV_CAPABILITIES), as nboxkrnl's
// AvpQueryAvCapabilities: the AV pack of the SMC's video mode at boot
// (HalBootSMCVideoMode: 0 SCART, 1 HDTV, 2 VGA, 3 RFU, 4 S-video, 6
// standard; anything else none), the factory AV region's standard and
// refresh bits, and the user's VideoFlags (480p / 720p / 1080i, widescreen,
// letterbox, 60 Hz) without the standard and pack bits.
inline uint32_t hle_av_capabilities(const XbeHeap& heap, uint32_t smc_video_mode) {
    constexpr uint32_t AV_PACK_NONE = 0, AV_PACK_STANDARD = 1, AV_PACK_RFU = 2, AV_PACK_SCART = 3,
                       AV_PACK_HDTV = 4, AV_PACK_VGA = 5, AV_PACK_SVIDEO = 6;
    constexpr uint32_t AV_PACK_MASK = 0xFF, AV_STANDARD_MASK = 0xF00, AV_REFRESH_MASK = 0x00C00000;
    uint32_t pack = AV_PACK_NONE;
    switch (smc_video_mode) {
    case 0: pack = AV_PACK_SCART; break;
    case 1: pack = AV_PACK_HDTV; break;
    case 2: pack = AV_PACK_VGA; break;
    case 3: pack = AV_PACK_RFU; break;
    case 4: pack = AV_PACK_SVIDEO; break;
    case 6: pack = AV_PACK_STANDARD; break;
    default: break;
    }
    const uint32_t region = heap.av_region;
    uint8_t user[0x60];
    hle_user_settings(heap, user);
    uint32_t video_flags = 0;
    memcpy(&video_flags, user + 0x34, 4);
    return pack | (region & (AV_STANDARD_MASK | AV_REFRESH_MASK)) | (video_flags & ~(AV_STANDARD_MASK | AV_PACK_MASK));
}

// AvSetDisplayMode refuses 720p and 1080i (a front buffer 1280 or 1920
// pixels wide) unless the AV pack (hle_av_capabilities) is HDTV or VGA: the
// SD packs carry 480i/576i only.  As oxkrnl's AvSetDisplayMode (both
// kernels the same); what a console's kernel does is not measured.
// `format`: the front buffer's D3D format (16-bit 1:5:5:5 and 5:6:5 are 2
// bytes a pixel, the rest 4).
inline bool hle_av_mode_refused(const XbeHeap& heap, uint32_t smc_video_mode, uint32_t format, uint32_t pitch) {
    uint32_t bytes = 4;
    switch (format) {
    case 0x02: case 0x03: case 0x10: case 0x1C:   // (LIN_)A1R5G5B5, (LIN_)X1R5G5B5
    case 0x05: case 0x11:                         // (LIN_)R5G6B5
        bytes = 2; break;
    default: break;
    }
    const uint32_t pack = hle_av_capabilities(heap, smc_video_mode) & 0xFF;
    return pitch / bytes >= 1280 && pack != 4 /*AV_PACK_HDTV*/ && pack != 5 /*AV_PACK_VGA*/;
}

// AvSendTVEncoderOption's flicker and luma filters on the Conexant encoder
// (SMBus 0x8A), as nboxkrnl's AvpSetFlickerFilter / AvpSetLumaFilter (and
// oxkrnl's): AV_OPTION_FLICKER_FILTER (11) Param 0 disables the standard
// filter (reg 0xC8 |= 0x40); 1-5 select its level for luma and chroma
// (0xC8 = (0xC8 & 0x80) | L | L << 3, L = 1, 2, 3, 0, 0) and Param 5 also
// enables the adaptive filter (0x34 = 0x80, else 0).  AV_OPTION_ENABLE_
// LUMA_FILTER (14): reg 0x96 LPF1 (0x10) on or off, the chroma filter
// bypassed.  Other encoders (Focus, Xcalibur): nothing written.
inline void hle_av_encoder_option(systems::xbox::SmbusState* s, uint32_t option, uint32_t param) {
    if (!s || s->encoder.part != systems::xbox::VideoEncoder::Conexant) return;
    auto rd = [&](uint8_t reg) { uint32_t v = 0; hle_smbus_transact(s, 0x8B, reg, false, false, &v); return v & 0xFF; };
    auto wr = [&](uint8_t reg, uint32_t v) { hle_smbus_transact(s, 0x8A, reg, false, true, &v); };
    if (option == 11) {
        if (param == 0) {
            wr(0xC8, rd(0xC8) | 0x40);
        } else {
            const uint32_t level = param == 1 ? 1 : param == 2 ? 2 : param == 3 ? 3 : 0;
            wr(0xC8, (rd(0xC8) & 0x80) | level | (level << 3));
            wr(0x34, param == 5 ? 0x80 : 0x00);
        }
    } else if (option == 14) {
        wr(0x96, (rd(0x96) & 0x0F) | (param ? 0x10 : 0x00));
    }
}

// The refresh rate and RASTER lines a frame of the mode AvSetDisplayMode
// sets (the HLE programs no encoder or CRTC, whose timing would give them):
// 720p / 1080i 59.94 Hz with 750 / 1125 lines (the SMPTE 296M / 274M
// totals); SD modes 50 Hz on PAL-I unless PAL-60 (the user's 60 Hz flag,
// 0x00400000) is set, else 59.94 Hz, with 625 / 525 lines.  As oxkrnl's
// mode choice.  The width is the AV mode's (av_mode_width), else the
// pitch's: a field-rendered buffer's pitch is half its line's.
inline void hle_av_mode_refresh(const XbeHeap& heap, uint32_t smc_video_mode, uint32_t mode, uint32_t format,
                                uint32_t pitch) {
    if (!heap.set_refresh) return;
    uint32_t bytes = 4;
    switch (format) {
    case 0x02: case 0x03: case 0x10: case 0x1C: case 0x05: case 0x11: bytes = 2; break;
    default: break;
    }
    uint32_t width = systems::xbox::av_mode_width(mode);
    if (!width) width = pitch / bytes;
    const uint32_t lines = width >= 1920 ? 1125 : width >= 1280 ? 750 : 0;
    const uint32_t caps = hle_av_capabilities(heap, smc_video_mode);
    const bool pal50 = width < 1280 && (caps & 0xF00) == 0x300 /*PAL-I*/ && !(caps & 0x00400000);
    if (pal50) heap.set_refresh(heap.set_refresh_user, 50, 1, 0);
    else heap.set_refresh(heap.set_refresh_user, 60000, 1001, lines);
}

// AvSetDisplayMode's effect on the scan-out: the CRTC start moves to the
// frame buffer; a mode (not 0, AV_MODE_OFF, which keeps the scan-out as it
// is) also sets the format, pitch and refresh rate, unless the pack cannot
// carry it (hle_av_mode_refused).
inline void hle_av_set_display_mode(const XbeHeap& heap, uint32_t smc_mode, uint32_t mode, uint32_t format,
                                    uint32_t pitch, uint32_t fb) {
    if (mode && hle_av_mode_refused(heap, smc_mode, format, pitch)) {
        xlog::print(xlog::Level::info, "[hle] AvSetDisplayMode: pitch %u (format %X) needs an HDTV or VGA pack: refused\n",
                    pitch, format);
        return;
    }
    auto* nv = static_cast<systems::xbox::Nv2aState*>(heap.nv2a_ptr);
    if (!nv) return;
    nv->pcrtc_regs[systems::xbox::pcrtc::START / 4] = fb;
    if (mode) {
        hle_av_mode_refresh(heap, smc_mode, mode, format, pitch);
        nv->av_mode = mode;
        nv->av_format = format;
        nv->av_pitch = pitch;
    }
    xlog::print(xlog::Level::info, "[hle] AvSetDisplayMode: mode=%08X format=%X pitch=%u fb=%08X\n", mode, format,
                pitch, fb);
}

// The DVD tray state HalReadSMCTrayState reports: the SMC's tray register
// (0x03) masked to its state bits (0x70); a state other than "closed, no
// media" (0x40) or "closed, media detected" (0x60) reads as open (0x10), as
// nboxkrnl's HalReadSMCTrayState.
inline uint32_t hle_smc_tray_state(systems::xbox::SmbusState* s, uint32_t* state) {
    uint32_t v = 0;
    const uint32_t status = hle_smbus_transact(s, 0x21, chip::pic16lc_smc::TRAY_STATE, false, false, &v);
    if (status != 0) return status;
    v &= 0x70;
    *state = (v == 0x40 || v == 0x60) ? v : 0x10;
    return 0;
}

// An SMC event (its INTERRUPT_REASON bits), as the kernel's SCI handler
// takes it: each tray event counts as a change of the tray state and drops
// the state HalReadSMCTrayState keeps (nboxkrnl's
// HalpServiceNextSMBusInterruptReason: unloading after the eject button,
// closed after "tray closing", read again after "tray opening" / "tray
// closed").  The kernel answers the eject button: TRAY_EJECT opens a closed
// tray and closes an open one (as Xbox Linux's xbox-extsmi).  The power
// button asks for the shutdown (run_step starts it).  The reboot to the
// dashboard a retail kernel does when the tray opens under a title is not
// modelled (nboxkrnl leaves it as a TODO too).
inline void hle_smc_event(XbeHeap& heap, uint32_t reason) {
    namespace smc = chip::pic16lc_smc;
    if (reason & smc::REASON_TRAY_EJECT) {
        ++heap.tray_changes;
        heap.tray_state = 0x20;                             // unloading
        uint32_t st = 0;
        if (hle_smbus_transact(heap.smbus_ptr, 0x21, smc::TRAY_STATE, false, false, &st) == 0) {
            uint32_t v = (st & 0x70) == smc::TRAY_OPEN ? smc::EJECT_LOAD : smc::EJECT_OPEN;
            hle_smbus_transact(heap.smbus_ptr, 0x20, smc::TRAY_EJECT, false, true, &v);
        }
    }
    if (reason & smc::REASON_TRAY_OPENED)   { ++heap.tray_changes; heap.tray_state = XbeHeap::TRAY_UNKNOWN; }
    if (reason & smc::REASON_TRAY_CLOSED)   { ++heap.tray_changes; heap.tray_state = 0x00; }
    if (reason & smc::REASON_TRAY_DETECTED) { ++heap.tray_changes; heap.tray_state = XbeHeap::TRAY_UNKNOWN; }
    if (reason & smc::REASON_SHUTDOWN) heap.shutdown_requested = true;
}

// HalInitiateShutdown's work: the shutdown notification routines
// (HalRegisterShutdownNotification; highest priority first, the list's
// order) are called in turn, NotificationRoutine(Registration) each (NTAPI:
// their frames are chained below ESP), the last returns into
// HLE_SHUTDOWN_RETURN, which tells the SMC to power off.  The thread goes
// to the first routine now (from HalInitiateShutdown's stub, or wherever
// the power button found it) and never comes back.
inline void hle_begin_shutdown(Executor& exec, XbeHeap& heap) {
    heap.shutdown_started = true;
    GuestMem mem = guest_mem(exec);
    const uint32_t head = hle_guest_addr(KDATA_HalShutdownList());
    std::vector<uint32_t> regs;
    for (uint32_t at = mem.rd32(head); at != head && mem.ok(at - 8, 16) && regs.size() < 4096; at = mem.rd32(at))
        if (mem.rd32(at - 8)) regs.push_back(at - 8);
    uint32_t esp = exec.ctx.gp[GP_ESP], next = hle_stub_addr(HLE_SHUTDOWN_RETURN);
    for (size_t i = regs.size(); i-- > 0;) {
        esp -= 8;
        mem.wr32(esp, next);
        mem.wr32(esp + 4, regs[i]);
        next = mem.rd32(regs[i]);
    }
    exec.ctx.eip = next;
    exec.ctx.gp[GP_ESP] = esp;
}

// Deliver the first kernel APC queued to the current thread (below
// APC_LEVEL; [ESP] is where the thread goes on afterwards): its KAPC comes
// off the queue (Inserted cleared), KernelRoutine(Apc, &NormalRoutine,
// &NormalContext, &SystemArgument1, &SystemArgument2) runs at APC_LEVEL,
// then NormalRoutine(NormalContext, SystemArgument1, SystemArgument2), if
// the kernel routine left one, at PASSIVE_LEVEL, as NT's KiDeliverApc.  A
// block on the stack keeps the routines' arguments and the thread's EAX,
// ECX, EDX, EFLAGS and IRQL; HLE_APC_RETURN restores them.  KAPC: Type,
// ApcMode (2), Inserted (3), Thread (4), ApcListEntry, KernelRoutine
// (0x10), RundownRoutine, NormalRoutine (0x18), NormalContext,
// SystemArgument1 (0x20), SystemArgument2.
namespace apcblk {
constexpr uint32_t PHASE = 0, NORMAL = 4, CONTEXT = 8, ARG1 = 12, ARG2 = 16, IRQL = 20, EAX = 24, ECX = 28,
                   EDX = 32, EFLAGS = 36, BYTES = 40;
}
inline bool hle_deliver_kernel_apc(Executor& exec, XbeHeap& heap) {
    auto it = heap.kernel_apcs.find(exec.ctx.fs_base);
    if (it == heap.kernel_apcs.end() || it->second.empty()) return false;
    GuestMem mem = guest_mem(exec);
    const uint32_t apc = it->second.front();
    it->second.pop_front();
    if (it->second.empty()) heap.kernel_apcs.erase(it);
    if (mem.ok(apc + 3, 1)) mem.ptr(apc + 3)[0] = 0;                  // Inserted
    using namespace apcblk;
    uint32_t b = exec.ctx.gp[GP_ESP] - BYTES;
    const uint32_t v[] = {0, mem.rd32(apc + 0x18), mem.rd32(apc + 0x1C), mem.rd32(apc + 0x20), mem.rd32(apc + 0x24),
                          hle_irql(exec, exec.ctx.fs_base), exec.ctx.gp[GP_EAX], exec.ctx.gp[GP_ECX],
                          exec.ctx.gp[GP_EDX], exec.ctx.eflags};
    for (uint32_t i = 0; i < BYTES / 4; ++i) mem.wr32(b + 4 * i, v[i]);
    hle_clear_direction_flag(exec);
    uint32_t esp = b;
    const uint32_t kernel = mem.rd32(apc + 0x10);
    if (!kernel) {                                    // no kernel routine: straight to the normal one
        exec.ctx.gp[GP_ESP] = esp;
        exec.ctx.eip = hle_stub_addr(HLE_APC_RETURN);
        return true;
    }
    for (const uint32_t a : {b + ARG2, b + ARG1, b + CONTEXT, b + NORMAL, apc, hle_stub_addr(HLE_APC_RETURN)}) {
        esp -= 4;
        mem.wr32(esp, a);
    }
    exec.ctx.gp[GP_ESP] = esp;
    hle_set_irql(exec, exec.ctx.fs_base, 1);
    exec.ctx.eip = kernel;
    return true;
}

// A thread's priority changed: the run ends here (priority_exit), so the
// next step runs the ready thread of the highest priority now, as NT
// reschedules on the change: a thread raised above the caller, or the
// caller lowered below a ready one, takes the processor at once.
inline void hle_priority_changed(Executor& exec, XbeHeap& heap) {
    heap.priority_exit = true;
    exec.ctx.halted = true;
}

// The thread's IRQL went down (KfLowerIrql, the end of a DPC or of a
// KeSynchronizeExecution routine): an interrupt pending at an IRQL it now
// unmasks is taken.  A DISPATCH interrupt (queued DPCs, due timers) or a
// device interrupt ends the thread's run, so that run_step's interrupt phase
// runs them before the thread goes on, and the thread keeps the processor
// (irql_exit) unless they ready one of higher priority.  The APC interrupt
// is dismissed: kernel APCs are delivered by the waits here.
inline void hle_irql_lowered(Executor& exec, XbeHeap& heap) {
    const uint32_t pending = hle_irql_pending(exec);
    const uint32_t unmasked = hle_irql_unmasked(pending, hle_irql(exec, exec.ctx.fs_base));
    if (!unmasked) return;
    hle_set_irql_pending(exec, pending & ~unmasked);
    if (unmasked & ~2u) {               // run_step delivers the APCs too, after these
        heap.irql_exit = true;
        exec.ctx.halted = true;
        return;
    }
    hle_deliver_kernel_apc(exec, heap);   // the APC interrupt ([ESP]: where the thread goes on)
}

// HLE_APC_RETURN: the kernel routine returned (ESP at the block): the
// normal routine is called if it left one; else, and after the normal
// routine, the thread's registers and IRQL come back and it goes on (the
// stub's RET), or the next queued APC is delivered.
inline void hle_apc_returned(Executor& exec, XbeHeap& heap) {
    using namespace apcblk;
    GuestMem mem = guest_mem(exec);
    const uint32_t b = exec.ctx.gp[GP_ESP];
    const uint32_t normal = mem.rd32(b + NORMAL);
    if (mem.rd32(b + PHASE) == 0 && normal) {
        mem.wr32(b + PHASE, 1);
        uint32_t esp = b;
        for (const uint32_t a : {mem.rd32(b + ARG2), mem.rd32(b + ARG1), mem.rd32(b + CONTEXT), hle_stub_addr(HLE_APC_RETURN)}) {
            esp -= 4;
            mem.wr32(esp, a);
        }
        exec.ctx.gp[GP_ESP] = esp;
        hle_set_irql(exec, exec.ctx.fs_base, 0);
        exec.ctx.eip = normal;
        return;
    }
    exec.ctx.gp[GP_EAX] = mem.rd32(b + EAX);
    exec.ctx.gp[GP_ECX] = mem.rd32(b + ECX);
    exec.ctx.gp[GP_EDX] = mem.rd32(b + EDX);
    exec.ctx.eflags = mem.rd32(b + EFLAGS);
    hle_set_irql(exec, exec.ctx.fs_base, (uint8_t)mem.rd32(b + IRQL));
    exec.ctx.gp[GP_ESP] = b + BYTES;
    if (hle_irql(exec, exec.ctx.fs_base) < 1) hle_deliver_kernel_apc(exec, heap);
}

// A CPU exception the guest took (Executor::hle_exception: there is no IDT
// in HLE): dispatched to the thread's exception handlers.
inline bool hle_exception_handler(Executor& exec, uint8_t vector, uint32_t eip, uint32_t error, void* user) {
    auto* heap = static_cast<XbeHeap*>(user);
    return seh_cpu_exception(exec, heap->seh_frames(exec.ctx.fs_base), vector, eip, error);
}

} // namespace xbe
#include "hle_ext.hpp"
namespace xbe {

inline bool hle_handler_body(Executor& exec, uint32_t ordinal, void* user);
// The HLE kernel call (Executor::hle_handler): the export's handler, then
// ObpObjectHandleTable.HandleCount brought up to date (every live handle:
// objects, files, symbolic links).
inline bool default_hle_handler(Executor& exec, uint32_t ordinal, void* user) {
    auto* heap = static_cast<XbeHeap*>(user);
    heap->ram_view = exec.phys;
    heap->ram_view_size = exec.ram_size;
    const bool r = hle_handler_body(exec, ordinal, user);
    const uint32_t count = (uint32_t)(heap->objects.size() + heap->fs.handle_count() + heap->symlinks.size());
    const uint32_t pa = KDATA_ObpObjectHandleTable();
    if (pa + 4 <= exec.ram_size) memcpy(exec.phys + pa, &count, 4);
    return r;
}
inline bool hle_handler_body(Executor& exec, uint32_t ordinal, void* user) {
    auto* heap = static_cast<XbeHeap*>(user);

    if (ordinal == HLE_CALLBACK_RETURN) {   // an ISR or DPC returned: end the run
        exec.ctx.halted = true;
        return true;
    }
    switch (ordinal) {                      // structured exception handling (hle_seh.hpp)
    case HLE_SEH_RETURN:        seh_handler_returned(exec, heap->seh_frames(exec.ctx.fs_base)); return true;
    case HLE_SEH_NESTED:        seh_guard_handler(exec, false); return true;
    case HLE_SEH_NESTED_UNWIND: seh_guard_handler(exec, true); return true;
    case HLE_IO_COMPLETION_RETURN: io_completion_returned(exec, *heap); return true;   // hle_io.hpp
    case HLE_IO_SYNC_RETURN:       io_sync_returned(exec, *heap); return true;
    case HLE_IO_SYNC_WAIT:         io_sync_wait(exec, *heap); return true;
    case HLE_DPC_RETURN: {                  // a DPC KeInsertQueueDpc ran at once returned: TRUE
        // [ESP] = the caller's IRQL, then its return address.
        GuestMem mem = guest_mem(exec);
        const uint32_t esp = exec.ctx.gp[GP_ESP];
        const uint8_t old_irql = (uint8_t)mem.rd32(esp);
        exec.ctx.gp[GP_ESP] = esp + 4;
        if (exec.ctx.fs_base) mem.wr32(exec.ctx.fs_base + KPCR_DPC_ROUTINE_ACTIVE, 0);
        exec.ctx.gp[GP_EAX] = 1;
        // DPCs it queued (DpcRoutineActive set) run before the caller goes
        // on, as the console's DPC loop drains the queue.
        if (old_irql < 2 && !heap->pending_dpcs.empty()) hle_set_irql_pending(exec, hle_irql_pending(exec) | 4u);
        hle_set_irql(exec, exec.ctx.fs_base, old_irql);
        hle_irql_lowered(exec, *heap);
        return true;
    }
    case HLE_IRQL_LOWERED:                  // KfLowerIrql unmasked a pending interrupt
        hle_irql_lowered(exec, *heap);
        return true;
    case HLE_APC_RETURN:                    // a kernel APC routine returned
        hle_apc_returned(exec, *heap);
        return true;
    case HLE_SHUTDOWN_RETURN: {             // the shutdown notification routines returned
        // SMC POWER_OFF (command 0x02) 0x80: power off.  The machine stops.
        uint32_t v = 0x80;
        hle_smbus_transact(heap->smbus_ptr, 0x20, chip::pic16lc_smc::POWER_OFF, false, true, &v);
        heap->powered_off = true;
        xlog::print(xlog::Level::info, "[hle] the console powered off\n");
        exec.ctx.eip = 0xFFFFFFFF;
        exec.ctx.halted = true;
        return true;
    }
    case HLE_NOTIFY_RETURN: {               // the thread notify routines returned: the status back
        const uint32_t esp = exec.ctx.gp[GP_ESP];
        exec.ctx.gp[GP_EAX] = guest_mem(exec).rd32(esp);
        exec.ctx.gp[GP_ESP] = esp + 4;      // the stub's RET returns to the caller
        return true;
    }
    case HLE_SYNC_RETURN: {                 // a KeSynchronizeExecution routine returned
        // [ESP] = its result (the stub pushed EAX), the caller's IRQL, its return address.
        GuestMem mem = guest_mem(exec);
        const uint32_t esp = exec.ctx.gp[GP_ESP];
        exec.ctx.gp[GP_EAX] = mem.rd32(esp);
        hle_set_irql(exec, exec.ctx.fs_base, (uint8_t)mem.rd32(esp + 4));
        exec.ctx.eip = mem.rd32(esp + 8);
        exec.ctx.gp[GP_ESP] = esp + 12;
        if (hle_irql_unmasked(hle_irql_pending(exec), hle_irql(exec, exec.ctx.fs_base))) {
            exec.ctx.gp[GP_ESP] = esp + 8;          // [ESP] = the return address (the stub keeps no RET)
            exec.ctx.eip = hle_stub_addr(HLE_DPC_RETURN) + 7;   // a RET
            hle_irql_lowered(exec, *heap);
        }
        return true;
    }
    case 265:                      rtl_capture_context(exec); return true;   // RtlCaptureContext (hle_seh.hpp)
    case HLE_THREAD_PARKED:                 // stopped for good: run the stub again
        exec.ctx.eip -= 7;
        exec.ctx.halted = true;
        return true;
    default: break;
    }
    bool traced = false, traced_all = false;
    // Trace HLE calls with their return address: the first calls of each
    // ordinal, or all of them with XERMU_HLE_TRACE=1.  Tracing every call
    // made busy titles log tens of MB and run far slower.  This runs before
    // any handler (the file system and dispatcher ones too), while the
    // arguments are still on the stack.
    uint32_t ret_addr = 0;
    uint32_t hle_esp = exec.ctx.gp[GP_ESP];
    if (gin(exec, hle_esp, 4))
        memcpy(&ret_addr, gptr(exec, hle_esp), 4);
    {
        static const bool trace_all = [] {
            const char* e = getenv("XERMU_HLE_TRACE");
            return e && *e && *e != '0';
        }();
        constexpr uint32_t TRACE_FIRST = 16;
        static uint32_t calls[MAX_KERNEL_ORDINALS] = {};
        // Suppress repeated lines for high-frequency ordinals (wait/delay/critsec)
        static uint32_t last_ordinal = 0;
        static uint32_t repeat_count = 0;
        uint32_t n = ordinal < MAX_KERNEL_ORDINALS ? ++calls[ordinal] : 0;
        bool repeat = ordinal == last_ordinal &&
            (ordinal == ORD_RtlEnterCriticalSection || ordinal == ORD_RtlLeaveCriticalSection ||
             ordinal == ORD_KeDelayExecutionThread   || ordinal == ORD_KeWaitForSingleObject ||
             ordinal == ORD_KeWaitForMultipleObjects  || ordinal == ORD_NtWaitForSingleObject ||
             ordinal == ORD_NtWaitForMultipleObjectsEx || ordinal == ORD_RtlInitializeCriticalSection);
        traced_all = trace_all;
        if (trace_all ? repeat : n > TRACE_FIRST) {
            repeat_count++;
        } else {
            if (repeat_count > 0 && trace_all)
                xlog::print(xlog::Level::info, "[hle]   ... repeated %u times\n", repeat_count);
            repeat_count = 0;
            traced = true;
            xlog::print(xlog::Level::info, "[hle] ordinal %u  EIP=0x%08X  ESP=0x%08X  EBP=0x%08X  ret=0x%08X%s\n",
                    ordinal, exec.ctx.eip, hle_esp, exec.ctx.gp[GP_EBP], ret_addr,
                    !trace_all && n == TRACE_FIRST ? "  (further calls not traced; XERMU_HLE_TRACE=1 traces all)" : "");
        }
        last_ordinal = ordinal;
    }

    // File system calls return an NTSTATUS: log it with the traced call
    // (not for a call that waits for the drive and runs again).
    if (hle_fs_ordinal(exec, heap, ordinal)) {
        if (traced && traced_all && !exec.ctx.halted)
            xlog::print(xlog::Level::info, "[hle]   -> 0x%08X\n", exec.ctx.gp[GP_EAX]);
        return true;
    }
    // Critical section calls in a row (see the spin-wait heuristic below).
    if (ordinal == ORD_RtlEnterCriticalSection || ordinal == ORD_RtlLeaveCriticalSection) {
        if (++heap->cs_spin_count > 200) {
            heap->cs_spin_count = 0;
            exec.ctx.halted = true;  // yield — run_step will fire DPCs
            heap->yield_step = true;
        }
    }
    if (hle_sync_ordinal(exec, heap, ordinal)) return true;
    // A crypto function the title replaced (XcUpdateCrypto): its own code
    // runs, with the caller's arguments and return address as they are.
    if (ordinal >= ORD_XcSHAInit && ordinal < ORD_XcSHAInit + 16 && heap->crypto_override[ordinal - ORD_XcSHAInit]) {
        exec.ctx.eip = heap->crypto_override[ordinal - ORD_XcSHAInit];
        return true;
    }
    if (hle_ext_ordinal(exec, heap, ordinal)) return true;

    // Detect spin-wait: rapid repeated Enter/Leave CS pattern.
    // After enough spins, yield to let DPCs/timers fire.
    // (The count is the machine's: a process-wide one carried the last
    // title's count into the next.)
    // (Counted before hle_sync_ordinal, which handles them.)
    heap->cs_spin_count = 0;

    switch (ordinal) {
    case ORD_AvGetSavedDataAddress:
        // PVOID AvGetSavedDataAddress(void): what AvSetSavedDataAddress kept
        // (the frame buffer a title leaves for the next one): NULL at a cold
        // boot, the last image's after a quick reboot (BootConfig).
        exec.ctx.gp[GP_EAX] = heap->av_saved_data;
        return true;

    case ORD_AvSetDisplayMode: {
        // void AvSetDisplayMode(PVOID RegisterBase, ULONG Step, ULONG Mode,
        //                       ULONG Format, ULONG Pitch, ULONG FrameBuffer)
        // Returns STATUS_SUCCESS: D3D repeats the call while it returns
        // non-zero.  Points the CRTC at the new framebuffer, as the real
        // kernel does (NV_PCRTC_START).  720p / 1080i on an SD pack: refused,
        // the scan-out stays (hle_av_mode_refused; still STATUS_SUCCESS, as
        // oxkrnl, so D3D does not repeat the call).  Mode 0 (AV_MODE_OFF)
        // keeps the scan-out as it is and only moves the frame buffer.
        uint32_t smc_mode = 0;
        memcpy(&smc_mode, pptr(exec, KDATA_HalBootSMCVideoMode()), 4);
        hle_av_set_display_mode(*heap, smc_mode, stack_arg(exec, 2), stack_arg(exec, 3), stack_arg(exec, 4),
                                stack_arg(exec, 5));
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 6);
        return true;
    }

    case ORD_AvSetSavedDataAddress:
        // void AvSetSavedDataAddress(PVOID)
        heap->av_saved_data = stack_arg(exec, 0);
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_DbgPrint: {
        // ULONG DbgPrint(PCH Format, ...) (cdecl: the caller pops): the
        // debug output goes to the log, formatted (%d %i %u %x %X %p %c %s,
        // flags, width, precision, l / h / ll).
        xlog::print(xlog::Level::info, "[dbg] %s", hle_format(exec, stack_arg(exec, 0), 1).c_str());
        exec.ctx.gp[GP_EAX] = 0;
        return true;
    }

    case ORD_ExAllocatePool:
    case ORD_MmAllocateContiguousMemory: {
        // PVOID ExAllocatePool(ULONG size)
        // PVOID MmAllocateContiguousMemory(ULONG size)
        uint32_t size = stack_arg(exec, 0);
        const bool contiguous = ordinal == ORD_MmAllocateContiguousMemory;
        uint32_t addr = contiguous ? heap->contiguous_va(heap->alloc(size, 0x1000, true, 0xFFFFFFFFu, 0, true), size)
                                   : heap->sys_pool_alloc(exec, XbeHeap::pool_block_size(size));
        if (addr) memset(contiguous ? pptr(exec, XbeHeap::ram_alias_pa(addr)) : gptr(exec, addr), 0, size);
        if (addr && contiguous) heap->set_page_protect(XbeHeap::ram_alias_pa(addr), size, XbeHeap::X_PAGE_READWRITE);
        exec.ctx.gp[GP_EAX] = addr;
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_MmAllocateContiguousMemoryEx: {
        // PVOID MmAllocateContiguousMemoryEx(SIZE, LowAddr, HighAddr, Align, Protect)
        uint32_t size = stack_arg(exec, 0);
        uint32_t lowest = stack_arg(exec, 1);
        uint32_t highest = stack_arg(exec, 2);
        uint32_t align = stack_arg(exec, 3);
        const uint32_t protect = stack_arg(exec, 4);
        if (align < 0x1000) align = 0x1000;
        // Zero bytes or an invalid protection fail, as in the kernel; the
        // protection is recorded for MmQueryAddressProtect.
        if (!size || !XbeHeap::valid_system_protect(protect)) {
            xlog::print(xlog::Level::info, "[hle] MmAllocateContiguousMemoryEx: size=%08X protect=%08X refused\n", size, protect);
            exec.ctx.gp[GP_EAX] = 0;
            stdcall_cleanup(exec, 5);
            return true;
        }
        // [LowestAcceptable, HighestAcceptable] physical, highest first as
        // the kernel does.  Titles claim fixed regions this way (Halo:
        // 0x345000 bytes at 0x61000 and its map data's 0x1600000 at
        // 0x3A6000): paged memory there moves (XbeHeap::alloc).
        // The page holding HighestAcceptable is acceptable; a Lowest above it
        // is taken down to it (kernel test suite on the retail kernel).
        const uint32_t end = highest >= 0xFFFFF000u ? 0xFFFFFFFFu : (highest & ~0xFFFu) + 0x1000u;
        if (lowest >= end) lowest = end - 0x1000u;
        const uint32_t addr = heap->alloc(size, align, true, end, lowest, true);
        if (addr) {
            memset(pptr(exec, addr), 0, size);
            heap->set_page_protect(addr, size, protect);
        }
        const uint32_t va = heap->contiguous_va(addr, size);
        xlog::print(xlog::Level::info, "[hle] MmAllocateContiguousMemoryEx: size=%08X range=%08X-%08X align=%08X protect=%08X -> addr=%08X\n",
                size, lowest, highest, align, protect, va);
        if (!va && xlog::enabled(xlog::Level::debug)) {
            const auto [at, run] = heap->largest_free_run();
            xlog::print(xlog::Level::debug, "[hle]   free: %llu KB, largest run %08X+%X\n",
                        (unsigned long long)(heap->free_bytes() >> 10), at, run);
        }
        exec.ctx.gp[GP_EAX] = va;
        stdcall_cleanup(exec, 5);
        return true;
    }

    case ORD_MmFreeContiguousMemory:
        // Contiguous memory is what the GPU reads (vertex buffers, textures,
        // surfaces).  The hardware pusher runs while the CPU goes on, so the
        // methods queued before a free have read the memory by then, and
        // the next allocation reuses it: run the GPU pusher's pending
        // methods first (nxdk_pgraph_tests Stencil: a reallocated vertex
        // buffer per draw).
        if (heap->nv2a_ptr) static_cast<systems::xbox::Nv2aState*>(heap->nv2a_ptr)->sync_for_idle_poll(systems::xbox::Nv2aS0Stats::HLE_MMFREE);
        heap->free(stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_ExFreePool:
        heap->free(stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_MmPersistContiguousMemory: {
        // VOID MmPersistContiguousMemory(PVOID BaseAddress, ULONG NumberOfBytes, BOOLEAN Persist)
        // Marks (or unmarks) the pages under [BaseAddress, +NumberOfBytes)
        // to be kept, contents and physical address, across a quick reboot
        // (D3D's PersistDisplay: the frame buffer for the next title's
        // loading screen).
        const uint32_t va = stack_arg(exec, 0), bytes = stack_arg(exec, 1);
        const bool persist = (stack_arg(exec, 2) & 0xFF) != 0;
        const uint32_t pa = unpaged_alias(exec.ctx, va);
        if (bytes && in_ram(exec.ctx, pa, bytes)) {
            for (uint32_t p = pa >> 12; p <= (pa + bytes - 1) >> 12; ++p) {
                if (persist) heap->persisted_pages.insert(p);
                else heap->persisted_pages.erase(p);
            }
        }
        xlog::print(xlog::Level::info, "[hle] MmPersistContiguousMemory(%08X, %08X, %d): %zu pages persisted\n",
                    va, bytes, int(persist), heap->persisted_pages.size());
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_MmGetPhysicalAddress: {
        // ULONG_PTR MmGetPhysicalAddress(PVOID va)
        // HLE runs unpaged: the contiguous / write-combined views and the
        // remapped XBE image translate, everything else is identity.
        uint32_t va = stack_arg(exec, 0);
        exec.ctx.gp[GP_EAX] = unpaged_alias(exec.ctx, va);
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_NtAllocateVirtualMemory: {
        // NTSTATUS NtAllocateVirtualMemory(IN OUT PVOID *BaseAddress,
        //          ULONG_PTR ZeroBits, IN OUT PSIZE_T RegionSize,
        //          ULONG AllocationType, ULONG Protect)
        // Identity regions (VA = PA) are committed when reserved, so
        // MEM_COMMIT inside one only reports the page-rounded range back:
        // heaps reserve once and commit at addresses they compute from the
        // reservation's base.  Page-mapped regions (XbeHeap::vm_paged) take
        // RAM at commit.
        constexpr uint32_t X_MEM_COMMIT = 0x1000, X_MEM_RESERVE = 0x2000, X_MEM_TOP_DOWN = 0x100000;
        uint32_t base_ptr = stack_arg(exec, 0);
        uint32_t size_ptr = stack_arg(exec, 2);
        uint32_t type     = stack_arg(exec, 3);
        uint32_t protect  = stack_arg(exec, 4);
        uint32_t req_base = 0, req_size = 0;
        gread(exec, base_ptr, &req_base, 4);
        gread(exec, size_ptr, &req_size, 4);
        uint32_t status = 0, base = 0, size = 0;
        if (req_size == 0 || !(type & (X_MEM_COMMIT | X_MEM_RESERVE))) {
            status = 0xC000000Du; // STATUS_INVALID_PARAMETER
        } else if (XbeHeap::VmRegion* in = req_base ? heap->vm_holding(req_base, req_size) : nullptr) {
            base = req_base & ~0xFFFu;
            size = ((req_base + req_size + 0xFFFu) & ~0xFFFu) - base;
            if (type & X_MEM_COMMIT) {
                XbeHeap::VmRegion& r = *in;
                if (r.paged()) {
                    if (!heap->vm_commit(exec, r, base, size, protect)) status = 0xC0000017u;   // STATUS_NO_MEMORY
                } else {
                    // Pages committed now come zeroed (only reserved ones: a
                    // title cannot have used them on the console).
                    for (uint32_t a = base; a - base < size; a += 0x1000)
                        if (!r.page[(a - r.base) >> 12]) memset(gptr(exec, a), 0, 0x1000);
                    XbeHeap::vm_set_pages(r, base, size, protect);
                }
            }
        } else {
            // New reservation (64 KB granularity, like the kernel).  A
            // requested address that is not free fails with
            // STATUS_CONFLICTING_ADDRESSES (identity regions ignore it).
            size = (req_size + 0xFFFu) & ~0xFFFu;
            if (req_base && heap->vm_paged) size = ((req_base + req_size + 0xFFFu) & ~0xFFFu) - (req_base & ~0xFFFFu);
            if (!heap->vm_paged) {
                base = heap->alloc(size, 0x10000);
                if (!base && heap->vm_paged_mode != 0) {
                    heap->vm_paged = true;
                    xlog::print(xlog::Level::info, "[hle] NtAllocateVirtualMemory: no identity block for %08X bytes: "
                                "page mapping on\n", size);
                }
            }
            if (heap->vm_paged) {
                base = heap->vm_va_alloc(size, req_base, (type & X_MEM_TOP_DOWN) != 0);
                if (!base) status = req_base ? 0xC0000018u : 0xC0000017u;   // CONFLICTING_ADDRESSES / NO_MEMORY
                else {
                    heap->vm_regions.push_back({base, size, protect, std::vector<uint32_t>(size >> 12, 0u),
                                                std::vector<uint32_t>(size >> 12, 0u)});
                    if ((type & X_MEM_COMMIT) && !heap->vm_commit(exec, heap->vm_regions.back(), base, size, protect)) {
                        heap->vm_regions.pop_back();
                        heap->vm_va_release(base, size);
                        status = 0xC0000017u;
                    }
                }
            } else if (!base) status = 0xC0000017u; // STATUS_NO_MEMORY
            else {
                memset(gptr(exec, base), 0, size);
                heap->vm_regions.push_back({base, size, protect,
                                            std::vector<uint32_t>(size >> 12, (type & X_MEM_COMMIT) ? protect : 0u), {}});
            }
        }
        if (status == 0) {
            gwrite(exec, base_ptr, &base, 4);
            gwrite(exec, size_ptr, &size, 4);
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 5);
        return true;
    }

    case ORD_NtFreeVirtualMemory: {
        // NTSTATUS NtFreeVirtualMemory(IN OUT PVOID *BaseAddress,
        //          IN OUT PSIZE_T RegionSize, ULONG FreeType)
        // As the console does it (ergo720's tests, nboxkrnl 1a2b26d): unlike
        // NT, MEM_RELEASE takes a nonzero size and a base inside a region and
        // releases just those pages, the rest stays reserved; a size of 0
        // releases the whole region and then needs its base.  The range must
        // lie in one region.  Base and size come back page aligned.
        constexpr uint32_t X_MEM_DECOMMIT = 0x4000, X_MEM_RELEASE = 0x8000, HIGHEST_USER = 0x7FFEFFFFu;
        uint32_t base_ptr = stack_arg(exec, 0);
        uint32_t size_ptr = stack_arg(exec, 1);
        uint32_t type     = stack_arg(exec, 2);
        uint32_t req_base = 0, req_size = 0;
        gread(exec, base_ptr, &req_base, 4);
        gread(exec, size_ptr, &req_size, 4);
        uint32_t status = 0;
        // The pages the range touches (an unaligned base with size 0 is one page, as there).
        const uint32_t base = req_base & ~0xFFFu;
        uint32_t size = uint32_t(((uint64_t)(req_base & 0xFFFu) + req_size + 0xFFFu) >> 12 << 12);
        const XbeHeap::VmRegion* r = nullptr;
        if ((type != X_MEM_DECOMMIT && type != X_MEM_RELEASE) || req_base > HIGHEST_USER ||
            HIGHEST_USER - req_base < req_size)
            status = 0xC000000Du;                                   // STATUS_INVALID_PARAMETER
        else if (!(r = heap->vm_find(req_base)))
            status = 0xC00000A0u;                                   // STATUS_MEMORY_NOT_ALLOCATED
        else if (size && base + size - r->base > r->size)
            status = 0xC000001Au;                                   // STATUS_UNABLE_TO_FREE_VM
        else if (type == X_MEM_RELEASE && !size && base != r->base)
            status = 0xC000009Fu;                                   // STATUS_FREE_VM_NOT_AT_BASE
        else {
            if (!size && base == r->base) size = r->size;          // the whole region
            if (type == X_MEM_RELEASE) {
                if (r->paged()) heap->vm_release_paged(exec, r, base, size);
                else heap->vm_release(r, base, size);
            } else if (size && r->paged()) {
                heap->vm_decommit(exec, *heap->vm_find(base), base, size);
            } else if (size) {
                // The pages lose their contents and their commitment; the
                // reservation stays and a later commit sees zeroed memory
                // (the CRT heap and other allocators rely on this).
                memset(gptr(exec, base), 0, size);
                XbeHeap::vm_set_pages(*heap->vm_find(base), base, size, 0);
            }
            gwrite(exec, base_ptr, &base, 4);
            gwrite(exec, size_ptr, &size, 4);
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_HalReadSMBusValue: {
        // NTSTATUS HalReadSMBusValue(UCHAR Addr, UCHAR Cmd, BOOLEAN WordFlag, ULONG *DataValue)
        // Addr is the 8-bit address (read bit set): the SMC, the EEPROM,
        // the video encoder or the temperature sensor of the device model.
        uint32_t val = 0;
        const uint32_t status = hle_smbus_transact(heap->smbus_ptr, (uint8_t)stack_arg(exec, 0),
                                                   (uint8_t)stack_arg(exec, 1), stack_arg(exec, 2) & 0xFF, false, &val);
        const uint32_t data_ptr = stack_arg(exec, 3);
        if (status == 0 && data_ptr) guest_mem(exec).wr32(data_ptr, val);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 4);
        return true;
    }

    case ORD_HalWriteSMBusValue: {
        // NTSTATUS HalWriteSMBusValue(UCHAR Addr, UCHAR Cmd, BOOLEAN WordFlag, ULONG DataValue)
        uint32_t val = stack_arg(exec, 3);
        exec.ctx.gp[GP_EAX] = hle_smbus_transact(heap->smbus_ptr, (uint8_t)stack_arg(exec, 0),
                                                 (uint8_t)stack_arg(exec, 1), stack_arg(exec, 2) & 0xFF, true, &val);
        stdcall_cleanup(exec, 4);
        return true;
    }

    case ORD_HalRegisterShutdownNotification:
        // void HalRegisterShutdownNotification(PHAL_SHUTDOWN_REGISTRATION, BOOLEAN Register):
        // HAL_SHUTDOWN_REGISTRATION {NotificationRoutine, LONG Priority, LIST_ENTRY}
        // linked into the kernel's list before the first entry of lower
        // priority (as nboxkrnl), or unlinked.  The HLE never calls them
        // (it does not shut down through the HAL).
        {
            GuestMem mem = guest_mem(exec);
            const uint32_t reg = stack_arg(exec, 0), link = reg + 8;
            const uint32_t head = hle_guest_addr(KDATA_HalShutdownList());
            if (mem.ok(reg, 16)) {
                if (stack_arg(exec, 1) & 0xFF) {
                    const int32_t prio = (int32_t)mem.rd32(reg + 4);
                    uint32_t at = mem.rd32(head);
                    for (int n = 0; at != head && mem.ok(at - 8, 16) && n < 4096; ++n, at = mem.rd32(at))
                        if ((int32_t)mem.rd32(at - 8 + 4) < prio) break;
                    if (!mem.ok(at, 8)) at = head;
                    const uint32_t before = mem.rd32(at + 4);          // insert before `at`
                    mem.wr32(link, at); mem.wr32(link + 4, before);
                    mem.wr32(before, link); mem.wr32(at + 4, link);
                } else {
                    const uint32_t f = mem.rd32(link), b = mem.rd32(link + 4);
                    if (mem.ok(f, 8) && mem.ok(b, 8) && mem.rd32(b) == link && mem.rd32(f + 4) == link) {
                        mem.wr32(b, f); mem.wr32(f + 4, b);
                    }
                }
            }
        }
        stdcall_cleanup(exec, 2);
        return true;

    case ORD_ExQueryNonVolatileSetting: {
        // NTSTATUS ExQueryNonVolatileSetting(ULONG ValueIndex, ULONG *Type,
        //          PVOID Value, ULONG ValueLength, ULONG *ResultLength)
        // Values come from an XBOX_USER_SETTINGS block (0x60 bytes, the
        // EEPROM user section: English, NTSC, stereo, no parental limits)
        // and the factory section: the user's imported EEPROM's, else
        // built-in defaults.  XC_MAX_OS (0xFF) returns the whole user
        // block (XAPI reads the time zone from it).
        uint32_t value_index = stack_arg(exec, 0);
        uint32_t type_ptr    = stack_arg(exec, 1);
        uint32_t value_ptr   = stack_arg(exec, 2);
        uint32_t value_len   = stack_arg(exec, 3);
        uint32_t result_ptr  = stack_arg(exec, 4);
        constexpr uint32_t X_REG_BINARY = 3, X_REG_DWORD = 4;

        uint8_t user[0x60];
        hle_user_settings(*heap, user);
        const systems::xbox::XboxEeprom* ee = heap->eeprom && heap->eeprom->imported ? heap->eeprom : nullptr;
        // The game region: the EEPROM's (North America unless decrypted);
        // following the title, one its certificate (at the XBE header's
        // 0x118, region at +0xA0) allows.
        uint32_t game_region = ee ? ee->game_region : 1;
        if (heap->region_follow_title) {
            constexpr uint32_t HDR = 0x10000u;
            GuestMem gm = guest_mem(exec);
            const uint32_t cert = gm.ok(HDR + 0x118, 4) ? gm.rd32(HDR + 0x118) : 0;
            if (cert && gm.ok(cert + 0xA0, 4))
                game_region = systems::xbox::XboxEeprom::region_for_title(game_region, gm.rd32(cert + 0xA0));
        }

        uint8_t data[0x100] = {};
        uint32_t size = 4, type = X_REG_DWORD;
        uint32_t status = 0;
        if (value_index < 0x13) {
            memcpy(data, user + HLE_USER_SETTING_OFF[value_index], 4);
            if (value_index == 1 || value_index == 4) type = X_REG_BINARY;
        } else if (value_index == 0xFF) {
            memcpy(data, user, sizeof(user));
            size = sizeof(user);
            type = X_REG_BINARY;
        } else if (value_index == 0x100) {          // serial number
            memcpy(data, ee ? (const char*)ee->serial() : "000000000000", 12); size = 12; type = X_REG_BINARY;
        } else if (value_index == 0x101) {          // Ethernet address
            const uint8_t mac[6] = {0x00, 0x50, 0xF2, 0x00, 0x00, 0x01};
            memcpy(data, ee ? ee->mac() : mac, 6); size = 6; type = X_REG_BINARY;
        } else if (value_index == 0x102) {          // online key
            if (ee) memcpy(data, ee->online_key(), 16);
            size = 16; type = X_REG_BINARY;
        } else if (value_index == 0x103) {          // AV region: the video standard in effect
            uint32_t v = heap->av_region; memcpy(data, &v, 4);
        } else if (value_index == 0x104) {          // game region
            memcpy(data, &game_region, 4);
        } else if (value_index == 0xFFFF) {          // XC_MAX_ALL: the whole 256-byte EEPROM
            if (ee) {
                memcpy(data, ee->raw, systems::xbox::XboxEeprom::SIZE);
                if (!heap->saved_settings.empty()) {            // with the settings saved since
                    memcpy(data + systems::xbox::XboxEeprom::USER, user, sizeof(user));
                    const uint32_t uchk = systems::xbox::XboxEeprom::checksum(data + systems::xbox::XboxEeprom::USER + 4, 0x5C);
                    memcpy(data + systems::xbox::XboxEeprom::USER, &uchk, 4);
                }
            } else {
                // Synthesise a coherent image from the same defaults used above,
                // with valid factory and user checksums (nxdk reads the whole
                // EEPROM via XC_MAX_ALL during start-up and asserts on failure).
                memcpy(data + systems::xbox::XboxEeprom::USER, user, sizeof(user));   // user section
                memcpy(data + systems::xbox::XboxEeprom::SERIAL, "000000000000", 12);
                const uint8_t mac[6] = {0x00, 0x50, 0xF2, 0x00, 0x00, 0x01};
                memcpy(data + systems::xbox::XboxEeprom::MAC, mac, 6);
                uint32_t vstd = heap->av_region;     // AV region
                memcpy(data + systems::xbox::XboxEeprom::VIDEO_STANDARD, &vstd, 4);
                memcpy(data + systems::xbox::XboxEeprom::GAME_REGION, &game_region, 4);   // game region
                uint32_t fchk = systems::xbox::XboxEeprom::checksum(data + systems::xbox::XboxEeprom::SERIAL, 0x2C);
                memcpy(data + systems::xbox::XboxEeprom::FACTORY_CHECKSUM, &fchk, 4);
                uint32_t uchk = systems::xbox::XboxEeprom::checksum(data + systems::xbox::XboxEeprom::USER + 4, 0x5C);
                memcpy(data + systems::xbox::XboxEeprom::USER, &uchk, 4);
            }
            size = systems::xbox::XboxEeprom::SIZE;
            type = X_REG_BINARY;
        } else {
            status = 0xC000000Du;                   // STATUS_INVALID_PARAMETER
        }
        if (status == 0) {
            gwrite(exec, type_ptr, &type, 4);
            gwrite(exec, result_ptr, &size, 4);
            if (value_len < size) status = 0xC0000023u;   // STATUS_BUFFER_TOO_SMALL
            else if (gin(exec, value_ptr, size)) memcpy(gptr(exec, value_ptr), data, size);
        }
        uint32_t first = 0;
        if (value_index != 0x102) memcpy(&first, data, 4);   // the online key stays out of logs
        xlog::print(xlog::Level::info, "[hle] ExQueryNonVolatileSetting(0x%02X) -> 0x%08X (size %u, status 0x%08X)\n",
                value_index, first, size, status);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 5);
        return true;
    }

    case ORD_RtlNtStatusToDosError:
        // ULONG RtlNtStatusToDosError(NTSTATUS Status)
        exec.ctx.gp[GP_EAX] = hle_nt_status_to_dos_error(stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_HalReturnToFirmware: {
        // HalReturnToFirmware(FIRMWARE_REENTRY: 0=Halt, 1=Reboot, 2=QuickReboot, 3=KdReboot, 4=Fatal)
        uint32_t reason = stack_arg(exec, 0);
        heap->relaunch.firmware_return = int32_t(reason);
        // Reboot / QuickReboot with a launch path (XLaunchNewImage,
        // XOnlineTitleUpdate): the frontend boots that image next with the
        // page as its LaunchDataPage.  An empty path means the dashboard.
        if (reason == 1 || reason == 2) {
            uint32_t ldp = 0;
            memcpy(&ldp, pptr(exec, KDATA_LaunchDataPage()), 4);
            const uint32_t ldp_pa = ldp ? unpaged_alias(exec.ctx, ldp) : 0;
            if (ldp_pa && ldp_pa <= exec.ram_size - LAUNCH_DATA_PAGE_SIZE) {
                RelaunchRequest& rq = heap->relaunch;
                memcpy(rq.page.data(), pptr(exec, ldp_pa), LAUNCH_DATA_PAGE_SIZE);
                rq.routine = reason;
                rq.pending = !rq.raw_launch_path().empty();
                xlog::print(xlog::Level::info, "[hle] HalReturnToFirmware(%u): launch '%s' (title %08X)\n",
                            reason, rq.raw_launch_path().c_str(), rq.title_id());
                if (rq.pending) {
                    stdcall_cleanup(exec, 1);
                    exec.ctx.eip = 0xFFFFFFFF;
                    exec.ctx.halted = true;
                    return true;
                }
            }
        }
        xlog::print(xlog::Level::warning, "[hle] HalReturnToFirmware(%u) at EIP=0x%08X\n", reason, exec.ctx.eip);
        // Dump stack frames for debugging
        uint32_t esp_val = exec.ctx.gp[GP_ESP];
        uint32_t ebp_val = exec.ctx.gp[GP_EBP];
        xlog::print(xlog::Level::warning, "[hle]   ESP=0x%08X EBP=0x%08X\n", esp_val, ebp_val);
        // Walk EBP chain for up to 10 frames
        for (int i = 0; i < 10 && ebp_val > 0 && gin(exec, ebp_val, 8); ++i) {
            uint32_t saved_ebp = 0, ret_addr = 0;
            memcpy(&saved_ebp, gptr(exec, ebp_val), 4);
            memcpy(&ret_addr, gptr(exec, ebp_val) + 4, 4);
            xlog::print(xlog::Level::warning, "[hle]   frame %d: [%08X] ret=%08X\n", i, ebp_val, ret_addr);
            if (saved_ebp <= ebp_val) break; // ascending or stuck
            ebp_val = saved_ebp;
        }
        // Also dump raw stack words
        xlog::print(xlog::Level::warning, "[hle]   stack:");
        for (int i = 0; i < 16 && gin(exec, esp_val, i*4 + 4); ++i) {
            uint32_t w = 0;
            memcpy(&w, gptr(exec, esp_val) + i*4, 4);
            xlog::print(xlog::Level::warning, " %08X", w);
        }
        xlog::print(xlog::Level::warning, "\n");
        stdcall_cleanup(exec, 1);
        exec.ctx.eip = 0xFFFFFFFF;
        exec.ctx.halted = true;
        return true;
    }

    case ORD_KeGetCurrentThread: {
        // KPCR.PrcbData.CurrentThread of the running thread (a fake
        // KTHREAD when no KPCR is set up, as in bare HLE tests).
        uint32_t kthread = 0;
        if (exec.ctx.fs_base && gin(exec, exec.ctx.fs_base, 0x2C))
            memcpy(&kthread, gptr(exec, exec.ctx.fs_base) + xboxkrnl::kpcr::CURRENT_THREAD, 4);
        exec.ctx.gp[GP_EAX] = kthread ? kthread : 0x00060000u;
        return true;
    }

    case ORD_KeCancelTimer: {
        // BOOLEAN KeCancelTimer(PKTIMER Timer): whether it was set.
        exec.ctx.gp[GP_EAX] = ke_cancel_timer(exec, *heap, stack_arg(exec, 0)) ? 1 : 0;
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_KeInitializeDpc: {
        // void KeInitializeDpc(PKDPC Dpc, PKDEFERRED_ROUTINE Routine, PVOID Context)
        // KDPC layout: Type(0x00,1B), Inserted(0x02,1B), Padding(0x03,1B),
        //   DpcListEntry(0x04,8B), DeferredRoutine(0x0C,4B),
        //   DeferredContext(0x10,4B), SystemArgument1(0x14,4B), SystemArgument2(0x18,4B)
        const uint32_t dpc_va = stack_arg(exec, 0), dpc = hle_ram_pa(exec.ctx, dpc_va);
        uint32_t routine = stack_arg(exec, 1);
        uint32_t context = stack_arg(exec, 2);
        // Only Type, Inserted, the routine and its context are set: the list
        // entry, Padding and the system arguments are left as they are, as on
        // a console (Xbox kernel test suite).
        if (gin(exec, dpc_va, xboxkrnl::kdpc::BYTES)) {
            (*pptr(exec, dpc)) = 19;      // Type = DpcObject (a CSHORT)
            (*pptr(exec, dpc + 1)) = 0;
            (*pptr(exec, dpc + 2)) = 0;   // Inserted
            memcpy(pptr(exec, dpc) + xboxkrnl::kdpc::DEFERRED_ROUTINE, &routine, 4);
            memcpy(pptr(exec, dpc) + xboxkrnl::kdpc::DEFERRED_CONTEXT, &context, 4);
        }
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_KeQueryInterruptTime: {
        // ULONGLONG KeQueryInterruptTime(void): 100 ns units since boot
        // (EDX:EAX), from the device clock (was KeTickCount's whole ms)
        const uint64_t t = heap->interrupt_time();
        exec.ctx.gp[GP_EAX] = (uint32_t)t;
        exec.ctx.gp[GP_EDX] = (uint32_t)(t >> 32);
        return true;
    }

    case ORD_KeSetDisableBoostThread: {
        // BOOLEAN KeSetDisableBoostThread(PKTHREAD, BOOLEAN Disable): the
        // previous setting, kept per thread.
        uint8_t& cur = heap->thread_disable_boost[hle_ram_pa(exec.ctx, stack_arg(exec, 0))];
        exec.ctx.gp[GP_EAX] = cur;
        cur = (stack_arg(exec, 1) & 0xFF) != 0;
        if (guest_mem(exec).ok(stack_arg(exec, 0) + kth::DISABLE_BOOST, 1))   // KTHREAD DisableBoost
            guest_mem(exec).ptr(stack_arg(exec, 0) + kth::DISABLE_BOOST)[0] = cur;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_NtProtectVirtualMemory: {
        // NTSTATUS NtProtectVirtualMemory(PVOID *BaseAddress, PSIZE_T RegionSize,
        //                                 ULONG NewProtect, PULONG OldProtect)
        // Pages of a region: the protection is recorded per page (not
        // enforced: the HLE runs unpaged) and the old one is the first
        // page's.  Elsewhere PAGE_READWRITE is reported, as before.
        uint32_t base_ptr = stack_arg(exec, 0), size_ptr = stack_arg(exec, 1);
        uint32_t protect = stack_arg(exec, 2), old_ptr = stack_arg(exec, 3);
        uint32_t old = 0x04, status = 0;
        uint32_t req_base = 0, req_size = 0;
        gread(exec, base_ptr, &req_base, 4);
        gread(exec, size_ptr, &req_size, 4);
        if (XbeHeap::VmRegion* r = heap->vm_find(req_base)) {
            // (64-bit end: a size past 4 GB, as Ford Mustang Racing's
            // 0xFFFFF000, must not wrap around into the region.)
            const uint32_t base = req_base & ~0xFFFu;
            const uint64_t end = ((uint64_t)req_base + (req_size ? req_size : 1) + 0xFFFu) >> 12 << 12;
            const uint32_t size = uint32_t(end - base);
            if (end - r->base > r->size) {
                status = 0xC0000018u;                               // STATUS_CONFLICTING_ADDRESSES
            } else {
                if (r->page[(base - r->base) >> 12]) old = r->page[(base - r->base) >> 12];
                for (uint32_t a = base; a - base < size; a += 0x1000)
                    if (r->page[(a - r->base) >> 12]) r->page[(a - r->base) >> 12] = protect;
                gwrite(exec, base_ptr, &base, 4);
                gwrite(exec, size_ptr, &size, 4);
            }
        }
        if (status == 0 && old_ptr && gin(exec, old_ptr, 4)) memcpy(gptr(exec, old_ptr), &old, 4);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 4);
        return true;
    }

    case ORD_NtQueueApcThread: {
        // NTSTATUS NtQueueApcThread(HANDLE Thread, PPS_APC_ROUTINE ApcRoutine,
        //                           PVOID Arg1, PVOID Arg2, PVOID Arg3)
        // Runs ApcRoutine(Arg1, Arg2, Arg3) in that thread's next alertable wait.
        uint32_t thread = heap->thread_handle(stack_arg(exec, 0), exec.ctx.fs_base);
        uint32_t fs = 0;
        if (thread == XbeHeap::CURRENT_THREAD) fs = exec.ctx.fs_base;  // NtCurrentThread()
        else if (auto it = heap->thread_fs.find(thread); it != heap->thread_fs.end()) fs = it->second;
        uint32_t status = 0xC0000008u;                                   // STATUS_INVALID_HANDLE
        const XbeHeap::Apc apc{stack_arg(exec, 1), stack_arg(exec, 2), stack_arg(exec, 3), stack_arg(exec, 4)};
        if (fs) {
            heap->apcs[fs].push_back(apc);
            heap->sync_progress = true;
            status = 0;
        } else if (std::any_of(heap->pending_threads.begin(), heap->pending_threads.end(),
                               [&](const PendingThread& t) { return t.handle == thread; })) {
            // Created but not started (Galleon queues work to its APC
            // thread right after creating it).
            heap->pending_apcs[thread].push_back(apc);
            status = 0;
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 5);
        return true;
    }

    case ORD_RtlWalkFrameChain: {
        // ULONG RtlWalkFrameChain(PVOID *Callers, ULONG Count, ULONG Flags):
        // the return addresses on the stack, by EBP frames (hle_walk_frames)
        uint32_t frames[64];
        const uint32_t out = stack_arg(exec, 0);
        const uint32_t n = hle_walk_frames(exec, frames, std::min<uint32_t>(64, stack_arg(exec, 1)));
        GuestMem mem = guest_mem(exec);
        for (uint32_t i = 0; i < n; ++i) mem.wr32(out + 4 * i, frames[i]);
        exec.ctx.gp[GP_EAX] = n;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_KeQueryPerformanceCounter: {
        // ULONGLONG KeQueryPerformanceCounter(): the ACPI PM timer at
        // 3.375 MHz (Cxbx-Reloaded, nboxkrnl), to the device clock step as
        // the CPU reads it at port 0x8008 (mcpx_acpi.hpp pm_timer, whose low 32
        // bits it is), as a 64-bit count.  Two calls in the same step would
        // read the same value, so each call also moves it at least one
        // count past the last one: titles that divide by the difference do
        // not divide by zero.
        uint64_t count = 0;
        if (heap->device_clock)
            count = systems::xbox::device_step_cycles(*heap->device_clock, exec.tick_counter, XBOX_ACPI_FREQUENCY);
        if (count <= heap->perf_last) count = heap->perf_last + 1;
        heap->perf_last = count;
        exec.ctx.gp[GP_EAX] = (uint32_t)count;
        exec.ctx.gp[GP_EDX] = (uint32_t)(count >> 32);
        return true;
    }

    case ORD_KeQueryPerformanceFrequency: {
        // ULONGLONG KeQueryPerformanceFrequency(): the ACPI timer's rate.
        const uint64_t freq = XBOX_ACPI_FREQUENCY;
        exec.ctx.gp[GP_EAX] = (uint32_t)freq;
        exec.ctx.gp[GP_EDX] = (uint32_t)(freq >> 32);
        return true;
    }

    case ORD_KeQuerySystemTime: {
        // void KeQuerySystemTime(PLARGE_INTEGER CurrentTime): 100 ns units
        // since 1601, from the boot time (the host clock by default) plus
        // the device clock.
        // (Titles reach the kernel image's x86 copy of KeSystemTime: write_hle_stubs.)
        uint32_t ptr = stack_arg(exec, 0);
        if (gin(exec, ptr, 8)) {
            uint64_t t100 = heap->boot_system_time;
            if (heap->device_clock) {
                const uint64_t t = *heap->device_clock;
                t100 += (t / systems::xbox::DEVICE_TICKS_PER_SECOND) * 10'000'000ull +
                        (t % systems::xbox::DEVICE_TICKS_PER_SECOND) * 10'000'000ull / systems::xbox::DEVICE_TICKS_PER_SECOND;
            }
            memcpy(gptr(exec, ptr), &t100, 8);
        }
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_KeSetTimer:
    case ORD_KeSetTimerEx: {
        // BOOLEAN KeSetTimer(PKTIMER, LARGE_INTEGER DueTime, PKDPC)
        // BOOLEAN KeSetTimerEx(PKTIMER, LARGE_INTEGER DueTime, LONG Period (ms), PKDPC)
        // Returns whether the timer was already set (ke_set_timer).
        const bool ex = ordinal == ORD_KeSetTimerEx;
        const int64_t due_in = (int64_t)(((uint64_t)stack_arg(exec, 2) << 32) | stack_arg(exec, 1));
        const bool was = ke_set_timer(exec, *heap, stack_arg(exec, 0), due_in, ex ? stack_arg(exec, 3) : 0,
                                      stack_arg(exec, ex ? 4 : 3));
        exec.ctx.gp[GP_EAX] = was ? 1 : 0;
        stdcall_cleanup(exec, ex ? 5 : 4);
        return true;
    }

    case ORD_PsCreateSystemThread: {
        // PsCreateSystemThread(OUT PHANDLE ThreadHandle, OUT PHANDLE ThreadId,
        //     PKSTART_ROUTINE StartRoutine, PVOID StartContext, BOOLEAN DebuggerThread)
        uint32_t handle_ptr    = stack_arg(exec, 0);
        uint32_t tid_ptr       = stack_arg(exec, 1);
        uint32_t start_routine = stack_arg(exec, 2);
        uint32_t start_context = stack_arg(exec, 3);
        const uint32_t handle = ps_create_thread(*heap, exec, PendingThread{start_routine, start_context}, false);
        if (!handle) return ps_create_failed(exec, 5);
        if (handle_ptr && gin(exec, handle_ptr, 4))
            memcpy(gptr(exec, handle_ptr), &handle, 4);
        if (tid_ptr && gin(exec, tid_ptr, 4))
            memcpy(gptr(exec, tid_ptr), &handle, 4);
        xlog::print(xlog::Level::info, "[hle] PsCreateSystemThread: routine=0x%08X ctx=0x%08X handle=0x%X\n",
                start_routine, start_context, handle);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 5);
        if (!heap->thread_notify.empty()) {                    // the status after the routines
            exec.ctx.gp[GP_ESP] -= 4;
            guest_mem(exec).wr32(exec.ctx.gp[GP_ESP], 0);
            auto it = heap->thread_objects.find(handle);
            hle_call_thread_notify(exec, *heap, it != heap->thread_objects.end() ? it->second : 0, handle, true,
                                   hle_stub_addr(HLE_NOTIFY_RETURN));
        }
        return true;
    }

    case ORD_PsCreateSystemThreadEx: {
        // PsCreateSystemThreadEx(OUT PHANDLE ThreadHandle, SIZE_T ThreadExtensionSize,
        //   SIZE_T KernelStackSize, SIZE_T TlsDataSize, OUT PHANDLE ThreadId,
        //   PKSTART_ROUTINE StartRoutine, PVOID StartContext,
        //   BOOLEAN CreateSuspended, BOOLEAN DebuggerThread, PKSYSTEM_ROUTINE SystemRoutine)
        // stdcall: 10 args.
        uint32_t handle_ptr    = stack_arg(exec, 0);
        uint32_t tid_ptr       = stack_arg(exec, 4);
        uint32_t start_routine = stack_arg(exec, 5);
        uint32_t start_context = stack_arg(exec, 6);
        // XAPI's CreateThread passes SystemRoutine = its thread startup
        // (SEH, TLS, ExitThread), which then calls StartRoutine(StartContext),
        // and creates CREATE_SUSPENDED threads suspended until ResumeThread.
        PendingThread t {start_routine, start_context, stack_arg(exec, 2), stack_arg(exec, 3)};
        t.system_routine = stack_arg(exec, 9);
        const uint32_t handle = ps_create_thread(*heap, exec, t, (stack_arg(exec, 7) & 0xFF) != 0);
        if (!handle) return ps_create_failed(exec, 10);
        if (gin(exec, handle_ptr, 4))
            memcpy(gptr(exec, handle_ptr), &handle, 4);
        if (tid_ptr && gin(exec, tid_ptr, 4)) {
            uint32_t tid = handle;
            memcpy(gptr(exec, tid_ptr), &tid, 4);
        }
        xlog::print(xlog::Level::info, "[hle] PsCreateSystemThreadEx: routine=0x%08X ctx=0x%08X system=0x%08X%s handle=0x%X\n",
                start_routine, start_context, t.system_routine,
                (stack_arg(exec, 7) & 0xFF) ? " suspended" : "", handle);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 10);
        if (!heap->thread_notify.empty()) {                    // the status after the routines
            exec.ctx.gp[GP_ESP] -= 4;
            guest_mem(exec).wr32(exec.ctx.gp[GP_ESP], 0);
            auto it = heap->thread_objects.find(handle);
            hle_call_thread_notify(exec, *heap, it != heap->thread_objects.end() ? it->second : 0, handle, true,
                                   hle_stub_addr(HLE_NOTIFY_RETURN));
        }
        return true;
    }

    case ORD_PsTerminateSystemThread: {
        // Current thread exits. The scheduler in run_step will switch to
        // the next alive thread.  Its object's ETHREAD ExitStatus (0x120)
        // gets the status (GetExitCodeThread).
        const uint32_t own = heap->thread_handle(XbeHeap::CURRENT_THREAD, exec.ctx.fs_base);
        const auto own_obj = heap->thread_objects.find(own);
        // The notify routines first, in this thread; then this call again.
        if (!heap->thread_notify.empty() && heap->exit_notified.insert(exec.ctx.fs_base).second) {
            hle_call_thread_notify(exec, *heap, own_obj != heap->thread_objects.end() ? own_obj->second : 0, own, false,
                                   hle_stub_addr(ORD_PsTerminateSystemThread));
            return true;
        }
        heap->exit_notified.erase(exec.ctx.fs_base);
        if (own_obj != heap->thread_objects.end())
            guest_mem(exec).wr32(own_obj->second + 0x120, stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        exec.ctx.eip = 0xFFFFFFFF;
        exec.ctx.halted = true;
        exec.ctx.gp[GP_EAX] = 0;
        return true;
    }


    case ORD_RtlInitAnsiString: {
        // void RtlInitAnsiString(PANSI_STRING Dest, PCSTR Src)
        // ANSI_STRING: { USHORT Length, USHORT MaxLength, PCHAR Buffer }
        uint32_t dest = stack_arg(exec, 0);
        uint32_t src  = stack_arg(exec, 1);
        // The lengths are the string's, cut to 16 bits (the retail kernel,
        // kernel test suite: 0xFFFF characters give MaximumLength 0).
        uint32_t n = 0;
        if (src) {
            while (gin(exec, src + n, 1) && (*gptr(exec, src + n))) ++n;
        }
        if (gin(exec, dest, 8)) {
            const uint16_t len = (uint16_t)n;
            const uint16_t max_len = src ? (uint16_t)(n + 1) : 0;   // NULL: an empty string
            memcpy(gptr(exec, dest) + 0, &len, 2);
            memcpy(gptr(exec, dest) + 2, &max_len, 2);
            memcpy(gptr(exec, dest) + 4, &src, 4);
        }
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_XeLoadSection: {
        // NTSTATUS XeLoadSection(PXBE_SECTION_HEADER)
        // Drive timing: a section not loaded yet is read from the image's
        // file on the title media (as oxkrnl's XeLoadSection reads it).
        const uint32_t sec = stack_arg(exec, 0);
        GuestMem smem = guest_mem(exec);
        if (smem.ok(sec, 0x24) && smem.rd32(sec + 0x18) == 0 &&
            hle_dvd_wait(exec, *heap, [&](uint64_t now) {
                uint64_t start, size;
                const uint32_t raw = smem.rd32(sec + 0x0C), rsize = std::min(smem.rd32(sec + 0x10), smem.rd32(sec + 8));
                if (!rsize || !heap->fs.dvd_file_extent(heap->xbe_path, start, size) || raw >= size) return now;
                HleFs::DvdExtent e;
                e.disc_offset = start + raw;
                e.length = (uint32_t)std::min<uint64_t>(rsize, size - raw);
                return hle_dvd_drive_ready(*heap, e, now);
            }))
            return true;
        exec.ctx.gp[GP_EAX] = xe_load_section(exec, *heap, sec);
        stdcall_cleanup(exec, 1);
        return true;
    }

    // ---- ExAllocatePoolWithTag / ExQueryPoolBlockSize ----

    case ORD_ExAllocatePoolWithTag: {
        // PVOID ExAllocatePoolWithTag(ULONG size, ULONG tag)
        uint32_t size = stack_arg(exec, 0);
        uint32_t addr = heap->sys_pool_alloc(exec, XbeHeap::pool_block_size(size));
        if (addr) memset(gptr(exec, addr), 0, size);
        exec.ctx.gp[GP_EAX] = addr;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_ExQueryPoolBlockSize:
        // ULONG ExQueryPoolBlockSize(PVOID)
        // The block ExAllocatePool took (XbeHeap::pool_block_size).
        {
            const uint32_t p = stack_arg(exec, 0);
            const auto known = heap->alloc_sizes.find(p);
            const uint32_t size = known != heap->alloc_sizes.end() ? known->second : heap->allocation_size(p);
            exec.ctx.gp[GP_EAX] = size || known != heap->alloc_sizes.end() ? XbeHeap::pool_block_size(size) : 0x1000;   // unknown: a page
        }
        stdcall_cleanup(exec, 1);
        return true;

    // ---- Synchronisation primitives (single-threaded stubs) ----

    case ORD_KeInitializeTimerEx:
        // void KeInitializeTimerEx(PKTIMER, TIMER_TYPE)
        ke_initialize_timer(exec, *heap, stack_arg(exec, 0), stack_arg(exec, 1));
        stdcall_cleanup(exec, 2);
        return true;

    case ORD_ObReferenceObjectByHandle: {
        // NTSTATUS ObReferenceObjectByHandle(HANDLE, POBJECT_TYPE, PVOID *ReturnedObject)
        // A referenced object for the handle, of the type asked for (null:
        // any): dispatcher objects their header; a file handle its
        // FILE_OBJECT stand-in (one per handle, with a file handle of its own
        // while referenced) for the Io*Information calls.  As a console
        // (Xbox kernel test suite): NtCurrentThread() is the calling thread's
        // KTHREAD (KeGetCurrentThread()), NtCurrentProcess() an invalid
        // handle.  The caller releases it with ObfDereferenceObject.
        const uint32_t given = stack_arg(exec, 0);
        uint32_t handle  = heap->thread_handle(given, exec.ctx.fs_base);
        uint32_t type    = stack_arg(exec, 1);
        uint32_t obj_out = stack_arg(exec, 2);
        uint32_t obj = 0, status = 0;
        auto dummy = [&] { return ob_create_object(*heap, exec, 0x100, ob_type_export(KDATA_OFF_IoFileObjectType)); };
        if (given == XbeHeap::CURRENT_THREAD) {
            obj = exec.ctx.fs_base ? guest_mem(exec).rd32(exec.ctx.fs_base + xboxkrnl::kpcr::CURRENT_THREAD) : 0;
            if (type && hle_ram_addr(type) != KDATA_BASE + KDATA_OFF_PsThreadObjectType) status = 0xC0000024u;
            else if (!obj) status = 0xC0000008u;
        } else if (auto it = heap->objects.find(handle); it != heap->objects.end()) {
            obj = it->second;
            if (!ob_type_matches(exec, *heap, obj, type)) status = 0xC0000024u;   // TYPE_MISMATCH
        } else if (heap->fs.is_file_handle(handle)) {
            if (type && hle_ram_addr(type) != KDATA_BASE + KDATA_OFF_IoFileObjectType) status = 0xC0000024u;
            else if (auto f = heap->file_object_of.find(handle); f != heap->file_object_of.end()) obj = f->second;
            else if ((obj = dummy())) {
                heap->file_objects[obj] = heap->fs.duplicate(handle);
                heap->file_object_of[handle] = obj;
            }
        } else {
            status = 0xC0000008u;                       // STATUS_INVALID_HANDLE
        }
        if (status) obj = 0;
        else if (!obj) status = 0xC0000017u;            // STATUS_NO_MEMORY
        else heap->ref_object(obj);
        gwrite(exec, obj_out, &obj, 4);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_ObReferenceObjectByPointer:
        // NTSTATUS ObReferenceObjectByPointer(PVOID Object, POBJECT_TYPE): the
        // Xbox kernel compares the header's type for equality, so a null type
        // is a mismatch too (nboxkrnl, Cxbx-Reloaded; Xbox kernel test suite).
        if (!stack_arg(exec, 1) || !ob_type_matches(exec, *heap, stack_arg(exec, 0), stack_arg(exec, 1))) {
            exec.ctx.gp[GP_EAX] = 0xC0000024u;          // STATUS_OBJECT_TYPE_MISMATCH
        } else {
            heap->ref_object(stack_arg(exec, 0));
            exec.ctx.gp[GP_EAX] = 0;
        }
        stdcall_cleanup(exec, 2);
        return true;

    case ORD_ObOpenObjectByPointer: {
        // NTSTATUS ObOpenObjectByPointer(PVOID Object, POBJECT_TYPE, PHANDLE)
        // A new handle to the object (a thread object's handle names its thread).
        const uint32_t obj = heap->reference_object(stack_arg(exec, 0)), handle_out = stack_arg(exec, 2);
        uint32_t h = 0, status = 0;
        if (!obj || !stack_arg(exec, 1) || !ob_type_matches(exec, *heap, obj, stack_arg(exec, 1))) {   // as ByPointer
            status = obj ? 0xC0000024u : 0xC000000Du;   // TYPE_MISMATCH / INVALID_PARAMETER
        } else {
            h = heap->add_object_handle(obj);
            for (const auto& [th, o] : heap->thread_objects)
                if (o == obj) { heap->thread_aliases[h] = th; break; }
        }
        if (handle_out) gwrite(exec, handle_out, &h, 4);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_ObfDereferenceObject:
        // FASTCALL void ObfDereferenceObject(PVOID Object (ECX)): nothing on the stack
        heap->deref_object(exec.ctx.gp[GP_ECX]);
        return true;

    // ---- Interlocked operations ----

    case ORD_InterlockedCompareExchange: {
        // FASTCALL LONG InterlockedCompareExchange(LONG volatile *Destination (ECX),
        //     LONG Exchange (EDX), LONG Comparand (stack))
        uint32_t dest = exec.ctx.gp[GP_ECX], exchange = exec.ctx.gp[GP_EDX], comparand = stack_arg(exec, 0);
        uint32_t current = 0;
        if (gin(exec, dest, 4)) {
            memcpy(&current, gptr(exec, dest), 4);
            if (current == comparand) memcpy(gptr(exec, dest), &exchange, 4);
        }
        exec.ctx.gp[GP_EAX] = current;
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_InterlockedDecrement: {
        // FASTCALL LONG InterlockedDecrement(LONG volatile *Addend (ECX)): the new value
        uint32_t ptr = exec.ctx.gp[GP_ECX];
        uint32_t val = 0;
        if (gin(exec, ptr, 4)) {
            memcpy(&val, gptr(exec, ptr), 4);
            val = val - 1;
            memcpy(gptr(exec, ptr), &val, 4);
        }
        exec.ctx.gp[GP_EAX] = val;
        return true;
    }

    case ORD_InterlockedIncrement: {
        // FASTCALL LONG InterlockedIncrement(LONG volatile *Addend (ECX)): the new value
        uint32_t ptr = exec.ctx.gp[GP_ECX];
        uint32_t val = 0;
        if (gin(exec, ptr, 4)) {
            memcpy(&val, gptr(exec, ptr), 4);
            val = val + 1;
            memcpy(gptr(exec, ptr), &val, 4);
        }
        exec.ctx.gp[GP_EAX] = val;
        return true;
    }

    case ORD_InterlockedExchange: {
        // FASTCALL LONG InterlockedExchange(LONG volatile *Target (ECX), LONG Value (EDX))
        uint32_t ptr = exec.ctx.gp[GP_ECX], value = exec.ctx.gp[GP_EDX], old = 0;
        if (gin(exec, ptr, 4)) {
            memcpy(&old, gptr(exec, ptr), 4);
            memcpy(gptr(exec, ptr), &value, 4);
        }
        exec.ctx.gp[GP_EAX] = old;
        return true;
    }

    // ---- Memory mapping ----

    case ORD_MmMapIoSpace: {
        // PVOID MmMapIoSpace(PHYSICAL_ADDRESS PhysAddr, SIZE_T Size, ULONG CacheType)
        // PHYSICAL_ADDRESS is a ULONG on the Xbox: 3 arguments.  Devices
        // (from 0xFD000000) are mapped 1:1 for good: PhysAddr comes back.
        // RAM gets a new mapping in the system region, which MmUnmapIoSpace
        // removes (Xbox kernel test suite).
        const uint32_t phys = stack_arg(exec, 0), size = stack_arg(exec, 1);
        uint32_t va = phys;
        if (phys < exec.ram_size && size) {
            const uint32_t first = phys & ~0xFFFu;
            const uint32_t end = uint32_t(std::min<uint64_t>((uint64_t(phys) + size + 0xFFFu) & ~0xFFFull, exec.ram_size));
            const uint32_t at = heap->sys_map(exec, first, end - first, 0, false);
            va = at ? at + (phys & 0xFFFu) : 0;
        }
        exec.ctx.gp[GP_EAX] = va;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_MmUnmapIoSpace:
        // void MmUnmapIoSpace(PVOID BaseAddress, SIZE_T Size)
        heap->sys_unmap(exec, stack_arg(exec, 0));
        stdcall_cleanup(exec, 2);
        return true;

    // ---- Rtl memory/string utilities ----

    case ORD_RtlInitUnicodeString: {
        // void RtlInitUnicodeString(PUNICODE_STRING Dest, PCWSTR Src)
        uint32_t dest = stack_arg(exec, 0);
        uint32_t src  = stack_arg(exec, 1);
        uint16_t len = 0;
        if (src) {
            // Count bytes until double-null (wchar_t = 2 bytes)
            while (gin(exec, src + len, 2)) {
                uint16_t ch;
                memcpy(&ch, gptr(exec, src + len), 2);
                if (ch == 0) break;
                len += 2;
            }
        }
        if (gin(exec, dest, 8)) {
            uint16_t max_len = src ? len + 2 : 0;                  // NULL: an empty string
            memcpy(gptr(exec, dest) + 0, &len, 2);
            memcpy(gptr(exec, dest) + 2, &max_len, 2);
            memcpy(gptr(exec, dest) + 4, &src, 4);
        }
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_RtlCompareMemory: {
        // SIZE_T RtlCompareMemory(const VOID *Src1, const VOID *Src2, SIZE_T Length)
        // Returns number of bytes that match (from the beginning).
        uint32_t src1 = stack_arg(exec, 0);
        uint32_t src2 = stack_arg(exec, 1);
        uint32_t len  = stack_arg(exec, 2);
        uint32_t matched = 0;
        for (uint32_t i = 0; i < len; i++) {
            if (!gin(exec, src1 + i, 1) || !gin(exec, src2 + i, 1)) break;
            if ((*gptr(exec, src1 + i)) != (*gptr(exec, src2 + i))) break;
            matched++;
        }
        exec.ctx.gp[GP_EAX] = matched;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_RtlMoveMemory: {
        // void RtlCopyMemory(VOID *Dest, const VOID *Src, SIZE_T Length)
        // RtlMoveMemory handles overlaps (memmove).
        uint32_t dst = stack_arg(exec, 0);
        uint32_t src = stack_arg(exec, 1);
        uint32_t len = stack_arg(exec, 2);
        if (gin(exec, dst, len) && gin(exec, src, len) && len > 0)
            memmove(gptr(exec, dst), gptr(exec, src), len);
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_RtlFillMemory: {
        // void RtlFillMemory(VOID *Dest, SIZE_T Length, UCHAR Fill)
        uint32_t dst  = stack_arg(exec, 0);
        uint32_t len  = stack_arg(exec, 1);
        uint32_t fill = stack_arg(exec, 2);
        if (gin(exec, dst, len) && len > 0)
            memset(gptr(exec, dst), (int)(fill & 0xFF), len);
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_RtlZeroMemory: {
        // void RtlZeroMemory(VOID *Dest, SIZE_T Length)
        uint32_t dst = stack_arg(exec, 0);
        uint32_t len = stack_arg(exec, 1);
        if (gin(exec, dst, len) && len > 0)
            memset(gptr(exec, dst), 0, len);
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_RtlEqualString: {
        // BOOLEAN RtlEqualString(PSTRING Str1, PSTRING Str2, BOOLEAN CaseInsensitive)
        // ANSI_STRING: { USHORT Length, USHORT MaxLength, PCHAR Buffer }
        uint32_t s1_ptr = stack_arg(exec, 0);
        uint32_t s2_ptr = stack_arg(exec, 1);
        uint16_t len1 = 0, len2 = 0;
        uint32_t buf1 = 0, buf2 = 0;
        if (gin(exec, s1_ptr, 8)) {
            memcpy(&len1, gptr(exec, s1_ptr), 2);
            memcpy(&buf1, gptr(exec, s1_ptr) + 4, 4);
        }
        if (gin(exec, s2_ptr, 8)) {
            memcpy(&len2, gptr(exec, s2_ptr), 2);
            memcpy(&buf2, gptr(exec, s2_ptr) + 4, 4);
        }
        const bool ci = (stack_arg(exec, 2) & 0xFF) != 0;
        bool eq = (len1 == len2);
        if (eq && len1 > 0 && gin(exec, buf1, len1) && gin(exec, buf2, len2)) {
            for (uint32_t i = 0; eq && i < len1; ++i) {
                uint8_t a = *gptr(exec, buf1 + i), b = *gptr(exec, buf2 + i);
                if (ci) { a = hle_upper_char(a); b = hle_upper_char(b); }
                eq = a == b;
            }
        }
        exec.ctx.gp[GP_EAX] = eq ? 1u : 0u;
        stdcall_cleanup(exec, 3);
        return true;
    }

    // ---- I/O Manager stubs ----

    case ORD_IoCreateDevice:
        io_create_device(exec, *heap);
        return true;

    case ORD_IoDeleteDevice: {
        // void IoDeleteDevice(PDEVICE_OBJECT): its name goes, and the
        // reference IoCreateDevice gave it.
        const uint32_t dev = stack_arg(exec, 0);
        for (auto it = heap->named_objects.begin(); it != heap->named_objects.end(); )
            it = it->second == dev ? heap->named_objects.erase(it) : std::next(it);
        heap->deref_object(dev);
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_KeGetCurrentIrql:
        // KIRQL KeGetCurrentIrql(void) (its stub is native code: write_hle_stubs)
        exec.ctx.gp[GP_EAX] = hle_irql(exec, exec.ctx.fs_base);
        return true; // no args to clean


    case ORD_HalGetInterruptVector: {
        // ULONG HalGetInterruptVector(ULONG BusInterruptLevel, OUT PKIRQL Irql):
        // vector 0x30 + level and IRQL 26 - level, as nboxkrnl and
        // Cxbx-Reloaded map them (the console's exact numbers are not
        // measured); 0 for a level past 26.  KIRQL is one byte: writing four
        // clobbered the three bytes after the caller's variable (pbkit's
        // stack local in a clang 14 build of nxdk_pgraph_tests: dlmalloc
        // then found its heap corrupt, or the title hung, after 3 pages).
        const uint32_t level = stack_arg(exec, 0), irql_ptr = stack_arg(exec, 1);
        exec.ctx.gp[GP_EAX] = 0;
        if (level <= 26) {
            const uint32_t pa = hle_ram_pa(exec.ctx, irql_ptr);
            if (irql_ptr && pa < exec.ram_size) exec.phys[pa] = (uint8_t)(26 - level);
            exec.ctx.gp[GP_EAX] = level + 0x30;
        }
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_KeConnectInterrupt: {
        // BOOLEAN KeConnectInterrupt(PKINTERRUPT)
        // KINTERRUPT: ServiceRoutine (0), ServiceContext (4),
        // BusInterruptLevel (8), Irql (0x0C), Connected (0x10).  FALSE if it
        // is connected already.
        uint32_t obj = stack_arg(exec, 0);
        uint32_t routine = 0, context = 0, level = ~0u;
        const bool valid = obj && gin(exec, obj, 0x14);
        if (valid) {
            memcpy(&routine, gptr(exec, obj) + 0, 4);
            memcpy(&context, gptr(exec, obj) + 4, 4);
            memcpy(&level, gptr(exec, obj) + 8, 4);
        }
        // FALSE also for a level another object holds, and for the IDE
        // line (14), which the kernel connects itself (kernel test suite on
        // the retail kernel).
        bool ok = valid && routine && level <= 26 && level != 14 && !heap->isrs.count(level) && !*gptr(exec, obj + 0x10);
        if (ok) {
            heap->isrs[level] = {obj, routine, context};
            *gptr(exec, obj + 0x10) = 1;
        }
        xlog::print(xlog::Level::info, "[hle] KeConnectInterrupt: level %u -> ISR 0x%08X\n", level, routine);
        exec.ctx.gp[GP_EAX] = ok ? 1 : 0;
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_KeInitializeInterrupt: {
        // void KeInitializeInterrupt(PKINTERRUPT, PKSERVICE_ROUTINE ServiceRoutine,
        //     PVOID ServiceContext, ULONG Vector, KIRQL Irql, KINTERRUPT_MODE, BOOLEAN ShareVector)
        // KINTERRUPT: ServiceRoutine (0), ServiceContext (4), BusInterruptLevel
        // (8: Vector - 0x30, as nboxkrnl and Cxbx-Reloaded store it), Irql
        // (0x0C, a ULONG), Connected (0x10, FALSE), ShareVector (0x11), Mode (0x12).
        uint32_t obj = stack_arg(exec, 0);
        if (obj && gin(exec, obj, 0x14)) {
            uint32_t v[4] = { stack_arg(exec, 1), stack_arg(exec, 2), stack_arg(exec, 3) - 0x30, stack_arg(exec, 4) & 0xFF };
            memcpy(gptr(exec, obj), v, sizeof(v));
            *gptr(exec, obj + 0x10) = 0;
            *gptr(exec, obj + 0x11) = (uint8_t)stack_arg(exec, 6);
            *gptr(exec, obj + 0x12) = (uint8_t)stack_arg(exec, 5);
        }
        stdcall_cleanup(exec, 7);
        return true;
    }

    case ORD_KeStallExecutionProcessor: {
        // void KeStallExecutionProcessor(ULONG MicroSeconds): the processor
        // busy-waits that long, the clocks (KeTickCount, the system and
        // interrupt times, the performance counter) moving on, as the Xbox
        // kernel test suite checks.  The call is retried (its stub runs
        // again) until the device clock reaches its end (rounded up to whole
        // device ticks, about 1.4 us); run_step lets the time up to there pass
        // after each retry (stall_ticks), ending early at an interrupt, which
        // is taken in between, as on hardware (an interrupt that waited out
        // the whole stall cost Ultra Bust-A-Move audio frames).
        const uint64_t us = stack_arg(exec, 0);
        const uint64_t now = heap->device_clock ? *heap->device_clock : 0;
        auto it = heap->stall_until.find(exec.ctx.fs_base);
        if (it == heap->stall_until.end()) {
            const uint64_t ticks = (us * systems::xbox::DEVICE_TICKS_PER_SECOND + 999'999) / 1'000'000;
            if (!ticks || !heap->device_clock) { stdcall_cleanup(exec, 1); return true; }
            it = heap->stall_until.emplace(exec.ctx.fs_base, now + ticks).first;
        }
        if (now >= it->second) {
            heap->stall_until.erase(it);
            stdcall_cleanup(exec, 1);
            return true;
        }
        heap->stall_ticks = it->second - now;
        exec.ctx.eip -= 7;                       // retry: back to the stub's start
        exec.ctx.halted = true;
        return true;
    }

    case ORD_KeRaiseIrqlToDpcLevel:
        // KIRQL KeRaiseIrqlToDpcLevel(void): the old IRQL (native code: write_hle_stubs)
        exec.ctx.gp[GP_EAX] = hle_irql(exec, exec.ctx.fs_base);
        hle_set_irql(exec, exec.ctx.fs_base, 2);
        return true;

    case ORD_KfLowerIrql:
    case ORD_KiUnlockDispatcherDatabase:
        // void FASTCALL KfLowerIrql(KIRQL NewIrql (CL)), and
        // KiUnlockDispatcherDatabase(KIRQL (CL)), which only lowers the IRQL
        // on one processor (native code: write_hle_stubs).
        hle_set_irql(exec, exec.ctx.fs_base, (uint8_t)exec.ctx.gp[GP_ECX]);
        hle_irql_lowered(exec, *heap);
        return true;

    case ORD_MmLockUnlockBufferPages: {
        // void MmLockUnlockBufferPages(PVOID, ULONG, BOOLEAN): the pages
        // under the buffer are pinned against relocation (XbeHeap::relocate).
        const uint32_t va = stack_arg(exec, 0), size = stack_arg(exec, 1);
        const bool unlock = (stack_arg(exec, 2) & 0xFF) != 0;
        if (size)
            for (uint32_t a = va & ~0xFFFu; a - (va & ~0xFFFu) < (va & 0xFFFu) + size; a += 0x1000)
                heap->lock_page(hle_ram_pa(exec.ctx, a), unlock);
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_KeBugCheck:
        // VOID KeBugCheck(ULONG BugCheckCode)
        xlog::print(xlog::Level::error, "[hle] KeBugCheck(0x%08X)\n", stack_arg(exec, 0));
        exec.ctx.halted = true;
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_KeBugCheckEx:
        xlog::print(xlog::Level::error, "[hle] KeBugCheckEx(0x%08X, ...)\n", stack_arg(exec, 0));
        exec.ctx.halted = true;
        stdcall_cleanup(exec, 5);
        return true;

    case ORD_HalReadSMCTrayState: {
        // NTSTATUS HalReadSMCTrayState(PULONG TrayState, PULONG TrayStateChangeCount),
        // as nboxkrnl's: the state the last tray event left, else read from
        // the SMC (hle_smc_tray_state) and kept unless an event came in
        // meanwhile; the count of tray events (hle_smc_event).
        uint32_t state = heap->tray_state, status = 0;
        if (state == XbeHeap::TRAY_UNKNOWN) {
            const uint32_t changes = heap->tray_changes;
            status = hle_smc_tray_state(heap->smbus_ptr, &state);
            if (status == 0 && changes == heap->tray_changes) heap->tray_state = state;
        }
        GuestMem mem = guest_mem(exec);
        const uint32_t state_ptr = stack_arg(exec, 0), count_ptr = stack_arg(exec, 1);
        if (mem.ok(state_ptr, 4)) mem.wr32(state_ptr, state);
        if (count_ptr && mem.ok(count_ptr, 4)) mem.wr32(count_ptr, heap->tray_changes);
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_IoDismountVolumeByName:
        // NTSTATUS IoDismountVolumeByName(PSTRING VolumeName)
        exec.ctx.gp[GP_EAX] = 0; // STATUS_SUCCESS
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_FscSetCacheSize:
        // NTSTATUS FscSetCacheSize(ULONG NumberOfPages)
        heap->fsc_cache_pages = stack_arg(exec, 0);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_MmClaimGpuInstanceMemory: {
        // PVOID MmClaimGpuInstanceMemory(SIZE_T NumberOfBytes, PSIZE_T NumberOfPaddingBytes)
        uint32_t num_bytes = stack_arg(exec, 0);
        uint32_t pad_ptr   = stack_arg(exec, 1);
        xlog::print(xlog::Level::info, "[hle] MmClaimGpuInstanceMemory(0x%X, 0x%X)\n", num_bytes, pad_ptr);
        // The GPU instance memory is one fixed region: a title that creates
        // its D3D device again (Halo) claims it again and must get the same
        // memory, or PRAMIN moves under the GPU's DMA objects.
        // The NV2A instance memory is a fixed 16-page (0x10000-byte) region
        // the kernel reserves at the top of RAM.  A title claims part of it;
        // pbkit passes 0xFFFFFFFF (MAXULONG) to claim it whole.  Clamp so the
        // request never exceeds the reservation — a literal 0xFFFFFFFF would
        // allocate (and zero) 4 GB and run off the end of guest RAM.
        constexpr uint32_t NV2A_INSTANCE_SIZE = 0x10000;
        uint32_t want = (num_bytes == 0 || num_bytes > NV2A_INSTANCE_SIZE) ? NV2A_INSTANCE_SIZE : num_bytes;
        uint32_t addr = heap->gpu_instance_base;
        if (!addr || want > heap->gpu_instance_size) {
            // The instance pages the kernel keeps at the top of the first
            // 64 MB, never handed out (XbeHeap::INSTANCE_PA).
            addr = XbeHeap::INSTANCE_PA + XbeHeap::INSTANCE_SIZE - ((want + 0xFFFu) & ~0xFFFu);
            if (addr) memset(pptr(exec, addr), 0, want);
        } else {
            want = heap->gpu_instance_size;
        }
        if (gin(exec, pad_ptr, 4)) {
            uint32_t pad = 0;
            memcpy(gptr(exec, pad_ptr), &pad, 4);
        }
        // Wire PRAMIN to this GPU instance memory in guest RAM
        heap->gpu_instance_base = addr;
        heap->gpu_instance_size = want;
        if (heap->nv2a_ptr) {
            auto* nv = static_cast<systems::xbox::Nv2aState*>(heap->nv2a_ptr);
            nv->pramin_ram      = exec.phys;
            nv->pramin_ram_base = addr;
            nv->pramin_ram_size = want;
        }
        exec.ctx.gp[GP_EAX] = addr;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_MmCreateKernelStack: {
        // PVOID MmCreateKernelStack(SIZE_T NumberOfBytes, BOOLEAN DebuggerThread):
        // the top of a zeroed, page-rounded stack in the system region, with
        // an unmapped guard page below it (the RAM comes from the allocator).
        uint32_t size = (stack_arg(exec, 0) + 0xFFFu) & ~0xFFFu;
        if (size == 0) size = 0x10000;
        const uint32_t va = heap->sys_alloc(exec, size, 0x1000, 0x1000, PhysPages::STACK);
        exec.ctx.gp[GP_EAX] = va ? va + size : 0;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_MmDeleteKernelStack: {
        // void MmDeleteKernelStack(PVOID StackBase, PVOID StackLimit): frees
        // what MmCreateKernelStack made (StackLimit is its bottom).
        if (!heap->sys_unmap(exec, stack_arg(exec, 1))) heap->free(stack_arg(exec, 1));
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_MmAllocateSystemMemory: {
        // PVOID MmAllocateSystemMemory(SIZE_T NumberOfBytes, ULONG Protect):
        // null for a protection a system page cannot have (Xbox kernel test
        // suite: read/write with read-only, execute, or both cache modes)
        // The memory is mapped in the system region (0xD0000000 up), as
        // the kernel's system PTEs do.
        const uint32_t size = stack_arg(exec, 0), pages = (std::max<uint32_t>(size, 1) + 0xFFFu) & ~0xFFFu;
        const uint32_t va = XbeHeap::valid_system_protect(stack_arg(exec, 1)) ? heap->sys_alloc(exec, pages, 0) : 0;
        for (uint32_t off = 0; va && off < pages; off += 0x1000)
            heap->set_page_protect(XbeHeap::sys_page_pa(exec, va + off), 0x1000, stack_arg(exec, 1));
        exec.ctx.gp[GP_EAX] = va;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_MmFreeSystemMemory:
        // ULONG MmFreeSystemMemory(PVOID, SIZE_T): pages freed (a block of
        // 0x1001 bytes is two: Xbox kernel test suite)
        if (XbeHeap::SysMapping m{}; heap->sys_unmap(exec, stack_arg(exec, 0), &m))
            exec.ctx.gp[GP_EAX] = m.size / 0x1000;
        else
            exec.ctx.gp[GP_EAX] = (heap->free(stack_arg(exec, 0)) + 0xFFFu) / 0x1000;
        stdcall_cleanup(exec, 2);
        return true;

    case ORD_MmIsAddressValid:
        // BOOLEAN MmIsAddressValid(PVOID VirtualAddress): RAM, also through
        // the kernel's views of it (0x80000000 and up: the contiguous map,
        // the kernel image), that is mapped (XbeHeap::page_mapped; nothing
        // below 64 KB), and the devices (0xFD000000 up to the flash's top
        // megabyte, mapped 1:1; 0xFFF00000 up is not: kernel test suite).
        // The page tables (0xC0000000, 4 MB): the directory (0xC0300000) and
        // a table whose 4 MB hold a mapped page (retail kernel: 0xC0000000).
        {
            const auto valid = [&](uint32_t va) {
                const uint32_t pa = hle_ram_pa(exec.ctx, hle_ram_addr(va));
                return va >= 0xFD000000u ? va < 0xFFF00000u
                       : va < 0x10000u   ? false
                       : va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE ? exec.system_page_mapped(va)
                       : xe_image_page_mapped(exec, va) == 0 ? false
                       : pa < exec.ram_size && heap->page_mapped(pa);
            };
            const uint32_t va = stack_arg(exec, 0), pt = va - 0xC0000000u;
            bool r = pt >= 0x400000u ? valid(va) : pt - 0x300000u < 0x1000u;
            for (uint32_t v = (pt & ~0xFFFu) << 10, n = 0; pt < 0x400000u && !r && n < 1024; ++n, v += 0x1000) r = valid(v);
            exec.ctx.gp[GP_EAX] = r ? 1u : 0u;
        }
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_MmQueryStatistics: {
        // NTSTATUS MmQueryStatistics(PMM_STATISTICS): {Length (must be
        // 0x24, else STATUS_INVALID_PARAMETER and nothing written: Xbox
        // kernel test suite), TotalPhysicalPages, AvailablePages,
        // VirtualMemoryBytesCommitted, VirtualMemoryBytesReserved,
        // CachePagesCommitted, PoolPagesCommitted, StackPagesCommitted,
        // ImagePagesCommitted}.  Available: the allocator's free pages;
        // virtual memory: the NtAllocateVirtualMemory regions.
        GuestMem mem = guest_mem(exec);
        const uint32_t ptr = stack_arg(exec, 0);
        uint32_t status = 0xC000000Du;
        if (mem.ok(ptr, 0x24) && mem.rd32(ptr) == 0x24) {
            uint64_t free_bytes = 0, committed = 0, reserved = 0;
            free_bytes = heap->free_bytes();
            for (const auto& r : heap->vm_regions) {
                reserved += r.size;
                for (uint32_t p : r.page) if (p) committed += 0x1000;
            }
            const uint32_t total = exec.ram_size / 0x1000;
            const uint32_t avail = uint32_t(std::min<uint64_t>(free_bytes / 0x1000, total));
            const uint32_t f[8] = {total, avail, uint32_t(committed), uint32_t(reserved), 0, 0, 0, 0};
            memcpy(mem.ptr(ptr + 4), f, sizeof f);
            status = 0;
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 1);
        return true;
    }

    case ORD_MmSetAddressProtect: {
        // VOID MmSetAddressProtect(PVOID BaseAddress, ULONG NumberOfBytes, ULONG NewProtect)
        // Changes the recorded protection of the pages covered; zero bytes
        // or an invalid protection change nothing (nboxkrnl b624049).
        const uint32_t base = stack_arg(exec, 0), bytes = stack_arg(exec, 1), protect = stack_arg(exec, 2);
        const bool sys_va = base - SYSTEM_VA_BASE < SYSTEM_VA_SIZE;     // its RAM (mapped contiguously)
        if (bytes && base < 0xFD000000u && XbeHeap::valid_system_protect(protect) && (!sys_va || exec.system_page_mapped(base)))
            heap->set_page_protect(sys_va ? unpaged_alias(exec.ctx, base) : XbeHeap::ram_alias_pa(base), bytes, protect);
        stdcall_cleanup(exec, 3);
        return true;
    }




    case ORD_NtYieldExecution:
        // NTSTATUS NtYieldExecution(void): STATUS_SUCCESS once another
        // thread ran, STATUS_NO_YIELD_PERFORMED when the scheduler picks the
        // caller again (no ready thread of its priority or above; run_step).
        exec.ctx.gp[GP_EAX] = 0;
        exec.ctx.halted = true;
        heap->yield_step = true;
        heap->nt_yield_fs = exec.ctx.fs_base;
        return true;

    case ORD_NtDuplicateObject: {
        // NTSTATUS NtDuplicateObject(HANDLE Source, PHANDLE Target, ULONG Options)
        // The copy is a handle of its own to the same file or dispatcher
        // object: titles close the source and keep using the copy (Turok
        // Evolution's archives).  NtCurrentThread() gives a real handle to
        // the calling thread.  DUPLICATE_CLOSE_SOURCE (1) closes the source.
        // Handles not tracked here (NtCurrentProcess(), ...) are copied as
        // they are.
        uint32_t source     = stack_arg(exec, 0);
        uint32_t target_ptr = stack_arg(exec, 1);
        uint32_t options    = stack_arg(exec, 2);
        uint32_t target     = source;
        if (uint32_t dup = heap->fs.duplicate(source)) {
            target = dup;
            if (options & 1u) heap->fs.close(source);
        } else if (uint32_t obj_dup = heap->duplicate_object(source, exec.ctx.fs_base)) {
            target = obj_dup;
            if (options & 1u) heap->close_object(source);
        }
        if (gin(exec, target_ptr, 4))
            memcpy(gptr(exec, target_ptr), &target, 4);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 3);
        return true;
    }


    case ORD_ObfReferenceObject:
        // FASTCALL void ObfReferenceObject(PVOID Object (ECX)): nothing on the stack
        heap->ref_object(exec.ctx.gp[GP_ECX]);
        return true;

    case ORD_RtlAnsiStringToUnicodeString:
    case ORD_RtlUnicodeStringToAnsiString: {
        // NTSTATUS RtlAnsiStringToUnicodeString(PUNICODE_STRING Dest, PCANSI_STRING Src,
        //                                       BOOLEAN AllocateDestinationString)
        // NTSTATUS RtlUnicodeStringToAnsiString(PANSI_STRING Dest, PCUNICODE_STRING Src,
        //                                       BOOLEAN AllocateDestinationString)
        // {USHORT Length (bytes), USHORT MaximumLength; PVOID Buffer}.  Without
        // AllocateDestinationString the result goes into Dest's own buffer
        // (XAPI's CreateFileW converts into a stack buffer that way).
        bool to_unicode = ordinal == ORD_RtlAnsiStringToUnicodeString;
        uint32_t dest = stack_arg(exec, 0), src = stack_arg(exec, 1);
        bool allocate = (stack_arg(exec, 2) & 0xFF) != 0;
        uint16_t src_len = 0;
        uint32_t src_buf = 0;
        if (gin(exec, src, 8)) {
            memcpy(&src_len, gptr(exec, src), 2);
            memcpy(&src_buf, gptr(exec, src) + 4, 4);
        }
        uint32_t chars = to_unicode ? src_len : src_len / 2u;
        uint32_t out_unit = to_unicode ? 2u : 1u;
        uint32_t out_len = chars * out_unit;               // bytes, without the terminator
        uint32_t status = 0;
        uint32_t out_buf = 0;
        uint16_t out_max = 0;
        // With the terminator, as the console counts (Xbox kernel test
        // suite): over 0xFFFF bytes is STATUS_INVALID_PARAMETER_2; a
        // destination with no room past the text fails for the Unicode
        // result, while the ANSI result gets what fits, with
        // STATUS_BUFFER_OVERFLOW.
        if (out_len + out_unit > 0xFFFF) {
            exec.ctx.gp[GP_EAX] = 0xC00000F0u;
            stdcall_cleanup(exec, 3);
            return true;
        }
        if (allocate) {
            out_max = (uint16_t)(out_len + out_unit);
            out_buf = heap->sys_pool_alloc(exec, out_max);
            if (!out_buf) status = 0xC0000017u;            // STATUS_NO_MEMORY
        } else if (gin(exec, dest, 8)) {
            memcpy(&out_max, gptr(exec, dest) + 2, 2);
            memcpy(&out_buf, gptr(exec, dest) + 4, 4);
            if (to_unicode && out_len >= out_max) {
                // Length is set; the text and its NUL only fit where the
                // text alone fits (the NUL may then pass MaximumLength).
                const uint16_t l = (uint16_t)out_len;
                memcpy(gptr(exec, dest), &l, 2);
                exec.ctx.gp[GP_EAX] = 0x80000005u;         // STATUS_BUFFER_OVERFLOW
                stdcall_cleanup(exec, 3);
                return true;
            }
            if (!to_unicode && out_len + out_unit > out_max) {
                if (!out_max) {
                    exec.ctx.gp[GP_EAX] = 0x80000005u;     // STATUS_BUFFER_OVERFLOW
                    stdcall_cleanup(exec, 3);
                    return true;
                }
                status = 0x80000005u;
                chars = out_len = out_max - 1u;
            }
        }
        if ((status == 0 || status == 0x80000005u) && out_buf && gin(exec, src_buf, src_len) &&
            gin(exec, out_buf, to_unicode ? out_len + out_unit : std::min<uint32_t>(out_max, out_len + out_unit))) {
            for (uint32_t i = 0; i < chars; i++) {
                if (to_unicode) {
                    uint16_t ch = (*gptr(exec, src_buf + i));
                    memcpy(gptr(exec, out_buf) + i * 2, &ch, 2);
                } else {
                    uint16_t ch;
                    memcpy(&ch, gptr(exec, src_buf) + i * 2, 2);
                    (*gptr(exec, out_buf + i)) = ch < 0x100 ? (uint8_t)ch : (uint8_t)'?';
                }
            }
            if (to_unicode || out_len + out_unit <= out_max) memset(gptr(exec, out_buf) + out_len, 0, out_unit);
            uint16_t l = (uint16_t)out_len;
            memcpy(gptr(exec, dest) + 0, &l, 2);
            if (allocate) {
                memcpy(gptr(exec, dest) + 2, &out_max, 2);
                memcpy(gptr(exec, dest) + 4, &out_buf, 4);
            }
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_RtlFreeAnsiString:
    case ORD_RtlFreeUnicodeString: {
        // void RtlFree{Ansi,Unicode}String(PSTRING): the buffer an
        // Allocate conversion gave it goes back to the pool.
        GuestMem mem = guest_mem(exec);
        const uint32_t str = stack_arg(exec, 0), buf = mem.rd32(str + 4);
        if (buf) {
            heap->free(buf);
            mem.wr32(str, 0);
            mem.wr32(str + 4, 0);
        }
        stdcall_cleanup(exec, 1);
        return true;
    }





    case ORD_KeInitializeQueue:
        // void KeInitializeQueue(PKQUEUE, ULONG Count)
        ke_initialize_queue(exec, stack_arg(exec, 0), stack_arg(exec, 1));
        stdcall_cleanup(exec, 2);
        return true;




    case ORD_ExSaveNonVolatileSetting: {
        // NTSTATUS ExSaveNonVolatileSetting(ULONG ValueIndex, ULONG Type, PVOID Value, ULONG Length):
        // a user setting (index < 0x13, 4 bytes) or the whole user section
        // (XC_MAX_OS 0xFF, 0x60 bytes) goes into the EEPROM's user section
        // (hle_save_user_setting); the factory settings the query knows are
        // accepted, not stored; any other index is refused (Xbox kernel test
        // suite; the console's exact status is not measured:
        // STATUS_INVALID_PARAMETER, as the query answers).
        const uint32_t index = stack_arg(exec, 0), value = stack_arg(exec, 2), length = stack_arg(exec, 3);
        const bool known = index < 0x13 || index == 0xFF || (index >= 0x100 && index <= 0x104);
        GuestMem mem = guest_mem(exec);
        if (index < 0x13 && mem.ok(value, 4) && length >= 4) {
            hle_save_user_setting(*heap, HLE_USER_SETTING_OFF[index], mem.rd32(value));
        } else if (index == 0xFF && mem.ok(value, 0x60) && length >= 0x60) {
            for (uint32_t off = 4; off < 0x60; off += 4) hle_save_user_setting(*heap, off, mem.rd32(value + off));
        }
        exec.ctx.gp[GP_EAX] = known ? 0u : 0xC000000Du;
        stdcall_cleanup(exec, 4);
        return true;
    }

    case ORD_RtlCopyUnicodeString: {
        // void RtlCopyUnicodeString(PUNICODE_STRING Dest, PCUNICODE_STRING Src)
        uint32_t dest = stack_arg(exec, 0);
        uint32_t src  = stack_arg(exec, 1);
        if (!src && gin(exec, dest, 8)) {                   // no source: Dest becomes empty
            const uint16_t zero = 0;
            memcpy(gptr(exec, dest), &zero, 2);
        }
        if (src && gin(exec, src, 8) && gin(exec, dest, 8)) {
            uint16_t src_len = 0, dest_max = 0;
            uint32_t src_buf = 0, dest_buf = 0;
            memcpy(&src_len,  gptr(exec, src) + 0, 2);
            memcpy(&src_buf,  gptr(exec, src) + 4, 4);
            memcpy(&dest_max, gptr(exec, dest) + 2, 2);
            memcpy(&dest_buf, gptr(exec, dest) + 4, 4);
            uint16_t copy_len = (src_len < dest_max) ? src_len : dest_max;
            if (gin(exec, src_buf, copy_len) && gin(exec, dest_buf, copy_len + 2)) {
                memmove(gptr(exec, dest_buf), gptr(exec, src_buf), copy_len);
                if (copy_len + 2u <= dest_max) memset(gptr(exec, dest_buf) + copy_len, 0, 2);   // terminated if room
            }
            memcpy(gptr(exec, dest) + 0, &copy_len, 2);
        }
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_RtlCreateUnicodeString: {
        // BOOLEAN RtlCreateUnicodeString(PUNICODE_STRING Dest, PCWSTR Src)
        uint32_t dest = stack_arg(exec, 0);
        uint32_t src  = stack_arg(exec, 1);
        uint16_t len = 0;
        if (src) {
            while (gin(exec, src + len, 2)) {
                uint16_t ch;
                memcpy(&ch, gptr(exec, src + len), 2);
                if (ch == 0) break;
                len += 2;
            }
        }
        uint32_t buf = heap->sys_pool_alloc(exec, len + 2);
        if (buf) gread(exec, src, gptr(exec, buf), len + 2);
        if (gin(exec, dest, 8)) {
            uint16_t max_len = len + 2;
            memcpy(gptr(exec, dest) + 0, &len, 2);
            memcpy(gptr(exec, dest) + 2, &max_len, 2);
            memcpy(gptr(exec, dest) + 4, &buf, 4);
        }
        exec.ctx.gp[GP_EAX] = 1;
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_InterlockedExchangeAdd: {
        // FASTCALL LONG InterlockedExchangeAdd(LONG volatile *Addend (ECX), LONG Value (EDX))
        uint32_t ptr = exec.ctx.gp[GP_ECX], value = exec.ctx.gp[GP_EDX], old = 0;
        if (gin(exec, ptr, 4)) {
            memcpy(&old, gptr(exec, ptr), 4);
            uint32_t sum = old + value;
            memcpy(gptr(exec, ptr), &sum, 4);
        }
        exec.ctx.gp[GP_EAX] = old;
        return true;
    }

    case ORD_XeUnloadSection:
        // NTSTATUS XeUnloadSection(PXBE_SECTION_HEADER)
        exec.ctx.gp[GP_EAX] = xe_unload_section(exec, *heap, stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_IoDismountVolume:
        // NTSTATUS IoDismountVolume(PDEVICE_OBJECT)
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 1);
        return true;

        case ORD_AvSendTVEncoderOption: {
        // void AvSendTVEncoderOption(PVOID RegisterBase, ULONG Option, ULONG Param, PULONG Result)
        // AV_QUERY_AV_CAPABILITIES (6): the AV pack, the factory video
        // standard and the user's video flags (hle_av_capabilities).  D3D's
        // device creation fails without it (Gunvalkyrie then used a NULL
        // device).
        uint32_t option = stack_arg(exec, 1), result = stack_arg(exec, 3);
        uint32_t value = 0;
        bool answer = true;
        hle_av_encoder_option(heap->smbus_ptr, option, stack_arg(exec, 2));   // filters (11, 14)
        switch (option) {
        case 6: {
            uint32_t smc_mode = 0;
            memcpy(&smc_mode, pptr(exec, KDATA_HalBootSMCVideoMode()), 4);
            value = hle_av_capabilities(*heap, smc_mode);
            break;
        }
        case 16: value = 0; break;                          // AV_QUERY_ENCODER_TYPE: Conexant
        case 17: value = 1; break;                          // AV_QUERY_MODE_TABLE_VERSION
        default: answer = false; break;
        }
        if (answer && result && gin(exec, result, 4))
            memcpy(gptr(exec, result), &value, 4);
        stdcall_cleanup(exec, 4);
        return true;
    }

    case ORD_DbgBreakPoint:
        // void DbgBreakPoint(void)
        xlog::print(xlog::Level::warning, "[hle] DbgBreakPoint at EIP=0x%08X\n", exec.ctx.eip);
        return true;



    case ORD_HalReadWritePCISpace: {
        // void HalReadWritePCISpace(ULONG BusNumber, ULONG SlotNumber,
        //     ULONG RegisterNumber, PVOID Buffer, ULONG Length, BOOLEAN WritePCISpace)
        uint32_t bus      = stack_arg(exec, 0);
        uint32_t slot     = stack_arg(exec, 1);
        uint32_t reg      = stack_arg(exec, 2);
        uint32_t buf_ptr  = stack_arg(exec, 3);
        uint32_t length   = stack_arg(exec, 4);
        uint32_t is_write = stack_arg(exec, 5);

        // Slot: device in bits 0-4, function in bits 5-7.  Byte by byte
        // through 0xCF8/0xCFC like the kernel, so any offset and length
        // reach the same registers as on a console.
        const uint32_t dev = slot & 0x1F, fn = (slot >> 5) & 7;
        if (gin(exec, buf_ptr, length)) {
            uint8_t* buf = gptr(exec, buf_ptr);
            for (uint32_t i = 0; i < length; ++i) {
                const uint32_t r = (reg + i) & 0xFF;
                exec.io_write(0x0CF8, 0x80000000u | ((bus & 0xFF) << 16) | (dev << 11) | (fn << 8) | (r & 0xFC), 4);
                if (is_write & 0xFF) exec.io_write(uint16_t(0x0CFC + (r & 3)), buf[i], 1);
                else buf[i] = uint8_t(exec.io_read(uint16_t(0x0CFC + (r & 3)), 1));
            }
        }
        stdcall_cleanup(exec, 6);
        return true;
    }

    case ORD_KeInitializeApc: {
        // VOID KeInitializeApc(PRKAPC, PRKTHREAD, PKKERNEL_ROUTINE,
        //     PKRUNDOWN_ROUTINE, PKNORMAL_ROUTINE, KPROCESSOR_MODE, PVOID NormalContext):
        // Type 18 (ApcObject), not inserted, its routines and thread; without
        // a normal routine it is a kernel-mode APC with no normal context
        // (NT's KeInitializeApc; Xbox kernel test suite).
        GuestMem mem = guest_mem(exec);
        const uint32_t apc = stack_arg(exec, 0), normal = stack_arg(exec, 4);
        if (mem.ok(apc, 0x28)) {
            const uint16_t apc_type = 18;
            memcpy(mem.ptr(apc), &apc_type, 2);
            mem.ptr(apc + 2)[0] = normal ? (uint8_t)stack_arg(exec, 5) : 0;
            mem.ptr(apc + 3)[0] = 0;
            mem.wr32(apc + 0x04, stack_arg(exec, 1));
            mem.wr32(apc + 0x10, stack_arg(exec, 2));
            mem.wr32(apc + 0x14, stack_arg(exec, 3));
            mem.wr32(apc + 0x18, normal);
            mem.wr32(apc + 0x1C, normal ? stack_arg(exec, 6) : 0);
        }
        stdcall_cleanup(exec, 7);
        return true;
    }

    case ORD_KeInsertQueueDpc: {
        // BOOLEAN KeInsertQueueDpc(PKDPC Dpc, PVOID SystemArgument1, PVOID SystemArgument2)
        // The routine gets (Dpc, DeferredContext, SystemArgument1, SystemArgument2);
        // D3D's ISR passes its interrupt status this way.  As on a console
        // (Xbox kernel test suite): a DPC whose Inserted flag is set is not
        // queued again (FALSE, its arguments left alone); otherwise the
        // arguments are stored in it.  Inserted from an ISR or a DPC (run_step's
        // interrupt phase) or while a DPC routine is active (the KPRCB's
        // DpcRoutineActive, KPCR + 0x58), it is queued (Inserted set) and runs
        // in the interrupt phase; inserted by a thread otherwise (below
        // DISPATCH_LEVEL: this kernel has no raised IRQL), it runs at once,
        // before the call returns, with DpcRoutineActive set (KeIsExecutingDpc),
        // as nt's KeInsertQueueDpc requests the DISPATCH interrupt, which is
        // taken at once at PASSIVE_LEVEL.
        GuestMem mem = guest_mem(exec);
        const uint32_t dpc_va = stack_arg(exec, 0), arg1 = stack_arg(exec, 1), arg2 = stack_arg(exec, 2);
        const uint32_t dpc_pa = hle_ram_pa(exec.ctx, dpc_va);
        if (dpc_pa + xboxkrnl::kdpc::BYTES > exec.ram_size || *pptr(exec, dpc_pa + 2)) {
            exec.ctx.gp[GP_EAX] = 0;
            stdcall_cleanup(exec, 3);
            return true;
        }
        uint32_t routine = 0, context = 0;
        memcpy(&routine, pptr(exec, dpc_pa) + xboxkrnl::kdpc::DEFERRED_ROUTINE, 4);
        memcpy(&context, pptr(exec, dpc_pa) + xboxkrnl::kdpc::DEFERRED_CONTEXT, 4);
        memcpy(pptr(exec, dpc_pa) + xboxkrnl::kdpc::SYSTEM_ARGUMENT1, &arg1, 4);
        memcpy(pptr(exec, dpc_pa) + xboxkrnl::kdpc::SYSTEM_ARGUMENT1 + 4, &arg2, 4);
        const uint32_t fs = exec.ctx.fs_base;
        const bool active = fs && mem.rd32(fs + KPCR_DPC_ROUTINE_ACTIVE);
        if (!routine) {
            exec.ctx.gp[GP_EAX] = 0;
            stdcall_cleanup(exec, 3);
            return true;
        }
        const uint8_t irql = hle_irql(exec, fs);
        if (heap->in_dispatch || active || !fs || irql >= 2) {
            *pptr(exec, dpc_pa + 2) = 1;                          // Inserted
            heap->pending_dpcs.push_back({routine, context, dpc_va, arg1, arg2});
            // A thread at DISPATCH_LEVEL or above: the DISPATCH interrupt
            // is requested, and taken when it lowers the IRQL (KfLowerIrql).
            if (!heap->in_dispatch && !active && fs) hle_set_irql_pending(exec, hle_irql_pending(exec) | 4u);
            exec.ctx.gp[GP_EAX] = 1;
            stdcall_cleanup(exec, 3);
            return true;
        }
        // Run it now, at DISPATCH_LEVEL: Routine(Dpc, Context, Arg1, Arg2)
        // returns to HLE_DPC_RETURN, which lowers the IRQL back to the
        // caller's (below the frame) and returns TRUE to the caller.
        stdcall_cleanup(exec, 3);                                 // [ESP] = the caller's return address
        uint32_t esp = exec.ctx.gp[GP_ESP];
        for (const uint32_t v : {(uint32_t)irql, arg2, arg1, context, dpc_va, hle_stub_addr(HLE_DPC_RETURN)}) {
            esp -= 4;
            mem.wr32(esp, v);
        }
        exec.ctx.gp[GP_ESP] = esp;
        mem.wr32(fs + KPCR_DPC_ROUTINE_ACTIVE, 1);
        hle_set_irql(exec, fs, 2);
        exec.ctx.eip = routine;
        return true;
    }

    case ORD_KeSetBasePriorityThread: {
        // LONG KeSetBasePriorityThread(PKTHREAD, LONG Increment): the
        // thread's base priority increment over the process's, the previous
        // one returned; increments of 16 or more saturate (XAPI's
        // THREAD_PRIORITY_TIME_CRITICAL / IDLE pass +-16).  As NT keeps it:
        // the base stays within 1-15, so an unsaturated increment is what
        // is left of it then (+9 on the normal 8 reads back +7).  The
        // scheduler (bootstrap.hpp, hle_thread_priority) uses it.
        const uint32_t thread = hle_thread_key(exec, *heap, stack_arg(exec, 0));
        int32_t inc = (int32_t)stack_arg(exec, 1);
        if (inc >= 16) inc = 16;
        else if (inc <= -16) inc = -16;
        else inc = std::clamp(8 + inc, 1, 15) - 8;
        int32_t& cur = heap->thread_priority[thread];
        exec.ctx.gp[GP_EAX] = (uint32_t)cur;
        if (cur != inc) hle_priority_changed(exec, *heap);
        cur = inc;
        hle_store_thread_priority(exec, *heap, stack_arg(exec, 0), thread);
        stdcall_cleanup(exec, 2);
        return true;
    }

    case ORD_KfRaiseIrql:
        // KIRQL FASTCALL KfRaiseIrql(KIRQL NewIrql (CL)): the old IRQL (native code)
        exec.ctx.gp[GP_EAX] = hle_irql(exec, exec.ctx.fs_base);
        hle_set_irql(exec, exec.ctx.fs_base, (uint8_t)exec.ctx.gp[GP_ECX]);
        return true;

    case ORD_IoBuildSynchronousFsdRequest:          io_build_synchronous_fsd_request(exec, *heap); return true;
    case ORD_IoInvalidDeviceRequest:                io_invalid_device_request(exec, *heap); return true;
    case ORD_IoStartNextPacket:                     io_start_next_packet(exec); return true;
    case ORD_IoStartPacket:                         io_start_packet(exec); return true;
    case ORD_IoSynchronousDeviceIoControlRequest:
    case ORD_IoSynchronousFsdRequest: {
        const bool ioctl = ordinal == ORD_IoSynchronousDeviceIoControlRequest;
        if (io_rd32(exec, stack_arg(exec, 1) + io::X_DEV_DRIVER)) io_synchronous_request(exec, *heap, ioctl);
        else hle_raw_disk_request(exec, *heap, ioctl);
        return true;
    }
    case ORD_IofCallDriver:                         io_call_driver(exec); return true;   // FASTCALL (ECX, EDX)
    case ORD_IofCompleteRequest:                    io_complete_request(exec, *heap); return true;  // FASTCALL
    case ORD_IoMarkIrpMustComplete:                 io_mark_irp_must_complete(exec, *heap); return true;

    // ---- Kernel scheduler/DPC stubs ----
    case ORD_KeDisconnectInterrupt: {
        // BOOLEAN KeDisconnectInterrupt(PKINTERRUPT): the ISR is no longer
        // called; FALSE if the object was not connected.
        const uint32_t obj = hle_ram_pa(exec.ctx, stack_arg(exec, 0));
        bool connected = false;
        for (auto it = heap->isrs.begin(); it != heap->isrs.end(); )
            if (hle_ram_pa(exec.ctx, it->second.object) == obj) { it = heap->isrs.erase(it); connected = true; }
            else ++it;
        if (connected && obj + 0x11 <= exec.ram_size) exec.phys[obj + 0x10] = 0;   // Connected
        exec.ctx.gp[GP_EAX] = connected ? 1 : 0;
        stdcall_cleanup(exec, 1);
        return true;
    }
    case ORD_KeQueryBasePriorityThread: {
        // LONG KeQueryBasePriorityThread(PKTHREAD): the base priority
        // increment KeSetBasePriorityThread set (0: the process's priority).
        auto it = heap->thread_priority.find(hle_thread_key(exec, *heap, stack_arg(exec, 0)));
        exec.ctx.gp[GP_EAX] = it == heap->thread_priority.end() ? 0u : (uint32_t)it->second;
        stdcall_cleanup(exec, 1);
        return true;
    }
    case ORD_KeRemoveQueueDpc: {
        // BOOLEAN KeRemoveQueueDpc(PKDPC): a queued DPC is taken off the
        // queue (it will not run); FALSE if it was not queued.
        const uint32_t dpc = hle_ram_pa(exec.ctx, stack_arg(exec, 0));
        if (gin(exec, stack_arg(exec, 0), xboxkrnl::kdpc::BYTES)) *pptr(exec, dpc + 2) = 0;   // Inserted
        auto& q = heap->pending_dpcs;
        const size_t before = q.size();
        q.erase(std::remove_if(q.begin(), q.end(),
                               [&](const PendingDpc& d) { return hle_ram_pa(exec.ctx, d.dpc_va) == dpc; }),
                q.end());
        exec.ctx.gp[GP_EAX] = q.size() != before ? 1 : 0;
        stdcall_cleanup(exec, 1);
        return true;
    }
    case ORD_KeSaveFloatingPointState:     // NTSTATUS (PKFLOATING_SAVE): 32 bytes
    case ORD_KeRestoreFloatingPointState: {
        // The x87 control, status and tag words and the last instruction
        // and operand pointers (the FXSAVE image's first 24 bytes) go to the
        // caller's block and the FPU is left in its initial state, control
        // word 0x27F; the restore loads them back (kernel test suite on the
        // retail kernel: the control word).
        alignas(16) uint8_t img[512];
        exec.save_fpu_state(img);
        if (gin(exec, stack_arg(exec, 0), 24)) {
            uint8_t* save = gptr(exec, stack_arg(exec, 0));
            if (ordinal == ORD_KeSaveFloatingPointState) {
                memcpy(save, img, 24);
                memset(img, 0, 24);
                img[0] = 0x7F; img[1] = 0x02;
            } else {
                memcpy(img, save, 24);
            }
            exec.load_fpu_state(img);
        }
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 1);
        return true;
    }
    case ORD_KeSynchronizeExecution: {
        // BOOLEAN KeSynchronizeExecution(PKINTERRUPT, PKSYNC_ROUTINE Routine,
        //                                PVOID Context)
        // Runs Routine(Context) (stdcall, BOOLEAN) at the interrupt object's
        // IRQL (KINTERRUPT.Irql; its ISR is masked meanwhile), and returns
        // its result with the caller's IRQL back.  The frame is rewritten in
        // place: [ESP] = HLE_SYNC_RETURN, Context, the caller's IRQL, its
        // return address.  DirectSound's DPC takes the interrupt status its
        // ISR collected this way; without the call it never saw a voice
        // notification.
        GuestMem mem = guest_mem(exec);
        const uint32_t esp = exec.ctx.gp[GP_ESP];
        const uint32_t intr = stack_arg(exec, 0), routine = stack_arg(exec, 1), context = stack_arg(exec, 2);
        if (!gin(exec, esp, 16) || !routine) {   // nothing to run: FALSE
            exec.ctx.gp[GP_EAX] = 0;
            stdcall_cleanup(exec, 3);
            return true;
        }
        const uint8_t old_irql = hle_irql(exec, exec.ctx.fs_base);
        const uint32_t ipa = hle_ram_pa(exec.ctx, intr + 0x0C);
        const uint8_t irql = std::max<uint8_t>(old_irql, intr && ipa < exec.ram_size ? exec.phys[ipa] : old_irql);
        const uint32_t ret = mem.rd32(esp);
        mem.wr32(esp, hle_stub_addr(HLE_SYNC_RETURN));
        mem.wr32(esp + 4, context);
        mem.wr32(esp + 8, old_irql);
        mem.wr32(esp + 12, ret);
        hle_set_irql(exec, exec.ctx.fs_base, irql);
        exec.ctx.eip = routine;
        return true;
    }

    // ---- Memory manager stubs ----
    case ORD_MmLockUnlockPhysicalPage:
        // VOID MmLockUnlockPhysicalPage(ULONG_PTR PhysicalAddress, BOOLEAN UnlockPage)
        heap->lock_page(stack_arg(exec, 0), (stack_arg(exec, 1) & 0xFF) != 0);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 2);
        return true;
    case ORD_MmQueryAddressProtect:
        // ULONG MmQueryAddressProtect(PVOID VirtualAddress): what was
        // recorded for the page, PAGE_READWRITE otherwise; in the system
        // region its RAM page's, 0 for a page not mapped there.
        if (const uint32_t va = stack_arg(exec, 0); va - SYSTEM_VA_BASE < SYSTEM_VA_SIZE)
            exec.ctx.gp[GP_EAX] = exec.system_page_mapped(va) ? heap->query_page_protect(unpaged_alias(exec.ctx, va)) : 0;
        else
            exec.ctx.gp[GP_EAX] = heap->query_page_protect(va);
        stdcall_cleanup(exec, 1);
        return true;
    case ORD_MmQueryAllocationSize: {
        // ULONG MmQueryAllocationSize(PVOID BaseAddress): the allocation's
        // size in whole pages.
        const uint32_t size = heap->allocation_size(stack_arg(exec, 0));
        exec.ctx.gp[GP_EAX] = size ? (size + 0xFFFu) & ~0xFFFu : 0x1000;
        stdcall_cleanup(exec, 1);
        return true;
    }

    // ---- Nt object manager stubs ----
    case ORD_NtOpenSymbolicLinkObject: {
        // NTSTATUS NtOpenSymbolicLinkObject(PHANDLE LinkHandle, POBJECT_ATTRIBUTES)
        // The links are the file system's (IoCreateSymbolicLink: XAPI's D:,
        // T:, U:, Z:); titles read D:'s target to tell where they run from.
        GuestMem mem = guest_mem(exec);
        const uint32_t handle_ptr = stack_arg(exec, 0), oa = stack_arg(exec, 1);
        std::string target;
        uint32_t status = 0xC0000034u;                  // STATUS_OBJECT_NAME_NOT_FOUND
        if (heap->fs.link_target(mem.object_string(mem.rd32(oa + 4)), mem.rd32(oa), target)) {
            // The handle names a symbolic link object (ObReferenceObjectByHandle
            // with ObSymbolicLinkObjectType: Xbox kernel test suite).
            const uint32_t obj = ob_create_object(*heap, exec, 0x10, ob_type_export(KDATA_OFF_ObSymbolicLinkObjectType));
            const uint32_t h = obj ? heap->add_object_handle(obj) : heap->next_handle++;
            heap->symlinks[h] = target;
            mem.wr32(handle_ptr, h);
            status = 0;
        } else {
            mem.wr32(handle_ptr, 0);
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 2);
        return true;
    }
    case ORD_NtQuerySymbolicLinkObject: {
        // NTSTATUS NtQuerySymbolicLinkObject(HANDLE, POBJECT_STRING LinkTarget,
        //     PULONG ReturnedLength OPTIONAL)
        // The target is copied when it fits the buffer's MaximumLength
        // (STATUS_BUFFER_TOO_SMALL otherwise); ReturnedLength gets the size
        // the target needs with its terminating NUL, either way.
        GuestMem mem = guest_mem(exec);
        const uint32_t str = stack_arg(exec, 1), ret_len = stack_arg(exec, 2);
        uint32_t status = 0xC0000008u;                  // STATUS_INVALID_HANDLE
        if (auto it = heap->symlinks.find(stack_arg(exec, 0)); it != heap->symlinks.end()) {
            const std::string& t = it->second;
            const uint32_t len = (uint32_t)t.size(), max = mem.rd16(str + 2), buf = mem.rd32(str + 4);
            if (len <= max && mem.ok(str, 8) && mem.ok(buf, len ? len : 1)) {
                memcpy(mem.ptr(buf), t.data(), len);
                const uint16_t len16 = (uint16_t)len;
                memcpy(mem.ptr(str), &len16, 2);
                status = 0;
            } else {
                status = 0xC0000023u;                   // STATUS_BUFFER_TOO_SMALL
            }
            if (ret_len) mem.wr32(ret_len, len + 1);
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 3);
        return true;
    }
    case ORD_NtQueryVirtualMemory: {
        // NTSTATUS NtQueryVirtualMemory(PVOID BaseAddress, PMEMORY_BASIC_INFORMATION)
        // (the Xbox form: two arguments, a 28-byte structure)
        uint32_t info_ptr = stack_arg(exec, 1);
        uint32_t info_len = 28;
        if (gin(exec, info_ptr, info_len) && info_len >= 28) {
            memset(gptr(exec, info_ptr), 0, info_len);
            // Fill in basic info: AllocationBase, RegionSize, State=MEM_COMMIT, Protect=RW
            // In a region: the run of pages with the first one's state and
            // protection.  In memory nothing holds (the allocator's free
            // blocks): MEM_FREE up to the next allocation.  Other memory
            // (the image, pool and contiguous blocks) reads as one
            // committed read/write page, as before.
            uint32_t base = stack_arg(exec, 0) & ~0xFFF;
            uint32_t region = 0x1000, alloc_base = base, alloc_protect = 0x04;
            uint32_t state = 0x1000, protect = 0x04, type = 0x20000;   // MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE
            if (const auto* r = heap->vm_find(base)) {
                const uint32_t p = r->page[(base - r->base) >> 12];
                uint32_t end = base;
                while (end - r->base < r->size && r->page[(end - r->base) >> 12] == p) end += 0x1000;
                alloc_base = r->base;
                alloc_protect = r->alloc_protect;
                region = end - base;
                state = p ? 0x1000u : 0x2000u;                      // MEM_COMMIT / MEM_RESERVE
                protect = p;
            } else if (base - exec.ctx.remap_va < exec.ctx.remap_size) {
                // The XBE image (remapped: the allocator's free memory may
                // lie under it): committed, as the loader commits it,
                // executable read/write, one allocation from its base.
                alloc_base = exec.ctx.remap_va;
                region = exec.ctx.remap_va + exec.ctx.remap_size - base;
                alloc_protect = protect = 0x40;                     // PAGE_EXECUTE_READWRITE
            } else if (base - USER_PAGED_BASE < USER_PAGED_SIZE) {
                // The page-mapped range: free up to the next region.
                auto fv = heap->vm_va_free.upper_bound(base);
                region = 0x1000;
                if (fv != heap->vm_va_free.begin() && std::prev(fv)->first + std::prev(fv)->second > base)
                    region = std::prev(fv)->first + std::prev(fv)->second - base;
                alloc_base = alloc_protect = type = 0;
                state = 0x10000;                                    // MEM_FREE
                protect = 0x01;                                     // PAGE_NOACCESS
            } else if (heap->vm_paged && base < USER_PAGED_BASE) {
                // Below the page-mapped range, where reservations cannot be
                // made: reserved up to it, so a title looking for a free
                // range to reserve at goes on to the range.  An HLE layout
                // limit: the kernel hands these addresses out bottom-up
                // after the image.
                region = USER_PAGED_BASE - base;
                alloc_protect = protect = 0;
                state = 0x2000;                                     // MEM_RESERVE
            } else if (heap->pages.is_free(base >> 12)) {
                uint32_t p = base >> 12;
                while (heap->pages.is_free(p)) ++p;
                region = (p << 12) - base;
                alloc_base = alloc_protect = type = 0;
                state = 0x10000;                                    // MEM_FREE
                protect = 0x01;                                     // PAGE_NOACCESS
            }
            memcpy(gptr(exec, info_ptr) + 0, &base, 4);           // BaseAddress
            memcpy(gptr(exec, info_ptr) + 4, &alloc_base, 4);     // AllocationBase
            memcpy(gptr(exec, info_ptr) + 8, &alloc_protect, 4);  // AllocationProtect
            memcpy(gptr(exec, info_ptr) + 12, &region, 4);        // RegionSize
            memcpy(gptr(exec, info_ptr) + 16, &state, 4);         // State
            memcpy(gptr(exec, info_ptr) + 20, &protect, 4);       // Protect
            memcpy(gptr(exec, info_ptr) + 24, &type, 4);          // Type
        }
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 2);
        return true;
    }
    case ORD_NtResumeThread:
    case ORD_NtSuspendThread: {
        // NTSTATUS Nt{Resume,Suspend}Thread(HANDLE, PULONG PreviousSuspendCount)
        uint32_t handle   = heap->thread_handle(stack_arg(exec, 0), exec.ctx.fs_base);
        uint32_t prev_ptr = stack_arg(exec, 1);
        if (!heap->thread_objects.count(handle) && !heap->thread_fs.count(handle)) {
            exec.ctx.gp[GP_EAX] = 0xC0000008u;      // STATUS_INVALID_HANDLE (Xbox kernel test suite)
            stdcall_cleanup(exec, 2);
            return true;
        }
        uint32_t& count = heap->thread_suspend[handle];
        uint32_t prev = count;
        if (ordinal == ORD_NtSuspendThread && count >= HLE_MAX_SUSPEND_COUNT) {
            exec.ctx.gp[GP_EAX] = ST_SUSPEND_COUNT_EXCEEDED;
            stdcall_cleanup(exec, 2);
            return true;
        }
        if (ordinal == ORD_NtResumeThread) { if (count) --count; }
        else ++count;
        // A thread released by a resume gets the CPU right away: the caller
        // yields and the scheduler runs that thread next.  Kabuki Warriors
        // resumes its worker and suspends it again straight after, relying
        // on the worker (higher priority on hardware) having run between.
        const bool released = ordinal == ORD_NtResumeThread && prev == 1 && count == 0;
        if (released) heap->resume_handle = handle;
        if (prev_ptr && gin(exec, prev_ptr, 4))
            memcpy(gptr(exec, prev_ptr), &prev, 4);
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 2);
        // A suspended thread stops here; the scheduler picks another one.
        if (ordinal == ORD_NtSuspendThread || released) exec.ctx.halted = true;
        return true;
    }
    case ORD_NtSetSystemTime: {
        // NTSTATUS NtSetSystemTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER PreviousTime):
        // the system time from now on is SystemTime plus the time that
        // passes (the boot time moves; interrupt time and timers do not).
        // A time with HighPart above 0x20000000 (or negative) is refused with
        // STATUS_INVALID_PARAMETER, and then nothing changes (nboxkrnl).
        // PreviousTime gets the time before.  The CMOS is marked valid; the
        // time is not written to the CMOS clock.
        GuestMem mem = guest_mem(exec);
        const uint32_t now_ptr = stack_arg(exec, 0), prev_ptr = stack_arg(exec, 1);
        const uint64_t elapsed = heap->interrupt_time();
        uint32_t status = 0;
        uint64_t t = 0;
        if (now_ptr) {
            if (!mem.ok(now_ptr, 8)) status = 0xC0000005u;          // STATUS_ACCESS_VIOLATION
            else {
                t = ((uint64_t)mem.rd32(now_ptr + 4) << 32) | mem.rd32(now_ptr);
                if ((t >> 32) > 0x20000000u || t < elapsed) status = 0xC000000Du;
            }
        }
        if (status == 0 && prev_ptr) {
            if (mem.ok(prev_ptr, 8)) mem.wr64(prev_ptr, heap->boot_system_time + elapsed);
            else status = 0xC0000005u;
        }
        if (status == 0 && now_ptr) {
            heap->boot_system_time = t - elapsed;
            if (heap->hw_boot_system_time) *heap->hw_boot_system_time = heap->boot_system_time;
            if (heap->cmos_ptr) heap->cmos_ptr->set_valid();
            // KeSystemTime at once (the device clock refreshes it at its next tick)
            const uint32_t ks = hle_guest_addr(KDATA_KeSystemTime());
            if (mem.ok(ks, 12)) { mem.wr32(ks + 8, uint32_t(t >> 32)); mem.wr32(ks, uint32_t(t)); mem.wr32(ks + 4, uint32_t(t >> 32)); }
        }
        exec.ctx.gp[GP_EAX] = status;
        stdcall_cleanup(exec, 2);
        return true;
    }

    // ---- Object manager stubs ----
    case ORD_ObReferenceObjectByName:
        // NTSTATUS(POBJECT_STRING ObjectName, ULONG Attributes, POBJECT_TYPE,
        //     PVOID ParseContext, PVOID* Object) -- the Xbox form, five arguments
        exec.ctx.gp[GP_EAX] = 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
        stdcall_cleanup(exec, 5);
        return true;

    // ---- Ex/HAL stubs ----
    case ORD_ExReadWriteRefurbInfo:
        // NTSTATUS ExReadWriteRefurbInfo(PXBOX_REFURB_INFO, ULONG, BOOLEAN)
        exec.ctx.gp[GP_EAX] = 0;
        stdcall_cleanup(exec, 3);
        return true;
    case ORD_HalIsResetOrShutdownPending:
        exec.ctx.gp[GP_EAX] = 0; // FALSE
        return true;
    case ORD_HalInitiateShutdown:
        // void HalInitiateShutdown(void): the notification routines, then
        // the SMC powers the console off (hle_begin_shutdown).
        xlog::print(xlog::Level::info, "[hle] HalInitiateShutdown\n");
        hle_begin_shutdown(exec, *heap);
        return true;
    case ORD_HalEnableSecureTrayEject:
        stdcall_cleanup(exec, 0);
        return true;

    // ---- RTL stubs ----
    case ORD_RtlCompareMemoryUlong: {
        // SIZE_T RtlCompareMemoryUlong(PVOID Source, SIZE_T Length, ULONG Pattern)
        uint32_t src_ptr = stack_arg(exec, 0);
        uint32_t length  = stack_arg(exec, 1);
        uint32_t pattern = stack_arg(exec, 2);
        uint32_t matched = 0;
        if (gin(exec, src_ptr, length)) {
            for (uint32_t i = 0; i + 4 <= length; i += 4) {
                uint32_t val;
                memcpy(&val, gptr(exec, src_ptr) + i, 4);
                if (val != pattern) break;
                matched = i + 4;
            }
        }
        exec.ctx.gp[GP_EAX] = matched;
        stdcall_cleanup(exec, 3);
        return true;
    }
    case ORD_RtlRaiseException:
        // VOID RtlRaiseException(PEXCEPTION_RECORD): dispatched to the
        // thread's exception handlers (hle_seh.hpp)
        seh_rtl_raise(exec, heap->seh_frames(exec.ctx.fs_base));
        return true;
    case ORD_RtlTimeFieldsToTime: {
        // BOOLEAN RtlTimeFieldsToTime(PTIME_FIELDS, PLARGE_INTEGER Time)
        // TIME_FIELDS: Year, Month, Day, Hour, Minute, Second, Milliseconds,
        // Weekday (CSHORTs; Weekday ignored).  FALSE for fields out of range
        // (years 1601 on), the time left alone.
        GuestMem mem = guest_mem(exec);
        const uint32_t tf = stack_arg(exec, 0), out = stack_arg(exec, 1);
        uint32_t ok = 0;
        if (mem.ok(tf, 16) && mem.ok(out, 8)) {
            int f[7];
            for (int i = 0; i < 7; ++i) f[i] = (int16_t)mem.rd16(tf + 2 * i);
            static constexpr int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
            const int y = f[0], m = f[1], d = f[2];
            const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            if (y >= 1601 && m >= 1 && m <= 12 && d >= 1 && d <= mdays[m - 1] + (m == 2 && leap) &&
                f[3] >= 0 && f[3] < 24 && f[4] >= 0 && f[4] < 60 && f[5] >= 0 && f[5] < 60 &&
                f[6] >= 0 && f[6] < 1000) {
                const int64_t days = hle_days_from_civil(y, m, d) - hle_days_from_civil(1601, 1, 1);
                const int64_t t = (((days * 24 + f[3]) * 60 + f[4]) * 60 + f[5]) * 10'000'000LL + f[6] * 10'000LL;
                mem.wr64(out, (uint64_t)t);
                ok = 1;
            }
        }
        exec.ctx.gp[GP_EAX] = ok;
        stdcall_cleanup(exec, 2);
        return true;
    }
    case ORD_RtlTimeToTimeFields: {
        // VOID RtlTimeToTimeFields(PLARGE_INTEGER Time, PTIME_FIELDS): the
        // date and time of 100 ns units since 1601-01-01 (a Monday).
        GuestMem mem = guest_mem(exec);
        const uint32_t in = stack_arg(exec, 0), tf = stack_arg(exec, 1);
        if (mem.ok(in, 8) && mem.ok(tf, 16)) {
            const int64_t t = (int64_t)(((uint64_t)mem.rd32(in + 4) << 32) | mem.rd32(in));
            int16_t f[8];
            hle_time_to_time_fields(t, f);
            memcpy(mem.ptr(tf), f, 16);
        }
        stdcall_cleanup(exec, 2);
        return true;
    }
    case ORD_RtlUnwind:
        // VOID RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD, PVOID ReturnValue)
        seh_rtl_unwind(exec, heap->seh_frames(exec.ctx.fs_base));
        return true;
    case ORD_RtlUpcaseUnicodeChar: {
        // WCHAR RtlUpcaseUnicodeChar(WCHAR SourceChar)
        exec.ctx.gp[GP_EAX] = hle_upcase_wchar((uint16_t)stack_arg(exec, 0));
        stdcall_cleanup(exec, 1);
        return true;
    }

    // ---- Crypto stubs ----
    case ORD_XcVerifyPKCS1Signature: {
        // BOOLEAN XcVerifyPKCS1Signature(PUCHAR Signature, PUCHAR PublicKey, PUCHAR Digest)
        // (xc_verify_pkcs1).  A key with a zero modulus — XePublicKeyData
        // without the user's BIOS — cannot check anything: TRUE, as the HLE
        // always answered.  A whole-register 0 or 1.
        GuestMem mem = guest_mem(exec);
        exec.ctx.gp[GP_EAX] = xc_verify_pkcs1(mem, stack_arg(exec, 0), stack_arg(exec, 1), stack_arg(exec, 2), true) ? 1 : 0;
        stdcall_cleanup(exec, 3);
        return true;
    }
    case ORD_XcDESKeyParity: {
        // VOID XcDESKeyParity(PUCHAR Key, ULONG KeyLen)
        // Sets odd parity on each byte of a DES key
        uint32_t key_ptr = stack_arg(exec, 0);
        uint32_t key_len = stack_arg(exec, 1);
        if (gin(exec, key_ptr, key_len)) {
            for (uint32_t i = 0; i < key_len; ++i) {
                uint8_t b = (*gptr(exec, key_ptr + i)) & 0xFE;
                // Count bits, set parity bit for odd parity
                uint8_t p = b;
                p ^= p >> 4; p ^= p >> 2; p ^= p >> 1;
                (*gptr(exec, key_ptr + i)) = b | (~p & 1);
            }
        }
        stdcall_cleanup(exec, 2);
        return true;
    }

    // DES and triple DES (hle_des.hpp).
    case ORD_XcKeyTable: {
        // VOID XcKeyTable(ULONG dwCipher, PUCHAR pbKeyTable, PUCHAR pbKey):
        // one key table (DES), or three from three keys (triple DES)
        GuestMem mem = guest_mem(exec);
        const uint32_t cipher = stack_arg(exec, 0), table = stack_arg(exec, 1), key = stack_arg(exec, 2);
        const uint32_t keys = cipher ? 3 : 1;
        if (mem.ok(table, keys * xc_des::TABLE_BYTES) && mem.ok(key, keys * 8))
            for (uint32_t k = 0; k < keys; ++k)
                xc_des::key_schedule(mem.ptr(table + k * xc_des::TABLE_BYTES), mem.ptr(key + k * 8));
        stdcall_cleanup(exec, 3);
        return true;
    }
    case ORD_XcBlockCrypt: {
        // VOID XcBlockCrypt(ULONG dwCipher, PUCHAR pbOutput, PUCHAR pbInput, PUCHAR pbKeyTable, ULONG dwOp)
        GuestMem mem = guest_mem(exec);
        const uint32_t cipher = stack_arg(exec, 0), out = stack_arg(exec, 1), in = stack_arg(exec, 2);
        const uint32_t table = stack_arg(exec, 3);
        if (mem.ok(out, 8) && mem.ok(in, 8) && mem.ok(table, (cipher ? 3 : 1) * xc_des::TABLE_BYTES)) {
            uint8_t block[8];
            xc_des::crypt_block(cipher, block, mem.ptr(in), mem.ptr(table), stack_arg(exec, 4));
            memcpy(mem.ptr(out), block, 8);
        }
        stdcall_cleanup(exec, 5);
        return true;
    }
    case ORD_XcBlockCryptCBC: {
        // VOID XcBlockCryptCBC(ULONG dwCipher, ULONG dwInputLength, PUCHAR pbOutput, PUCHAR pbInput,
        //                      PUCHAR pbKeyTable, ULONG dwOp, PUCHAR pbFeedback)
        GuestMem mem = guest_mem(exec);
        const uint32_t cipher = stack_arg(exec, 0), len = stack_arg(exec, 1), out = stack_arg(exec, 2);
        const uint32_t in = stack_arg(exec, 3), table = stack_arg(exec, 4), fb = stack_arg(exec, 6);
        const uint32_t whole = (uint32_t)(((uint64_t)len + 7) & ~7ull);
        if (len && whole && mem.ok(out, whole) && mem.ok(in, whole) && mem.ok(fb, 8) &&
            mem.ok(table, (cipher ? 3 : 1) * xc_des::TABLE_BYTES))
            xc_des::crypt_cbc(cipher, len, mem.ptr(out), mem.ptr(in), mem.ptr(table), stack_arg(exec, 5), mem.ptr(fb));
        stdcall_cleanup(exec, 7);
        return true;
    }

    case ORD_PhyGetLinkState:
        // DWORD PhyGetLinkState(BOOLEAN Update): XNET_ETHERNET_LINK_* flags
        // from the PHY (active, 100 Mbps, full duplex); 0 = no cable.
        exec.ctx.gp[GP_EAX] = heap->nvnet ? heap->nvnet->link_state_flags() : 0;
        stdcall_cleanup(exec, 1);
        return true;

    case ORD_PhyInitialize: {
        // NTSTATUS PhyInitialize(BOOLEAN ForceReset, PVOID Param): bring the
        // PHY up, waiting for autonegotiation (a forced reset renegotiates).
        bool force = (stack_arg(exec, 0) & 0xFF) != 0;
        if (heap->nvnet) heap->nvnet->phy_initialize(force);
        exec.ctx.gp[GP_EAX] = 0; // STATUS_SUCCESS
        stdcall_cleanup(exec, 2);
        return true;
    }

    // The retail kernel's 0x74-byte SHA context (kernel test suite): 24 bytes it
    // never writes, the state at 0x18, the byte count (high, low) at 0x2C, the
    // block buffer at 0x34; XcSHAFinal leaves it initialized again.
    case ORD_XcSHAInit:
    case ORD_XcSHAUpdate:
    case ORD_XcSHAFinal: {
        const uint32_t ctx_ptr = stack_arg(exec, 0);
        const uint32_t nargs = ordinal == ORD_XcSHAInit ? 1 : ordinal == ORD_XcSHAUpdate ? 3 : 2;
        if (gin(exec, ctx_ptr, 116)) {
            uint8_t* g = gptr(exec, ctx_ptr);
            sha1_detail::SHA1_CTX ctx;
            uint32_t hi, lo;
            memcpy(ctx.state, g + 0x18, 20);
            memcpy(&hi, g + 0x2C, 4);
            memcpy(&lo, g + 0x30, 4);
            ctx.count = (uint64_t)hi << 32 | lo;
            memcpy(ctx.buffer, g + 0x34, 64);
            if (ordinal == ORD_XcSHAUpdate) {
                const uint32_t data_ptr = stack_arg(exec, 1), data_len = stack_arg(exec, 2);
                if (data_len > 0 && gok(exec, data_ptr, data_len))
                    for_each_span(exec, data_ptr, data_len, [&](uint8_t* p, uint32_t n) {
                        sha1_detail::sha1_update(&ctx, p, n);
                        return true;
                    });
            } else if (ordinal == ORD_XcSHAFinal) {
                const uint32_t digest_ptr = stack_arg(exec, 1);
                uint8_t digest[20];
                sha1_detail::sha1_final(&ctx, digest);
                if (gin(exec, digest_ptr, 20)) memcpy(gptr(exec, digest_ptr), digest, 20);
            }
            if (ordinal != ORD_XcSHAUpdate) sha1_detail::sha1_init(&ctx);
            hi = (uint32_t)(ctx.count >> 32);
            lo = (uint32_t)ctx.count;
            memcpy(g + 0x18, ctx.state, 20);
            memcpy(g + 0x2C, &hi, 4);
            memcpy(g + 0x30, &lo, 4);
            if (ordinal != ORD_XcSHAInit) memcpy(g + 0x34, ctx.buffer, 64);
        }
        stdcall_cleanup(exec, nargs);
        return true;
    }

    case ORD_XcRC4Key: {
        // VOID XcRC4Key(PUCHAR RC4Context, ULONG KeyLen, PUCHAR Key)
        uint32_t ctx_ptr = stack_arg(exec, 0);
        uint32_t key_len = stack_arg(exec, 1);
        uint32_t key_ptr = stack_arg(exec, 2);
        if (gin(exec, ctx_ptr, 258)) {
            uint8_t* S = gptr(exec, ctx_ptr);
            for (int i = 0; i < 256; ++i) S[i] = (uint8_t)i;
            uint8_t j = 0;
            if (gin(exec, key_ptr, key_len) && key_len > 0) {
                for (int i = 0; i < 256; ++i) {
                    j = j + S[i] + (*gptr(exec, key_ptr + (i % key_len)));
                    uint8_t tmp = S[i]; S[i] = S[j]; S[j] = tmp;
                }
            }
            (*gptr(exec, ctx_ptr + 256)) = 0;
            (*gptr(exec, ctx_ptr + 257)) = 0;
        }
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_XcRC4Crypt: {
        // VOID XcRC4Crypt(PUCHAR RC4Context, ULONG DataLen, PUCHAR Data)
        uint32_t ctx_ptr  = stack_arg(exec, 0);
        uint32_t data_len = stack_arg(exec, 1);
        uint32_t data_ptr = stack_arg(exec, 2);
        if (gin(exec, ctx_ptr, 258) && gok(exec, data_ptr, data_len)) {
            uint8_t* S = gptr(exec, ctx_ptr);
            uint8_t si = (*gptr(exec, ctx_ptr + 256));
            uint8_t sj = (*gptr(exec, ctx_ptr + 257));
            for (uint32_t k = 0; k < data_len; ++k) {
                si++; sj += S[si];
                uint8_t tmp = S[si]; S[si] = S[sj]; S[sj] = tmp;
                (*gptr(exec, data_ptr + k)) ^= S[(uint8_t)(S[si] + S[sj])];
            }
            (*gptr(exec, ctx_ptr + 256)) = si;
            (*gptr(exec, ctx_ptr + 257)) = sj;
        }
        stdcall_cleanup(exec, 3);
        return true;
    }

    case ORD_XcHMAC: {
        // VOID XcHMAC(PBYTE Key, ULONG KeyLen, PBYTE Data, ULONG DataLen,
        //             PBYTE Data2, ULONG Data2Len, PBYTE Digest)
        uint32_t key_ptr   = stack_arg(exec, 0);
        uint32_t key_len   = stack_arg(exec, 1);
        uint32_t d1_ptr    = stack_arg(exec, 2);
        uint32_t d1_len    = stack_arg(exec, 3);
        uint32_t d2_ptr    = stack_arg(exec, 4);
        uint32_t d2_len    = stack_arg(exec, 5);
        uint32_t dig_ptr   = stack_arg(exec, 6);

        const uint8_t* key  = (gin(exec, key_ptr, key_len)) ? gptr(exec, key_ptr) : nullptr;
        const uint8_t* dat1 = (gin(exec, d1_ptr, d1_len) && d1_len) ? gptr(exec, d1_ptr) : nullptr;
        const uint8_t* dat2 = (gin(exec, d2_ptr, d2_len) && d2_len) ? gptr(exec, d2_ptr) : nullptr;

        if (key && gin(exec, dig_ptr, 20)) {
            uint8_t digest[20];
            sha1_detail::hmac_sha1(key, key_len,
                                   dat1, dat1 ? d1_len : 0,
                                   dat2, dat2 ? d2_len : 0,
                                   digest);
            memcpy(gptr(exec, dig_ptr), digest, 20);
        } else if (gin(exec, dig_ptr, 20)) {
            memset(gptr(exec, dig_ptr), 0, 20);
        }
        stdcall_cleanup(exec, 7);
        return true;
    }

        default:
        // Unhandled: log and halt (cannot continue safely because
        // we don't know the argument count for stdcall cleanup).
        xlog::print(xlog::Level::error, "[hle] FATAL: unhandled kernel ordinal %u at EIP=0x%08X\n",
                ordinal, exec.ctx.eip);
        exec.ctx.gp[GP_EAX] = 0xC0000002u; // STATUS_NOT_IMPLEMENTED
        exec.ctx.halted = true;
        exec.ctx.stop_reason = StopReason::invalid_opcode;
        return true;
    }
}

} // namespace xbe
