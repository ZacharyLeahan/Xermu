#pragma once
#include "systems/microsoft/xbox/bios_pubkey.hpp"
#include "systems/microsoft/xbox/stub_pubkey.hpp"
#include <algorithm>
// ---------------------------------------------------------------------------
// bootstrap.hpp — Xbox system bootstrap (shared between GUI and test runner).
//
// Provides XBE loading, BIOS boot, HLE kernel setup, and KPCR initialisation.
// Used by both the interactive emulator (main.cpp) and the headless test
// runner (test_runner.cpp).
// ---------------------------------------------------------------------------

#include "cpu/executor.hpp"
#include "cpu/log.hpp"
#include "systems/microsoft/xbox/xbox.hpp"
#include "systems/microsoft/xbox/pe_loader.hpp"
#include "systems/microsoft/xbox/hle/hle_kernel.hpp"
#include "systems/microsoft/xbox/hle/hle_paging.hpp"
#include "systems/microsoft/xbox/eeprom.hpp"
#include "systems/microsoft/xbox/mcpx_boot.hpp"
#include "systems/microsoft/xbox/known_images.hpp"
#include "systems/microsoft/xbox/hle/kernel_image.hpp"
#include "systems/microsoft/xbox/nboxkrnl_boot.hpp"
#include "systems/microsoft/xbox/nboxkrnl_host.hpp"
#include "systems/microsoft/xbox/nboxkrnl_io.hpp"
#include "systems/microsoft/xbox/nboxkrnl_paths.hpp"
#include "systems/microsoft/xbox/nboxkrnl_keys.hpp"
#include "systems/microsoft/xbox/cert_keys.hpp"
#include "systems/microsoft/xbox/hle/game_patch_boot.hpp"
#include "systems/microsoft/xbox/hle/xbe_integrity.hpp"
#include "systems/microsoft/xbox/online_session.hpp"
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <set>
#include <memory>
#include <string>
#include <functional>
#include <filesystem>

namespace systems::inline microsoft::xbox {

using xbe::gptr;   // guest memory access (hle_kernel.hpp)
using xbe::pptr;

// The HLE kernel's time in its image: KeTickCount, KeInterruptTime and
// KeSystemTime (boot time `boot`), set now and kept by the device clock
// (hw_tick_kernel_time); the image's KeQuerySystemTime reads KeSystemTime.
inline void hle_kernel_time_setup(XboxHardware* hw, uint64_t boot) {
    hw->ke_tick_addr = xbe::KDATA_KeTickCount();
    hw->ke_interrupt_time_addr = xbe::KDATA_KeInterruptTime();
    hw->ke_system_time_addr = xbe::KDATA_KeSystemTime();
    hw->ke_boot_system_time = boot;
    hw_put_kernel_time(hw);
}

// Guest RAM a quick reboot keeps (MmPersistContiguousMemory): its physical
// address and contents.
struct PersistedRange {
    uint32_t pa = 0;
    std::vector<uint8_t> data;
};

// ---------------------------------------------------------------------------
// BootConfig — describes what to boot and how.
// ---------------------------------------------------------------------------
struct BootConfig {
    std::string xbe_path;          // XBE file to load (HLE or LLE-kernel mode)
    std::string bios_path;         // BIOS image for LLE boot
    std::string mcpx_path;         // optional MCPX ROM for LLE boot
    std::string xiso_path;         // disc to mount as D: (XISO, or a disc / game folder in an archive: systems::xbox::media::open_disc)
    // Disc image (XISO, full dump or ISO) in the emulated DVD drive for the
    // LLE boots (BIOS, guest kernel), read through ATAPI.  HLE ignores it
    // and keeps its host-folder D:.
    std::string dvd_path;
    // Raw hard-disk image for the LLE boots (BIOS, guest kernel), mapped
    // and written in place (attach_hdd).  Empty: the boot mode's default.
    std::string hdd_path;
    std::string kernel_path;       // xboxkrnl.exe for LLE-kernel mode
    std::string nboxkrnl_path;     // nboxkrnl.exe for nboxkrnl mode
    std::string rc4_key_path;      // 16-byte RC4 key file for 2BL decryption
    std::string inner_key_path;    // 16-byte inner RC4 key (restores NOP-filled key)
    std::string dump_kernel_path;  // output path for dumped kernel image
    std::string hdd_dir;           // HLE hard disk directory ("" = HleFs::default_hdd_dir())
    // The user's own console EEPROM (256-byte eeprom.bin) and, to decrypt
    // its security section (HDD key, game region), their BIOS's EEPROM key
    // (16 bytes, or a 32-byte nboxkrnl key file).  Empty: XERMU_EEPROM /
    // XERMU_EEPROM_KEY, else no EEPROM (built-in defaults).
    std::string eeprom_path;
    std::string eeprom_key_path;
    // The user's own BIOS image to take the XBE signing public key from
    // (bios_pubkey.hpp) for kernels that boot without it (the open kernel;
    // the HLE).  Empty: XERMU_KEY_BIOS, else bios_path.  The RC4 keys tried
    // on it: rc4_key_path, inner_key_path, the MCPX ROM's, the image's own.
    std::string key_bios_path;
    // The console's certificate key (XboxCERTKey, a 16-byte file of the
    // user's own) the title keys derive from (cert_keys.hpp).  Empty:
    // XERMU_CERT_KEY, else the second half of a 32-byte eeprom_key_path.
    std::string cert_key_path;
    // The console's audio setting the title reads (the EEPROM's AudioFlags):
    // 0 the EEPROM's own (default: stereo without one), 1 surround, 2 Dolby
    // Digital (surround + AC-3).  0 here: XERMU_AUDIO_MODE=surround|dolby_digital.
    int audio_mode = 0;
    // HLE: tell a title a game region its certificate allows when the
    // console's is not one of them (as if the console were from there).  A
    // console never does this; off by default.  XERMU_REGION=title turns it
    // on.  Guest kernels read the region from the EEPROM themselves: not
    // switched there.
    bool region_follow_title = false;
    // The console language (EEPROM user section Language, XDK XC_LANGUAGE_*
    // 1-9): 0 keeps the EEPROM's own (English without one).
    int language = 0;
    XboxOptions options;           // machine options (RAM size, device threads)
    // Title updates (title_updates.hpp); XERMU_TITLE_UPDATES makes the default.
    xbe::TitleUpdatePolicy title_updates = xbe::title_update_policy_from_env();
    // A relaunch (HalReturnToFirmware with a launch path, HLE): the image's
    // Xbox object name, the D: directory when it is not the XBE's own (an
    // image on the hard disk), and the LaunchDataPage to hand it.
    std::string image_nt_path;
    std::string media_dir;
    std::vector<uint8_t> launch_data_page;
    // A quick reboot (HalReturnToFirmware(QuickReboot), relaunch.hpp): the
    // pages the last image persisted, put back at the same physical
    // addresses and kept allocated, and its AvSetSavedDataAddress (the
    // loading-screen frame buffer, among those pages).  Nothing else of the
    // last machine reaches the next (doc/design/cpu-jit.md, "Machine lifetime").
    std::vector<PersistedRange> persisted_memory;
    uint32_t av_saved_data = 0;
    // Any relaunch (HLE): the EEPROM user settings the last image saved
    // (ExSaveNonVolatileSetting; offset in the user section, value), e.g.
    // the dashboard's video modes (VideoFlags, 0x34).  carry_saved_settings.
    std::vector<std::pair<uint32_t, uint32_t>> saved_settings;
    // The console's video modes (the EEPROM's VideoFlags >> 16: widescreen
    // 0x01, 720p 0x02, 1080i 0x04, 480p 0x08; the other VideoFlags bits
    // stay), -1 for the EEPROM's own.  Applied at boot (load_eeprom) only
    // while the EEPROM has no mode of its own (none of those bits set, none
    // saved by ExSaveNonVolatileSetting), unless video_flags_override.
    int  video_flags = -1;
    bool video_flags_override = false;

    bool is_nboxkrnl()   const { return !xbe_path.empty() && !nboxkrnl_path.empty(); }
    bool is_hle()        const { return !xbe_path.empty() && kernel_path.empty() && nboxkrnl_path.empty(); }
    bool is_lle()        const { return !bios_path.empty(); }
    bool is_lle_kernel() const { return !xbe_path.empty() && !kernel_path.empty(); }
};

// ---------------------------------------------------------------------------
// probe_file — returns true if a file exists and can be opened for reading.
// ---------------------------------------------------------------------------
inline bool probe_file(const char* path) {
    FILE* f = fopen(path, "rb");
    if (f) { fclose(f); return true; }
    return false;
}

// ---------------------------------------------------------------------------
// probe_path — returns the first existing file from a list of candidates.
// ---------------------------------------------------------------------------
inline std::string probe_path(const std::string& base,
                              const char* const* candidates, int count) {
    for (int i = 0; i < count; ++i) {
        std::string full = base + "/" + candidates[i];
        if (probe_file(full.c_str())) return full;
    }
    return {};
}

// ---------------------------------------------------------------------------
// scan_boot_files — populate a BootConfig with auto-detected paths.
// Looks for nboxkrnl.exe, xboxkrnl.exe, BIOS, MCPX, dashboard XBE, and keys.
// data_root is the path to the data/ directory.
// ---------------------------------------------------------------------------
inline void scan_boot_files(BootConfig& cfg, const std::string& data_root) {
    // nboxkrnl.exe — nboxkrnl replacement kernel
    {
        static const char* paths[] = {
            "nboxkrnl.exe",
            "nboxkrnl/nboxkrnl.exe",
        };
        cfg.nboxkrnl_path = probe_path(data_root, paths, 2);
    }
    // xboxkrnl.exe — extracted original kernel PE
    {
        static const char* paths[] = {
            "xboxkrnl.exe",
            "xboxkrnl_5838.exe",
            "xboxkrnl_5960.exe",
            "xboxkrnl_4627.exe",
        };
        cfg.kernel_path = probe_path(data_root, paths, 4);
    }
    // Dashboard XBE
    {
        static const char* paths[] = {
            "xbox dash orig_5960/xboxdash.xbe",
            "xboxdash.xbe",
            "dashboard/xboxdash.xbe",
        };
        cfg.xbe_path = probe_path(data_root, paths, 3);
    }
    // BIOS ROM images
    {
        static const char* paths[] = {
            "bios.bin",
            "xbox5838.bin",
            "xbox5960.bin",
            "xbox4627.bin",
            "xbox4034.bin",
            "complex_4627.bin",
            "complex_5838.bin",
            "xboxrom.bin",
        };
        cfg.bios_path = probe_path(data_root, paths, 8);
    }
    // MCPX boot ROM
    {
        static const char* paths[] = {
            "mcpx_1.0.bin",
            "mcpx_1.1.bin",
            "mcpx.bin",
        };
        cfg.mcpx_path = probe_path(data_root, paths, 3);
    }
    // RC4 key file
    {
        static const char* paths[] = {
            "rc4_key.bin",
            "mcpx_key.bin",
        };
        cfg.rc4_key_path = probe_path(data_root, paths, 2);
    }
}

// ---------------------------------------------------------------------------
// BootMode — result of auto_boot indicating which mode was used.
// ---------------------------------------------------------------------------
enum class BootMode { None, Nboxkrnl, Lle, LleKernel, Hle };

// ---------------------------------------------------------------------------
// XboxSystem — owns the executor, hardware, and HLE heap.
// ---------------------------------------------------------------------------

// Saved CPU context for cooperative thread scheduling.
// A thread's quantum and what a wait charges of it, in device ticks (716
// per ms): 20 ms and 3 ms (see hle_charge_quantum).
constexpr int64_t HLE_QUANTUM_TICKS = 20 * 716, HLE_WAIT_QUANTUM_TICKS = 3 * 716;

struct ThreadSlot {
    uint32_t gp[8]   = {};    // EAX..EDI
    uint32_t eip     = 0;
    uint32_t eflags  = 0x202;
    uint32_t fs_base = 0;
    uint32_t handle  = 0;     // kernel thread handle (0 = main thread)
    uint32_t stack   = 0;     // its stack's allocation (freed when it exits)
    bool     alive   = true;  // false = finished, can be removed
    // Scheduling (hle_choose_thread): the device time this thread's last
    // step ended, and the signal generation its last wait failed at
    // (~0: it is not blocked).
    uint64_t last_run    = 0;
    uint64_t blocked_gen = ~0ull;
    bool     alertable   = false;   // that wait is alertable (XbeHeap::wait_alertable)
    int64_t  quantum     = HLE_QUANTUM_TICKS;   // device ticks left of its quantum (hle_charge_quantum)
    // x87/SSE state (FXSAVE image) of a new thread: FNINIT, then the
    // kernel's control word 027F (53-bit precision; hardware and oxkrnl).
    alignas(16) uint8_t fpu[512] = {};
    ThreadSlot() {
        uint16_t fcw = 0x027F;
        uint32_t mxcsr = 0x1F80;
        memcpy(fpu + 0, &fcw, 2);
        memcpy(fpu + 24, &mxcsr, 4);
    }
};

struct XboxSystem {
    std::unique_ptr<Executor> exec;
    XboxHardware*             hw       = nullptr;
    xbe::XbeHeap              hle_heap;
    xbe::HlePaging            hle_paging;   // page tables a title keeps itself
    xbe::XbeInfo              xbe_info {};
    XboxEeprom                eeprom;       // imported, or not (HLE defaults)
    int                       patch_video_modes = 0;   // the video modes applied game patches need (load_eeprom)
    bool                      running  = false;
    bool                      started  = false;   // true after first run_step
    uint32_t                  entry_eip = 0;

    // Cooperative round-robin thread slots.
    std::vector<ThreadSlot>   threads;
    int                       current_thread = -1; // index, or -1 = no threads
    // The device time since which every step ended in a wait still to be
    // retried (or a yield), with no object signaled (~0: none; see the
    // deadlock breaker in run_step).
    uint64_t                  quiet_since = ~0ull;
    std::set<uint32_t>        waiting;     // FS bases of threads retrying a wait
    // Device interrupt lines with a connected ISR (bit = bus level), as last
    // seen pending, and the device time they were last looked at (see
    // hle_irq_check).
    uint32_t                  irq_lines_seen = 0;
    uint64_t                  irq_checked_at = ~0ull;
    bool                      in_isr_phase = false;   // run_step is calling ISRs and DPCs
    bool                      timer_exit = false;     // the run ended for a kernel timer (hle_irq_check)
    // Device time the current thread has kept running past waits that the
    // GPU ended (see run_step): bounded so the other threads still run.
    uint64_t                  gpu_wait_run_ticks = 0;
    // Counts the steps (and ISR phases) in which an object was signaled: a
    // thread whose wait failed is blocked until it changes (or its timeout
    // is due), see hle_choose_thread.
    uint64_t                  signal_gen = 0;
    int                       last_ran = -1;        // the thread of the last step
    bool                      last_ran_keeps = false;   // it may run on (GPU wait)
    bool                      last_ran_raised = false;  // it is at DISPATCH_LEVEL or above: it runs on
    uint64_t                  run_end_at = ~0ull;   // the device time the running thread's run ends: its quantum's end (hle_irq_check)
    int                       preempted = -1;       // a thread preempted with quantum left: it runs next at its priority

    // The MCPX's RAM aliases, the spin fast-forward and the HLE halt
    // sentinels (Executor::set_machine_options).
    XboxSystem() : exec(std::make_unique<Executor>()) { exec->set_machine_options(true); }

    ~XboxSystem() { shutdown(); }

    // Non-copyable, movable
    XboxSystem(const XboxSystem&) = delete;
    XboxSystem& operator=(const XboxSystem&) = delete;
    XboxSystem(XboxSystem&&) = default;
    XboxSystem& operator=(XboxSystem&&) = default;

    void shutdown() {
        if (hw) hw->stop_device_threads();   // they use guest RAM
        if (exec) exec->destroy();
        delete hw;
        hw = nullptr;
        running = false;
    }

    // Save current CPU context into the thread slot at `idx`.
    void save_thread(int idx) {
        if (idx < 0 || idx >= (int)threads.size()) return;
        auto& t = threads[idx];
        memcpy(t.gp, exec->ctx.gp, sizeof(t.gp));
        t.eip     = exec->ctx.eip;
        t.eflags  = exec->ctx.eflags;
        t.fs_base = exec->ctx.fs_base;
        exec->save_fpu_state(t.fpu);
    }

    // Restore CPU context from the thread slot at `idx`.
    void restore_thread(int idx) {
        if (idx < 0 || idx >= (int)threads.size()) return;
        auto& t = threads[idx];
        memcpy(exec->ctx.gp, t.gp, sizeof(t.gp));
        exec->ctx.eip     = t.eip;
        exec->ctx.eflags  = t.eflags;
        exec->ctx.fs_base = t.fs_base;
        exec->load_fpu_state(t.fpu);
    }

    // Find the next alive thread after `from` (wraps around).
    // Returns -1 if none alive.
    bool runnable(int idx) const {
        const ThreadSlot& t = threads[idx];
        if (!t.alive) return false;
        auto it = hle_heap.thread_suspend.find(t.handle);
        return t.handle == 0 || it == hle_heap.thread_suspend.end() || it->second == 0;
    }
    // Next runnable thread after `from` (wrapping, may return `from`).
    int next_alive_thread(int from) const {
        int n = (int)threads.size();
        if (n == 0) return -1;
        for (int i = 1; i <= n; i++) {
            int idx = (from + i) % n;
            if (runnable(idx)) return idx;
        }
        return -1;
    }
};

// ---------------------------------------------------------------------------
// read_file_to_vec — load a host file into a byte vector.
// ---------------------------------------------------------------------------
inline std::vector<uint8_t> read_file_to_vec(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return {};
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return {}; }
    std::vector<uint8_t> buf(sz);
    if (fread(buf.data(), 1, sz, f) != (size_t)sz) { fclose(f); return {}; }
    fclose(f);
    return buf;
}

// ---------------------------------------------------------------------------
// setup_hle_fs — devices and base drive letters for the HLE file system.
// True when the image is the dashboard.
// ---------------------------------------------------------------------------
// The folder of an XBE named in an archive ("a.7z!/x.xbe": "a.7z!/"), or
// "" when `path` names no such XBE.
inline std::string archive_xbe_folder(const std::string& path) {
    if (!vfs::is_archive_path(path) || vfs::extension(path) != ".xbe") return {};
    std::string dir = vfs::parent_path(path);
    if (!vfs::is_archive_path(dir)) dir += vfs::ARCHIVE_DELIMITER;   // the archive's root folder
    return dir;
}

// Copy the archive folder `dir` to the host folder `to` (the files not
// there yet, or of another size), streamed: a dashboard in an archive is
// installed on the system partition, as on a console.
inline bool install_from_archive(const std::string& dir, const std::string& to) {
    std::string err;
    const std::vector<vfs::TreeEntry> tree = vfs::archive_tree(dir, err);
    std::error_code ec;
    std::vector<char> buf(1u << 20);
    for (const vfs::TreeEntry& t : tree) {
        const std::filesystem::path dst = vfs::u8path(to) / vfs::u8path(t.rel);
        if (t.dir) { std::filesystem::create_directories(dst, ec); continue; }
        if (std::filesystem::exists(dst, ec) && std::filesystem::file_size(dst, ec) == t.size) continue;
        std::filesystem::create_directories(dst.parent_path(), ec);
        const vfs::FilePtr src = vfs::open(vfs::join_path(dir, t.rel), err);
        FILE* out = src ? vfs::detail::fopen_utf8(vfs::u8str(dst), "wb") : nullptr;
        if (!out) return false;
        size_t n = 0;
        for (uint64_t off = 0; (n = src->read(off, buf.data(), buf.size())) != 0; off += n) fwrite(buf.data(), 1, n, out);
        fclose(out);
    }
    return !tree.empty();
}

inline bool setup_hle_fs(XboxSystem& sys, const BootConfig& cfg, const std::string& xbe_dir) {
    std::string media_dir = !cfg.media_dir.empty() ? cfg.media_dir : xbe_dir;
    if (!cfg.xiso_path.empty()) media_dir = vfs::host_directory(cfg.xiso_path);   // (also for a disc in an archive)
    std::string hdd = cfg.hdd_dir.empty() ? xbe::HleFs::default_hdd_dir() : cfg.hdd_dir;
    auto& fs = sys.hle_heap.fs;
    fs.configure(media_dir, hdd);
    fs.set_title_update_policy(cfg.title_updates);
    xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\D:", "\\Device\\CdRom0");
    xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\CdRom0:", "\\Device\\CdRom0");
    xbe::io_create_symbolic_link(sys.hle_heap, "CDROM0:", "\\Device\\CdRom0");
    // A retail kernel links only D: and CdRom0:; a title links the hard disk
    // partitions it uses itself (Xbox Live Arcade relaunches when its own
    // \??\C: link fails).  The dashboard runs from C:, finds xodash/ on
    // Y: and uses E:.
    std::error_code ec;
    bool dashboard = std::filesystem::exists(xbe_dir + "/xboxdashdata.185ead00", ec) ||
                     cfg.xbe_path.find("xboxdash.xbe") != std::string::npos ||
                     vfs::filename(cfg.xiso_path) == "xboxdash.xbe";
    if (dashboard) {
        // On a console the dashboard is C:\xboxdash.xbe on the system
        // partition (Partition2), its data beside it, which it also writes
        // (C:\TDATA); the drive holds no disc.  From a host folder that
        // folder is the system partition; from an archive it is installed
        // there; from a disc image the image stands in for it, read-only.
        const std::string archive_dir = archive_xbe_folder(cfg.xiso_path);
        bool host_folder = cfg.xiso_path.empty() && std::filesystem::is_directory(xbe_dir, ec);
        if (host_folder) fs.set_partition_dir(2, xbe_dir);
        else if (!archive_dir.empty() && install_from_archive(archive_dir, hdd + "/Partition2")) {
            host_folder = true;   // XeLoadSection reads the installed XBE
            sys.hle_heap.set_xbe_path(hdd + "/Partition2/" + vfs::filename(cfg.xiso_path));
        }
        if (host_folder && cfg.media_dir.empty()) fs.set_dvd_none();
        const char* sys_part = host_folder ? "\\Device\\Harddisk0\\Partition2" : "\\Device\\CdRom0";
        xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\E:", "\\Device\\Harddisk0\\Partition1");
        xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\C:", sys_part);
        xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\Y:", sys_part);
    }
    xlog::print(xlog::Level::info, "[boot] HLE file system: D: = %s, hard disk = %s, title updates: %s\n",
                media_dir.c_str(), hdd.c_str(), xbe::title_update_policy_name(cfg.title_updates));
    return dashboard;
}

// ---------------------------------------------------------------------------
// boot_hle — load an XBE and set up HLE stubs.
// Returns false on error; fills sys.entry_eip on success.
// ---------------------------------------------------------------------------
// The user's EEPROM, if configured: its values back ExQueryNonVolatileSetting,
// the SMBus EEPROM and, when its security section decrypts, XboxHDKey.
template <typename Say>
inline void load_eeprom_file(XboxSystem& sys, const BootConfig& cfg, Say&& say) {
    auto env = [](const char* name) { const char* e = getenv(name); return std::string(e ? e : ""); };
    std::string path = cfg.eeprom_path.empty() ? env("XERMU_EEPROM") : cfg.eeprom_path;
    std::string key_path = cfg.eeprom_key_path.empty() ? env("XERMU_EEPROM_KEY") : cfg.eeprom_key_path;
    sys.eeprom = XboxEeprom{};
    if (path.empty()) return;
    std::string err;
    char msg[512];
    if (!sys.eeprom.load(path, err)) {
        snprintf(msg, sizeof msg, "[boot] EEPROM not imported: %s", err.c_str());
        say(msg);
        return;
    }
    const char* security = "not decrypted (no EEPROM key)";
    if (!key_path.empty()) {
        uint8_t key[XboxEeprom::KEY_SIZE];
        if (!XboxEeprom::load_key(key_path, key, err)) security = "not decrypted (key file unreadable)";
        else if (!sys.eeprom.decrypt_security(key)) security = "not decrypted (the key does not match)";
        else security = "decrypted (HDD key, game region)";
        memset(key, 0, sizeof key);
    }
    snprintf(msg, sizeof msg, "[boot] EEPROM imported from %s: factory checksum %s, user checksum %s, security section %s",
             path.c_str(), sys.eeprom.factory_checksum_ok() ? "ok" : "BAD",
             sys.eeprom.user_checksum_ok() ? "ok" : "BAD", security);
    say(msg);
    // Into the SMBus EEPROM, with the video standard asked for (Auto: its own).
    xbox_apply_video_standard(sys.hw, sys.eeprom.raw);
    if (sys.eeprom.security_valid)
        memcpy(xbe::pptr(*sys.exec, xbe::KDATA_XboxHDKey()), sys.eeprom.hdd_key, 16);
    sys.hle_heap.eeprom = &sys.eeprom;
}

// The EEPROM AudioFlags of an audio mode (BootConfig::audio_mode): XDK
// values surround 0x2, AC-3 enabled 0x10000.
inline uint32_t audio_mode_flags(int mode) { return mode == 2 ? 0x00010002u : mode == 1 ? 0x2u : 0u; }

// A user-section dword (offset in XBOX_USER_SETTINGS) and the section's
// checksum, in an EEPROM image.
inline void patch_user_setting(uint8_t* raw, uint32_t off, uint32_t v) {
    memcpy(raw + XboxEeprom::USER + off, &v, 4);
    const uint32_t sum = XboxEeprom::checksum(raw + XboxEeprom::USER + 4, 0x5C);
    memcpy(raw + XboxEeprom::USER, &sum, 4);
}

// BootConfig::video_flags (VideoFlags >> 16: widescreen 0x01, 720p 0x02,
// 1080i 0x04, 480p 0x08) as the EEPROM's VideoFlags bits 16-19
// (AV_FLAGS_WIDESCREEN 0x00010000, AV_FLAGS_HDTV_720p 0x00020000,
// AV_FLAGS_HDTV_1080i 0x00040000, AV_FLAGS_HDTV_480p 0x00080000); the other
// bits (letterbox 0x00100000, 60 Hz 0x00400000, ...) stay.
inline constexpr uint32_t VIDEO_FLAGS_USER_MASK = 0x000F0000u;
inline uint32_t apply_video_flags(uint32_t video_flags, int choice) {
    return (video_flags & ~VIDEO_FLAGS_USER_MASK) | ((uint32_t(choice) & 0x0Fu) << 16);
}

// The console video modes the applied game patches need (sys.
// patch_video_modes: a widescreen patch shows only with the widescreen
// setting, a 720p one only with 720p), or'ed into the VideoFlags of every
// EEPROM copy for this boot, whatever the console or a saved setting had:
// the user enabled the patch, so no dashboard trip is needed.
template <typename Say>
inline void apply_patch_video_modes(XboxSystem& sys, Say&& say) {
    if (!sys.patch_video_modes || !sys.hw) return;
    const uint32_t bits = (uint32_t(sys.patch_video_modes) & 0x0Fu) << 16;
    uint32_t cur = sys.hle_heap.video_flags;
    if (sys.eeprom.imported) memcpy(&cur, sys.eeprom.raw + XboxEeprom::USER + 0x34, 4);
    auto saved = sys.hle_heap.saved_settings.find(0x34);
    if (saved != sys.hle_heap.saved_settings.end()) cur = saved->second;
    uint32_t smb;
    memcpy(&smb, sys.hw->smbus.eeprom.data + XboxEeprom::USER + 0x34, 4);
    if ((cur & bits) == bits && (smb & bits) == bits) return;
    const uint32_t v = cur | bits;
    if (sys.eeprom.imported) patch_user_setting(sys.eeprom.raw, 0x34, v);
    patch_user_setting(sys.hw->smbus.eeprom.data, 0x34, v);
    sys.hle_heap.video_flags = v;
    if (saved != sys.hle_heap.saved_settings.end()) saved->second = v;
    const int m = sys.patch_video_modes;
    char msg[200];
    snprintf(msg, sizeof msg, "[patch] console video modes for the applied patches:%s%s%s%s (VideoFlags %08X)",
             m & 0x01 ? " widescreen" : "", m & 0x02 ? " 720p" : "", m & 0x04 ? " 1080i" : "", m & 0x08 ? " 480p" : "", v);
    say(msg);
}

template <typename Say>
inline void load_eeprom(XboxSystem& sys, const BootConfig& cfg, Say&& say) {
    load_eeprom_file(sys, cfg, say);
    // The video standard in effect (xbox_apply_video_standard, never Auto):
    // the factory AV region the HLE reports, and without an imported EEPROM
    // the PAL-60 bit of its default VideoFlags, only while PAL-60 is in
    // effect on PAL-I (an NTSC or plain PAL-I machine leaves it clear: a
    // PAL-I title then runs at 50 Hz).
    sys.hle_heap.av_region = video_standard_eeprom_value(sys.hw->video_standard);
    if (!sys.eeprom.imported && sys.hw->pal60 && sys.hw->video_standard == VideoStandard::PalI)
        sys.hle_heap.video_flags |= EEPROM_VIDEO_FLAG_PAL60;
    // Each setting goes to every copy: the imported EEPROM (HLE reads it),
    // the SMBus EEPROM (a guest kernel reads it) and the HLE defaults
    // without an EEPROM.
    auto patch = [&](uint32_t off, uint32_t v) {
        if (sys.eeprom.imported) patch_user_setting(sys.eeprom.raw, off, v);
        patch_user_setting(sys.hw->smbus.eeprom.data, off, v);
    };
    {
        const char* r = getenv("XERMU_REGION");
        sys.hle_heap.region_follow_title = cfg.region_follow_title || (r && !strcmp(r, "title"));
    }
    if (cfg.language >= 1 && cfg.language <= 9) {            // else the EEPROM's own
        patch(0x30, uint32_t(cfg.language));                  // the user section's Language
        sys.hle_heap.language = uint32_t(cfg.language);
        char msg[80];
        snprintf(msg, sizeof msg, "[boot] console language: %d", cfg.language);
        say(msg);
    }
    int mode = cfg.audio_mode;
    if (mode == 0)
        if (const char* e = getenv("XERMU_AUDIO_MODE"))
            mode = !strcmp(e, "dolby_digital") ? 2 : !strcmp(e, "surround") ? 1 : 0;
    if (mode != 0) {                                        // else the EEPROM's own setting
        // The user section's AudioFlags (offset 0x38).
        const uint32_t flags = audio_mode_flags(mode);
        patch(0x38, flags);
        sys.hle_heap.audio_flags = flags;
        char msg[160];
        snprintf(msg, sizeof msg, "[boot] console audio mode: %s (AudioFlags %08X)",
                 mode == 2 ? "Dolby Digital" : "surround", flags);
        say(msg);
    }
    // The user settings the last image saved (ExSaveNonVolatileSetting,
    // carried by a relaunch): the EEPROM kept them across the reboot.
    bool video_saved = false;
    for (const auto& [off, v] : cfg.saved_settings) {
        if (off < 4 || off >= 0x60 || (off & 3)) continue;
        patch(off, v);
        sys.hle_heap.saved_settings[off] = v;
        video_saved |= off == 0x34;
    }
    // The video modes chosen for the console (BootConfig::video_flags): with
    // video_flags_override always, else only while the EEPROM has none of
    // its own (no mode or widescreen bit set, none saved since).
    if (cfg.video_flags >= 0) {
        uint32_t cur = sys.hle_heap.video_flags;
        if (sys.eeprom.imported) memcpy(&cur, sys.eeprom.raw + XboxEeprom::USER + 0x34, 4);
        if (video_saved) cur = sys.hle_heap.saved_settings[0x34];
        if (cfg.video_flags_override || (!video_saved && !(cur & VIDEO_FLAGS_USER_MASK))) {
            const uint32_t v = apply_video_flags(cur, cfg.video_flags);
            patch(0x34, v);
            sys.hle_heap.video_flags = v;
            if (video_saved) sys.hle_heap.saved_settings[0x34] = v;
            char msg[160];
            snprintf(msg, sizeof msg, "[boot] console video modes: VideoFlags %08X", v);
            say(msg);
        }
    }
    apply_patch_video_modes(sys, say);
}

// The persisted ranges of `cfg` a machine with `ram_size` bytes of RAM can
// take back, given the system's pages from `system_lo` up (the HLE kernel
// image): whole pages inside RAM, below the system's.
inline std::vector<const PersistedRange*> persisted_ranges_to_keep(const BootConfig& cfg, uint32_t ram_size,
                                                                   uint32_t system_lo) {
    std::vector<const PersistedRange*> keep;
    for (const PersistedRange& r : cfg.persisted_memory) {
        const uint64_t end = uint64_t(r.pa) + r.data.size();
        if (r.data.empty() || (r.pa & 0xFFFu) || (r.data.size() & 0xFFFu) || end > ram_size || end > system_lo) {
            xlog::print(xlog::Level::warning, "[boot] persisted memory %08X+%zX dropped (not this machine's RAM)\n",
                        r.pa, r.data.size());
            continue;
        }
        keep.push_back(&r);
    }
    return keep;
}

// Where the XBE image's pages go: just below `top`, 64 KB aligned, clear of
// the persisted ranges (the kernel allocates the image around them).  0 if
// there is no room above `floor`.
inline uint32_t place_image_pages(uint32_t top, uint32_t size, uint32_t floor,
                                  const std::vector<const PersistedRange*>& keep) {
    uint32_t at = (top - size) & ~0xFFFFu;
    for (bool moved = true; moved;) {
        moved = false;
        for (const PersistedRange* r : keep) {
            const uint32_t end = r->pa + uint32_t(r->data.size());
            if (at < end && r->pa < at + size) {
                if (r->pa < size + floor) return 0;
                at = (r->pa - size) & ~0xFFFFu;
                moved = true;
            }
        }
    }
    return at >= floor ? at : 0;
}

// Take [pa, pa + size) out of the allocator's free memory and record it as
// one allocation (MmFreeContiguousMemory / MmQueryAllocationSize know it).
inline void claim_physical(xbe::XbeHeap& heap, uint32_t pa, uint32_t size) {
    for (uint32_t p = pa >> 12; p < (uint64_t(pa) + size + 0xFFFu) >> 12 && p < heap.pages.size(); ++p)
        if (heap.pages.is_free(p)) heap.pages.take_free(p, xbe::PhysPages::CONTIG);
    heap.alloc_sizes[pa] = size;
    heap.block_sizes[pa] = size;
}

// The XBE image's pages at boot (XbeHeap::ImagePages), as the kernel's
// loader leaves them: paged, the headers and the preloaded sections get RAM
// now and their bytes from `bytes` (the image as the loader wrote it, from
// its base).  False without RAM.
inline bool load_image_pages(XboxSystem& sys, uint32_t lo, uint32_t size, const std::vector<uint8_t>& xbe,
                             const std::vector<uint8_t>& bytes) {
    xbe::XbeHeap& heap = sys.hle_heap;
    xbe::image_pages_init(heap, *sys.exec, lo, size);
    uint32_t base, headers, count, sections;
    memcpy(&base, xbe.data() + 0x104, 4);
    memcpy(&headers, xbe.data() + 0x108, 4);
    memcpy(&count, xbe.data() + 0x11C, 4);
    memcpy(&sections, xbe.data() + 0x120, 4);
    std::vector<xbe::ImageRange> ranges{{base, headers}};
    const uint64_t sh = uint64_t(sections) - base;   // section headers, 0x38 bytes each
    for (uint32_t i = 0; i < count && sh + 0x38ull * (i + 1) <= xbe.size(); ++i) {
        uint32_t flags, va, vsize;
        memcpy(&flags, xbe.data() + sh + 0x38ull * i, 4);
        memcpy(&va, xbe.data() + sh + 0x38ull * i + 4, 4);
        memcpy(&vsize, xbe.data() + sh + 0x38ull * i + 8, 4);
        if (flags & xbe::SECTION_PRELOAD) ranges.push_back({va, vsize});
    }
    if (!xbe::image_load(*sys.exec, heap, ranges)) return false;
    const uint32_t g = heap.image.granule;
    for (uint32_t c = 0; c < heap.image.chunk_pa.size(); ++c)
        if (heap.image.chunk_pa[c]) memcpy(sys.exec->phys + heap.image.chunk_pa[c], bytes.data() + size_t(c) * g, g);
    return true;
}

inline bool hle_irq_check(void* user);   // run_step's interrupt timing (below)

// The interrupt controllers' masks and the ACPI block as the kernel leaves
// them when a title starts (measured on a console, kernel 1.0.5838.1:
// Emusyne hardware research, raddad772, sy_pm and mk_e9).  The HLE calls the
// ISRs itself (hle_irq_check), so the masks only change what a title reads;
// GPE0_STS bit 6 is not the SMC's EXTSMI and raises no SCI.
inline void hle_launch_pic_acpi(XboxHardware& hw) {
    hw.pic.master.imr = 0xF0;
    hw.pic.slave.imr  = 0xA6;
    AcpiState& a = hw.acpi;
    a.pm1a_sts = 0x0100;
    a.pm1a_en  = 0x0001;
    a.pm1a_cnt = 0x0001;
    a.gpe0_sts = 0x0040;
    a.gpe0_en  = AcpiState::GPE0_EXTSMI;
    a.other[0x26] = 0x01;
    a.other[0x28] = 0x01;
    a.other[0x40] = 0x04;
    a.other[0x41] = 0x04;
    a.other[0x46] = 0x01;
    a.other[0x49] = 0x08;
    a.update_sci();
}

inline bool load_user_public_key(const BootConfig& cfg, bios_pubkey::Blob& out, std::string& how);

// The XBE public key for a kernel to export: the user's BIOS key
// (load_user_public_key); else, only with XERMU_STUB_PUBKEY=1 (tests), the
// test stub key (stub_pubkey.hpp, Xermu's own, not a console key), with
// `stub` set.  False: neither (`how` says why the BIOS gave none).
inline bool load_kernel_public_key(const BootConfig& cfg, bios_pubkey::Blob& out, std::string& how, bool& stub) {
    stub = false;
    if (load_user_public_key(cfg, out, how)) return true;
    if (!stub_pubkey::wanted()) return false;
    out = stub_pubkey::blob();
    stub = true;
    return true;
}

// XePublicKeyData: the XBE signing public key from the user's own BIOS when
// one is given (load_kernel_public_key; the test stub key on request), else
// the key blob header with a zero modulus (Xermu ships no Microsoft key;
// XcVerifyPKCS1Signature accepts signatures for a zero modulus, as the HLE
// always did).
template <typename Say>
inline void load_public_key(XboxSystem& sys, const BootConfig& cfg, Say&& say) {
    uint8_t* kd = xbe::pptr(*sys.exec, xbe::KDATA_XePublicKeyData());
    memset(kd, 0, bios_pubkey::BLOB_SIZE);
    memcpy(kd, bios_pubkey::expected_header(), bios_pubkey::HEADER_SIZE);
    bios_pubkey::Blob key;
    std::string how;
    bool stub;
    if (load_kernel_public_key(cfg, key, how, stub)) {
        memcpy(kd, key.data(), key.size());
        say(stub ? "[boot] XePublicKeyData: the test stub key (XERMU_STUB_PUBKEY), not a console key"
                 : ("[boot] XePublicKeyData from the user's BIOS: " + how).c_str());
    } else if (how != "no BIOS image given") {
        say(("[boot] XBE public key not found: " + how).c_str());
    }
}

// XboxLANKey, XboxSignatureKey and XboxAlternateSignatureKeys: the title
// certificate's keys under the user's certificate key, else under a zero
// key (cert_keys.hpp), as the kernel derives them when it loads the XBE.
template <typename Say>
inline void load_title_keys(XboxSystem& sys, const BootConfig& cfg, const std::vector<uint8_t>& xbe_file, Say&& say) {
    uint8_t key[cert_keys::KEY_SIZE] = {};
    std::string how;
    if (cert_keys::load_user_cert_key(cfg.cert_key_path, cfg.eeprom_key_path, key, how))
        say(("[boot] certificate key: " + how).c_str());
    else if (how != "no certificate key given")
        say(("[boot] certificate key not used: " + how).c_str());
    uint32_t base = 0, cert_va = 0;
    if (xbe_file.size() >= 0x11C) {
        memcpy(&base, xbe_file.data() + 0x104, 4);
        memcpy(&cert_va, xbe_file.data() + 0x118, 4);
    }
    cert_keys::TitleKeys k;
    const uint32_t off = cert_va - base;
    if (cert_va >= base && off < xbe_file.size() &&
        cert_keys::derive(key, xbe_file.data() + off, xbe_file.size() - off, k)) {
        memcpy(xbe::pptr(*sys.exec, xbe::KDATA_XboxLANKey()), k.lan, sizeof k.lan);
        memcpy(xbe::pptr(*sys.exec, xbe::KDATA_XboxSignatureKey()), k.signature, sizeof k.signature);
        memcpy(xbe::pptr(*sys.exec, xbe::KDATA_XboxAltSigKeys()), k.alternate, sizeof k.alternate);
    }
    memset(key, 0, sizeof key);
}

inline bool boot_hle(XboxSystem& sys, const BootConfig& cfg,
                     std::function<void(const char*)> log = nullptr)
{
    sys.patch_video_modes = 0;
    if (!apply_ram_size(*sys.exec, cfg.options)) {
        xlog::print(xlog::Level::error, "[boot] unsupported RAM size %u MB\n", cfg.options.ram_size >> 20);
        return false;
    }
    auto say = [&](const char* msg) { if (log) log(msg); else xlog::print(xlog::Level::info, "%s\n", msg); };

    // HLE runs unpaged but titles use the contiguous (0x80000000) and
    // write-combined (0xF0000000) views of RAM directly (e.g. D3D's push
    // buffer setup).
    sys.exec->unpaged_aliases = true;
    // The kernel range shows the HLE kernel image (kernel_image.hpp), kept
    // at the top of RAM.
    const uint32_t kimage_pa = xbe::kernel_image_pa(sys.exec->ram_size);
    if (!sys.exec->set_unpaged_overlay(xbe::KIMAGE_VA, xbe::KIMAGE_SIZE, kimage_pa)) {
        say("[boot] cannot map the HLE kernel image");
        return false;
    }

    // A direct XISO boot: the image alone (no XBE path, or one inside it,
    // "<xiso>/name.xbe", after a relaunch): its default.xbe runs with D: on
    // the image, no dashboard needed.  An XBE path outside the image (the
    // dashboard) hosts the disc instead.
    // The disc may be in an archive, also named by an XBE in it
    // ("a.7z!/Game/default.xbe": that XBE, D: on its folder; "a.7z!/x.xbe":
    // D: on the archive's root).
    std::shared_ptr<xbe::XisoImage> xiso;
    std::string xbe_path = cfg.xbe_path;
    std::string disc_path = cfg.xiso_path;
    if (const std::string dir = archive_xbe_folder(disc_path); !dir.empty()) {
        if (xbe_path.empty()) xbe_path = std::string(xbe::HleFs::XISO_ROOT) + "/" + vfs::filename(disc_path);
        disc_path = dir;
    }
    if (!disc_path.empty() && (xbe_path.empty() || xbe::HleFs::in_image(xbe_path))) {
        xiso = std::make_shared<xbe::XisoImage>();
        std::string err;
        if (!xiso->open(disc_path, err)) {
            say(("[boot] cannot use the XISO " + cfg.xiso_path + ": " + err).c_str());
            return false;
        }
        if (xbe_path.empty()) xbe_path = std::string(xbe::HleFs::XISO_ROOT) + "/default.xbe";
    }

    // Load XBE file.
    std::vector<uint8_t> xbe_data;
    if (xiso) {
        xbe::XisoImage::Entry e;
        if (xiso->lookup(xbe_path.substr(std::strlen(xbe::HleFs::XISO_ROOT)), e) && !e.dir && e.size) {
            xbe_data.resize(e.size);
            if (xiso->read(e, 0, xbe_data.data(), e.size) != e.size) xbe_data.clear();
        }
    } else {
        xbe_data = read_file_to_vec(cfg.xbe_path);
    }
    if (xbe_data.empty()) {
        say(xiso ? "[boot] Failed to read the XBE from the XISO" : "[boot] Failed to read XBE file");
        return false;
    }
    // Its section digests, before anything patches it: a failure names a
    // bad dump or a patched image in the log and in a stop's message.
    {
        const xbe::XbeIntegrity integrity = xbe::check_xbe_integrity(xbe_data.data(), xbe_data.size());
        sys.hle_heap.xbe_digest_failure = integrity.modified ? integrity.detail : std::string();
        if (integrity.modified)
            xlog::print(xlog::Level::warning, "[xbe] %s: the image may be a bad dump, or patched\n", integrity.detail.c_str());
    }
    if (xiso) {
        char msg[1024];
        snprintf(msg, sizeof msg, "[boot] XISO %s%s%s: %s from the image (XDVDFS at byte 0x%llX)", cfg.xiso_path.c_str(),
                 xiso->source() != cfg.xiso_path ? " -> " : "",
                 xiso->source() != cfg.xiso_path ? xiso->source().c_str() : "",
                 xbe_path.c_str() + std::strlen(xbe::HleFs::XISO_ROOT) + 1, (unsigned long long)xiso->partition_base());
        say(msg);
    }

    // The kernel pages the XBE image: its virtual addresses (from 0x10000)
    // are not its physical pages, and titles claim that physical memory
    // with MmAllocateContiguousMemoryEx (Halo: [0x61000, 0x19A6000)).  Here
    // the image's virtual range is a paged identity remap: its headers and
    // preloaded sections get RAM from the allocator (top-down: just below
    // the kernel image), any other section at XeLoadSection (image_load).
    // The physical RAM under that range is free.  Where the host cannot map
    // pages, the whole image goes to RAM just below the kernel image (a
    // linear remap), if it fits there.
    uint32_t image_lo = 0, image_size = 0, image_ram = 0;
    if (xbe_data.size() >= 0x110 && memcmp(xbe_data.data(), "XBEH", 4) == 0) {
        uint32_t base = 0, size_of_image = 0;
        memcpy(&base, xbe_data.data() + 0x104, 4);
        memcpy(&size_of_image, xbe_data.data() + 0x10C, 4);
        image_lo = base & ~0xFFFFu;
        const uint64_t hi = (uint64_t(base) + size_of_image + 0xFFFFu) & ~0xFFFFull;
        if (image_lo && hi > image_lo && hi <= kimage_pa) image_size = uint32_t(hi - image_lo);
    }
    // After a quick reboot, the pages the last image persisted stay where
    // they are: the image's pages go around them.
    const std::vector<const PersistedRange*> keep = persisted_ranges_to_keep(cfg, sys.exec->ram_size, kimage_pa);
    if (image_size) {
        image_ram = place_image_pages(kimage_pa, image_size, image_lo + image_size, keep);
        if (!sys.exec->set_identity_remap(image_lo, image_size, image_ram ? image_ram : Executor::NO_LINEAR_REMAP,
                                          true)) {
            say("[boot] cannot remap the XBE image");
            return false;
        }
    }
    // The HLE kernel runs with cycle time too, as the guest kernels do
    // (the P6 table, not yet calibrated against hardware);
    // XERMU_CYCLE_TIME=0 turns it off.
    XboxOptions options = cfg.options;
    options.cycle_time = true;
    sys.hw = xbox_setup(*sys.exec, options);
    // Community game patches the user enabled (game_patch_boot.hpp), applied
    // to the bytes read, never to the file; off while online.
    apply_game_patches(xbe_data, std::filesystem::path(xbe_path).filename().string(), say, &sys.patch_video_modes);
    // Device time under HLE is the time the guest's instructions take,
    // plus what run_step adds for a thread that waits or polls.  A kernel
    // call that ends a thread's turn, or an ISR or DPC returning, is not an
    // idle CPU: it must not fast-forward to the next interrupt as an HLT
    // does (up to 1024 ticks, ~1.4 ms, each: they took more than half of
    // the device time of Kabuki Warriors, which switches threads often, and its
    // movie ran at about 40 % speed).  And the ticks the executor adds for
    // a spinning loop (its multi-trace cycle detector) are time like any
    // other: they count toward the next vblank (the burst tick skips it;
    // Kabuki Warriors, spinning for a vblank-driven flip counter, saw about a third
    // of its vblanks).
    sys.exec->hle_halt_fast_forward = false;
    sys.exec->tick_fn_burst = nullptr;

    // Copy raw file into RAM at the load PA for load_xbe to parse.
    uint32_t load_pa = 0x1000;
    sys.exec->load_guest(load_pa, xbe_data.data(), xbe_data.size());

    // Parse XBE headers and map sections.
    sys.xbe_info = xbe::load_xbe(sys.exec->phys, sys.exec->ram_size, xbe_data.data(), xbe_data.size(), kimage_pa);
    // The loader wrote the image at its virtual addresses as physical ones:
    // move it to its pages (paged: kept aside until they have RAM), leaving
    // that physical RAM free.
    const bool image_paged = image_size && sys.exec->image_paged();
    std::vector<uint8_t> image_bytes;
    if (image_paged) image_bytes.assign(sys.exec->phys + image_lo, sys.exec->phys + image_lo + image_size);
    else if (image_size) memcpy(sys.exec->phys + image_ram, sys.exec->phys + image_lo, image_size);
    if (image_size) memset(sys.exec->phys + image_lo, 0, image_size);
    hle_kernel_time_setup(sys.hw, xbe::xbox_boot_system_time_from_host());
    sys.hle_heap.boot_system_time  = sys.hw->ke_boot_system_time;
    sys.hle_heap.hw_boot_system_time = &sys.hw->ke_boot_system_time;
    sys.hw->cmos.set_boot_time(sys.hw->ke_boot_system_time);
    // Files the title creates or changes carry its system time (HleFs::stamp).
    sys.hle_heap.fs.guest_now = [heap = &sys.hle_heap] { return heap->boot_system_time + heap->interrupt_time(); };
    if (!sys.xbe_info.valid) {
        say("[boot] XBE parsing failed");
        return false;
    }
    xbe::write_kernel_image(sys.exec->phys);
    load_title_keys(sys, cfg, xbe_data, say);

    char msg[256];
    snprintf(msg, sizeof(msg), "[boot] XBE entry=0x%08X sections=%u",
             sys.xbe_info.entry_point, sys.xbe_info.num_sections);
    say(msg);

    // Memory: the allocator hands out all RAM between the XBE image (its
    // virtual range; its physical pages are free memory, see above) and
    // the system's (image pages, HLE kernel image) top-down, as the
    // kernel's allocators do, so low physical memory stays free for the
    // fixed regions titles claim.  The main thread's stack (the size the
    // XBE asks for, in 64 KB units, 1 MB at most, like the kernel's) and its
    // KPCR come from it too.
    const uint32_t image_end =
        (sys.xbe_info.base_address + sys.xbe_info.image_size + 0xFFFFu) & ~0xFFFFu;
    constexpr uint32_t MAIN_STACK_GRANULE = 0x1'0000u;   // 64 KB units
    constexpr uint32_t MAIN_STACK_MIN     = 0x1'0000u;   // 64 KB
    constexpr uint32_t MAIN_STACK_MAX     = 0x10'0000u;  // 1 MB
    const uint32_t STACK_RESERVE = std::clamp<uint32_t>(
        (sys.xbe_info.stack_size + MAIN_STACK_GRANULE - 1) & ~(MAIN_STACK_GRANULE - 1),
        MAIN_STACK_MIN, MAIN_STACK_MAX);
    sys.hle_heap.reset(image_size ? image_lo : image_end);
    sys.hle_heap.set_ram(sys.exec->ram_size, sys.xbe_info.init_flags);
    if (image_size) {
        sys.hle_heap.image_pa_lo = image_lo;
        sys.hle_heap.image_pa_hi = image_lo + image_size;
        sys.hle_heap.set_reserve();
    }
    sys.hle_heap.ram_exec = sys.exec.get();
    sys.hle_heap.reserve_top(image_size && !image_paged ? image_ram : kimage_pa);
    // The contiguous view shows the HLE kernel image over the RAM at
    // KIMAGE_VA's physical address (the retail kernel's own frames, never
    // handed out on hardware): memory there would be returned as
    // 0x80000000 + PA (contiguous_va) and its stores would land in the image.
    sys.hle_heap.reserve_range(xbe::KIMAGE_VA - CONTIGUOUS_MEMORY_BASE, xbe::KIMAGE_SIZE);
    // The persisted pages, back at their physical addresses (after the
    // loader, which used low RAM as scratch), allocated and still persisted;
    // the saved frame buffer address with them.
    for (const PersistedRange* r : keep) {
        const uint32_t size = uint32_t(r->data.size());
        claim_physical(sys.hle_heap, r->pa, size);
        memcpy(sys.exec->phys + r->pa, r->data.data(), size);
        for (uint32_t p = r->pa >> 12; p < (r->pa + size) >> 12; ++p) sys.hle_heap.persisted_pages.insert(p);
    }
    if (image_size && !load_image_pages(sys, image_lo, image_size, xbe_data, image_bytes)) {
        say("[boot] no RAM for the XBE image's preloaded sections");
        return false;
    }
    // An access to it the window does not take (a page it does not map, a
    // patched MMIO site): Executor::image_region_read.
    if (image_size)
        sys.hw->mmio.add(image_lo, image_size, Executor::image_region_read, Executor::image_region_write,
                         sys.exec.get());
    if (cfg.av_saved_data) {
        const uint32_t fb_page = unpaged_alias(sys.exec->ctx, cfg.av_saved_data) >> 12;
        if (sys.hle_heap.persisted_pages.count(fb_page)) sys.hle_heap.av_saved_data = cfg.av_saved_data;
    }
    if (!keep.empty()) {
        snprintf(msg, sizeof(msg), "[boot] quick reboot: %zu persisted ranges kept, saved frame buffer %08X",
                 keep.size(), sys.hle_heap.av_saved_data);
        say(msg);
    }
    // The title's main thread: a system thread like any other (the kernel
    // starts the XBE on one, PsCreateSystemThreadEx), given its stack, KPCR
    // and TLS by the scheduler (materialize_thread).  It returns into
    // PsTerminateSystemThread.
    sys.exec->ctx.eflags = 0x0000'0202;
    sys.exec->ctx.gs_base = 0;
    xbe::ps_create_thread(sys.hle_heap, *sys.exec,
                          xbe::PendingThread{sys.xbe_info.entry_point, 0, STACK_RESERVE,
                                             xbe::xbe_tls_data_size(*sys.exec, sys.xbe_info.tls_addr)},
                          false);

    // Write HLE stubs and install handler.
    xbe::write_hle_stubs(sys.exec->phys);
    sys.hle_heap.set_xbe_path(xbe_path);
    // DSP DMA warning (apu.hpp): the image's physical pages.
    sys.hw->apu.image_lo = image_size && !image_paged ? image_ram : sys.xbe_info.base_address;
    sys.hw->apu.image_hi = image_size && !image_paged ? image_ram + image_size : image_end;
    const std::string& xbe_dir = sys.hle_heap.xbe_directory;

    // ---- Xbox devices and drive letters ----
    // D: is the title media (the XBE's directory, or an XISO's), the
    // hard disk partitions live under cfg.hdd_dir.  XAPI links T:, U: and
    // Z: itself (IoCreateSymbolicLink) when the title starts.
    const bool dashboard = setup_hle_fs(sys, cfg, xbe_dir);
    // (A dashboard from an archive was installed on C:; the drive stays empty.)
    if (xiso && !(dashboard && !xbe::HleFs::in_image(sys.hle_heap.xbe_path))) sys.hle_heap.fs.set_dvd_image(xiso);
    // The SMC's tray is the title media's drive: the HLE kernel reads its
    // disc from HleFs, not through the IDE drive (the frontend swaps discs
    // there while the tray is open).
    sys.hw->smbus.smc.disc_present = [](void* u) { return static_cast<xbe::HleFs*>(u)->dvd_medium(); };
    sys.hw->smbus.smc.tray_moved   = [](void* u, bool open) { static_cast<xbe::HleFs*>(u)->set_dvd_tray(open); };
    sys.hw->smbus.smc.tray_user    = &sys.hle_heap.fs;
    sys.hle_heap.fs.set_dvd_tray(sys.hw->smbus.smc.tray_open);
    // XeImageFileName, as the kernel sets it (the dashboard keeps its own).
    if (!dashboard) {
        std::string image = cfg.image_nt_path;
        // XERMU_XKERNEL_LAUNCH_PATH (as with oxkrnl, xkernel_boot.hpp) names
        // the XBE as if it had been launched from there, e.g.
        // \Device\Harddisk0\Partition1\default.xbe.  D: is then the image's
        // directory, as for a title the kernel launches from the hard disk
        // (the Xbox kernel test suite writes its log to D:).  A copy of the
        // XBE is put there on the hard disk if none is, so D:\<name> opens.
        if (const char* launch = getenv("XERMU_XKERNEL_LAUNCH_PATH"); launch && *launch && image.empty()) {
            image = launch;
            const xbe::HleFs::Resolved r = sys.hle_heap.fs.resolve(image);
            std::error_code ec;
            if (r.device >= 0 && !r.host.empty() && sys.hle_heap.fs.device_partition(r.device) >= 1 &&
                !std::filesystem::exists(r.host, ec)) {
                std::filesystem::create_directories(std::filesystem::path(r.host).parent_path(), ec);
                std::filesystem::copy_file(cfg.xbe_path, r.host, ec);
            }
            const size_t dir = image.find_last_of('\\');
            if (dir != std::string::npos && dir > 0)
                xbe::io_create_symbolic_link(sys.hle_heap, "\\??\\D:", image.substr(0, dir));
            xlog::print(xlog::Level::info, "[boot] launch path %s (%s)\n", launch, r.host.c_str());
        }
        if (image.empty() && (cfg.xiso_path.empty() || xiso))
            image = "\\Device\\CdRom0\\" + std::filesystem::path(xbe_path).filename().string();
        if (!image.empty()) xbe::set_image_file_name(*sys.exec, image);
    }

    // The system region (0xD0000000-0xEFFFFFFF): the pages the HLE maps
    // there (Executor::map_system_page) for an access the JIT emulates
    // through the MMIO path instead of resolving it; unmapped ones float.
    sys.hw->mmio.remove(SYSTEM_VA_BASE);
    sys.hw->mmio.add(SYSTEM_VA_BASE, SYSTEM_VA_SIZE, Executor::system_region_read, Executor::system_region_write,
                     sys.exec.get());
    // The paged user range (Executor::map_user_page), the same way.
    sys.hw->mmio.remove(USER_PAGED_BASE);
    sys.hw->mmio.add(USER_PAGED_BASE, USER_PAGED_SIZE, Executor::user_region_read, Executor::user_region_write,
                     sys.exec.get());

    // Page tables a title edits itself (Fable): applied to the paged user range.
    sys.hle_paging = xbe::HlePaging{};
    sys.hle_paging.alloc_page = [](void* u) { return static_cast<xbe::XbeHeap*>(u)->alloc(0x1000, 0x1000, true); };
    sys.hle_paging.alloc_user = &sys.hle_heap;
    sys.hle_paging.kernel_gate = xbe::hle_stub_addr(xbe::ORD_KeBugCheck);   // a fault the title passes on
    sys.hle_paging.attach(*sys.exec);

    sys.exec->hle_handler = xbe::default_hle_handler;
    sys.exec->hle_exception = xbe::hle_exception_handler;
    sys.exec->hle_user    = &sys.hle_heap;
    sys.exec->irq_check   = hle_irq_check;   // device interrupts: see run_step
    sys.exec->irq_user    = &sys;
    sys.hle_heap.nv2a_ptr = &sys.hw->nv2a;  // for PRAMIN mapping in MmClaimGpuInstanceMemory
    sys.hw->nv2a.pmc_regs[systems::xbox::pmc::ENABLE / 4] = systems::xbox::pmc::ENABLE_LAUNCH;   // as the kernel leaves it
    hle_launch_pic_acpi(*sys.hw);
    sys.hle_heap.smbus_ptr = &sys.hw->smbus;   // HalRead/WriteSMBusValue reach the SMBus devices
    sys.hle_heap.cmos_ptr = &sys.hw->cmos;
    sys.hle_heap.set_refresh = [](void* u, uint64_t num, uint64_t den, uint32_t lines) {
        xbox_set_refresh(static_cast<XboxHardware*>(u), num, den, lines);
    };
    sys.hle_heap.set_refresh_user = sys.hw;
    {
        // As the kernel's HAL start-up (nboxkrnl HalpInitSMCstate /
        // HalInitSystem): HalBootSMCVideoMode is the SMC's AV pack at boot,
        // and the SMC reports its events (INTERRUPT_ENABLE 1; run_step
        // services them, hle_service_smc).
        uint32_t pack = 0;
        if (xbe::hle_smbus_transact(&sys.hw->smbus, 0x21, chip::pic16lc_smc::AV_PACK, false, false, &pack) == 0)
            memcpy(xbe::pptr(*sys.exec, xbe::KDATA_HalBootSMCVideoMode()), &pack, 4);
        uint32_t one = 1;
        xbe::hle_smbus_transact(&sys.hw->smbus, 0x20, chip::pic16lc_smc::INTERRUPT_ENABLE, false, true, &one);
    }
    sys.hle_heap.nvnet = &sys.hw->nvnet;    // PhyInitialize / PhyGetLinkState
    load_eeprom(sys, cfg, say);   // with the saved user settings and the video modes
    load_public_key(sys, cfg, say);
    sys.hle_heap.device_clock = &sys.hw->device_time;   // kernel time (KeQuery*)
    // Accurate IDE timing: the title media's reads take the DVD drive's
    // time, on the IDE device's model of the drive (drive_mechanics.hpp).
    sys.hle_heap.dvd_mech = nullptr;
    sys.hle_heap.hdd_mech = sys.hw->ide.hdd.mech_model ? &sys.hw->ide.hdd.hdd_mech : nullptr;   // the hard disk's likewise
    if (sys.hw->ide.dvd.mech_model) {
        sys.hw->ide.dvd.dvd_mech.xbox_disc = true;   // the title media: an Xbox disc's game partition
        sys.hle_heap.dvd_mech = &sys.hw->ide.dvd.dvd_mech;
        // The kernel loads the launch XBE from the title media before its
        // entry point runs, as oxkrnl's loader reads it (xbe.cpp): the
        // path's directory sectors, the image header, the headers, then
        // each preload section; the title's threads start when the drive has
        // them (run_step).  ASSUMPTION: the retail loader reads the same
        // ranges (not measured), through the file system cache as a
        // buffered file (XDVDFS_READS_THROUGH_FSCACHE).
        auto& fs = sys.hle_heap.fs;
        uint64_t xs = 0, xn = 0;
        if (fs.dvd_file_extent(xbe_path, xs, xn) && xbe_data.size() >= 0x124) {
            const uint64_t now = sys.hw->device_time;
            uint64_t ready = now;
            auto read = [&](uint64_t off, uint64_t len) {
                if (!len || off >= xn) return;
                xbe::HleFs::DvdExtent e;
                e.disc_offset = xs + off;
                e.length = (uint32_t)std::min<uint64_t>(len, xn - off);
                ready = std::max(ready, xbe::hle_dvd_drive_ready(sys.hle_heap, e, now));
            };
            std::string rel;
            if (const xbe::XisoImage* img = fs.dvd_image_of(xbe_path, rel)) {
                std::vector<uint32_t> sectors;
                xbe::XisoImage::Entry e;
                img->lookup(rel, e, &sectors);
                ready = std::max(ready, xbe::hle_dvd_sectors_ready(sys.hle_heap, sectors, now));
            }
            uint32_t size_of_headers, num_sections, sections_va, base;
            memcpy(&base, xbe_data.data() + 0x104, 4);
            memcpy(&size_of_headers, xbe_data.data() + 0x108, 4);
            memcpy(&num_sections, xbe_data.data() + 0x11C, 4);
            memcpy(&sections_va, xbe_data.data() + 0x120, 4);
            read(0, 0x178);                                     // the image header (XbeImageHeader)
            read(0, size_of_headers);
            const uint64_t sh = uint64_t(sections_va) - base;   // section headers, 0x38 bytes each
            for (uint32_t i = 0; i < num_sections && sh + 0x38ull * (i + 1) <= xbe_data.size(); ++i) {
                const uint8_t* p = xbe_data.data() + sh + 0x38ull * i;
                uint32_t flags, vsize, raw, rsize;
                memcpy(&flags, p, 4);
                memcpy(&vsize, p + 8, 4);
                memcpy(&raw, p + 0x0C, 4);
                memcpy(&rsize, p + 0x10, 4);
                if (flags & 0x2u) read(raw, std::min(rsize, vsize));   // XBE_SECTION_PRELOAD
            }
            sys.hle_heap.boot_ready_at = ready;
        }
    }
    // After a relaunch: the launch data page the last image wrote (the
    // kernel keeps it across the quick reboot), in contiguous memory.
    if (cfg.launch_data_page.size() == xbe::LAUNCH_DATA_PAGE_SIZE)
        xbe::restore_launch_data_page(sys.hle_heap, *sys.exec, cfg.launch_data_page.data());
    xbe::watch_kernel_image(*sys.exec);     // report kernel patches

    snprintf(msg, sizeof(msg), "[boot] HLE kernel image: 0x%08X-0x%08X at RAM 0x%08X (stubs 0x%08X, data 0x%08X)",
             xbe::KIMAGE_VA, xbe::KIMAGE_VA + xbe::KIMAGE_USED - 1, kimage_pa,
             xbe::hle_stub_addr(0), xbe::hle_guest_addr(xbe::KDATA_BASE));
    say(msg);

    sys.entry_eip = sys.xbe_info.entry_point;
    sys.running = true;
    return true;
}

// ---------------------------------------------------------------------------
// RC4 stream cipher — used by the MCPX ROM to decrypt the 2BL.
// ---------------------------------------------------------------------------
inline void rc4_crypt(const uint8_t* key, size_t key_len,
                      uint8_t* data, size_t data_len)
{
    uint8_t S[256];
    for (int i = 0; i < 256; i++) S[i] = (uint8_t)i;
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key_len]) & 0xFF;
        uint8_t tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    int si = 0; j = 0;
    for (size_t n = 0; n < data_len; n++) {
        si = (si + 1) & 0xFF;
        j  = (j + S[si]) & 0xFF;
        uint8_t tmp = S[si]; S[si] = S[j]; S[j] = tmp;
        data[n] ^= S[(S[si] + S[j]) & 0xFF];
    }
}

// The MCPX 1.0's 2BL (xboxdevwiki, Boot Process; checked on images): after
// the X-codes it RC4-decrypts the 24 KB below the flash's top 512 bytes
// (0xFFFF9E00) to 0x90000.  A good decryption has BL2_MAGIC at +0x5FE4; the
// ROM then jumps to the address in the 2BL's first dword.  Otherwise it hides
// its ROM and execution runs on from the top of the flash (the open-BIOS path).
static constexpr uint32_t BL2_LOAD_ADDR  = 0x00090000u;
static constexpr uint32_t BL2_SIZE       = 0x6000u;
static constexpr uint32_t BL2_FLASH_END  = 0x200u;       // the 2BL ends 512 bytes below the flash's top
static constexpr uint32_t BL2_MAGIC_OFF  = 0x5FE4u;
static constexpr uint32_t BL2_MAGIC      = 0x7854794Au;
static constexpr uint32_t MCPX_KEY_OFF   = 0x1A5u;        // RC4 key offset in MCPX 1.0 ROM
static constexpr uint32_t MCPX_KEY_LEN   = 16u;           // RC4 key length

// Decrypt the flash's 2BL with `key` into `out` (BL2_SIZE bytes); true when
// the result carries the 2BL magic, as the MCPX checks it.
inline bool decrypt_2bl(const uint8_t* flash, uint32_t flash_size, const uint8_t* key, uint8_t* out) {
    memcpy(out, flash + flash_size - BL2_FLASH_END - BL2_SIZE, BL2_SIZE);
    rc4_crypt(key, MCPX_KEY_LEN, out, BL2_SIZE);
    uint32_t magic;
    memcpy(&magic, out + BL2_MAGIC_OFF, 4);
    return magic == BL2_MAGIC;
}

// The XBE signing public key from the user's own BIOS (cfg.key_bios_path,
// else XERMU_KEY_BIOS, else cfg.bios_path), for a kernel to export as
// XePublicKeyData.  Tries the RC4 keys the user supplied (rc4_key_path,
// inner_key_path, the key in their MCPX ROM) and the image's own inner
// key.  False with no BIOS or no key found; `how` says which.
inline bool load_user_public_key(const BootConfig& cfg, bios_pubkey::Blob& out, std::string& how) {
    const char* env = getenv("XERMU_KEY_BIOS");
    const std::string bios = !cfg.key_bios_path.empty() ? cfg.key_bios_path
                             : env && *env           ? std::string(env)
                                                     : cfg.bios_path;
    if (bios.empty()) {
        how = "no BIOS image given";
        return false;
    }
    std::vector<bios_pubkey::Rc4Key> keys;
    if (!cfg.mcpx_path.empty()) {
        const std::vector<uint8_t> mcpx = read_file_to_vec(cfg.mcpx_path);
        if (mcpx.size() >= MCPX_KEY_OFF + MCPX_KEY_LEN) {
            bios_pubkey::Rc4Key k;
            memcpy(k.data(), mcpx.data() + MCPX_KEY_OFF, MCPX_KEY_LEN);
            keys.push_back(k);
        }
    }
    return bios_pubkey::load_from_bios(bios, {cfg.rc4_key_path, cfg.inner_key_path}, out, how, keys);
}

// ---------------------------------------------------------------------------
// scan_and_dump_kernel — scan guest RAM for a valid PE image and write it to
// a file.  Returns the PA of the first kernel-sized PE found, or 0.
// ---------------------------------------------------------------------------
inline uint32_t scan_and_dump_kernel(const uint8_t* ram, uint32_t ram_size,
                                     const std::string& dump_path,
                                     std::function<void(const char*)> log = nullptr)
{
    auto say = [&](const char* msg) { if (log) log(msg); else xlog::print(xlog::Level::info, "%s\n", msg); };
    uint32_t found_pa = 0;

    for (uint32_t pa = 0; pa + 0x200 < ram_size; pa += 0x1000) {
        if (ram[pa] != 'M' || ram[pa + 1] != 'Z') continue;

        uint32_t e_lfanew;
        memcpy(&e_lfanew, ram + pa + 0x3C, 4);
        if (e_lfanew == 0 || e_lfanew >= 0x1000 || pa + e_lfanew + 0x100 >= ram_size)
            continue;

        uint32_t pe_sig;
        memcpy(&pe_sig, ram + pa + e_lfanew, 4);
        if (pe_sig != 0x00004550u) continue; // 'PE\0\0'

        uint16_t machine, num_sec;
        memcpy(&machine,  ram + pa + e_lfanew + 4, 2);
        memcpy(&num_sec,  ram + pa + e_lfanew + 6, 2);

        uint32_t opt = pa + e_lfanew + 24;
        uint32_t img_base, img_size, entry_rva;
        memcpy(&entry_rva, ram + opt + 16, 4);
        memcpy(&img_base,  ram + opt + 28, 4);
        memcpy(&img_size,  ram + opt + 56, 4);

        // Filter: must be i386, reasonable size for xboxkrnl.exe
        if (machine != 0x014C) continue;
        if (img_size < 0x10000 || img_size > 0x400000) continue;

        char msg[256];
        snprintf(msg, sizeof(msg),
                 "[kernel] PE at PA=0x%08X: base=0x%08X size=0x%X entry=0x%X sections=%u",
                 pa, img_base, img_size, entry_rva, num_sec);
        say(msg);

        if (found_pa == 0) found_pa = pa;

        // Dump to file if requested
        if (!dump_path.empty()) {
            uint32_t dump_sz = img_size;
            if (pa + dump_sz > ram_size) dump_sz = ram_size - pa;

            FILE* df = fopen(dump_path.c_str(), "wb");
            if (df) {
                fwrite(ram + pa, 1, dump_sz, df);
                fclose(df);
                snprintf(msg, sizeof(msg),
                         "[kernel] Dumped %u bytes to %s", dump_sz, dump_path.c_str());
                say(msg);
            } else {
                snprintf(msg, sizeof(msg),
                         "[kernel] Failed to write %s", dump_path.c_str());
                say(msg);
            }
            break; // dump only the first match
        }
    }
    return found_pa;
}

// ---------------------------------------------------------------------------
// The built-in EEPROM's security section, encrypted with the running
// kernel's own EEPROM key (export XboxEEPROMKey, ordinal 321, of the image
// the 2BL put at PA 0x10000) when the kernel first reads the EEPROM: a
// kernel rejects a section its key does not decrypt.  The key is read from
// guest RAM at run time, never stored or logged.
inline void lle_eeprom_before_read(void* user) {
    XboxSystem& sys = *static_cast<XboxSystem*>(user);
    constexpr uint32_t KERNEL_PA = 0x10000, ORD_EEPROM_KEY = 321;
    Executor& exec = *sys.exec;
    const uint32_t ram = exec.ctx.ram_size;
    // The export's address, based at the image's PA.
    const uint32_t pa = ram > KERNEL_PA + 0x1000 ? pe::resolve_export_by_ordinal(exec.phys, KERNEL_PA, ORD_EEPROM_KEY) : 0;
    if (pa < KERNEL_PA || pa > ram - XboxEeprom::KEY_SIZE) {
        xlog::print(xlog::Level::info, "[boot] EEPROM left unencrypted: no kernel EEPROM key export found\n");
        return;
    }
    XboxEeprom::encrypt_security(sys.hw->smbus.eeprom.data, exec.phys + pa);
    xlog::print(xlog::Level::info, "[boot] EEPROM security section encrypted with the kernel's EEPROM key\n");
}

// boot_lle — load BIOS (+ optional MCPX) and enter via reset vector.
// Returns false on error; fills sys.entry_eip on success.
// ---------------------------------------------------------------------------
// Put cfg.dvd_path in the DVD drive (primary IDE slave): a disc image, a
// disc in an archive, or a game folder (systems::xbox::media::open_disc).  False if there
// is none.
template <typename Say>
inline bool attach_dvd_image(XboxSystem& sys, const BootConfig& cfg, Say&& say) {
    if (cfg.dvd_path.empty()) return true;
    AtaDevice& dvd = sys.hw->ide.dvd;
    char msg[1024];
    systems::xbox::media::Disc disc;
    std::string err;
    if (!systems::xbox::media::open_disc(cfg.dvd_path, disc, err)) {
        snprintf(msg, sizeof msg, "[boot] cannot open the DVD image %s: %s", cfg.dvd_path.c_str(), err.c_str());
        say(msg);
        return false;
    }
    // Enabled game patches for the disc's XBEs, served over the image
    // (game_patch_boot.hpp): a guest kernel reads them through ATAPI.
    dvd.insert_disc(patch_disc_image(disc.image, say, &sys.patch_video_modes));
    snprintf(msg, sizeof msg, "[boot] DVD drive: %s%s%s (%s, %u sectors)", cfg.dvd_path.c_str(),
             disc.source != cfg.dvd_path ? " -> " : "", disc.source != cfg.dvd_path ? disc.source.c_str() : "",
             disc.built ? "Xbox disc built from the folder"
             : dvd.xbox_disc ? (dvd.image_offset ? "Xbox disc, full dump" : "Xbox disc") : "not an Xbox disc",
             dvd.disc_sectors());
    say(msg);
    return true;
}

inline bool boot_lle(XboxSystem& sys, const BootConfig& cfg,
                     std::function<void(const char*)> log = nullptr)
{
    sys.patch_video_modes = 0;
    if (!apply_ram_size(*sys.exec, cfg.options)) {
        xlog::print(xlog::Level::error, "[boot] unsupported RAM size %u MB\n", cfg.options.ram_size >> 20);
        return false;
    }
    auto say = [&](const char* msg) { if (log) log(msg); else xlog::print(xlog::Level::info, "%s\n", msg); };

    // The kernel in flash is a guest kernel: cycle time, as for the others
    // (the P6 table, not yet calibrated against hardware);
    // XERMU_CYCLE_TIME=0 turns it off.
    XboxOptions options = cfg.options;
    options.cycle_time = true;
    sys.hw = xbox_setup(*sys.exec, options);
    // PRAMIN as the hardware maps it (the last MB of RAM, top down), as for
    // the guest kernels: the kernel in flash writes instance memory through
    // the PRAMIN window beyond the first 64 KB (its semaphore DMA object),
    // and the pushers read it from RAM.
    sys.hw->nv2a.pramin_reversed = true;
    sys.hw->nv2a.pramin_top = sys.exec->ram_size;
    // The RTC at the host's time, or at XERMU_BOOT_TIME for reproducible
    // runs (as HLE boots).
    sys.hw->cmos.set_boot_time(xbe::xbox_boot_system_time_from_host());
    if (!attach_dvd_image(sys, cfg, say)) return false;
    sys.hw->smbus.eeprom_before_read = lle_eeprom_before_read;
    sys.hw->smbus.eeprom_user        = &sys;

    if (!sys.hw->flash.load_bios(cfg.bios_path.c_str())) {
        say("[boot] Failed to load BIOS image");
        return false;
    }
    // Which known image each supplied file is (known_images.hpp: hashes only).
    auto known_name = [](const std::string& path) -> const char* {
        const std::vector<uint8_t> d = read_file_to_vec(path);
        const char* n = d.empty() ? nullptr : known_image_name(d.data(), d.size());
        return n ? n : "unknown";
    };
    const char* bios_name = known_name(cfg.bios_path);
    {
        char msg[160];
        snprintf(msg, sizeof msg, "[boot] BIOS loaded into flash (%s)", bios_name);
        say(msg);
    }

    // --- Restore inner RC4 key if provided ---
    // Pre-decrypted BIOS dumps often have the inner key at flash offset
    // 0x3FF9C NOP-filled (0x90) to prevent key redistribution.  If the
    // correct 16-byte inner key is supplied, write it into the flash to
    // restore the 2BL's kernel verification + decryption chain.
    if (!cfg.inner_key_path.empty()) {
        auto ik = read_file_to_vec(cfg.inner_key_path);
        if (ik.size() == 16) {
            constexpr uint32_t INNER_KEY_OFF = 0x3FF9C;
            memcpy(sys.hw->flash.data + INNER_KEY_OFF, ik.data(), 16);
            // Mirror into all 4 copies
            for (uint32_t m = 1; m < 4; ++m)
                memcpy(sys.hw->flash.data + m * 0x40000 + INNER_KEY_OFF,
                       ik.data(), 16);
            say("[boot] Inner RC4 key restored in flash");
        } else {
            char msg[256];
            snprintf(msg, sizeof(msg),
                     "[boot] Inner key file must be 16 bytes (got %zu)",
                     ik.size());
            say(msg);
        }
    }

    // --- An MCPX ROM: the machine runs it from the reset vector ---
    if (!cfg.mcpx_path.empty()) {
        if (!sys.hw->mcpx_rom.load(cfg.mcpx_path.c_str())) {
            say("[boot] Failed to load MCPX ROM");
            return false;
        }
        if (!sys.exec->interpret_real_mode_boot()) {
            say("[boot] The MCPX ROM's real-mode start failed");
            return false;
        }
        char msg[160];
        snprintf(msg, sizeof msg, "[boot] MCPX ROM loaded (%s); running it from 0x%08X", known_name(cfg.mcpx_path),
                 sys.exec->ctx.eip);
        say(msg);
        sys.entry_eip = sys.exec->ctx.eip;
        sys.running = true;
        return true;
    }

    // --- Else its model (mcpx_boot.hpp), with the 2BL key from a file ---
    uint8_t rc4_key[MCPX_KEY_LEN] = {};
    bool have_key = false;
    if (!cfg.rc4_key_path.empty()) {
        auto key_data = read_file_to_vec(cfg.rc4_key_path);
        if (key_data.size() != MCPX_KEY_LEN) {
            char msg[256];
            snprintf(msg, sizeof(msg), "[boot] RC4 key file must be %u bytes (got %zu)", MCPX_KEY_LEN,
                     key_data.size());
            say(msg);
            return false;
        }
        memcpy(rc4_key, key_data.data(), MCPX_KEY_LEN);
        have_key = true;
        char msg[160];
        snprintf(msg, sizeof msg, "[boot] RC4 key loaded from key file (%s)", known_name(cfg.rc4_key_path));
        say(msg);
    }

    // --- The MCPX: X-codes, then the 2BL when the key decrypts it ---
    std::vector<uint8_t> bl2(BL2_SIZE);
    const bool bl2_ok = have_key && decrypt_2bl(sys.hw->flash.data, FlashState::SIZE, rc4_key, bl2.data());
    if (have_key && !bl2_ok) {
        // Why: a different key (retail and debug 2BL keys differ), or a BIOS
        // for MCPX 1.1 consoles, whose ROM checks the flash's top 512 bytes
        // instead of decrypting a 2BL (not modelled without the ROM).
        const bool retail_key = !strcmp(known_name(cfg.rc4_key_path), KNOWN_RC4_KEY_RETAIL);
        say(retail_key ? "[boot] The retail MCPX 1.0 key does not decrypt this BIOS's 2BL: it may need the debug key, "
                         "or it is a BIOS for MCPX 1.1 consoles (pass their MCPX 1.1 ROM with --mcpx)"
                       : "[boot] This key is not the retail MCPX 1.0 key, and it does not decrypt this BIOS's 2BL");
        say("[boot] Booting it as an open BIOS");
    }
    uint32_t entry = 0;
    const XcodeResult xr = mcpx_boot_open_bios(*sys.exec, *sys.hw, &entry);
    char msg[160];
    snprintf(msg, sizeof msg, "[boot] X-codes: %u executed, %s at 0x%08X", xr.steps,
             xr.ended ? "ended" : "did not end", xr.pc);
    say(msg);
    if (!xr.ended) return false;
    if (bl2_ok) {
        memcpy(gptr(*sys.exec, BL2_LOAD_ADDR), bl2.data(), BL2_SIZE);
        memcpy(&entry, bl2.data(), 4);
        sys.exec->ctx.eip = entry;
        snprintf(msg, sizeof msg, "[boot] 2BL decrypted to 0x%08X; entering it at 0x%08X", BL2_LOAD_ADDR, entry);
    } else {
        snprintf(msg, sizeof msg, "[boot] MCPX ROM hidden; continuing at 0x%08X", entry);
    }
    say(msg);
    sys.entry_eip = entry;
    sys.running = true;
    return true;
}

// ---------------------------------------------------------------------------
// run_step — run the executor for a batch of steps with cooperative
// round-robin thread scheduling.
//
// Each call runs the current thread until it yields (spin/wait), hits
// max_steps, or terminates.  On yield, the context is saved and the next
// alive thread is resumed.  Pending threads from PsCreateSystemThread are
// promoted to live thread slots.
// ---------------------------------------------------------------------------
// A queued thread (ps_create_thread) becomes a live thread slot, with the
// environment the kernel builds for it (ps_start_thread).
inline void materialize_thread(XboxSystem& sys, const xbe::PendingThread& t) {
    const xbe::ThreadStart start = xbe::ps_start_thread(sys.hle_heap, *sys.exec, t, sys.xbe_info.tls_addr);
    ThreadSlot slot;
    memset(slot.gp, 0, sizeof(slot.gp));
    slot.gp[GP_ESP] = start.esp;
    slot.eip     = start.eip;
    slot.handle  = t.handle;
    slot.eflags  = 0x0000'0202u;
    slot.fs_base = start.fs_base;
    slot.stack   = t.stack;
    slot.alive   = true;
    sys.threads.push_back(slot);

    xlog::print(xlog::Level::info, "[sched] Thread %d created: routine=%08X ctx=%08X esp=%08X fs=%08X\n",
            (int)sys.threads.size() - 1, t.start_routine, t.start_context, start.esp, start.fs_base);
}

// Whether the device interrupt of bus level `level` is pending: the NV2A
// (3), the APU (5), the USB host controllers (1, 9), the AC'97 controller (6)
// and the NIC (4).
inline bool hle_line_pending(const XboxSystem& sys, uint32_t level) {
    switch (level) {
    case 3: {
        const auto& nv = sys.hw->nv2a;
        return nv.pmc_regs[pmc::INTR_0 / 4] != 0 && (nv.pmc_regs[pmc::INTR_EN / 4] & 1) != 0;
    }
    case 5: return sys.hw->apu.irq_pending();
    case 1: return sys.hw->usb0.irq_pending();
    case 9: return sys.hw->usb1.irq_pending();
    case 6: return sys.hw->ac97.irq_pending();
    case 4: return sys.hw->nvnet.irq_pending();
    default: return false;
    }
}
// The pending lines among those with a connected ISR.
inline uint32_t hle_pending_lines(const XboxSystem& sys) {
    uint32_t lines = 0;
    for (const auto& [level, isr] : sys.hle_heap.isrs)
        if (level < 32 && hle_line_pending(sys, level)) lines |= 1u << level;
    return lines;
}

// Executor::irq_check under HLE (there is no IDT: run_step calls the ISRs).
// Once per device tick, a line with a connected ISR that has newly become
// pending ends the current run, so the next scheduler step calls the ISR
// within a device tick (1024 instructions) of the interrupt, as hardware
// takes it, instead of up to a whole step (a million instructions) later.
// The lines are looked at in device time, so the runs end at the same points
// with and without device threads.  Never delivers anything itself.
inline bool hle_irq_check(void* user) {
    auto& sys = *static_cast<XboxSystem*>(user);
    const uint64_t now = sys.hw->device_time;
    if (sys.in_isr_phase || now == sys.irq_checked_at) return false;
    sys.irq_checked_at = now;
    // A kernel timer that came due: the clock interrupt (each millisecond on
    // hardware) expires it and runs its DPC now, not at the end of the
    // thread's run.  run_step fires it at the start of the next step; the
    // thread keeps the processor unless that readies one of higher priority
    // (the clock interrupt preempts no thread of its own priority).
    // At DISPATCH_LEVEL or above the timer's DPC waits until the thread
    // lowers its IRQL (the DISPATCH interrupt pending: KfLowerIrql then
    // ends the run), and a device interrupt at or below the thread's IRQL
    // until it lowers it below the interrupt's.
    Executor& exec = *sys.exec;
    const uint8_t irql = xbe::hle_irql(exec, exec.ctx.fs_base);
    if (sys.hle_heap.timer_due(sys.hle_heap.interrupt_time())) {
        if (irql >= 2) {
            xbe::hle_set_irql_pending(exec, xbe::hle_irql_pending(exec) | 4u);
        } else {
            sys.timer_exit = true;
            exec.request_exit();
            return false;
        }
    }
    // The running thread's quantum ended: the clock interrupt passes the
    // processor on (run_step, hle_charge_quantum).
    if (now >= sys.run_end_at && irql < 2) {
        sys.run_end_at = ~0ull;
        exec.request_exit();
        return false;
    }
    if (sys.hle_heap.isrs.empty()) return false;
    const uint32_t lines = hle_pending_lines(sys);
    if (const uint32_t rose = lines & ~sys.irq_lines_seen) {
        uint32_t held = 0;
        bool take = false;
        for (const auto& [level, isr] : sys.hle_heap.isrs) {
            if (level >= 32 || !(rose & (1u << level))) continue;
            const uint8_t isr_irql = xbe::hle_isr_irql(exec, isr.object, level);
            if (isr_irql > irql) take = true;
            else held |= 1u << isr_irql;
        }
        if (held) xbe::hle_set_irql_pending(exec, xbe::hle_irql_pending(exec) | held);
        if (take) exec.request_exit();
    }
    sys.irq_lines_seen = lines;
    return false;
}

// The key of thread `i`'s priority entries (hle_priority_of): its current
// priority (KeSetPriorityThread's, a wait's boost) or else the process's
// normal priority (8) plus KeSetBasePriorityThread's increment, saturated
// to 15 / 1 at +-16 and kept within 1-15 as NT keeps a thread of the
// variable class.
inline uint32_t hle_priority_key(const XboxSystem& sys, int i) {
    const auto& heap = sys.hle_heap;
    const uint32_t fs = sys.threads[i].fs_base;
    uint32_t kthread = 0;
    const uint32_t fs_pa = xbe::hle_ram_pa(sys.exec->ctx, fs + xboxkrnl::kpcr::CURRENT_THREAD);
    if (fs && fs_pa + 4 <= sys.exec->ram_size) memcpy(&kthread, sys.exec->phys + fs_pa, 4);
    // The priority calls name the thread by its object or by the KPCR's
    // current thread (hle_thread_key).  The object stays the thread's after
    // the title closes its handle (Panzer Dragoon Orta closes its main
    // thread's, then raises that thread to time critical).
    uint32_t keys[2] = {kthread ? xbe::hle_ram_pa(sys.exec->ctx, kthread) : 0u, 0u};
    if (const uint32_t h = sys.threads[i].handle)
        if (auto it = heap.thread_objects.find(h); it != heap.thread_objects.end()) keys[1] = xbe::hle_ram_pa(sys.exec->ctx, it->second);
    for (const uint32_t pa : {keys[1], keys[0]})
        if (pa && (heap.thread_abs_priority.count(pa) || heap.thread_priority.count(pa))) return pa;
    return keys[1] ? keys[1] : keys[0];
}
// The priority a wait satisfied with `increment` boosts a thread of
// priorities `p` to (KiUnwaitThread): base + increment, up to 15, unless it
// is higher already, real-time, or its boosts are disabled.
inline int hle_boosted_priority(const XboxSystem& sys, uint32_t key, const xbe::HlePriority& p, int32_t increment) {
    if (increment <= 0 || p.priority >= 16) return p.priority;
    if (auto d = sys.hle_heap.thread_disable_boost.find(key); d != sys.hle_heap.thread_disable_boost.end() && d->second)
        return p.priority;
    return std::max(p.priority, std::min(p.base + increment, 15));
}
// A thread whose wait a signal satisfied competes with its boost from then
// on (it is readied), before its wait completes in its next step.
inline int hle_thread_priority(const XboxSystem& sys, int i) {
    const uint32_t key = hle_priority_key(sys, i);
    const xbe::HlePriority p = xbe::hle_priority_of(sys.hle_heap, key);
    const auto& inc = sys.hle_heap.unwait_increment;
    if (!inc.empty())
        if (auto it = inc.find(sys.threads[i].fs_base); it != inc.end()) return hle_boosted_priority(sys, key, p, it->second);
    return p.priority;
}

// Thread `i`'s current priority (`key`: hle_priority_key's) set to `prio`,
// as KeSetPriorityThread sets it (at the base: no entry, the priority then
// moves with the base), and its KTHREADs' priority fields.
inline void hle_set_thread_priority(XboxSystem& sys, int i, uint32_t key, int prio) {
    auto& heap = sys.hle_heap;
    if (prio == xbe::hle_priority_of(heap, key).base) heap.thread_abs_priority.erase(key);
    else heap.thread_abs_priority[key] = (uint32_t)prio;
    const uint32_t fs = sys.threads[i].fs_base, fs_pa = xbe::hle_ram_pa(sys.exec->ctx, fs + xboxkrnl::kpcr::CURRENT_THREAD);
    uint32_t kthread = 0;
    if (fs && fs_pa + 4 <= sys.exec->ram_size) memcpy(&kthread, sys.exec->phys + fs_pa, 4);
    if (kthread) xbe::hle_store_thread_priority(*sys.exec, heap, kthread, key);
}

// A blocked thread that resumes with its wait satisfied by a signal
// (thread `i`, about to run): boosted to base + the signal's increment
// (hle_boosted_priority) before it runs, so it reads its new priority.
inline bool hle_thread_ready(const XboxSystem& sys, int i);   // below
inline void hle_apply_unwait_boost(XboxSystem& sys, int i) {
    auto& inc = sys.hle_heap.unwait_increment;
    if (inc.empty() || !hle_thread_ready(sys, i)) return;
    const auto it = inc.find(sys.threads[i].fs_base);
    if (it == inc.end()) return;
    const int32_t increment = it->second;
    inc.erase(it);
    const uint32_t key = hle_priority_key(sys, i);
    const xbe::HlePriority p = xbe::hle_priority_of(sys.hle_heap, key);
    if (const int prio = hle_boosted_priority(sys, key, p, increment); key && prio != p.priority)
        hle_set_thread_priority(sys, i, key, prio);
}

// Thread `i`'s quantum and priority after a step that ran `ran` device
// ticks and completed `waits` waits (the first of them one it was blocked
// in when `unwaited`), as NT's.  The quantum: 20 ms of running
// (ThreadQuantum 60, three per 1 ms clock tick), less 3 ms per wait
// (KiUnwaitThread, KiAdjustQuantumThread), and a fresh one on a wait at a
// real-time priority or a time-critical base.  When the wait it was
// blocked in spends the quantum a fresh one starts and a boost
// (hle_apply_unwait_boost) goes down a level.  At the end of a quantum a
// priority above the base, below the real-time ones, decays one level
// (KiQuantumEnd).  Returns whether a quantum ended in the running thread
// (its turn then passes).  Measured on the Complex 4627 kernel under
// Xermu: 20 ms slices in turn among equal priorities; a KeSetPriorityThread
// raise from 8 to 12 went 12, 11, 10, 9, 8, a level per quantum;
// KeSetEvent's increment boosted the waiter (+1 back to 8 after a quantum).
inline bool hle_charge_quantum(XboxSystem& sys, int i, uint64_t ran, uint32_t waits, bool unwaited) {
    ThreadSlot& t = sys.threads[i];
    auto& heap = sys.hle_heap;
    const uint32_t key = hle_priority_key(sys, i);
    if (key && key == heap.boosted_key) {   // the step's boost gave it a fresh quantum (KeBoostPriorityThread)
        heap.boosted_key = 0;
        t.quantum = HLE_QUANTUM_TICKS;
        return false;
    }
    const xbe::HlePriority p = xbe::hle_priority_of(heap, key);
    int prio = p.priority;
    bool ended = false;
    if (waits && (prio >= 16 || p.base >= 14)) {
        t.quantum = HLE_QUANTUM_TICKS;
    } else if (waits) {
        if (unwaited) {
            t.quantum -= HLE_WAIT_QUANTUM_TICKS;
            if (t.quantum <= 0) {
                t.quantum = HLE_QUANTUM_TICKS;
                if (prio > p.base) --prio;
            }
            --waits;
        }
        t.quantum -= (int64_t)waits * HLE_WAIT_QUANTUM_TICKS;
    }
    t.quantum -= (int64_t)ran;
    if (t.quantum <= 0) {
        t.quantum = HLE_QUANTUM_TICKS;
        if (prio < 16 && prio > p.base) --prio;
        ended = true;
    }
    if (key && prio != p.priority) hle_set_thread_priority(sys, i, key, prio);
    return ended;
}

// Whether thread `i` can make progress: it is not retrying a wait, or
// something it may wait for happened since its wait last failed (an object
// was signaled, an event pulsed, its timeout came, an APC or an alert was
// queued, or the deadlock breaker releases it).
inline bool hle_thread_ready(const XboxSystem& sys, int i) {
    if (!sys.runnable(i)) return false;
    const ThreadSlot& t = sys.threads[i];
    if (!sys.waiting.count(t.fs_base) || t.blocked_gen == ~0ull) return true;
    const auto& heap = sys.hle_heap;
    // A read of the title media: when the drive has its data.
    if (const auto r = heap.io_ready_at.find(t.fs_base); r != heap.io_ready_at.end())
        return sys.hw->device_time >= r->second;
    if (heap.wake_fs == t.fs_base || heap.pulsed.count(t.fs_base)) return true;
    // A user APC or an alert ends only an alertable wait.
    if (t.alertable && heap.alerted.count(t.fs_base)) return true;
    if (auto it = heap.apcs.find(t.fs_base); t.alertable && it != heap.apcs.end() && !it->second.empty()) return true;
    if (heap.kernel_apcs.count(t.fs_base)) return true;   // a kernel APC interrupts its wait
    const auto dl = heap.wait_deadline.find(t.fs_base);
    if (dl != heap.wait_deadline.end()) {
        uint32_t now = 0;
        const uint32_t pa = xbe::KDATA_KeTickCount();
        if (pa + 4 <= sys.exec->ram_size) memcpy(&now, sys.exec->phys + pa, 4);
        if ((int32_t)(now - dl->second) >= 0) return true;
    }
    // An object it waits on is signaled (a wait for all of them may still
    // fail: it then retries and is blocked again).
    const auto on = heap.waiting_on.find(t.fs_base);
    if (on != heap.waiting_on.end() && !on->second.empty()) {
        for (const uint32_t pa : on->second) {
            int32_t sig = 0;
            if (pa + 8 <= sys.exec->ram_size) memcpy(&sig, sys.exec->phys + pa + 4, 4);
            if (sig > 0) return true;
        }
        return false;
    }
    // A wait whose objects are not known here (I/O): ready when anything
    // was signaled since it failed, unless it only sleeps.
    return dl == heap.wait_deadline.end() && t.blocked_gen != sys.signal_gen;
}

// Diagnostics (xermu_capture's end of run): each live thread's EIP, the
// kernel call it waits in (an HLE stub: its ordinal, return address and
// first arguments), the objects it waits on (type, signal state) and the
// return addresses on its stack that point into the title's code (the
// slots as run_step saved them after the last step).
inline std::string hle_dump_threads(const XboxSystem& sys) {
    std::string s;
    char b[128];
    auto add = [&](int n) { s.append(b, (size_t)std::clamp(n, 0, (int)sizeof b - 1)); };
    auto rd = [&](uint32_t va) {
        uint32_t v = 0;
        const uint32_t pa = xbe::hle_ram_pa(sys.exec->ctx, va);
        if (pa + 4 <= sys.exec->ram_size) memcpy(&v, sys.exec->phys + pa, 4);
        return v;
    };
    const uint32_t lo = sys.xbe_info.base_address, hi = lo + sys.xbe_info.image_size;
    const uint32_t stubs = xbe::hle_stub_addr(0), stubs_end = xbe::hle_stub_addr(xbe::MAX_KERNEL_ORDINALS);
    for (int i = 0; i < (int)sys.threads.size(); ++i) {
        const ThreadSlot& t = sys.threads[i];
        if (!t.alive) continue;
        const uint32_t esp = t.gp[GP_ESP];
        add(snprintf(b, sizeof b, "[threads] %d handle=%X prio=%d eip=%08X esp=%08X%s", i, t.handle,
                     hle_thread_priority(sys, i), t.eip, esp, sys.waiting.count(t.fs_base) ? " waiting" : ""));
        if (t.eip >= stubs && t.eip < stubs_end)
            add(snprintf(b, sizeof b, " in ordinal %u ret=%08X args=%08X %08X %08X %08X", (t.eip - stubs) / xbe::HLE_STUB_SIZE,
                         rd(esp), rd(esp + 4), rd(esp + 8), rd(esp + 12), rd(esp + 16)));
        if (auto on = sys.hle_heap.waiting_on.find(t.fs_base); on != sys.hle_heap.waiting_on.end())
            for (const uint32_t pa : on->second) {
                uint32_t h[2] = {};
                if (pa + 8 <= sys.exec->ram_size) memcpy(h, sys.exec->phys + pa, 8);
                add(snprintf(b, sizeof b, " obj@%08X type=%u state=%d", pa, h[0] & 0xFF, (int32_t)h[1]));
            }
        add(snprintf(b, sizeof b, "\n[threads] %d stack:", i));
        for (uint32_t a = esp, n = 0; a < esp + 0x800 && n < 12; a += 4)
            if (const uint32_t v = rd(a); v >= lo && v < hi) { add(snprintf(b, sizeof b, " %08X", v)); ++n; }
        s += '\n';
    }
    return s;
}

// The thread the next step runs, as NT schedules: the ready thread of the
// highest priority, in turn with the others of that priority (the first
// after the thread of the last step), so a thread an interrupt's DPC
// released preempts at the step boundary when its priority is higher.  The
// thread of the last step runs on when it may (a GPU wait) and is still of
// the highest priority.  A ready thread of lower priority waits as long as
// threads of higher priority are ready: the Xbox kernel has no balance set
// manager to boost a starved thread (nboxkrnl's and oxkrnl's schedulers
// neither; Panzer Dragoon Orta's movie server, preempted by such a boost in
// the middle of its ring buffer update, stopped on its own consistency
// check).  A blocked thread is let retry its wait every ~50 ms, in case it
// waits for something that is not seen here.  When no thread is ready, the turn
// order of the last step stands (every thread retries; time advances).
inline int hle_choose_thread(XboxSystem& sys) {
    const int n = (int)sys.threads.size();
    if (n <= 1) return sys.current_thread;
    // A thread at DISPATCH_LEVEL or above is not preempted.
    if (sys.last_ran_raised && sys.last_ran >= 0 && sys.last_ran < n && sys.runnable(sys.last_ran))
        return sys.last_ran;
    constexpr uint64_t RETRY_TICKS = 50 * 716;
    const uint64_t now = sys.hw->device_time;
    int retry = -1;
    for (int i = 0; i < n; ++i) {
        if (!sys.runnable(i) || hle_thread_ready(sys, i)) continue;
        if (now - std::min(now, sys.threads[i].last_run) >= RETRY_TICKS &&
            (retry < 0 || sys.threads[i].last_run < sys.threads[retry].last_run))
            retry = i;
    }
    if (retry >= 0) return retry;
    int top = -1;
    for (int i = 0; i < n; ++i)
        if (hle_thread_ready(sys, i)) top = std::max(top, hle_thread_priority(sys, i));
    if (top < 0) return sys.current_thread;
    const int last = sys.last_ran;
    if (sys.last_ran_keeps && last >= 0 && last < n && hle_thread_ready(sys, last) &&
        hle_thread_priority(sys, last) == top)
        return last;
    // A thread a higher one preempted goes on first at its priority, with
    // the rest of its quantum (NT readies it at the head of its queue).
    if (const int p = sys.preempted; p >= 0 && p < n && hle_thread_ready(sys, p) && hle_thread_priority(sys, p) == top)
        return p;
    if (const uint32_t h = sys.hle_heap.resume_handle) {   // NtResumeThread's thread (see there)
        for (int i = 0; i < n; ++i)
            if (sys.threads[i].alive && sys.threads[i].handle == h && hle_thread_ready(sys, i) &&
                hle_thread_priority(sys, i) == top) {
                sys.hle_heap.resume_handle = 0;
                return i;
            }
    }
    const int from = last >= 0 ? last : 0;
    for (int k = 1; k <= n; ++k) {
        const int i = (from + k) % n;
        if (hle_thread_ready(sys, i) && hle_thread_priority(sys, i) == top) return i;
    }
    return sys.current_thread;
}

// The SMC's events under the HLE: its EXTSMI# latched in GPE0_STS (the
// SCI); the kernel's SCI handler acknowledges the status bit, reads the
// SMC's INTERRUPT_REASON (which clears it) and handles the events
// (hle_smc_event).  An answer that raises another event (the eject
// button's TRAY_EJECT) is taken in the same pass.
inline void hle_service_smc(XboxSystem& sys) {
    AcpiState& acpi = sys.hw->acpi;
    for (int n = 0; n < 8 && (acpi.gpe0_sts & AcpiState::GPE0_EXTSMI); ++n) {
        acpi.gpe0_sts &= uint16_t(~AcpiState::GPE0_EXTSMI);
        acpi.update_sci();
        uint32_t reason = 0;
        if (xbe::hle_smbus_transact(&sys.hw->smbus, 0x21, chip::pic16lc_smc::INTERRUPT_REASON, false, false, &reason) != 0) break;
        xbe::hle_smc_event(sys.hle_heap, reason);
    }
}

inline bool run_step(XboxSystem& sys, uint32_t max_steps = 500'000) {
    if (!sys.running) return false;
    sys.hle_heap.reap_thread_kpcr(*sys.exec);

    // --- Helper: promote pending threads to live thread slots ---
    auto promote_pending = [&]() {
        while (!sys.hle_heap.pending_threads.empty()) {
            xbe::PendingThread t = sys.hle_heap.pending_threads.front();
            sys.hle_heap.pending_threads.erase(sys.hle_heap.pending_threads.begin());
            materialize_thread(sys, t);
        }
    };

    // --- Promote any pending threads queued before this call ---
    promote_pending();

    // --- Initialize thread 0 from current CPU state if needed ---
    if (sys.threads.empty()) {
        // First call: the main thread becomes thread 0.
        ThreadSlot main_t;
        memcpy(main_t.gp, sys.exec->ctx.gp, sizeof(main_t.gp));
        main_t.eip     = sys.started ? sys.exec->ctx.eip : sys.entry_eip;
        main_t.eflags  = sys.exec->ctx.eflags;
        main_t.fs_base = sys.exec->ctx.fs_base;
        main_t.alive   = true;
        if (sys.started) sys.exec->save_fpu_state(main_t.fpu);
        else sys.exec->load_fpu_state(main_t.fpu);   // a new thread's (control word 027F)
        sys.threads.push_back(main_t);
        sys.current_thread = 0;
    } else if (sys.current_thread < 0) {
        // The main thread boot_hle queued as a system thread: its context is
        // loaded before an ISR or DPC runs on its stack (with none loaded, the
        // first ISR pushed below ESP 0).
        sys.current_thread = 0;
        sys.restore_thread(0);
    }
    sys.started = true;

    // --- The kernel still loads the launch XBE (drive timing): nothing of
    // the title runs yet, no thread and no ISR, DPC or timer of its (the
    // thread contexts are not loaded: an ISR called now would run on no
    // stack).  The SMC is served; a power button pressed meanwhile shuts
    // down at once ---
    if (sys.hw->device_time < sys.hle_heap.boot_ready_at && !sys.hle_heap.shutdown_requested) {
        hle_service_smc(sys);
        if (sys.exec->tick_fn)
            for (uint64_t t = 0, n = std::min<uint64_t>(716, sys.hle_heap.boot_ready_at - sys.hw->device_time); t < n; ++t)
                sys.exec->tick_fn(sys.exec->tick_user);
        return true;
    }

    // --- Title media reads the drive has finished (drive timing) ---
    xbe::hle_complete_dvd_reads(*sys.exec, sys.hle_heap, sys.hw->device_time);

    // --- Device interrupts: call the connected ISR while its device's
    // interrupt is pending: the NV2A (bus level 3; vblank, for D3D), the
    // APU (level 5; DirectSound's voice notifications), the USB host
    // controllers (levels 1 and 9; XAPI's USB stack), the AC'97
    // controller (level 6; DirectSound's output buffer service) and the NIC
    // (level 4; XNet's driver).  The ISR runs on the
    // current thread's stack, like a DPC, and queues its DPC for the loop
    // below.  The lines are level triggered: one that a DPC raises or
    // unmasks again is taken before the thread runs on, as on hardware,
    // where the interrupt preempts the DPC.  (D3D's DPC acknowledges a
    // software method trap, the pusher reaches the next one, and the DPC
    // re-enables the NV2A interrupt; the main thread then reuses push
    // buffer memory right behind that trap.)
    // The ISRs run at their interrupt object's IRQL, the DPCs at
    // DISPATCH_LEVEL.  An interrupt at or below the interrupted thread's
    // IRQL is held (pending: KfLowerIrql takes it when the thread lowers its
    // IRQL below it); a thread that waits is not running, so nothing is held
    // for it.
    Executor& ex = *sys.exec;
    const uint32_t irql_fs = ex.ctx.fs_base;
    const uint8_t thread_irql = xbe::hle_irql(ex, irql_fs);
    const uint8_t irql = sys.waiting.count(irql_fs) ? 0 : thread_irql;
    auto call_isr = [&](uint32_t level) {
        auto it = sys.hle_heap.isrs.find(level);
        if (it == sys.hle_heap.isrs.end()) return false;
        const uint8_t isr_irql = xbe::hle_isr_irql(ex, it->second.object, level);
        if (isr_irql <= irql) {
            xbe::hle_set_irql_pending(ex, xbe::hle_irql_pending(ex) | (1u << isr_irql));
            return false;
        }
        xbe::hle_set_irql(ex, irql_fs, isr_irql);
        uint32_t esp = sys.exec->ctx.gp[GP_ESP];
        auto push = [&](uint32_t v) {
            esp -= 4;
            xbe::gwrite(*sys.exec, esp, &v, 4);
        };
        push(it->second.context);
        push(it->second.object);
        push(xbe::hle_stub_addr(xbe::HLE_CALLBACK_RETURN));  // ends the run
        sys.exec->ctx.gp[GP_ESP] = esp;
        sys.exec->ctx.halted = false;
        sys.exec->ctx.stop_reason = StopReason::none;
        xbe::hle_clear_direction_flag(*sys.exec);
        sys.exec->run(it->second.routine, max_steps);
        xbe::hle_set_irql(ex, irql_fs, thread_irql);
        return true;
    };
    auto line_pending = [&](uint32_t level) { return hle_line_pending(sys, level); };
    // The first delivery takes every pending line; later ones only a line
    // that was not still pending when its ISR last returned (an ISR that
    // leaves its line asserted is not called again in this step).
    struct Line { uint32_t level; bool after_isr; };
    Line lines[] = {{3, false}, {5, false}, {1, false}, {9, false}, {6, false}, {4, false}};
    auto deliver = [&](bool first) {
        bool any = false;
        for (Line& l : lines) {
            if (!line_pending(l.level)) { l.after_isr = false; continue; }
            if (!first && l.after_isr) continue;
            const bool called = call_isr(l.level);
            l.after_isr = !called || line_pending(l.level);
            any |= called;
        }
        return any;
    };
    // Device time passes in ticks; an advance ends early at an interrupt,
    // as an idle CPU wakes for one: a line with a connected ISR that rises
    // ends it, so the next step calls the ISR within a device tick.  (Run
    // to its end, the blocked-step advance below delayed the APU's front-end
    // traps, which DirectSound's ISR resumes, by up to 1.5 audio frames
    // each; the SE skips a frame while the front end is trapped.)
    // (`busy`: lines that do not end it.)
    auto advance = [&](uint64_t ticks, uint32_t busy = 0) {
        if (!sys.exec->tick_fn) return;
        uint32_t seen = sys.irq_lines_seen;
        for (uint64_t t = 0; t < ticks; ++t) {
            sys.exec->tick_fn(sys.exec->tick_user);
            if (sys.hle_heap.isrs.empty()) continue;
            const uint32_t lines = hle_pending_lines(sys);
            if (lines & ~seen & ~busy) break;
            seen = lines;
        }
        sys.irq_lines_seen = seen;
    };
    auto& nv = sys.hw->nv2a;
    const uint32_t gpu_get_before = nv.pfifo_regs[pfifo::CACHE1_DMA_GET / 4];

    sys.in_isr_phase = true;   // ISRs and DPCs run to their end (hle_irq_check)
    sys.hle_heap.in_dispatch = true;   // KeInsertQueueDpc queues
    deliver(true);

    // --- Kernel timers that are due: signaled, their DPCs queued (by the
    // DISPATCH interrupt: held at DISPATCH_LEVEL and above) ---
    const bool dispatch = irql < 2;
    if (dispatch) {
        xbe::hle_fire_timers(sys.hle_heap, sys.exec->phys, sys.exec->ram_size, sys.hle_heap.boot_system_time, sys.exec->ctx);
        xbe::hle_set_irql_pending(ex, xbe::hle_irql_pending(ex) & ~4u);
    } else if (!sys.hle_heap.pending_dpcs.empty() || sys.hle_heap.timer_due(sys.hle_heap.interrupt_time())) {
        xbe::hle_set_irql_pending(ex, xbe::hle_irql_pending(ex) | 4u);
    }

    // --- Fire pending DPCs (run on current thread's stack), then the
    // interrupts they raised or unmasked, and so on (bounded) ---
    for (int round = 0; round < 8; ++round) {
        while (dispatch && !sys.hle_heap.pending_dpcs.empty()) {
            xbe::PendingDpc dpc = sys.hle_heap.pending_dpcs.front();
            sys.hle_heap.pending_dpcs.erase(sys.hle_heap.pending_dpcs.begin());
            // Off the queue (Inserted clear) and running (DpcRoutineActive set:
            // KeIsExecutingDpc, and a DPC it inserts is queued).
            const uint32_t dpc_pa = xbe::hle_ram_pa(sys.exec->ctx, dpc.dpc_va);
            if (dpc_pa + 3 <= sys.exec->ram_size) sys.exec->phys[dpc_pa + 2] = 0;
            const uint32_t fs = sys.exec->ctx.fs_base;
            const uint32_t active_pa = xbe::hle_ram_pa(sys.exec->ctx, fs + xbe::KPCR_DPC_ROUTINE_ACTIVE);
            const bool mark = fs && active_pa + 4 <= sys.exec->ram_size;
            if (mark) { const uint32_t one = 1; memcpy(sys.exec->phys + active_pa, &one, 4); }

            uint32_t esp = sys.exec->ctx.gp[GP_ESP];
            esp -= 4; xbe::gwrite(*sys.exec, esp, &dpc.arg2, 4);
            esp -= 4; xbe::gwrite(*sys.exec, esp, &dpc.timer_va, 4);
            esp -= 4; xbe::gwrite(*sys.exec, esp, &dpc.context, 4);
            esp -= 4; xbe::gwrite(*sys.exec, esp, &dpc.dpc_va, 4);
            uint32_t sentinel = xbe::hle_stub_addr(xbe::HLE_CALLBACK_RETURN);  // ends the run
            esp -= 4; xbe::gwrite(*sys.exec, esp, &sentinel, 4);
            sys.exec->ctx.gp[GP_ESP] = esp;

            sys.exec->ctx.halted = false;
            sys.exec->ctx.stop_reason = StopReason::none;
            xbe::hle_set_irql(ex, irql_fs, 2);
            xbe::hle_clear_direction_flag(*sys.exec);
            sys.exec->run(dpc.routine, max_steps);
            xbe::hle_set_irql(ex, irql_fs, thread_irql);
            if (mark) { const uint32_t zero = 0; memcpy(sys.exec->phys + active_pa, &zero, 4); }
        }
        if (!deliver(false)) break;
    }
    if (!dispatch && !sys.hle_heap.pending_dpcs.empty())
        xbe::hle_set_irql_pending(ex, xbe::hle_irql_pending(ex) | 4u);

    // The lines as the ISRs left them: only a line that rises from here on
    // ends the thread's run early (hle_irq_check).
    sys.irq_lines_seen = hle_pending_lines(sys);
    sys.in_isr_phase = false;
    sys.hle_heap.in_dispatch = false;
    // GPU time (a stand-in, not a GPU timing model): the pusher takes no
    // device time, so when the ISRs and DPCs released it (D3D acknowledging
    // a software method trap) it ran to the next trap at once, and that
    // interrupt ended the thread's run a tick or two later.  A title that
    // renders through traps then saw almost no time pass per frame
    // (ZSprite's animation, driven by the performance counter, stood still:
    // 2800 steps, 12 ms of device time).  On hardware the GPU works through
    // those commands first, so a release that let the pusher go on costs
    // GPU_TRAP_TICKS of device time (about 1.4 ms, as much as the HLT-style
    // fast-forward after every ISR and DPC used to add, now only where the
    // GPU had work), during which the GPU's own interrupt does not end the
    // advance (the other lines do).  Chosen to keep the trap/ISR loop from
    // starving device time; the pusher charging the time its work takes
    // would replace it.
    // The lag model (XERMU_GPU_MODEL=lag) is that charge: the next trap's
    // interrupt is seen only when the run's effects commit, the lag after
    // the release, so it adds no GPU_TRAP_TICKS.
    constexpr uint64_t GPU_TRAP_TICKS = 1024;
    if (!nv.pusher_input && nv.pfifo_regs[pfifo::CACHE1_DMA_GET / 4] != gpu_get_before)
        advance(GPU_TRAP_TICKS, 1u << 3);
    if (sys.hle_heap.sync_progress) ++sys.signal_gen;   // see hle_choose_thread

    hle_service_smc(sys);

    // --- Wire PRAMIN if needed ---
    if (sys.hle_heap.gpu_instance_base && !sys.hw->nv2a.pramin_ram) {
        sys.hw->nv2a.pramin_ram      = sys.exec->phys;
        sys.hw->nv2a.pramin_ram_base = sys.hle_heap.gpu_instance_base;
        sys.hw->nv2a.pramin_ram_size = sys.hle_heap.gpu_instance_size;
    }

    // --- Run the current thread: the one the priorities choose ---
    if (const int c = hle_choose_thread(sys); c >= 0 && c < (int)sys.threads.size()) sys.current_thread = c;
    int cur = sys.current_thread;
    if (cur < 0 || cur >= (int)sys.threads.size() || !sys.runnable(cur)) {
        cur = sys.next_alive_thread(cur >= 0 ? cur : 0);
        if (cur < 0) { sys.running = false; return false; }
        sys.current_thread = cur;
    }

    sys.restore_thread(cur);
    sys.exec->ctx.halted = false;
    sys.exec->ctx.stop_reason = StopReason::none;
    if (const uint32_t y = sys.hle_heap.nt_yield_fs) {   // NtYieldExecution's status
        if (y == sys.exec->ctx.fs_base) sys.exec->ctx.gp[GP_EAX] = 0x40000024u;   // STATUS_NO_YIELD_PERFORMED
        sys.hle_heap.nt_yield_fs = 0;
    }
    // Kernel APCs queued to it by another thread: delivered first, below
    // APC_LEVEL, as the APC interrupt takes them (it then goes on where it was).
    if (sys.hle_heap.kernel_apcs.count(sys.exec->ctx.fs_base) && xbe::hle_irql(*sys.exec, sys.exec->ctx.fs_base) < 1) {
        Executor& e = *sys.exec;
        const uint32_t esp = e.ctx.gp[GP_ESP] - 4, pa = xbe::hle_ram_pa(e.ctx, esp);
        if (pa + 4 <= e.ram_size) {
            memcpy(e.phys + pa, &e.ctx.eip, 4);
            e.ctx.gp[GP_ESP] = esp;
            if (!xbe::hle_deliver_kernel_apc(e, sys.hle_heap)) e.ctx.gp[GP_ESP] = esp + 4;
        }
    }
    // The power button: the shutdown runs in this thread (it does not come back).
    if (sys.hle_heap.shutdown_requested && !sys.hle_heap.shutdown_started)
        xbe::hle_begin_shutdown(*sys.exec, sys.hle_heap);
    sys.hle_heap.wait_retry = false;
    sys.hle_heap.wait_alertable = false;
    sys.hle_heap.waits_done = 0;
    sys.hle_heap.yield_step = false;
    sys.hle_heap.irql_exit = false;
    sys.hle_heap.priority_exit = false;
    sys.hle_heap.readied.clear();   // (the ISRs' and DPCs': the choice above saw them)
    const uint64_t step_start_time = sys.hw->device_time;
    const bool was_blocked = sys.waiting.count(sys.exec->ctx.fs_base) != 0;
    if (was_blocked) hle_apply_unwait_boost(sys, cur);
    // (or a read of a drive completes: its reader may preempt)
    sys.run_end_at = sys.threads.size() > 1 ? std::min(step_start_time + (uint64_t)std::max<int64_t>(sys.threads[cur].quantum, 1),
                                                       sys.hle_heap.next_read_ready(step_start_time))
                                            : ~0ull;
    const RunExit ran_to = sys.exec->run(sys.exec->ctx.eip, max_steps);
    sys.run_end_at = ~0ull;
    // A thread that yielded in a kernel call (a zero sleep, NtYieldExecution)
    // is polling, as one the spin heuristics yielded.
    const RunExit why = ran_to == RunExit::halted && sys.hle_heap.yield_step ? RunExit::yielded : ran_to;

    // Deadlock breaker: when the runnable threads have kept retrying waits
    // (or spinning, like a main thread parked in `jmp $`) for DEADLOCK_TICKS
    // of device time (1 s) and nothing got signaled, release the wait of
    // the first thread that waits with no timeout (the main thread, when it
    // waits).  A safety net only: the devices signal their events (vblank,
    // GPU, audio) through the ISRs and DPCs.  It used to release a wait after
    // a few failed retries (2 per thread, about 1 ms each), sooner than a
    // frame: D3D's vblank wait (Kabuki Warriors, Gauntlet Dark Legacy) and
    // push buffer wait (Gunvalkyrie) were released before the vblank or
    // the GPU signaled them, hundreds of times in 30 s, and Smashing Drive's
    // 1 s sleep at boot ended after 4 ms.
    // A thread blocked in a wait runs almost no instructions, and device time
    // only advances with executed instructions: advance it by about 1 ms
    // (716 device ticks, see hw_tick_callback) per blocked step, so sleeps
    // and timeouts end and vblanks keep coming while every thread waits.
    // The same when a spin heuristic yielded: the guest is polling for
    // something (a DSP, a timer, the GPU) that only device time brings.
    // A thread that spins on the GPU (D3D waiting for a push buffer
    // semaphore or a fence) sees the GPU's progress only once the pusher
    // has run, and the pusher otherwise runs once per scheduler step: each
    // wait then cost a step of every thread (Smashing Drive, waiting once per
    // draw, drew about a frame a second).  The GPU works alongside the CPU
    // on hardware, so the pusher runs now; when it consumed push buffer the
    // spinning thread goes on in the next step, without the blocked-step
    // time advance, up to GPU_WAIT_RUN_TICKS of device time (about 10 ms,
    // a choice, not a hardware quantum) before the next thread's turn.
    // Each such round costs GPU_ROUND_TICKS of device time (about 0.1 ms;
    // a stand-in for the GPU's work, as GPU_TRAP_TICKS above, not a GPU
    // timing model): the spin's own few ticks alone let no time pass while
    // the GPU rendered, and the GPU_WAIT_RUN_TICKS limit, which counts
    // device time, never gave the other threads their turn.
    bool gpu_progress = false;
    if (why == RunExit::yielded && !sys.hle_heap.wait_retry) {
        const uint32_t get = nv.pfifo_regs[pfifo::CACHE1_DMA_GET / 4];
        if (get != nv.pfifo_regs[pfifo::CACHE1_DMA_PUT / 4]) {
            if (nv.pusher_input) {
                // The lag model (XERMU_GPU_MODEL=lag): the pusher ran at the
                // kick; device time passes up to the commit of its effects.
                const uint64_t now = sys.hw->device_time;
                if (nv.lag_next_due != ~0ull && nv.lag_next_due > now) advance(nv.lag_next_due - now, 1u << 3);
            } else {
                nv.resume_fifo(systems::xbox::Nv2aS0Stats::HLE_YIELD);
            }
            gpu_progress = nv.pfifo_regs[pfifo::CACHE1_DMA_GET / 4] != get;
        }
    }
    constexpr uint64_t GPU_WAIT_RUN_TICKS = 7160, GPU_ROUND_TICKS = 72, DEADLOCK_TICKS = DEVICE_TICKS_PER_SECOND;
    if (gpu_progress && !nv.pusher_input) advance(GPU_ROUND_TICKS, 1u << 3);
    const uint64_t ran = sys.hw->device_time - step_start_time;
    uint64_t blocked_ticks = 0;   // the time a blocked thread let pass (not charged to its quantum)
    const bool keep_running = gpu_progress && sys.gpu_wait_run_ticks + ran < GPU_WAIT_RUN_TICKS;
    sys.gpu_wait_run_ticks = keep_running ? sys.gpu_wait_run_ticks + ran : 0;
    if (sys.hle_heap.wait_retry || (why == RunExit::yielded && !keep_running)) {
        // Up to a read of the title media's device time, so that it
        // completes on time (drive timing; none with instant IDE timing).
        uint64_t ticks = 716;
        if (const uint64_t at = sys.hle_heap.next_read_ready(sys.hw->device_time); at != ~0ull)
            ticks = std::min<uint64_t>(ticks, at - sys.hw->device_time);
        advance(ticks);
        if (sys.hle_heap.wait_retry) blocked_ticks = ticks;
    }
    // KeStallExecutionProcessor: the thread busy-waits; the time up to its
    // end passes now, or up to an interrupt (taken in the next step's
    // interrupt phase, then the stall goes on), and the thread keeps the
    // processor.
    const bool stalled = sys.hle_heap.stall_ticks != 0;
    if (stalled) {
        const uint64_t ticks = sys.hle_heap.stall_ticks;
        sys.hle_heap.stall_ticks = 0;
        advance(ticks);
    }
    if (sys.hle_heap.wait_retry) sys.waiting.insert(sys.exec->ctx.fs_base);
    else if (why != RunExit::yielded) sys.waiting.erase(sys.exec->ctx.fs_base);
    if (sys.hle_heap.sync_progress || sys.hle_heap.next_read_ready(sys.hw->device_time) != ~0ull) {
        sys.quiet_since = ~0ull;   // (a read in the drive completes: not a deadlock)
    } else if (sys.hle_heap.wait_retry) {
        if (sys.quiet_since == ~0ull) sys.quiet_since = step_start_time;
        if (sys.hw->device_time - sys.quiet_since >= DEADLOCK_TICKS) {
            for (int i = 0; i < (int)sys.threads.size(); ++i) {
                uint32_t fs = (i == cur) ? sys.exec->ctx.fs_base : sys.threads[i].fs_base;
                if (sys.runnable(i) && sys.waiting.count(fs) && !sys.hle_heap.wait_deadline.count(fs)) {
                    sys.hle_heap.wake_fs = fs;
                    xlog::print(xlog::Level::warning, "[sched] every thread waited %.1f s with nothing signaled: "
                                "the wait of thread fs=%08X is released\n",
                                (double)(sys.hw->device_time - sys.quiet_since) / DEVICE_TICKS_PER_SECOND, fs);
                    break;
                }
            }
            sys.quiet_since = ~0ull;
        }
    } else if (why != RunExit::yielded) {
        sys.quiet_since = ~0ull;   // a thread did real work
    }
    if (sys.hle_heap.sync_progress) ++sys.signal_gen;
    sys.hle_heap.sync_progress = false;
    sys.threads[cur].blocked_gen = sys.hle_heap.wait_retry ? sys.signal_gen : ~0ull;
    sys.threads[cur].alertable = sys.hle_heap.wait_retry && sys.hle_heap.wait_alertable;
    sys.threads[cur].last_run = sys.hw->device_time;
    sys.last_ran = cur;
    // A thread whose run the step limit or an interrupt ended runs on to
    // the end of its quantum while no thread of a higher priority is ready.
    const bool quantum_ended =
        hle_charge_quantum(sys, cur, sys.hw->device_time - step_start_time - blocked_ticks, sys.hle_heap.waits_done, was_blocked);
    const bool quantum_left = !quantum_ended && (why == RunExit::step_limit || why == RunExit::exit_requested);
    // A thread a resume released preempts the resuming thread only when
    // its priority is higher, as NT readies a thread: otherwise the caller
    // keeps the processor (Xbox kernel test suite, KeSuspendThread and
    // KeResumeThread; Kabuki Warriors' worker has the higher priority).
    bool resumer_keeps = false;
    if (const uint32_t h = sys.hle_heap.resume_handle)
        for (int i = 0; i < (int)sys.threads.size(); ++i)
            if (sys.threads[i].alive && sys.threads[i].handle == h) {
                if (hle_thread_priority(sys, i) <= hle_thread_priority(sys, cur)) {
                    sys.hle_heap.resume_handle = 0;
                    resumer_keeps = true;
                }
                break;
            }
    // A thread at DISPATCH_LEVEL or above runs on (no thread preempts it),
    // unless it waits.
    sys.last_ran_raised = !sys.hle_heap.wait_retry && xbe::hle_irql(*sys.exec, sys.exec->ctx.fs_base) >= 2;
    // Likewise a thread a signal readied (see XbeHeap::readied).
    bool waker_keeps = false;
    if (!sys.hle_heap.readied.empty()) {
        int top = -1;
        for (int i = 0; i < (int)sys.threads.size(); ++i)
            if (i != cur && std::find(sys.hle_heap.readied.begin(), sys.hle_heap.readied.end(), sys.threads[i].fs_base) !=
                                sys.hle_heap.readied.end())
                top = std::max(top, hle_thread_priority(sys, i));
        waker_keeps = top <= hle_thread_priority(sys, cur);
        sys.hle_heap.readied.clear();
    }
    sys.last_ran_keeps = keep_running || stalled || sys.timer_exit || sys.hle_heap.irql_exit ||
                         sys.hle_heap.priority_exit || sys.last_ran_raised ||
                         resumer_keeps || waker_keeps || quantum_left;
    if (quantum_left) sys.preempted = cur;
    else if (sys.preempted == cur) sys.preempted = -1;
    sys.timer_exit = false;
    sys.hle_heap.irql_exit = false;
    sys.hle_heap.priority_exit = false;

    // Save back
    sys.save_thread(cur);

    // --- The console powered off (HalInitiateShutdown, the power button),
    //     or stopped on an exception nothing handled (a bug check) ---
    if (sys.hle_heap.powered_off || sys.hle_heap.seh_parked.fatal.load(std::memory_order_acquire)) {
        sys.running = false;
        return false;
    }

    // --- Check for error stops ---
    const StopReason sr = sys.exec->ctx.stop_reason;
    if (sr == StopReason::invalid_opcode || sr == StopReason::divide_error) {
        sys.running = false;
        return false;
    }

    // --- Check for permanent halt (thread exit) ---
    uint32_t eip = sys.exec->ctx.eip;
    bool real_halt = sys.exec->ctx.halted &&
        (eip == 0xFFFFFFFF ||
         eip == xbe::hle_stub_addr(xbe::ORD_HalReturnToFirmware));

    if (real_halt) {
        // The stack goes back at exit. The KPCR companion stays until all
        // object references are gone and another FS is restored below.
        sys.threads[cur].alive = false;
        sys.waiting.erase(sys.threads[cur].fs_base);
        sys.hle_heap.sys_release(*sys.exec, sys.threads[cur].stack);
        sys.hle_heap.signal_thread_object(sys.exec->phys, sys.exec->ram_size, sys.threads[cur].handle);
        xlog::print(xlog::Level::info, "[sched] Thread %d exited (EIP=%08X)\n", cur, eip);

        // A relaunch (HalReturnToFirmware with a launch path) reboots the
        // whole console, not just the calling thread: the title's other
        // threads stop with it.  Running them on kept the machine alive and
        // the relaunch was never followed (Namco Museum 50th's shell
        // launching Namco50.xbe).
        if (sys.hle_heap.relaunch.pending) {
            sys.running = false;
            return false;
        }

        // Promote any threads that were queued during this execution
        promote_pending();

        // Switch to next alive thread
        int next = sys.next_alive_thread(cur);
        if (next < 0) {
            // No threads left
            sys.running = false;
            return false;
        }
        sys.current_thread = next;
        sys.restore_thread(next);
        sys.hle_heap.reap_thread_kpcr(*sys.exec);
        return true;
    }

    // --- Yield (spin-wait or max_steps exhausted): switch to next thread ---
    if (!keep_running && (sys.exec->ctx.halted || why == RunExit::yielded || sys.threads.size() > 1)) {
        int next = sys.next_alive_thread(cur);
        // A thread NtResumeThread just released runs next (see there).
        if (const uint32_t h = sys.hle_heap.resume_handle) {
            sys.hle_heap.resume_handle = 0;
            for (int i = 0; i < (int)sys.threads.size(); ++i)
                if (sys.threads[i].alive && sys.threads[i].handle == h && sys.runnable(i)) { next = i; break; }
        }
        if (next >= 0 && next != cur) {
            sys.current_thread = next;
            // Context for `next` will be restored on the next run_step call
        }
    }

    // Check for bad jump (the kernel image and other RAM aliases are fine)
    if (unpaged_alias(sys.exec->ctx, eip) >= sys.exec->ram_size && eip < 0xF0000000u) {
        sys.running = false;
        return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// boot_nboxkrnl — boot a nboxkrnl PE binary with full host-side support.
//
// Sets up Xbox hardware, host I/O ports (0x200-0x210), async file I/O,
// disk partitions, EEPROM keys, loads the kernel PE, configures page tables
// and CPU state, and returns with sys.entry_eip set to KernelEntry.
// ---------------------------------------------------------------------------

struct NboxkrnlState {
    nboxkrnl::HostState    host;
    nboxkrnl::IoSystem     io;
    nboxkrnl::KeyConfig    keys;
};

inline bool boot_nboxkrnl_system(XboxSystem& sys, const BootConfig& cfg,
                                 NboxkrnlState& nbox,
                                 std::function<void(const char*)> log = nullptr)
{
    if (!apply_ram_size(*sys.exec, cfg.options)) {
        xlog::print(xlog::Level::error, "[boot] unsupported RAM size %u MB\n", cfg.options.ram_size >> 20);
        return false;
    }
    auto say = [&](const char* msg) { if (log) log(msg); else xlog::print(xlog::Level::info, "%s\n", msg); };

    // ---- Xbox hardware (MMIO, PIC, PIT, SMBus, NV2A, etc.) ----
    sys.hw = xbox_setup(*sys.exec, cfg.options);

    // ---- Keys ----
    nbox.keys = nboxkrnl::default_keys();
    char kmsg[256];
    snprintf(kmsg, sizeof(kmsg), "[nboxkrnl] keys: %s",
             nbox.keys.is_zero() ? "zero (unencrypted EEPROM)" : "loaded from file");
    say(kmsg);

    // ---- Paths (set up partitions, XBE path) + I/O system ----
    if (!nboxkrnl::setup_paths(nbox.host, nbox.io, cfg.xbe_path.c_str())) {
        say("[nboxkrnl] path setup failed");
        return false;
    }

    // Initialize the I/O system (sets exec pointer, starts worker thread).
    // Game patches for the XBEs it opens from the DVD device (game_patch_boot.hpp).
    nbox.io.xbe_patcher = [](const std::string& name, std::vector<uint8_t>& bytes) {
        return apply_game_patches(bytes, name, [](const char* m) { xlog::print(xlog::Level::info, "%s\n", m); }) > 0;
    };
    nbox.io.init(sys.exec.get(), nbox.io.dvd_dir, nbox.io.hdd_dir);

    // ---- Host I/O ports ----
    nbox.host.exec = sys.exec.get();
    nbox.host.io   = &nbox.io;
    nbox.host.device_clock = &sys.hw->device_time;   // the ACPI time = the PM timer's count
    nboxkrnl::register_host_ports(*sys.exec, nbox.host);

    // ---- Load kernel PE ----
    nboxkrnl::BootConfig bcfg;
    bcfg.kernel_pe_path = cfg.kernel_path.c_str();
    bcfg.input_path     = cfg.xbe_path.c_str();
    bcfg.keys           = nbox.keys.data;

    uint32_t entry = nboxkrnl::boot_nboxkrnl(*sys.exec, bcfg);
    if (!entry) {
        say("[nboxkrnl] boot failed — could not load kernel PE");
        return false;
    }

    sys.entry_eip = entry;
    sys.exec->ctx.eip = entry;   // Set EIP so the first run() call starts here.
    sys.running   = true;

    snprintf(kmsg, sizeof(kmsg), "[nboxkrnl] boot ready — EIP=0x%08X ESP=0x%08X CR3=0x%08X",
             entry, sys.exec->ctx.gp[GP_ESP], sys.exec->ctx.cr3);
    say(kmsg);

    return true;
}

// ---------------------------------------------------------------------------
// auto_boot — try boot methods in priority order:
//   1. nboxkrnl (if nboxkrnl_path + xbe_path present)
//   2. BIOS LLE (if bios_path present)
//   3. HLE      (if xbe_path present)
// Returns the mode that succeeded, or None.
// The caller owns `nbox` and must keep it alive for nboxkrnl mode.
// ---------------------------------------------------------------------------
inline BootMode auto_boot(XboxSystem& sys, BootConfig& cfg,
                          NboxkrnlState& nbox,
                          std::function<void(const char*)> log = nullptr)
{
    auto say = [&](const char* msg) { if (log) log(msg); else xlog::print(xlog::Level::info, "%s\n", msg); };

    // 1. nboxkrnl — preferred
    if (!cfg.nboxkrnl_path.empty() && !cfg.xbe_path.empty()) {
        say("[auto] trying nboxkrnl boot...");
        // boot_nboxkrnl_system uses cfg.kernel_path for the PE path
        std::string saved_kernel = cfg.kernel_path;
        cfg.kernel_path = cfg.nboxkrnl_path;
        if (boot_nboxkrnl_system(sys, cfg, nbox, log)) {
            cfg.kernel_path = saved_kernel;
            return BootMode::Nboxkrnl;
        }
        cfg.kernel_path = saved_kernel;
        say("[auto] nboxkrnl boot failed, trying next...");
    }

    // 2. BIOS LLE
    if (!cfg.bios_path.empty()) {
        say("[auto] trying BIOS LLE boot...");
        if (boot_lle(sys, cfg, log))
            return BootMode::Lle;
        say("[auto] BIOS LLE boot failed, trying next...");
    }

    // 3. HLE fallback (an XBE, or an XISO alone: its default.xbe)
    if (!cfg.xbe_path.empty() || !cfg.xiso_path.empty()) {
        say("[auto] trying HLE boot...");
        if (boot_hle(sys, cfg, log))
            return BootMode::Hle;
        say("[auto] HLE boot failed");
    }

    return BootMode::None;
}

} // namespace systems::xbox
