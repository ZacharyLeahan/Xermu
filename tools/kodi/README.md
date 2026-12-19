# Private Kodi XBE debugging on Windows

Use Python 3.10+ from the repository root. Build the runtime from this branch or unpack the entire Windows artifact from its Kodi Windows runtime workflow. CI only builds public source. Keep the ZIP, extracted files, linker outputs, logs and frames outside all checkouts. Use a trusted ZIP containing KodiOmega/default.xbe and supply its known SHA-256 independently.

```powershell
python -B tools/kodi/test_probe.py
$zip = 'C:\private\release.zip'
$sha = 'replace-with-expected-sha256'
$exe = 'C:\runtimes\Xermu.exe'
$out = 'C:\private\run-001'
python -B tools/kodi/probe.py $zip $sha $out --run $exe --seconds 90
Get-Content "$out\report.json"
```

Choose a fresh directory for every run. Omit --run for staging and a source audit only. The probe checks extracted bytes and reads retail XBE imports. A dispatch entry can still be incomplete. Compare the runtime and XBE hashes between runs. The runtime hash covers the EXE only. The watchdog allows ten additional seconds and terminates only its direct child. Add `--stall-seconds 75` in headless mode to flag a gap between PNG captures including startup. Unchanged frames can be valid and this check cannot detect every deadlock.

Headless mode uses a private Partition1, 64 MiB, a 24 guest-second limit, PNG captures and a RAM framebuffer fallback. Check runtime.log and report.json for the end reason, guest EIP and GPU counters. Repeat --trace-pc HEX to log guest address hits. Use --input-script C:\private\pad.txt for scripted controls, for example two lines containing 12000:down:150 and 16000:up:150. Use --window instead for interactive testing with the runtime's normal controller settings. The window uses a fresh xermu.ini with 64 MiB RAM and skips the headless capture checks. Add --window-frame N for a single frontend screenshot after N host frames and automatic exit. Increase --seconds for an interactive session.

Exit 1 indicates a runtime failure or watchdog stop, 2 indicates missing capture evidence or an unexpected headless stop. A zero exit never certifies Home. Inspect the images for readable text and repeat a controller movement to check that focus changes and returns. Compare against the same release on hardware.

## Repeat the Home navigation test

Use a fresh output directory with the same ZIP, hash and runtime as above.
The launcher sets XERMU_PAD_720=1 to read 3072 bytes per 720-pixel row
on the Beta 2 skin. Use --original-pitch for a negative control.
The optional check requires Pillow and the original English menu layout.

```powershell
$out = 'C:\private\nav-001'
python -B tools/kodi/probe.py $zip $sha $out --run $exe --input-script tools/kodi/nav.txt
python -B tools/kodi/check_focus.py $out
```

The two scripted presses occur at 12 and 18 guest seconds. Inspect the PNGs
at 10, 16 and 22 seconds for readable labels and the Watch prompt. The check
samples highlight color and cannot verify text, physical input or playback.

## Resolve a guest code address

Add `--symbols C:\private\xbmc C:\private\matching.map` to the launch command for automatic final headless EIP lookup in report.json.

Use the original pre-conversion PE and its matching LLD map. Replace the sample address with a guest PC from your log.

```powershell
python -B tools/kodi/symbolize.py "$out\hdd\Partition1\Apps\KodiOmega\default.xbe" C:\private\xbmc C:\private\matching.map 0x123456
```

The resolver checks PE code bytes against the XBE and looks for the entry point in the map. Results are nearest symbols. Confirm the map comes from the same link and verify suspected callers against disassembly.

## Local guest debugger

Build the modified Xermu first. Older builds ignore interactive controls and
can log guest traces in headless mode only. These examples assume a private
pre-conversion PE and matching LLD map. If a trusted JSON sidecar has exact
hex PC keys and [filename, line, snippet] values, add --lines FILE to both
commands. With a matching sidecar, replace --trace-pc 2e9870 with
--break-line InputManager.cpp:123. This resolves every mapped address on
the requested line. This cannot establish lines for arbitrary optimized code.

~~~powershell
$pe = 'C:\private\xbmc'
$map = 'C:\private\matching.map'
$env:XERMU_BREAK_STACK = '48'
$env:XERMU_BREAK_MEM = '*esp+4:18'
python -B tools/kodi/probe.py $zip $sha $out --run $exe --seconds 600 --window --symbols $pe $map --interactive --trace-pc 2e9870
~~~

From a second shell in the same checkout after runtime.log appears, run
`python -B tools/kodi/client.py $out $pe $map` with the same paths. Focus
the game and press Down. The Beta 2 address is CInputManager::OnKey.
At the prompt use `threads`, `mem 2e9870`, `step` or `continue`. The emulator
consumes a local guest.cmd.txt command in this fresh directory and resumes
automatically after two minutes per stop. The launcher's wall timeout still
applies. Only two hits per address are enabled by the launcher. Step stops
at the next dispatched instruction and can cross an interrupt or a thread
switch. For deterministic tests replace --window with --input-script
tools/kodi/nav.txt and add `--commands threads "mem 2e9870" step continue`
to the client. On exit inspect debug.json for guest exception contexts,
thread waits, raw registers, stack-top candidates and bounded EBP chains.
A stack-top candidate is a return address only at a matching call boundary.
Set XERMU_WATCH to a guest hex address and byte count (e.g. 123400:4)
to log selected stores. This is page-based and can miss later stores in a
trace. Check source before interpreting a write as corruption.

To exercise guest fault handling with the private Beta 2 build in a new
output directory, use the following command. This deliberately nulls the
first CKey argument in disposable guest stack memory once. It leaves the
disk image unchanged. The guard checks for guest bytes 39 47 04
and EDI zero at OnKey+0x12. This means the guest is about to compare a
dword at VA 4. HLE can read low RAM without raising a CPU exception.
A fault test pass means the guard saw the invalid access. Run the same
command with --guard-key instead of --test-null-key for a clean control
with the first two OnKey events instrumented. This targeted check cannot
detect arbitrary invalid pointers or memory corruption.
Check report.json and debug.json separately for exit and wait details.

~~~powershell
python -B tools/kodi/probe.py $zip $sha $out --run $exe --seconds 180 --symbols $pe $map --input-script tools/kodi/nav.txt --test-null-key
~~~

A second controlled exercise uses a real guest division instruction to
validate the pre-exception snapshot even on HLE builds allowing low-memory
reads. Run the command below in a fresh directory. The probe verifies the
matching division symbol, and the runtime checks for DIV ECX before
replacing its nonzero divisor once. No guest code bytes change. Expected
guest status is 0xC0000094 at ___divdi3+0xe6. The exercise exits zero when
the injected fault and the guest context are present. In ordinary runs
unhandled guest exceptions cause probe failure even if Xermu exits zero.

~~~powershell
python -B tools/kodi/probe.py $zip $sha $out --run $exe --seconds 180 --symbols $pe $map --test-divide
~~~

Use --window --hold-down --window-frame 5300 for a scripted keyboard test
of the live window. This can cycle through several menu items depending
on guest speed. Omit the last two options for physical gamepad use.

## Diagnostic options

For a long headless run use --guest-seconds to set device time and --seconds for a separate host budget. Set XERMU_MEMORY_STATS=1 to log free physical bytes, virtual memory committed/reserved bytes and the region count at progress intervals. Region-level counters cannot establish whether the application's heap has leaked objects.

The same option emits `[thread-memory]` allocation/reclamation counts and
the numbers of object-owned, retired and conservatively pinned KPCR mappings.
The KPCR contains a second guest KTHREAD; references through
`NtCurrentThread()` and ordinary thread handles share ownership. A terminated
thread's mapping is not reused until its last object reference is released
and the CPU has switched away from its FS. The last exiting thread therefore
keeps its active mapping until machine teardown. TLS lives on the separately
released kernel stack, not in the reclaimed KPCR.
Queued kernel APC rundown, owned-mutant abandonment, queue unlinking and
unfinished I/O/SEH teardown are not implemented by this reclamation path:
these cases retain the KPCR and log a warning. This is not proof of complete
NT thread rundown. Native `test_hle_objects` covers repeated create/exit/close,
pointer and duplicate-handle lifetimes, raw KTHREAD waits, exit notifications,
active-FS protection, APC retention and failed object-allocation rollback.

With matching private symbols, --memmove-limit 67108864 observes the Beta 2 cdecl entry and records calls whose unsigned byte count reaches the threshold. The report includes observed count, maximum, unreadable arguments and threshold hits. --trace-limit controls how many findings are logged before tracing stops, default 2. To check that the guard is active, use --memmove-limit 1 on a fresh session. Normal small copies then produce a deliberate nonzero probe result. Inspect debug.json for caller return, source, destination, length and saved frames.

For a host stall use --host-gdb with a trusted path to GDB and --snapshot-seconds 30. After one gap in headless captures the probe attaches to its own direct child, records host-threads.txt and detaches. Startup and renderer shutdown can trigger this even without a deadlock. The snapshot pauses the process briefly. For a guest fault, inspect debug.json instead.

For hotplug testing use --window --pad-only to route port 1 to gamepad1. Default auto routing keeps port 1 attached for keyboard input during gamepad removal. A physical test still needs SDL disconnect and reconnect evidence, guest-side device state and confirmed menu interaction.

For bounded attribution use --memmove-jobs to count two Beta 2 JobManager call sites or pass up to two --memmove-return hex addresses from direct near calls. Counts refer to observed return addresses at cdecl function entry. The default threshold is 64 MiB when either option is used. The threshold trace budget still applies. src_plus16 means source is exactly 16 bytes above destination. dst_plus16 is the reverse. size16 counts copies whose length is 16 bytes. A zero call count cannot establish a displacement. Approximate source context requires a matching returns.json adjacent to the supplied line file and is labeled separately. Use the same script and settings to compare runs.

Use --stall-threads with headless --run and --symbols to request HLE evidence after two guest seconds without a CRTC start-address change following initial flips. The probe reports exit 4 for review even if the runtime exits 0. Static content can stop flipping. Correlate input, expected focus, fresh capture hashes and thread readiness. Snapshots back off exponentially and stop at eight per run. since_ms is guest time since the thread last ran. Stack candidates are filtered words from each thread stack. They are not an unwind. Monitoring leaves scheduling policy unchanged.
