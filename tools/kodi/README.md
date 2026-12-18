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

Choose a fresh directory for every run. Omit --run for staging and a source audit only. The probe checks extracted bytes and reads retail XBE imports. A dispatch entry can still be incomplete. Compare the runtime and XBE hashes between runs. The runtime hash covers the EXE only. The watchdog allows ten additional seconds and can terminate the launched process tree.

Headless mode uses a private Partition1, 64 MiB, a 24 guest-second limit, PNG captures and a RAM framebuffer fallback. Check runtime.log and report.json for the end reason, guest EIP and GPU counters. Repeat --trace-pc HEX to log guest address hits. Use --input-script C:\private\pad.txt for scripted controls, for example two lines containing 12000:down:150 and 16000:up:150. Use --window instead for interactive testing with the runtime's normal controller settings. That mode may use existing frontend preferences and skips the headless capture checks. Increase --seconds for an interactive session.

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
