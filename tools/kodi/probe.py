"""Audit a trusted retail Kodi Omega ZIP and optionally run a private Windows trial."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zipfile
import time

ROOT = Path(__file__).resolve().parents[2]


def retail_imports(image):
    def word(i):
        return struct.unpack_from('<I', image, i)[0]
    if image[:4] != b'XBEH':
        raise ValueError('Missing XBE header')
    base = word(0x104)
    table = word(0x120) - base
    address = word(0x158) ^ 0x5B6D40B6
    if address % 4 or table < 0 or table + word(0x11c)*56 > len(image):
        raise ValueError('Invalid section or import table')
    for i in range(word(0x11c)):
        section = table + 56*i
        offset = address - word(section+4)
        length = min(word(section+8), word(section+16))
        start = word(section+12)
        if not 0 <= offset < length or start + length > len(image):
            continue
        imports = []
        for pos in range(start+offset, start+length-3, 4):
            entry = word(pos)
            if not entry and imports:
                return imports
            if entry <= 0x80000000:
                break
            imports.append(entry & 0x7fffffff)
    raise ValueError('Invalid retail kernel imports')


def stage(archive, expected, out):
    data = archive.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected.lower():
        raise ValueError('Archive checksum mismatch')
    title = out / 'hdd/Partition1/Apps/KodiOmega'
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    count = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for member in z.infolist():
            if not member.filename.startswith('KodiOmega/') or member.is_dir():
                continue
            parts = member.filename.split('/')[1:]
            if any(not p or p in ('.', '..') or '\\' in p or ':' in p for p in parts):
                raise ValueError('Invalid title path')
            target = title.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            content = z.read(member)
            with target.open('xb') as stream:
                stream.write(content)
            if content != target.read_bytes():
                raise ValueError('Title file verification failed')
            count += 1
    image = (title/'default.xbe').read_bytes()
    if (digest == '3bd0af54d89f998c284ef93240b340921ddae53969406f6cc802fa99dc877cf7'
            and hashlib.sha256(image).hexdigest() != '7017955ec2968eeeac58a9fdd088f105a23647f57270fd12aa6a83ab91ce1b5e'):
        raise ValueError('Beta 2 executable checksum mismatch')
    imports = retail_imports(image)
    return dict(zip_sha256=digest, xbe_sha256=hashlib.sha256(image).hexdigest(),
                files=count, imports=len(imports), source=audit(imports), executed=False)


def audit(imports):
    source = (ROOT/'src/systems/microsoft/xbox/hle/hle_kernel.hpp').read_text(encoding='utf-8')
    names = {int(v): k for k, v in re.findall(r'^\s*ORD_(\w+)\s*=\s*(\d+)\s*[,}]', source, re.M)}
    cases = set(re.findall(r'^\s*case\s+ORD_(\w+)\s*:', source, re.M))
    if len(names) < 100:
        raise ValueError('Unrecognized HLE ordinal format')
    result = {str(k): names[k] if names.get(k) in cases else 'review' for k in imports}
    ext = (ROOT/'src/systems/microsoft/xbox/hle/hle_ext.hpp').read_text(encoding='utf-8')
    for k in imports:
        data = re.search(rf'^\s*case {k}:\s*return KDATA_(\w+)\(', source, re.M)
        handler = re.search(rf'^\s*case {k}:\s*\{{?\s*//[^\n]*?\b(\w+)\(', ext, re.M)
        if data or handler:
            result[str(k)] = (data or handler).group(1)
    return result


def diagnostics(log):
    results = re.findall(r'\[capture\] RESULT ([^\r\n]+)', log)
    if not results:
        return {'result': {}}
    return {'result': dict(re.findall(r'(\w+)=(\S+)', results[-1]))}


def source_points(line_map, requests, index):
    result = []
    for req in requests:
        name, number = req.rsplit(':', 1)
        matches = sorted(int(addr, 16) for addr, row in line_map.items()
                         if row[:2] == [name, int(number)] and index[1][0] <= int(addr, 16) < index[0])
        if not matches:
            raise ValueError(f'No matching code address for {req}')
        result.extend(matches)
    return list(dict.fromkeys(result))


JOB_RETURNS = (0x56895f, 0x568cef)


def copy_sites(log, index, lines, returns=None):
    from symbolize import resolve
    result = {}
    for match in re.finditer(r'\[copy-site\] ret=([0-9A-F]{8}) ((?:\w+=\d+ ?)+)', log):
        address = int(match[1], 16)
        row = dict((k,int(v)) for k,v in re.findall(r'(\w+)=(\d+)',match[2]))
        if not {'calls','src_plus16','dst_plus16','size16','nonmultiple16','max'} <= row.keys():
            continue
        row['symbol'] = resolve(index, address)
        row['call_pc'] = hex(address - 5)
        if lines and row['call_pc'] in lines:
            row['call_source'] = lines[row['call_pc']]
        context = (returns or {}).get(hex(address))
        if (context and context.get('symbol') == row['symbol'] and context.get('call') == row['call_pc']
                and context.get('target') == '0x9db9d0' and context.get('exact') is False):
            row['approximate_context'] = context
        result[hex(address)] = row
    return result


def host_snapshot(proc, debugger, out):
    """Inspect only this probe's direct child, preserving the guest report."""
    if proc.poll() is not None:
        return 'already exited'
    command = [str(debugger), '-nx', '-batch', '-iex', 'set auto-load off',
               '-iex', 'set debuginfod enabled off', '-ex', f'attach {proc.pid}',
               '-ex', 'thread apply all bt 32', '-ex', 'detach']
    path = out/'host-threads.txt'
    try:
        with path.open('xb') as stream:
            result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f'failed: {exc}'
    return 'captured' if result.returncode == 0 and b'Thread ' in path.read_bytes() else 'failed'


def manual_snapshot(proc, debugger, out, report):
    request = out/'host-threads.request'
    if 'host_snapshot' not in report and request.is_file():
        report['host_snapshot'] = dict(trigger='manual', status=host_snapshot(proc, debugger, out))
        print('Host snapshot', report['host_snapshot']['status'], out/'host-threads.txt', flush=True)


def trial(args, report):
    out = args.out.resolve()
    title = out/'hdd/Partition1/Apps/KodiOmega/default.xbe'
    exe = args.run.resolve(strict=True)
    report['runtime_sha256'] = hashlib.sha256(exe.read_bytes()).hexdigest()
    index = None
    if args.symbols:
        from symbolize import symbols
        pe, link_map = args.symbols
        index = symbols(title.read_bytes(), pe.read_bytes(), link_map)
    tmp = out/'tmp'
    tmp.mkdir()
    env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp))
    env.update(XERMU_HDD_DIR=str(out/'hdd'), XERMU_VFS_CACHE=str(out/'cache'), XERMU_LOG='info',
               XERMU_XKERNEL_LAUNCH_PATH=r'\Device\Harddisk0\Partition1\Apps\KodiOmega\default.xbe')
    env['XERMU_PAD_720'] = '0' if args.original_pitch else '1'
    if args.stall_threads:
        env['XERMU_STALL_THREADS'] = '1'
    for option in ('XERMU_CONTROL', 'XERMU_TEST_FAULT', 'XERMU_COPY_ENTRY', 'XERMU_COPY_LIMIT',
                   'XERMU_COPY_RETURN_A', 'XERMU_COPY_RETURN_B'):
        env.pop(option, None)
    if args.break_line:
        args.trace_pc = (args.trace_pc or []) + source_points(json.loads(args.lines.read_text()), args.break_line, index)
        report['breakpoints'] = [hex(pc) for pc in args.trace_pc]
    if args.test_divide:
        from symbolize import resolve
        if '___divdi3+0xe6 ' not in resolve(index, 0xa16d46):
            raise ValueError('Expected the Beta 2 signed division helper')
        env['XERMU_TEST_FAULT'] = 'zero-divisor-once'
        env['XERMU_BREAK_MEM'] = 'a16d46:2'
        env['XERMU_BREAK_STACK'] = '64'
        args.trace_pc = [0xa16d46]
    if args.test_null_key or args.guard_key:
        if not index or 'CInputManager5OnKeyERK4CKey' not in index[2].get(0x2e9870, ('',))[0]:
            raise ValueError('Need the matching Beta 2 OnKey symbol for fault injection')
        if args.test_null_key:
            env['XERMU_TEST_FAULT'] = 'null-key-once'
        env['XERMU_BREAK_MEM'] = '2e9882:3,edi+4:4'
        env['XERMU_BREAK_STACK'] = '64'
        args.trace_pc = [0x2e9870, 0x2e9882]
        report['key_guard'] = True
    if args.interactive:
        env['XERMU_CONTROL'] = '1'
    if args.memmove_limit:
        from symbolize import resolve
        if not resolve(index, 0x9db9d0).startswith('_memmove+0x0 '):
            raise ValueError('Expected the Beta 2 cdecl _memmove entry')
        args.trace_pc = [0x9db9d0]
        if args.memmove_jobs:
            if (report['xbe_sha256'] != '7017955ec2968eeeac58a9fdd088f105a23647f57270fd12aa6a83ab91ce1b5e'
                    or not all('JobManager.cpp.obj' in resolve(index, pc) for pc in JOB_RETURNS)):
                raise ValueError('Expected matching Beta 2 JobManager call sites')
        if args.memmove_return:
            for key, address in zip(('XERMU_COPY_RETURN_A','XERMU_COPY_RETURN_B'), args.memmove_return):
                if not index[1][0] <= address - 5 < address < index[0]:
                    raise ValueError('Copy return must be inside mapped title code')
                env[key] = hex(address)
        env.update(XERMU_COPY_ENTRY='0x9db9d0', XERMU_COPY_LIMIT=str(args.memmove_limit),
                   XERMU_BREAK_STACK='64')
    if args.trace_pc:
        env['XERMU_BREAK'] = ','.join(format(pc, 'x') for pc in args.trace_pc)
        env['XERMU_BREAK_LIMIT'] = str(args.trace_limit)
    cmd = [str(exe), '--config', str(out/'xermu.ini'), '--windowed', '--log-file',
           str(out/'frontend.log'), str(title)]
    if args.window:
        if args.host_gdb:
            (out/'Request host snapshot.cmd').write_text(
                '@echo off\nif not exist "%~dp0report.json" echo request>"%~dp0host-threads.request"\n')
        config = '[system]\nram_mb = 64\n'
        if args.pad_only:
            config += '[input]\nport1 = gamepad1\n'
            report['port1'] = 'gamepad1'
        (out/'xermu.ini').write_text(config)
        if args.hold_down:
            cmd[1:1] = ['--hold-keys', '2']
        if args.window_frame:
            cmd[1:1] = ['--screenshot-ui', str(out/'window.png'), '--screenshot-frames', str(args.window_frame)]
    else:
        cmd = [str(exe), '--headless', '--out', str(out), '--ram', '64',
               '--steps', '1000000', '--capture-every-ms', '2000', '--guest-seconds', str(args.guest_seconds),
               '--progress', '500', '--time-limit', str(args.seconds), '--ramfb']
        if args.input_script:
            cmd.extend(['--input-script', str(args.input_script.resolve())])
        cmd.append(str(title))
    with (out/'runtime.log').open('wb') as log:
        started = time.monotonic()
        report['pusher'] = env.get('XERMU_PUSHER', 'default')
        proc = subprocess.Popen(cmd, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT)
        report.update(executed=True, pid=proc.pid)
        try:
            deadline = time.monotonic() + args.seconds + 10
            last = time.monotonic()
            count = 0
            while proc.poll() is None:
                now = time.monotonic()
                if args.host_gdb and args.window:
                    manual_snapshot(proc, args.host_gdb, out, report)
                elif args.stall_seconds or args.host_gdb:
                    images = len(list(out.glob('guest_*.png')))
                    if images > count:
                        count, last = images, now
                    if (args.host_gdb and 'host_snapshot' not in report
                            and now - last > args.snapshot_seconds):
                        report['host_snapshot'] = dict(gap=round(now-last, 2), images=images,
                            status=host_snapshot(proc, args.host_gdb, out))
                    if args.stall_seconds and now - last > args.stall_seconds:
                        report['stop_reason'] = 'no-new-captures'
                        break
                if now >= deadline:
                    report['stop_reason'] = 'watchdog'
                    break
                time.sleep(0.25)
        except KeyboardInterrupt:
            report['stop_reason'] = 'interrupt'
        finally:
            if proc.poll() is None:
                report['stopped_by_probe'] = True
                proc.kill()
            report['exit_code'] = proc.wait(timeout=10)
            report['process_seconds'] = round(time.monotonic() - started, 3)
    log_path = out/'runtime.log'
    if log_path.exists():
        log = log_path.read_text(errors='replace')
        report.update(diagnostics(log))
        if args.memmove_limit:
            if args.memmove_return:
                nearby = args.lines.with_name('returns.json') if args.lines else None
                report['copy_sites'] = copy_sites(log, index, json.loads(args.lines.read_text()) if args.lines else {},
                    json.loads(nearby.read_text()) if nearby and nearby.is_file() else None)
            summary = re.search(r'\[copy\] calls=(\d+) unreadable=(\d+) large=(\d+) max=(\d+) limit=(\d+)', log)
            if summary:
                report['copy'] = dict(zip(('calls','unreadable','large','max','limit'), map(int, summary.groups())))
        if '[hle] unhandled exception ' in log:
            report['unhandled_exception'] = True
    if index:
        from symbolize import resolve
        from debug_report import save
        report['debug'] = save(out, index, json.loads(args.lines.read_text()) if args.lines else None)
        result = report.get('result', {})
        if result.get('eip'):
            result['symbol'] = resolve(index, int(result['eip'], 16))
    if not args.window:
        print('Capture summary', report.get('result'))
    report['captures'] = sorted(p.name for p in out.glob('*.png'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('sha256')
    parser.add_argument('out', type=Path)
    parser.add_argument('--run', type=Path, help='Trusted Windows Xermu executable')
    parser.add_argument('--seconds', type=int, default=90)
    parser.add_argument('--guest-seconds', type=int, default=24, help='Headless guest time budget')
    parser.add_argument('--trace-limit', type=int, default=2, help='Hits per guest trace PC')
    parser.add_argument('--memmove-limit', type=int, help='Trace _memmove lengths at or above this byte count')
    parser.add_argument('--memmove-jobs', action='store_true', help='Count two Beta 2 JobManager return sites and signed 16-byte displacements')
    parser.add_argument('--memmove-return', type=lambda x: int(x,16), action='append',
                        help='Count calls returning to this hex PC (up to two direct call sites)')
    parser.add_argument('--lines', type=Path, help='Trusted matching PC to source JSON sidecar')
    parser.add_argument('--symbols', nargs=2, type=Path, metavar=('PE', 'MAP'),
                        help='Resolve the final headless EIP using local linker outputs')
    parser.add_argument('--window', action='store_true')
    parser.add_argument('--pad-only', action='store_true', help='Route port 1 to gamepad1 without keyboard fallback')
    parser.add_argument('--hold-down', action='store_true', help='Frontend test only. Hold keyboard D-pad Down')
    parser.add_argument('--window-frame', type=int, help='Capture and exit after this many host frames')
    parser.add_argument('--guard-key', action='store_true', help='Check OnKey+0x12 reads up to --trace-limit')
    parser.add_argument('--test-divide', action='store_true', help='Exercise guest divide by zero in headless mode')
    parser.add_argument('--test-null-key', action='store_true', help='Disposable headless OnKey fault exercise')
    parser.add_argument('--interactive', action='store_true', help='Pause at trace PCs until a local debugger command arrives')
    parser.add_argument('--original-pitch', action='store_true', help='Use the unmodified AV scanout pitch')
    parser.add_argument('--break-line', action='append', metavar='FILE:LINE', help='Trace exact sidecar locations')
    parser.add_argument('--trace-pc', action='append', type=lambda s: int(s, 16))
    parser.add_argument('--input-script', type=Path)
    parser.add_argument('--stall-seconds', type=int, default=0, help='Headless timeout between captures including first frame')
    parser.add_argument('--stall-threads', action='store_true', help='Report scheduling after two guest seconds without a CRTC change')
    parser.add_argument('--host-gdb', type=Path, help='Trusted local GDB for one automatic host thread snapshot')
    parser.add_argument('--snapshot-seconds', type=int, default=30, help='Headless capture gap before the host snapshot')
    args = parser.parse_args()
    if args.stall_threads and (args.window or not args.run or not args.symbols):
        parser.error('Use --stall-threads in headless mode with --run and --symbols')
    if args.memmove_return and (args.memmove_jobs or len(args.memmove_return) > 2):
        parser.error('Specify up to two --memmove-return values or use --memmove-jobs')
    if args.memmove_jobs:
        args.memmove_return = JOB_RETURNS
    if args.memmove_return and args.memmove_limit is None:
        args.memmove_limit = 64 * 1024 * 1024
    if args.host_gdb:
        if (not args.run or args.snapshot_seconds < 1 or not args.host_gdb.is_file()
                or (args.stall_seconds and args.stall_seconds <= args.snapshot_seconds)):
            parser.error('Use --host-gdb with a debugger file, --run and a positive gap below the stall timeout')
        args.host_gdb = args.host_gdb.resolve()
    if args.pad_only and (not args.window or args.hold_down):
        parser.error('Use --pad-only in the window without held keys')
    if not args.run and (args.test_divide or args.test_null_key or args.interactive or args.guard_key):
        parser.error('Debugger exercises require --run')
    if args.stall_seconds < 0 or (args.stall_seconds and args.window):
        parser.error('Capture stall check requires a non-negative headless duration')
    if args.hold_down and not args.window:
        parser.error('Use --hold-down with --window')
    if args.window_frame is not None and (args.window_frame < 1 or not args.window):
        parser.error('Use --window with a positive --window-frame')
    if args.break_line and (not args.lines or not args.symbols or args.test_null_key):
        parser.error('Use --break-line with --lines and --symbols outside fault mode')
    if args.memmove_limit is not None and (not 0 < args.memmove_limit <= 0xffffffff
            or not args.symbols or not args.run or args.window or args.test_divide or args.test_null_key
            or args.guard_key or args.trace_pc or args.break_line or args.interactive):
        parser.error('Use a positive uint32 --memmove-limit alone with headless --run and --symbols')
    if args.test_divide and (args.window or not args.symbols or args.test_null_key or args.guard_key
                             or args.break_line or args.trace_pc or args.interactive):
        parser.error('Use --test-divide with --symbols and no other traces in headless mode')
    if args.guard_key and (args.test_null_key or not args.symbols or args.trace_pc or args.break_line):
        parser.error('Use --guard-key with --symbols and no other trace points')
    if args.test_null_key and (args.window or not args.symbols or not args.input_script or args.interactive or args.trace_pc):
        parser.error('Use --test-null-key with --symbols and --input-script alone in headless mode')
    if args.interactive and not (args.trace_pc or args.break_line):
        parser.error('Set --trace-pc for interactive debugging')
    if args.window and args.input_script:
        parser.error('Use headless mode for scripted inputs')
    if min(args.seconds, args.guest_seconds, args.trace_limit) < 1:
        parser.error('Expected positive durations and trace limit')
    if args.out.resolve().is_relative_to(ROOT):
        parser.error('Keep the private staging directory outside the checkout')
    report = stage(args.archive, args.sha256, args.out)
    print('Verified files', report['files'], 'imports', report['imports'], flush=True)
    print('Review', [k for k, v in report['source'].items() if v in ('stub', 'unknown', 'review')], flush=True)
    try:
        if args.run:
            trial(args, report)
    finally:
        (args.out/'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if args.run:
        if args.test_divide:
            debug = json.loads((args.out/'debug.json').read_text())
            if ('TEST zero divisor' not in (args.out/'runtime.log').read_text(errors='replace')
                    or not any(e['pc'] == '0x00a16d46' and e['kind'] == 'fault' for e in debug['events'])
                    or not any('0xC0000094' in e['message'] for e in debug['exceptions'])
                    or report.get('stopped_by_probe')):
                print('Expected divide exception missing or run interrupted')
                return 3
            print('Controlled guest divide exception captured')
            return 0
        if args.test_null_key:
            debug = json.loads((args.out/'debug.json').read_text())
            if (not debug['guards'] or report.get('stopped_by_probe')
                    or 'TEST injected null key' not in (args.out/'runtime.log').read_text(errors='replace')):
                print('Expected null key guard missing or run interrupted')
                return 3
            print('Controlled null key detected. CPU exception events:', len(debug['exceptions']))
            return 0
        if args.guard_key:
            debug = json.loads((args.out/'debug.json').read_text())
            checked = [e for e in debug['events'] if e['pc'] == '0x002e9882'
                       and 'mem 0x002E9882: 39 47 04' in '\n'.join(e['raw'])]
            if not checked or debug['guards']:
                print('No matching key reads or null reference detected')
                return 3
        print('Runtime result', report.get('exit_code'), 'captures', len(report['captures']))
        if report.get('exit_code') != 0 or report.get('stopped_by_probe'):
            return 1
        if report.get('unhandled_exception'):
            return 3
        if args.stall_threads and report['debug']['stalls']:
            print('Review stalled CRTC and guest scheduler snapshots in debug.json')
            return 4
        if args.memmove_limit:
            stats = report.get('copy', {})
            print('Observed _memmove', stats)
            if args.memmove_return:
                print('Copy sites', report.get('copy_sites'))
                if set(report.get('copy_sites', {})) != set(map(hex, args.memmove_return)):
                    return 3
            if not stats.get('calls') or stats['unreadable'] or stats['large']:
                return 3
        if args.window_frame and 'window.png' not in report['captures']:
            return 2
        if not args.window and (not report['captures'] or report.get('result', {}).get('end')
                                not in ('guest-seconds', 'steps', 'time-limit')):
            return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
