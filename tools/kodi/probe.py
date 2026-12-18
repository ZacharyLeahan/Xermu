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


def trial(args, report):
    out = args.out.resolve()
    title = out/'hdd/Partition1/Apps/KodiOmega/default.xbe'
    exe = args.run.resolve(strict=True)
    report['runtime_sha256'] = hashlib.sha256(exe.read_bytes()).hexdigest()
    tmp = out/'tmp'
    tmp.mkdir()
    env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp))
    env.update(XERMU_HDD_DIR=str(out/'hdd'), XERMU_VFS_CACHE=str(out/'cache'), XERMU_LOG='info',
               XERMU_XKERNEL_LAUNCH_PATH=r'\Device\Harddisk0\Partition1\Apps\KodiOmega\default.xbe')
    env['XERMU_PAD_720'] = '0' if args.original_pitch else '1'
    if args.trace_pc:
        env['XERMU_BREAK'] = ','.join(format(pc, 'x') for pc in args.trace_pc)
        env['XERMU_BREAK_LIMIT'] = '2'
    cmd = [str(exe), str(title)]
    if not args.window:
        cmd = [str(exe), '--headless', '--out', str(out), '--ram', '64',
               '--steps', '1000000', '--capture-every-ms', '2000', '--guest-seconds', '24',
               '--progress', '500', '--time-limit', str(args.seconds), '--ramfb']
        if args.input_script:
            cmd.extend(['--input-script', str(args.input_script.resolve())])
        cmd.append(str(title))
    with (out/'runtime.log').open('wb') as log:
        proc = subprocess.Popen(cmd, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT)
        report.update(executed=True, pid=proc.pid)
        try:
            report['exit_code'] = proc.wait(timeout=args.seconds + 10)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            report['stopped_by_probe'] = True
            if proc.poll() is None:
                subprocess.run(['taskkill', '/T', '/F', '/PID', str(proc.pid)], check=False)
                proc.wait(timeout=10)
    log_path = out/'runtime.log'
    if log_path.exists():
        report.update(diagnostics(log_path.read_text(errors='replace')))
    if args.symbols:
        from symbolize import symbols, resolve
        pe, link_map = args.symbols
        index = symbols(title.read_bytes(), pe.read_bytes(), link_map)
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
    parser.add_argument('--symbols', nargs=2, type=Path, metavar=('PE', 'MAP'),
                        help='Resolve the final headless EIP using local linker outputs')
    parser.add_argument('--window', action='store_true')
    parser.add_argument('--original-pitch', action='store_true', help='Use the unmodified AV scanout pitch')
    parser.add_argument('--trace-pc', action='append', type=lambda s: int(s, 16))
    parser.add_argument('--input-script', type=Path)
    args = parser.parse_args()
    if args.window and (args.input_script or args.trace_pc):
        parser.error('Use headless mode for scripted inputs and guest address tracing')
    if args.seconds < 1:
        parser.error('Expected a positive duration')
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
        print('Runtime result', report.get('exit_code'), 'captures', len(report['captures']))
        if report.get('exit_code') != 0:
            return 1
        if not args.window and (not report['captures'] or report.get('result', {}).get('end')
                                not in ('guest-seconds', 'steps', 'time-limit')):
            return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
