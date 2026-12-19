"""Local Xermu breakpoint client. Launch probe.py --interactive in a second shell."""
import argparse
import json
from pathlib import Path
import re
import time
from symbolize import symbols, resolve


def describe_event(line, index, lines):
    if not line.startswith(('[break]', '[threads]', '[watch]', '[fault]', '[debug]',
                            '[hle] CPU exception', '[hle] page fault', '[hle] unhandled')):
        return ''
    out = [line.rstrip()]
    if line.startswith('[threads]'):
        pcs = re.findall(r'\b(eip|ret)=([0-9A-Fa-f]{8})\b', line)
    else:
        pcs = [('pc', pc) for pc in re.findall(r'^\[(?:break|watch|fault)\] (?:eip=)?0x([0-9A-Fa-f]{8})\b', line)]
    for label, raw in pcs:
        pc = int(raw, 16)
        symbol = resolve(index, pc)
        if symbol == 'outside mapped guest symbols':
            continue
        row = lines.get(hex(pc))
        source = f' {row[0]}:{row[1]}' if row else ''
        out.append(f'  {label} {symbol}{source}')
    return '\n'.join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('out', 'pe', 'link_map'):
        parser.add_argument(key, type=Path)
    parser.add_argument('--lines', type=Path)
    parser.add_argument('--commands', nargs='+', help='Batch mode with one command per pause')
    args = parser.parse_args()
    index = symbols((args.out/'hdd/Partition1/Apps/KodiOmega/default.xbe').read_bytes(),
                    args.pe.read_bytes(), args.link_map)
    lines = json.loads(args.lines.read_text()) if args.lines else {}
    pending = args.out/'guest.cmd.txt'
    scratch = args.out/'guest.cmd.tmp'
    with (args.out/'runtime.log').open(encoding='utf-8', errors='replace') as log:
        partial = ''
        while True:
            line = partial + log.readline()
            complete = (not line.endswith('\n') or line.startswith('[debug] paused')) and (args.out/'report.json').exists()
            if not line and complete:
                break
            if not line.endswith('\n') and not complete:
                partial = line
                time.sleep(0.08)
                continue
            partial = ''
            message = describe_event(line, index, lines)
            if message:
                print(message, flush=True)
            stop = re.match(r'\[debug\] paused ([0-9A-F]{8})', line)
            if not stop or complete:
                continue
            pc = int(stop[1], 16)
            print(resolve(index, pc), lines.get(hex(pc), ''), flush=True)
            if args.commands is None:
                command = input('step | threads | mem HEX | continue > ')
            else:
                command = args.commands.pop(0) if args.commands else 'continue'
            if (args.out/'report.json').exists():
                continue
            if pending.exists():
                raise RuntimeError('Another command is pending')
            with scratch.open('x') as temp:
                temp.write(command + '\n')
            scratch.rename(pending)


if __name__ == '__main__':
    main()
