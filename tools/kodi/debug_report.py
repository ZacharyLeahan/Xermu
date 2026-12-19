"""Post-process private HLE debug logs. Never mistake stack scans for unwinds."""
import argparse
import json
from pathlib import Path
import re
from symbolize import resolve, symbols


def inspect_log(log, index, lines=None):
    def describe(pc):
        result = dict(pc=f'0x{pc:08x}', symbol=resolve(index, pc))
        if lines and hex(pc) in lines:
            result['source'] = lines[hex(pc)]
        return result

    events, threads, faults, stalls = [], [], [], []
    for line in log.splitlines():
        # Windows can merge the tail of buffered capture stdout and a
        # flushed debugger stderr header. Recover the header without
        # treating the incomplete progress/memory sample as valid.
        if line.startswith(('[memory] ', '[capture] progress ')):
            header = re.search(r'\[(?:break|watch|fault|stalled|dispatch|threads)\] ',line)
            if header:
                line = line[header.start():]
        hit = re.match(r'\[(break|watch|fault)\] (?:eip=)?0x([\da-fA-F]+)', line)
        if hit:
            events.append(dict(kind=hit[1], raw=[line], **describe(int(hit[2], 16))))
        elif events and line.startswith(('[break] ', '[watch] ', '[fault] ')):
            events[-1]['raw'].append(line)
        if line.startswith('[stalled] '):
            stalls.append(dict(state=line, dispatch=[]))
        if line.startswith('[dispatch] ') and stalls:
            stalls[-1]['dispatch'].append(line)
        if line.startswith('[threads] ') and ' eip=' in line:
            threads.append(dict(state=line, locations=[
                describe(int(v, 16)) for v in re.findall(r'(?:eip|ret)=([\da-fA-F]{8})', line)]))
        if threads and line.startswith('[threads] ') and ' stack: ' in line:
            name, words = line.split(' stack: ', 1)
            if threads[-1]['state'].startswith(name + ' '):
                threads[-1]['stack_candidates'] = [
                    describe(int(v, 16)) for v in re.findall(r'\b[\da-fA-F]{8}\b', words)]
        if line.startswith('[hle] page fault') and faults:
            faults[-1]['access'] = line
        if line.startswith(('[hle] CPU exception', '[hle] unhandled ')):
            pc = re.search(r'at 0x([\da-fA-F]+)', line)
            faults.append(dict(message=line, **(describe(int(pc[1], 16)) if pc else {})))

    guards = []
    for event in events:
        block = '\n'.join(event['raw'])
        # HLE can allow low RAM reads. Confirm the actual guest instruction
        # and effective address separately from dispatched CPU exceptions.
        if (event['pc'] == '0x002e9882' and 'CInputManager5OnKeyERK4CKey' in event['symbol']
                and 'edi=00000000' in block and 'mem 0x002E9882: 39 47 04' in block):
            guards.append(dict(**describe(0x2e9882), access='null CKey read va=0x00000004',
                               evidence='cmp [edi+4], eax with EDI=0'))
        stack = re.search(r'stack 0x(\w+):((?: [A-F0-9]{8}|\n\[\w+\] {20})+)', block)
        bp = re.search(r'ebp=(\w+)', block)
        if not stack or not bp:
            continue
        start = int(stack[1], 16)
        words = [int(v, 16) for v in re.findall(r'\b[A-F0-9]{8}\b', stack[2])]
        if words:
            event['stack_top_candidate'] = describe(words[0])
        if (event['kind'] == 'break' and event['symbol'].startswith('_memmove+0x0 ')
                and len(words) >= 4):
            event['copy'] = dict(caller_return=describe(words[0]), destination=hex(words[1]),
                                 source=hex(words[2]), count=words[3])
        chain = event['ebp_returns'] = []
        offset = int(bp[1], 16) - start
        while offset >= 0 and offset % 4 == 0 and offset // 4 + 1 < len(words):
            pos = offset // 4
            chain.append(describe(words[pos + 1]))
            following = words[pos] - start
            if following <= offset:
                break
            offset = following
    return dict(events=events, threads=threads, exceptions=faults, guards=guards, stalls=stalls)


def save(out, index, lines=None):
    text = (out/'runtime.log').read_text(errors='replace')
    result = inspect_log(text, index, lines)
    (out/'debug.json').write_text(json.dumps(result, indent=2) + '\n')
    return {k: len(v) for k, v in result.items()}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ['out', 'pe', 'link_map']:
        p.add_argument(arg, type=Path)
    p.add_argument('--lines', type=Path)
    a = p.parse_args()
    title = a.out/'hdd/Partition1/Apps/KodiOmega/default.xbe'
    print(save(a.out, symbols(title.read_bytes(), a.pe.read_bytes(), a.link_map),
               json.loads(a.lines.read_text()) if a.lines else None))
