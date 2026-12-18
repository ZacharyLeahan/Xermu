#!/usr/bin/env python3
"""Resolve Xbox instruction addresses with an LLD /map from the same link."""
import argparse
from bisect import bisect_right
from pathlib import Path
import re
import struct


def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def text_range(xbe, pe):
    if xbe[:4] != b'XBEH' or pe[:2] != b'MZ':
        raise ValueError('Expected an XBE and its pre-conversion PE')
    header = u32(pe, 60)
    if pe[header:header+6] != b'PE\0\0L\x01' or struct.unpack_from('<H', pe, header+24)[0] != 267:
        raise ValueError('Expected i386 PE32')
    opt = header + 24
    base = u32(pe, opt+28)
    if base != u32(xbe, 0x104) or base + u32(pe, opt+16) != (u32(xbe, 0x128) ^ 0xA8FC57AB):
        raise ValueError('Image base or entry point mismatch')
    sections = opt + struct.unpack_from('<H', pe, header+20)[0]
    for n in range(struct.unpack_from('<H', pe, header+6)[0]):
        section = sections + 40*n
        if pe[section:section+8].rstrip(b'\0') != b'.text':
            continue
        virtual, rva, size, raw = struct.unpack_from('<4I', pe, section+8)
        start = base + rva
        table = u32(xbe, 0x120) - base
        if table < 0 or not size or raw+size > len(pe):
            break
        for i in range(u32(xbe, 0x11c)):
            address, span, offset, length = struct.unpack_from('<4I', xbe, table+56*i+4)
            if (address == start and span >= virtual and length >= size
                    and xbe[offset:offset+size] == pe[raw:raw+size]):
                return start, start+min(size, virtual), n+1
    raise ValueError('Code bytes differ. Refusing to use this mapping.')


def symbols(xbe, pe, link_map):
    start, end, segment = text_range(xbe, pe)
    records = {}
    pattern = re.compile(r'^\s*([0-9A-Fa-f]+):([0-9A-Fa-f]+)\s+(\S+)\s+([0-9A-Fa-f]{8,16})\s+(.+)$')
    with link_map.open(encoding='utf-8', errors='replace') as stream:
        for line in stream:
            match = pattern.match(line)
            if not match or int(match[1], 16) != segment:
                continue
            addr = int(match[4], 16)
            if start <= addr < end and start + int(match[2], 16) == addr:
                records.setdefault(addr, (match[3], match[5].strip()))
    if base_entry(xbe) not in records:
        raise ValueError('Missing entry symbol. Supply the LLD map from the same link.')
    return end, sorted(records), records


def base_entry(xbe):
    return u32(xbe, 0x128) ^ 0xA8FC57AB


def resolve(index, address):
    end, addresses, records = index
    i = bisect_right(addresses, address)-1
    if i < 0 or address >= end:
        return 'outside mapped guest symbols'
    symbol = addresses[i]
    name, obj = records[symbol]
    return f'{name}+0x{address-symbol:x} ({obj})'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('xbe', 'pe', 'link_map'):
        parser.add_argument(key, type=Path)
    parser.add_argument('addresses', nargs='+', type=lambda s: int(s, 16))
    args = parser.parse_args()
    index = symbols(args.xbe.read_bytes(), args.pe.read_bytes(), args.link_map)
    for address in args.addresses:
        print(f'{address:#010x}  {resolve(index, address)}')
