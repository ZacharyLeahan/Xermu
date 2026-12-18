"""Check the Beta 2 default skin's Play -> Watch -> Play sequence with Pillow."""
import argparse
import json
from pathlib import Path
from PIL import Image


def selected(image, y):
    # The right half of the menu highlight is clear of text and icons.
    pixels = (image.getpixel((x, row)) for x in range(116, 156) for row in range(y-5, y+5))
    return sum(1 for r, g, b in pixels
               if b > 100 and g > r+55 and b > g) >= 320


def check(out):
    report = json.loads((out/'report.json').read_text(encoding='utf-8'))
    stats = report['result']
    if (report.get('exit_code') != 0 or stats.get('end') != 'guest-seconds'
            or int(stats['errors']) or not int(stats['draws'])):
        raise ValueError('Expected a completed run with draws and no GPU errors')
    for seconds, watch in [(10, False), (16, True), (22, False)]:
        path = out / f'guest_{seconds*1000:07d}.png'
        with Image.open(path) as frame:
            rgb = frame.convert('RGB')
            if (rgb.size != (720, 480) or selected(rgb, 96) != (not watch)
                    or selected(rgb, 128) != watch):
                raise ValueError(f'Unexpected focus or dimensions at {path.name}')
    print('Play -> Watch -> Play highlight detected. Inspect text and artwork separately.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    check(parser.parse_args().out)
