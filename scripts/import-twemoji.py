#!/usr/bin/env python3
"""Import the official Twemoji 72 px PNGs as lossless WebP widget/app assets."""
import argparse
import re
import shutil
from pathlib import Path

from PIL import Image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Extracted jdecked/twemoji release checkout')
    args = parser.parse_args()
    sources = sorted((args.source / 'assets/72x72').glob('*.png'))
    license_file = args.source / 'LICENSE-GRAPHICS'
    if not sources or not license_file.is_file():
        parser.error('Source must include assets/72x72 and LICENSE-GRAPHICS')
    assets = Path(__file__).resolve().parents[1] / 'V2rayNG/app/src/main/assets/emoji'
    pack = assets / 'twemoji'
    pack.mkdir(exist_ok=True)
    index = {}
    for source in sources:
        if not re.fullmatch(r'[a-f0-9]+(?:-[a-f0-9]+)*', source.stem):
            raise ValueError(f'Unexpected codepoint file: {source.name}')
        key = '-'.join(part.zfill(4) for part in source.stem.split('-'))
        index[key] = source.stem
        with Image.open(source) as image:
            image.convert('RGBA').save(pack / f'{source.stem}.webp', lossless=True, method=6)
    for key, filename in list(index.items()):
        index.setdefault('-'.join(part for part in key.split('-') if part != 'fe0f'), filename)
    (assets / 'twemoji_index.txt').write_text(''.join(f'{key} {name}\n' for key, name in sorted(index.items())), encoding='ascii')
    shutil.copyfile(license_file, assets / 'twemoji-LICENSE-GRAPHICS.txt')
    print(f'Imported {len(sources)} images ({sum((pack / (p.stem + ".webp")).stat().st_size for p in sources)} bytes), {len(index)} index entries')


if __name__ == '__main__':
    main()
