#!/usr/bin/env python3
"""Extract the Apple emoji used as large flags in Orbit (requires fonttools and Pillow)."""
import argparse
import hashlib
import io
import re
from pathlib import Path

from fontTools.ttLib import TTFont
from PIL import Image, ImageCms


REGIONAL = r"1f1(?:e[6-9a-f]|f[0-9a-f])"
SIZE = 160
# EmojiLibrary 0.18.4, AppleColorEmoji-160px.ttf.
FONT_SHA256 = "8e1b52ee973af2ab3e677d765af673c211e74dcb363926db447cef0ef2ffe695"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("font", type=Path, help="AppleColorEmoji-160px.ttf with the native 160 ppem sbix strike")
    args = parser.parse_args()
    with args.font.open("rb") as font_data:
        if hashlib.file_digest(font_data, "sha256").hexdigest() != FONT_SHA256:
            parser.error("Expected the AppleColorEmoji-160px.ttf from EmojiLibrary 0.18.4")
    root = Path(__file__).resolve().parents[1] / "V2rayNG/app/src/main/assets/emoji"
    files = {"1f310"}  # Orbit's globe when there is no country flag.
    for line in (root / "apple_index.txt").read_text(encoding="ascii").splitlines():
        key, name = line.split()
        if re.fullmatch(rf"{REGIONAL}-{REGIONAL}", key):
            if key != name:
                raise ValueError(f"Unexpected Apple flag alias: {key} {name}")
            files.add(name)

    output = {}
    with TTFont(args.font) as font:
        glyphs = font["sbix"].strikes[SIZE].glyphs
        names = {key: "_".join(f"u{part.upper()}" for part in key.split("-")) for key in files}
        old_art = {key: (root / "apple" / f"{key}.webp").read_bytes() for key in files}
        # Apple gives some territories the same flag as another region, with no separate glyph.
        native_by_art = {old_art[key]: glyphs[names[key]] for key in sorted(files)
                         if names[key] in glyphs and glyphs[names[key]].graphicType is not None}
        for key in sorted(files):
            glyph = glyphs.get(names[key])
            if glyph is None or glyph.graphicType is None:
                glyph = native_by_art[old_art[key]]
            while glyph.graphicType == "dupe":
                glyph = glyphs[glyph.referenceGlyphName]
            if glyph.graphicType != "png ":
                raise ValueError(f"No native PNG for {key}")
            with Image.open(io.BytesIO(glyph.imageData)) as source:
                image = source.convert("RGBA")
                if source.info.get("icc_profile"):
                    profile = ImageCms.ImageCmsProfile(io.BytesIO(source.info["icc_profile"]))
                    ImageCms.profileToProfile(image, profile, ImageCms.createProfile("sRGB"), inPlace=True)
                if image.width > SIZE or image.height > SIZE or image.getbbox() is None:
                    raise ValueError(f"Unexpected bitmap for {key}: {image.size}")
                if image.size != (SIZE, SIZE):
                    # No interpolation: keep the original pixels and center the glyph on the square.
                    square = Image.new("RGBA", (SIZE, SIZE))
                    square.paste(image, ((SIZE - image.width) // 2, (SIZE - image.height) // 2))
                    image = square
                encoded = io.BytesIO()
                image.save(encoded, "WEBP", lossless=True, method=6)
                output[key] = encoded.getvalue()

    target = root / "apple_orbit"
    target.mkdir(exist_ok=True)
    for key, image in output.items():
        (target / f"{key}.webp").write_bytes(image)
    print(f"Imported {len(output)} native Apple Orbit images, {sum(map(len, output.values())):,} bytes")


if __name__ == "__main__":
    main()
