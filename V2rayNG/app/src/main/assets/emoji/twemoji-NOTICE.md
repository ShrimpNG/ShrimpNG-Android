# Twemoji graphics

Source: [Twemoji v17.0.3](https://github.com/jdecked/twemoji/releases/tag/v17.0.3),
Twitter, Inc. and the Twemoji contributors. Graphics are licensed under
[Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/).
The upstream license text is in `twemoji-LICENSE-GRAPHICS.txt`.

The upstream 72×72 PNGs were converted losslessly to WebP without resizing or
redrawing. `twemoji_index.txt` maps Unicode codepoint sequences to those images.
To reproduce the import, extract the upstream tag archive and run
`python3 scripts/import-twemoji.py <extracted-directory>` from the repository.
