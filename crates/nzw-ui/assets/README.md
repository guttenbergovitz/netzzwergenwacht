# Vendored assets

| File | Source | Licence |
|---|---|---|
| `palette.json` | [guttenbergovitz-theme](https://github.com/guttenbergovitz/guttenbergovitz-theme) `palette.json`, version 2.1.0, commit `d06d47d` | MIT |
| `fonts/GeistMono-Variable.woff2` | [vercel/geist-font](https://github.com/vercel/geist-font) release v1.9.2, `GeistMono/webfonts/GeistMono[wght].woff2`, unmodified | SIL Open Font License 1.1 (`fonts/OFL.txt`) |

The font is embedded in the stylesheet, so the Workbench needs no network to render. The licence text ships with it, as the OFL requires.

`palette.json` is the reference for the colour values in `src/palette.rs`. A test fails when the two differ, so updating this file is a deliberate step: replace it, update `THEME_VERSION` and `THEME_COMMIT`, and re-run the contrast checks.
