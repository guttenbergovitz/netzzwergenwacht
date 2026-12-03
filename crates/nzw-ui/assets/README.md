# Vendored assets

| File | Source | Licence |
|---|---|---|
| `palette.json` | [guttenbergovitz-theme](https://github.com/guttenbergovitz/guttenbergovitz-theme) `palette.json`, version 2.1.0, commit `d06d47d` | MIT |
| `fonts/Lato-Regular.woff2`, `fonts/Lato-Bold.woff2` | [Lato](https://www.latofonts.com/) by Łukasz Dziedzic, web files from `@fontsource/lato` 5.3.0, Latin subset | SIL Open Font License 1.1 (`fonts/OFL-Lato.txt`) |
| `fonts/CommitMono-Regular.woff2` | [Commit Mono](https://github.com/eigilnikolajsen/commit-mono) by Eigil Nikolajsen, web file from `@fontsource/commit-mono` 5.3.0, Latin subset | SIL Open Font License 1.1 (`fonts/OFL-CommitMono.txt`) |
| `fonts/GeistMono-Variable.woff2` | [vercel/geist-font](https://github.com/vercel/geist-font) release v1.9.2, `GeistMono/webfonts/GeistMono[wght].woff2`, unmodified | SIL Open Font License 1.1 (`fonts/OFL-GeistMono.txt`) |
| `icons/LICENSE` | [Lucide](https://lucide.dev) 1.86.0. The shapes are inlined in `src/icons.rs`. | ISC |

The fonts are embedded in the stylesheet and the icons are inline SVG, so the Workbench needs no network to render. The licence texts ship with them. The Latin subset covers German umlauts and the sharp s. Lato sets interface text; Commit Mono sets identifiers such as rule ids and URLs. Geist Mono sets the code window of the Findings screen and nothing else.

`palette.json` is the reference for the colour values in `src/palette.rs`. A test fails when the two differ, so updating this file is a deliberate step: replace it, update `THEME_VERSION` and `THEME_COMMIT`, and re-run the contrast checks.
