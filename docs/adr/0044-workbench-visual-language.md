# 0044. Workbench visual language

## Status

Accepted (Amended by 0047)

## Context

The Dioxus Business Workbench (ADR 0041, 0042) needs one visual language across desktop and web, and across the product overview, audit, findings and evidence views. The product owner's guidelines: the Guttenbergovitz theme in light and dark variants, no rounded corners, a clean design in the manner of linear.app and the Zed editor site.

Facts checked on 2026-12-01:

- Source of colour: `guttenbergovitz/guttenbergovitz-theme`, `palette.json` (version 2.1.0, MIT). It defines `base`, `accents`, `ui`, `semantic`, `status`, `diff` and `git` tokens for `dark`, `light` and `royal`.
- Lato (Łukasz Dziedzic) and Commit Mono (Eigil Nikolajsen) are published under the SIL Open Font License 1.1. Lucide icons are published under the ISC licence. The first draft of this ADR chose Geist Mono for all text; the product owner allowed a different choice on 2026-12-03, asking for Lato or Commit Mono and delicate line icons.
- Contrast ratios of palette tokens on each variant's `base.bg` (WCAG relative luminance):

| Token | Dark | Light |
|---|---|---|
| `base.fg` | 8.67 | 7.66 |
| `base.fg_dark` | 5.67 | 4.70 |
| `base.fg_dim` | 3.75 | 2.38 |
| `status.error` | 4.22 | 3.35 |
| `status.warning` | 6.30 | 2.25 |
| `status.success` | 7.79 | 3.57 |
| `status.info` | 5.86 | 3.79 |
| `ui.border` | 1.38 | 1.31 |

  The palette was designed for editors, where comments are deliberately faint (about 2.4:1). Several light-variant status colours do not reach 4.5:1 as text.
- The TUI already follows semantic tokens with a textual marker beside every colour (ADR 0015).

## Decision

1. **Font and icons.** Lato for interface text: headings, labels, explanations. Commit Mono for identifiers that are read character by character: rule ids, URLs, evidence sources. Both are bundled with the application as WOFF2 (Latin subset, which covers German), with the OFL licence files shipped alongside, so the desktop app works offline. Geist Mono sets the code window of the Findings screen and nothing else, because the text there is read character by character and its carets must line up with the code above them. Line icons from Lucide, drawn inline as SVG with a 1.5 px stroke in the text colour. An icon is decoration: it is hidden from assistive technology and always sits beside words that carry the meaning.
2. **Colour.** Light and dark variants of the Guttenbergovitz palette. `royal` is not used. The variant follows the operating system preference with a manual override. `palette.json` stays the single source: the repository vendors the values it uses, records the theme version, and a test fails if the application's CSS custom properties drift from them.
3. **Shape.** Square corners everywhere (`border-radius: 0`). Flat surfaces without shadows. Depth comes from the three background steps (`bg_dark`, `bg`, `bg_light`) and 1 px hairline borders.
4. **Layout.** Dense and calm: a sticky application bar with the screens (a fixed left navigation was the first idea and a top bar costs no width for lists and detail panes side by side), a compact toolbar, list and detail panes, tables with compact rows, and generous use of whitespace between groups rather than boxes. One header height, one spacing scale and one set of controls for every view, so the application reads as one product.
5. **Keyboard first.** Command palette, list navigation and filter focus follow the key vocabulary of the TUI (ADR 0015): `j`/`k`, `g`/`G`, `/`, `Enter`, `Esc`, `?`. Every action is reachable without a pointer.
6. **Colour is never the only signal.** Severities and verdicts always carry a text label (`CRIT`, `HIGH`, `PASSED`, `FAILED`, `INSUFFICIENT`, `NOT EVALUATED`, `ERROR`), matching ADR 0015 and ADR 0041.
7. **Text colour discipline.** Running text, labels and values use `fg`, `fg_light` or `fg_dark`. `fg_dim` and `semantic.comment` are decorative only and never carry required information. Status and accent colours are used for markers, fills and rules. Where a status colour must be text, the application uses a token verified at 4.5:1 or more on its surface. If the palette has none for the light variant, a derived token is defined in the application and proposed upstream.
8. **Interactive boundaries.** The palette `ui.border` (about 1.3:1) is decorative. Input fields, buttons and focus rings use a stronger border or an outline of at least 3:1 and a visible focus indicator.
9. **Reduced motion and zoom.** No decorative animation, amended by ADR 0047 decision 6, which allows state-change motion of at most 200 ms, never looping and off under `prefers-reduced-motion`. Layout works at 200 % zoom. Automated contrast and accessibility checks support but do not prove WCAG conformance, in line with the project's honest-claims rule.
10. The identity of Die Zwergenbrigade is part of the visual language: the Brigade screen shows the motto and the eleven Zwerge with their German names, every screen ends with the collective name and the motto, and a Dashboard tile names the Zwerge that raised findings in its domain. The words come from the engine's registry and the screens add none of their own. Characters are not drawn, because a character needs an illustration and the style here is flat lines.
11. The knowledge base note "UX Design Principle: Cohesive Layout" (shared tokens, one header height, one component set) applies as a principle only. Its typeface and radius do not.

## Token source

Values are copied from `palette.json` version 2.1.0 of `guttenbergovitz/guttenbergovitz-theme` at commit `d06d47d`. The application vendors them. Do not edit by hand.

| Token | Dark | Light |
|---|---|---|
| `base.bg` | `#232326` | `#f5f3f0` |
| `base.bg_dark` | `#1d1d20` | `#eae8e5` |
| `base.bg_light` | `#2a2a2d` | `#ffffff` |
| `base.fg` | `#d4be98` | `#5a4a3a` |
| `base.fg_light` | `#e0d2a6` | `#3a2a1a` |
| `base.fg_dark` | `#a69a88` | `#7a6a5a` |
| `base.fg_dim` | `#7c7c7c` | `#a19f9e` |
| `ui.border` | `#3a3a3d` | `#d8d6d3` |
| `ui.selection` | `#3a3a3d` | `#e8e6e3` |
| `ui.line_highlight` | `#2a2a2d` | `#e8e6e3` |
| `status.error` | `#cc6666` | `#cc6666` |
| `status.warning` | `#de935f` | `#de935f` |
| `status.info` | `#81a2be` | `#5e7ea5` |
| `status.success` | `#b5bd68` | `#6b8860` |
| `status.hint` | `#9cc5c0` | `#6b958f` |
| `accents.red` | `#a96b69` | `#8b4c4a` |
| `accents.green` | `#89a87d` | `#6b8860` |
| `accents.yellow` | `#d6b986` | `#9c7d3e` |
| `accents.orange` | `#d79969` | `#b8784c` |
| `accents.purple` | `#b194a3` | `#956d7e` |
| `accents.cyan` | `#89b4ac` | `#6b958f` |
| `accents.blue` | `#7a9ec2` | `#5e7ea5` |

## Derived roles

The contrast audit (2026-12-02) found that these raw tokens, taken as text colours on the hardest of the four surfaces (`bg`, `bg_dark`, `bg_light`, `selection`), fall below 4.5:1: `fg_dark` on both variants, `status.error`, `status.info` and `accents.blue` on both, and `status.warning`, `status.success` on the light variant. `ui.border` is 1.0 to 1.2:1 against 3:1 needed for a control boundary. `fg_dim` and `comment` are dim on purpose and are decorative only.

The application therefore uses *derived roles* (`secondary`, `error`, `warning`, `info`, `success`, `accent`, `control_border`): the raw token's hue and saturation with only the lightness moved until the threshold holds on all four surfaces. They live in `nzw-ui` (`palette.rs`), where tests check every role against every surface, check that each derived role keeps its source hue, and check that each is still needed, so a fix upstream is noticed and the derivation removed. The proposal to add them to the theme is [guttenbergovitz-theme#14](https://github.com/guttenbergovitz/guttenbergovitz-theme/issues/14). Meeting a ratio is a necessary check, not a claim of WCAG conformance.

## Consequences

- A small set of design tokens and base components (table, list, badge, tabs, command palette, panels) must exist before feature views, so views stay consistent.
- Two embedded faces and a set of inline icons add about 165 KB of font files (about 220 KB once base64-encoded in the stylesheet). Explanatory text blocks stay short and use a bounded line length.
- Light-variant status colours may need new derived tokens. This is tracked as a contrast audit with an upstream proposal to the theme repository.
- Square corners and flat surfaces simplify the CSS and remove an entire class of inconsistency, at the cost of looking less "friendly" than rounded designs. This is an accepted trade-off.
- The TUI keeps its ANSI-based theme. Aligning it with the palette is not in scope.

## Status history

- Recorded amendment header `Accepted (Amended by 0047)`. ADR 0047 decision 6 amends ADR 0044 decision 9 by permitting state-change motion of at most 200 ms, never looping and disabled under `prefers-reduced-motion`; decision 9's body already cross-notes this amendment.
