//! The Workbench stylesheet: colour tokens, Lato, Commit Mono and the base component styles.
//!
//! Everything is generated from [`crate::palette`], so the stylesheet cannot drift from the
//! checked colour roles. The font is embedded, so rendering needs no network. The visual rules
//! (ADR 0044) are enforced by tests on the generated text: square corners everywhere, no
//! shadows, a visible focus indicator, no decorative animation and no external resource.

use std::fmt::Write as _;
use std::sync::OnceLock;

use crate::palette::{DARK, LIGHT, Theme};

/// Lato regular, the face of interface text (SIL Open Font License 1.1, see
/// `assets/fonts/OFL-Lato.txt`). Latin subset, which covers German.
const LATO_REGULAR: &[u8] = include_bytes!("../assets/fonts/Lato-Regular.woff2");
/// Lato bold, for headings and emphasis.
const LATO_BOLD: &[u8] = include_bytes!("../assets/fonts/Lato-Bold.woff2");
/// Commit Mono regular, the face of identifiers: rule ids, URLs, evidence sources (SIL Open Font
/// License 1.1, see `assets/fonts/OFL-CommitMono.txt`).
const COMMIT_MONO: &[u8] = include_bytes!("../assets/fonts/CommitMono-Regular.woff2");

/// Geist Mono, variable weight, as released by Vercel (SIL Open Font License 1.1, see
/// `assets/fonts/OFL-GeistMono.txt`). It sets the code window and nothing else.
const GEIST_MONO: &[u8] = include_bytes!("../assets/fonts/GeistMono-Variable.woff2");

/// The faces to embed: family, weight (or weight range) and file.
const FACES: [(&str, &str, &[u8]); 4] = [
    ("Lato", "400", LATO_REGULAR),
    ("Lato", "700", LATO_BOLD),
    ("Commit Mono", "400", COMMIT_MONO),
    ("Geist Mono", "100 900", GEIST_MONO),
];

/// Which colour variant the operator wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    /// Follow the operating system.
    #[default]
    System,
    /// Always dark.
    Dark,
    /// Always light.
    Light,
}

impl ThemeChoice {
    /// Every choice, in the order a switch lists them.
    pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

    /// The value of the root's `data-theme` attribute; absent when following the system.
    #[must_use]
    pub const fn attribute(self) -> Option<&'static str> {
        match self {
            Self::System => None,
            Self::Dark => Some("dark"),
            Self::Light => Some("light"),
        }
    }

    /// The words on the switch.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

/// Encodes bytes as standard base64 with padding (RFC 4648).
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let [a, b, c] = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let group = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        let sextet = |shift: u32| ALPHABET[usize::try_from((group >> shift) & 0x3f).unwrap_or(0)];
        out.push(char::from(sextet(18)));
        out.push(char::from(sextet(12)));
        out.push(if chunk.len() > 1 {
            char::from(sextet(6))
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(sextet(0))
        } else {
            '='
        });
    }
    out
}

/// The custom properties of one variant.
fn declarations(theme: &Theme) -> String {
    let mut css = String::new();
    let text = &theme.text;
    for (name, value) in [
        ("page", theme.surfaces.page),
        ("recessed", theme.surfaces.recessed),
        ("raised", theme.surfaces.raised),
        ("selected", theme.surfaces.selected),
        ("hairline", theme.hairline.value),
        ("text", text.primary.value),
        ("text-strong", text.strong.value),
        ("text-secondary", text.secondary.value),
        ("error", text.error.value),
        ("warning", text.warning.value),
        ("info", text.info.value),
        ("success", text.success.value),
        ("accent", text.accent.value),
        ("control-border", theme.control_border.value),
    ] {
        let _ = write!(css, "--nzw-{name}:{value};");
    }
    css
}

fn build() -> String {
    let mut css = String::new();
    for (family, weight, bytes) in FACES {
        let _ = write!(
            css,
            "@font-face{{font-family:\"{family}\";font-style:normal;font-weight:{weight};font-display:swap;src:url(data:font/woff2;base64,{}) format(\"woff2\");}}",
            base64_encode(bytes)
        );
    }
    // Dark is the theme's default; the system preference and an explicit choice override it.
    let _ = write!(
        css,
        ".nzw-root{{{}color-scheme:dark;}}\
         @media (prefers-color-scheme: light){{.nzw-root:not([data-theme]){{{}color-scheme:light;}}}}\
         .nzw-root[data-theme=\"dark\"]{{{}color-scheme:dark;}}\
         .nzw-root[data-theme=\"light\"]{{{}color-scheme:light;}}",
        declarations(&DARK),
        declarations(&LIGHT),
        declarations(&DARK),
        declarations(&LIGHT),
    );
    css.push_str(BASE_STYLES);
    css
}

/// The complete stylesheet.
#[must_use]
pub fn stylesheet() -> &'static str {
    static CSS: OnceLock<String> = OnceLock::new();
    CSS.get_or_init(build)
}

/// Layout, typography and component rules. Colour comes only from the custom properties above.
/// Corners are square and nothing casts a shadow; depth comes from the surface colours and one
/// pixel hairlines. Nothing animates.
const BASE_STYLES: &str = "\
body{margin:0;}\
.nzw-root{min-height:100vh;margin:0;padding:0;background:var(--nzw-page);color:var(--nzw-text);\
font-family:Lato,system-ui,-apple-system,\"Segoe UI\",sans-serif;font-size:15px;\
line-height:1.55;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased;}\
.nzw-root *,.nzw-root *::before,.nzw-root *::after{box-sizing:border-box;border-radius:0;\
animation:none;transition:none;}\
.nzw-root h1,.nzw-root h2{margin:0 0 8px;font-weight:700;color:var(--nzw-text-strong);letter-spacing:-.005em;}\
.nzw-root h1{font-size:20px;}.nzw-root h2{font-size:16px;}\
.nzw-mono,.nzw-root code{font-family:\"Commit Mono\",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;}\
.nzw-icon{flex:none;vertical-align:-3px;}\
.nzw-appbar{position:sticky;top:0;z-index:10;display:flex;align-items:stretch;gap:20px;height:56px;padding:0 max(32px,calc((100% - 1344px) / 2 + 32px));background:var(--nzw-recessed);border-bottom:1px solid var(--nzw-hairline);}\
.nzw-root .nzw-brand{display:flex;align-items:center;gap:8px;margin:0;font-size:16px;white-space:nowrap;}\
.nzw-brand-sub{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;}\
.nzw-appbar .nzw-tabs{flex:1;min-width:0;gap:0;overflow-x:auto;border-bottom:0;}\
.nzw-appbar .nzw-tab{height:100%;padding:0 10px;white-space:nowrap;}\
.nzw-appbar .nzw-switch .nzw-button{min-height:30px;padding:0 10px;}\
.nzw-switch-label{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;}\
.nzw-appbar .nzw-switch{align-self:center;margin:0;}\
@media (max-width: 1180px){.nzw-appbar .nzw-tab-label{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;}\
.nzw-appbar .nzw-tab{padding:0 14px;}.nzw-appbar{padding:0 24px;gap:16px;}}\
.nzw-page{max-width:1344px;margin:0 auto;padding:32px 32px 64px;}\
@media (max-width: 1180px){.nzw-page{padding:24px;}}\
.nzw-with-icon{display:inline-flex;align-items:center;gap:6px;}\
.nzw-tab.nzw-with-icon{padding:0 14px;}\
.nzw-root h3{margin:0 0 8px;font-size:15px;font-weight:700;color:var(--nzw-text-strong);}\
.nzw-facts{display:grid;grid-template-columns:max-content 1fr;gap:6px 24px;margin:0 0 16px;}\
.nzw-facts dt{color:var(--nzw-text-secondary);}.nzw-facts dd{margin:0;}\
.nzw-notice{margin:0 0 16px;padding:8px 12px;background:var(--nzw-recessed);border-left:3px solid var(--nzw-warning);}\
.nzw-form{display:grid;gap:20px;max-width:880px;}\
.nzw-form-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:16px 24px;align-items:start;}\
.nzw-form-row .nzw-choice{height:100%;}\
.nzw-choice{margin:0;padding:8px 12px;border:1px solid var(--nzw-hairline);}\
.nzw-choice legend{padding:0 4px;color:var(--nzw-text-secondary);}\
.nzw-choice label{display:block;}\
.nzw-actions{display:flex;gap:8px;margin:16px 0 0;}\
.nzw-tally{display:flex;flex-wrap:wrap;gap:8px 16px;margin:0 0 12px;padding:0;list-style:none;}\
.nzw-root p{max-width:72ch;margin:0 0 12px;}\
.nzw-root :focus-visible{outline:2px solid var(--nzw-accent);outline-offset:2px;}\
.nzw-panel{margin:0 0 24px;padding:20px 24px;background:var(--nzw-raised);border:1px solid var(--nzw-hairline);}\
.nzw-panel>h2{margin:0 0 16px;padding:0 0 12px;border-bottom:1px solid var(--nzw-hairline);}\
.nzw-label{display:block;margin:0 0 6px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--nzw-text-secondary);}\
.nzw-button,.nzw-input,.nzw-tab{font:inherit;color:var(--nzw-text);}\
.nzw-button{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:34px;padding:0 16px;background:var(--nzw-raised);border:1px solid var(--nzw-control-border);cursor:pointer;}\
.nzw-button:hover:not(:disabled){background:var(--nzw-selected);}\
.nzw-button:disabled{color:var(--nzw-text-secondary);border-style:dashed;cursor:not-allowed;}\
.nzw-input{display:block;width:100%;min-height:34px;padding:0 10px;background:var(--nzw-recessed);border:1px solid var(--nzw-control-border);}\
.nzw-table{width:100%;border-collapse:collapse;}\
.nzw-table caption{padding:0 0 4px;text-align:left;color:var(--nzw-text-secondary);}\
.nzw-table th,.nzw-table td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--nzw-hairline);}\
.nzw-table tbody tr:hover{background:var(--nzw-selected);}\
.nzw-table th{font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--nzw-text-secondary);}\
.nzw-tabs{display:flex;border-bottom:1px solid var(--nzw-hairline);}\
.nzw-tab{padding:0 14px;background:none;border:0;border-bottom:2px solid transparent;cursor:pointer;color:var(--nzw-text-secondary);}\
.nzw-tab:hover{color:var(--nzw-text-strong);}\
.nzw-tab[aria-selected=\"true\"]{color:var(--nzw-text-strong);border-bottom-color:var(--nzw-accent);}\
.nzw-list{margin:0;padding:0;list-style:none;border:1px solid var(--nzw-control-border);}\
.nzw-option{padding:8px 12px;border-left:3px solid transparent;border-bottom:1px solid var(--nzw-hairline);cursor:pointer;}\
.nzw-option{display:flex;align-items:baseline;gap:12px;}\
.nzw-option-text{min-width:0;overflow-wrap:anywhere;}\
.nzw-lead{flex:none;min-width:5.25rem;padding:0 8px;border-left:3px solid var(--nzw-text-secondary);font-family:Lato,system-ui,sans-serif;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--nzw-text-strong);}\
.lead-critical{border-left-color:var(--nzw-error);}.lead-high{border-left-color:var(--nzw-warning);}\
.lead-medium{border-left-color:var(--nzw-accent);}.lead-low{border-left-color:var(--nzw-info);}.lead-pass{border-left-color:var(--nzw-success);}\
.nzw-option[aria-selected=\"true\"]{background:var(--nzw-selected);border-left-color:var(--nzw-accent);color:var(--nzw-text-strong);}\
.nzw-palette{max-width:560px;padding:12px;background:var(--nzw-raised);border:1px solid var(--nzw-control-border);}\
.nzw-split{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:24px;align-items:start;}\
.nzw-grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,34rem),1fr));gap:24px;align-items:stretch;margin:0 0 24px;}\
.nzw-grid-2>.nzw-panel,.nzw-grid-2>.nzw-chart{margin:0;}\
.nzw-panel .nzw-grid-2{margin:0;}\
.nzw-filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;}\
.nzw-code{margin:0 0 16px;background:var(--nzw-recessed);border:1px solid var(--nzw-hairline);}\
.nzw-code figcaption.nzw-with-icon{display:flex;}\
.nzw-code figcaption{padding:4px 12px;border-bottom:1px solid var(--nzw-hairline);color:var(--nzw-text-secondary);}\
.nzw-code-body{overflow-x:auto;padding:8px 0;font-family:\"Geist Mono\",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;line-height:1.6;}\
.nzw-code-row{display:grid;grid-template-columns:5ch 1fr;gap:0 12px;padding:0 12px;}\
.nzw-code-gutter{text-align:right;color:var(--nzw-text-secondary);user-select:none;}\
.nzw-code-line{margin:0;font:inherit;white-space:pre;}\
.nzw-code-carets{color:var(--nzw-error);}\
.nzw-code-help{max-width:none;margin:0;padding:4px 12px;border-top:1px solid var(--nzw-hairline);}\
.tok-tag{color:var(--nzw-accent);}.tok-attribute{color:var(--nzw-info);}\
.tok-value{color:var(--nzw-success);}.tok-number{color:var(--nzw-warning);}\
.tok-comment{color:var(--nzw-text-secondary);font-style:italic;}\
.code-hit{background:var(--nzw-selected);text-decoration:underline;text-decoration-color:var(--nzw-error);text-underline-offset:3px;}\
.nzw-crumbs{display:flex;flex-wrap:wrap;align-items:center;gap:4px;margin:0 0 12px;}\
.nzw-hint{margin:4px 0 0;color:var(--nzw-text-secondary);}\
.tool-status{padding:0 8px;border-left:3px solid var(--nzw-text-secondary);}\
.tool-ready{border-left-color:var(--nzw-success);}\
.tool-missing{border-left-color:var(--nzw-error);}\
.tool-unsupported{border-left:6px double var(--nzw-error);}\
.tool-optional{border-left-style:dashed;}\
.nzw-plain{margin:0 0 12px;padding:0;list-style:none;}\
.nzw-link{padding:2px 0;background:none;border:0;color:var(--nzw-accent);cursor:pointer;text-align:left;}\
.nzw-link:hover{text-decoration:underline;}\
.nzw-switch{display:inline-flex;margin:0 0 16px;border:1px solid var(--nzw-control-border);}\
.nzw-switch .nzw-button{border:0;}\
.nzw-switch .nzw-button[aria-pressed=\"true\"]{background:var(--nzw-selected);color:var(--nzw-text-strong);}\
.verdict{display:inline-flex;padding:0 8px;border-left:3px solid var(--nzw-text-secondary);}\
.verdict-pass{border-left-color:var(--nzw-success);}\
.verdict-fail{border-left-color:var(--nzw-error);}\
.verdict-execution-error{border-left:6px double var(--nzw-error);}\
.verdict-insufficient-evidence{border-left-color:var(--nzw-warning);}\
.verdict-not-evaluated{border-left-style:dashed;}\
.nzw-chart{margin:0 0 16px;}\
.nzw-runbar{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:16px 32px;margin:0;}\
.nzw-runbar div{min-width:0;}\
.nzw-runbar dt{margin:0 0 2px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--nzw-text-secondary);}\
.nzw-runbar dd{margin:0;overflow-wrap:anywhere;}\
.nzw-tile[data-state=\"off\"]{background:transparent;border-style:dashed;}\
.nzw-tile[data-state=\"off\"] .nzw-tile-zwerg{font-size:13px;}\
.nzw-footer{max-width:1344px;margin:0 auto;padding:0 32px 32px;text-align:center;font-size:13px;color:var(--nzw-text-secondary);}\
.nzw-root p.nzw-motto{margin:0 0 12px;font-size:17px;font-weight:700;color:var(--nzw-text-strong);}\
.nzw-zwerg{font-weight:700;color:var(--nzw-text-strong);}\
.nzw-block{display:block;}\
.nzw-tile-name{color:var(--nzw-text-secondary);}\
.nzw-chart figcaption{margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--nzw-text-secondary);}\
.nzw-root p.nzw-summary{max-width:80ch;margin:0 0 16px;font-size:17px;line-height:1.6;color:var(--nzw-text-strong);}\
.nzw-chart summary,.nzw-summary-facts summary{cursor:pointer;color:var(--nzw-text-secondary);}\
.nzw-summary-facts li{margin:.35rem 0;}.nzw-summary-facts small{display:block;color:var(--nzw-text-secondary);}\
.nzw-bars{margin:0 0 8px;padding:0;list-style:none;}\
.nzw-bar-row{display:grid;grid-template-columns:minmax(0,13rem) minmax(4rem,1fr) 3ch;gap:12px;align-items:center;padding:4px 0;}\
.nzw-bar-label{padding:0;text-align:left;}\
.nzw-bar-detail{display:block;font-size:12px;color:var(--nzw-text-secondary);}\
.nzw-bar{display:block;width:100%;height:10px;}\
.nzw-bar-track{fill:var(--nzw-recessed);}\
.nzw-bar-fill{transform-box:fill-box;transform-origin:0 50%;}\
.tone-critical{fill:var(--nzw-error);}.tone-high{fill:var(--nzw-warning);}\
.tone-medium{fill:var(--nzw-accent);}.tone-low{fill:var(--nzw-info);}\
.tone-info{fill:var(--nzw-text-secondary);}\
.nzw-bar-value{text-align:right;}\
.nzw-tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(15rem,1fr));gap:12px;margin:0 0 12px;padding:0;list-style:none;}\
.nzw-tile{display:grid;gap:4px;width:100%;height:100%;align-content:start;min-height:6.5rem;padding:12px 16px;text-align:left;font:inherit;\
color:inherit;background:var(--nzw-raised);border:1px solid var(--nzw-control-border);cursor:pointer;}\
.nzw-tile:hover{background:var(--nzw-selected);}\
.nzw-tile-name{font-weight:700;color:var(--nzw-text-strong);}\
.nzw-tile-counts{color:var(--nzw-text-secondary);}\
.nzw-columns{display:flex;gap:12px;align-items:flex-end;margin:0 0 8px;padding:0;list-style:none;overflow-x:auto;}\
.nzw-column{flex:1 1 0;min-width:5rem;max-width:9rem;}\
.nzw-col{display:grid;gap:2px;justify-items:center;width:100%;padding:4px;font:inherit;color:inherit;\
background:none;border:1px solid transparent;cursor:pointer;}\
.nzw-col:hover{background:var(--nzw-selected);}\
.nzw-col[aria-current=\"true\"]{border-color:var(--nzw-accent);}\
.nzw-col-bar{display:block;width:100%;height:120px;}\
.nzw-col-track{fill:var(--nzw-recessed);}\
.nzw-col-fill{transform-box:fill-box;transform-origin:50% 100%;}\
.nzw-col-label,.nzw-col-note{font-size:12px;text-align:center;}\
.nzw-col-note{color:var(--nzw-text-secondary);}\
.nzw-legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 8px;padding:0;list-style:none;}\
.nzw-swatch{width:10px;height:10px;vertical-align:-1px;}\
.tone-passed{fill:var(--nzw-success);}.tone-failed{fill:var(--nzw-error);}\
.tone-insufficient{fill:var(--nzw-warning);}.tone-execution-error{fill:var(--nzw-info);}\
.tone-not-applicable{fill:var(--nzw-text-secondary);}.tone-waived{fill:var(--nzw-accent);}\
@media (prefers-reduced-motion: no-preference){@keyframes nzw-grow{from{transform:scaleX(0);}to{transform:scaleX(1);}}\
@keyframes nzw-rise{from{transform:scaleY(0);}to{transform:scaleY(1);}}\
.nzw-root .nzw-bar-fill{animation:nzw-grow 180ms ease-out;}\
.nzw-root .nzw-col-fill{animation:nzw-rise 180ms ease-out;}}\
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_follows_rfc_4648() {
        for (input, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input.as_bytes()), encoded, "{input:?}");
        }
    }

    #[test]
    fn the_fonts_are_embedded_and_ship_with_their_licences() {
        for (_, _, bytes) in FACES {
            assert_eq!(&bytes[..4], b"wOF2", "a WOFF2 file");
        }
        for licence in [
            include_str!("../assets/fonts/OFL-Lato.txt"),
            include_str!("../assets/fonts/OFL-CommitMono.txt"),
            include_str!("../assets/fonts/OFL-GeistMono.txt"),
        ] {
            assert!(licence.contains("SIL OPEN FONT LICENSE Version 1.1"));
        }
        assert!(include_str!("../assets/fonts/OFL-Lato.txt").contains("Lato"));
        assert!(include_str!("../assets/fonts/OFL-CommitMono.txt").contains("Commit Mono"));
        assert!(
            include_str!("../assets/fonts/OFL-GeistMono.txt").contains("Geist Project Authors")
        );
        let css = stylesheet();
        assert!(css.contains("font-family:\"Lato\""));
        assert!(css.contains("font-family:\"Commit Mono\""));
        assert!(css.contains("font-display:swap"));
        assert_eq!(css.matches("@font-face").count(), FACES.len());
        assert!(
            css.contains("data:font/woff2;base64,d09GMg"),
            "the base64 of `wOF2`"
        );
    }

    #[test]
    fn every_rule_has_a_selector_and_the_rule_that_squares_every_corner_is_whole() {
        // A declaration that loses its selector is glued to the next one and silently breaks
        // it, which a check for words in the text does not see.
        let css = stylesheet();
        let without_fonts = css
            .split("@font-face{")
            .map(|part| part.split_once('}').map_or(part, |(_, rest)| rest));
        for part in without_fonts {
            let mut depth = 0_i32;
            let mut selector = String::new();
            for c in part.chars() {
                match c {
                    '{' => {
                        if depth == 0 || selector.trim_start().starts_with('@') {
                            assert!(
                                !selector.contains(';'),
                                "a declaration without its rule: {}",
                                selector.chars().take(80).collect::<String>()
                            );
                        }
                        if depth == 0 {
                            selector.clear();
                        }
                        depth += 1;
                    }
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            selector.clear();
                        }
                    }
                    _ if depth == 0 => selector.push(c),
                    _ => {}
                }
            }
            assert_eq!(depth, 0, "braces are balanced");
        }
        assert!(css.contains(
            ".nzw-root *,.nzw-root *::before,.nzw-root *::after{box-sizing:border-box;border-radius:0;"
        ));
    }

    #[test]
    fn geist_mono_sets_the_code_window_and_nothing_else() {
        let css = stylesheet();
        let uses: Vec<_> = css.match_indices("font-family:\"Geist Mono\"").collect();
        assert_eq!(uses.len(), 2, "the face and one rule");
        let rule = css
            .rfind(".nzw-code-body{")
            .expect("the code window has a rule");
        let (at, _) = uses[1];
        assert!(
            at > rule && css[rule..at].matches('}').count() == 0,
            "the one use is inside the code window's rule"
        );
    }

    #[test]
    fn every_corner_is_square_and_nothing_casts_a_shadow() {
        let css = stylesheet();
        assert!(!css.contains("box-shadow"), "surfaces are flat");
        assert!(!css.contains("text-shadow"));
        let mut radii = 0;
        for part in css.split("border-radius:").skip(1) {
            radii += 1;
            assert!(
                part.starts_with("0;") || part.starts_with("0}"),
                "a non-zero radius: {}",
                &part[..part.len().min(20)]
            );
        }
        assert!(radii >= 1, "the reset states it");
    }

    #[test]
    fn the_stylesheet_needs_no_network() {
        let css = stylesheet();
        assert!(!css.contains("http://") && !css.contains("https://"));
        assert!(!css.contains("@import"));
        // The only url() calls are the embedded fonts.
        assert_eq!(css.matches("url(").count(), FACES.len());
    }

    /// The text of the one rule that allows motion, `@media (prefers-reduced-motion: no-preference)`.
    fn motion_block(css: &str) -> (usize, usize) {
        let start = css
            .find("@media (prefers-reduced-motion: no-preference){")
            .expect("motion is allowed only under a media query");
        let mut depth = 0_usize;
        for (offset, c) in css[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return (start, start + offset);
                    }
                }
                _ => {}
            }
        }
        panic!("the motion block is not closed");
    }

    #[test]
    fn motion_is_allowed_only_to_show_a_change_of_state_briefly_and_never_to_those_who_ask_for_none()
     {
        let css = stylesheet();
        let (start, end) = motion_block(css);
        let inside = &css[start..end];
        assert_eq!(
            css.matches("@keyframes").count(),
            inside.matches("@keyframes").count(),
            "every animation is inside the motion block"
        );
        assert_eq!(inside.matches("@keyframes").count(), 2);
        assert_eq!(css.matches("@media (prefers-reduced-motion").count(), 1);

        // Outside the block nothing animates or transitions.
        let outside = format!("{}{}", &css[..start], &css[end..]);
        assert!(outside.contains("animation:none") && outside.contains("transition:none"));
        for declaration in outside.split("animation:").skip(1) {
            assert!(
                declaration.starts_with("none"),
                "an animation outside the block"
            );
        }
        for declaration in outside.split("transition:").skip(1) {
            assert!(declaration.starts_with("none"), "a transition anywhere");
        }

        // Inside it, every animation lasts at most 200 ms and none repeats.
        for declaration in inside.split("animation:").skip(1) {
            let value = declaration.split([';', '}']).next().unwrap_or_default();
            let millis: u32 = value
                .split_whitespace()
                .find_map(|part| part.strip_suffix("ms").and_then(|n| n.parse().ok()))
                .expect("a duration in milliseconds");
            assert!(millis <= 200, "{value}");
            assert!(
                !value.contains("infinite") && !value.contains("alternate"),
                "{value}"
            );
        }
        assert!(!inside.contains("transition:"));
    }

    #[test]
    fn focus_is_always_visible() {
        let css = stylesheet();
        assert!(css.contains(":focus-visible{outline:2px solid var(--nzw-accent)"));
        assert!(!css.contains("outline:none") && !css.contains("outline:0"));
    }

    #[test]
    fn both_variants_are_defined_with_the_checked_roles() {
        let css = stylesheet();
        for theme in [&DARK, &LIGHT] {
            for value in [
                theme.surfaces.page,
                theme.text.primary.value,
                theme.text.error.value,
                theme.text.accent.value,
                theme.control_border.value,
                theme.hairline.value,
            ] {
                assert!(css.contains(value), "{value} is in the stylesheet");
            }
        }
        assert!(css.contains("@media (prefers-color-scheme: light)"));
        assert!(css.contains(".nzw-root[data-theme=\"dark\"]"));
        assert!(css.contains(".nzw-root[data-theme=\"light\"]"));
    }

    #[test]
    fn a_choice_maps_to_the_root_attribute() {
        assert_eq!(ThemeChoice::default(), ThemeChoice::System);
        assert_eq!(ThemeChoice::System.attribute(), None);
        assert_eq!(ThemeChoice::Dark.attribute(), Some("dark"));
        assert_eq!(ThemeChoice::Light.attribute(), Some("light"));
        let labels: std::collections::BTreeSet<_> = ThemeChoice::ALL
            .into_iter()
            .map(ThemeChoice::label)
            .collect();
        assert_eq!(labels.len(), 3);
    }
}
