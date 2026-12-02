//! Colour roles of the Workbench, taken from the Guttenbergovitz theme and checked for contrast.
//!
//! The theme's `palette.json` was designed for editors, where comments are deliberately faint and
//! status colours mark syntax rather than carry words. A user interface needs text that can be
//! read, so each role used for text or for the edge of a control either is a raw theme token
//! that already meets its contrast threshold, or is a *derived* token: the same hue and
//! saturation as the raw token, with the lightness moved until the threshold is met on the
//! hardest surface. The tests prove both, and prove that each derived token is still needed, so a
//! fix upstream is noticed and the derivation removed.
//!
//! The thresholds are the WCAG 2.x contrast ratios for text (4.5:1) and for the boundary of a
//! user interface component (3:1). Meeting them is a necessary check, not a statement that the
//! Workbench conforms to WCAG.

/// Version of the theme's `palette.json` the values below were taken from.
pub const THEME_VERSION: &str = "2.1.0";

/// Commit of `guttenbergovitz/guttenbergovitz-theme` the values below were taken from.
pub const THEME_COMMIT: &str = "d06d47d";

/// Minimum contrast ratio of text against the surface it sits on.
pub const TEXT_CONTRAST: f64 = 4.5;

/// Minimum contrast ratio of a control's boundary against the surface around it.
pub const CONTROL_CONTRAST: f64 = 3.0;

/// The two variants of the theme the Workbench offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// Warm charcoal.
    Dark,
    /// Aged paper.
    Light,
}

/// A colour role: the value to use and the raw theme token it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colour {
    /// The `#rrggbb` value to use.
    pub value: &'static str,
    /// The raw theme token. Equal to `value` when the token is used as it is.
    pub raw: &'static str,
}

impl Colour {
    const fn token(value: &'static str) -> Self {
        Self { value, raw: value }
    }

    const fn derived(value: &'static str, raw: &'static str) -> Self {
        Self { value, raw }
    }

    /// Whether the role had to be adjusted from the raw theme token.
    #[must_use]
    pub const fn is_derived(&self) -> bool {
        // Compared byte by byte because `str` equality is not const.
        let (a, b) = (self.value.as_bytes(), self.raw.as_bytes());
        if a.len() != b.len() {
            return true;
        }
        let mut index = 0;
        while index < a.len() {
            if a[index] != b[index] {
                return true;
            }
            index += 1;
        }
        false
    }
}

/// The backgrounds text and controls sit on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Surfaces {
    /// The page.
    pub page: &'static str,
    /// Recessed areas.
    pub recessed: &'static str,
    /// Raised areas, such as panels.
    pub raised: &'static str,
    /// The selected row.
    pub selected: &'static str,
}

impl Surfaces {
    /// Every surface, for checks that must hold on all of them.
    #[must_use]
    pub const fn all(&self) -> [&'static str; 4] {
        [self.page, self.recessed, self.raised, self.selected]
    }
}

/// Roles for text and for the things that carry words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRoles {
    /// Running text, labels and values.
    pub primary: Colour,
    /// Headings and emphasis.
    pub strong: Colour,
    /// Supporting text.
    pub secondary: Colour,
    /// Errors and failures.
    pub error: Colour,
    /// Warnings.
    pub warning: Colour,
    /// Information.
    pub info: Colour,
    /// Success.
    pub success: Colour,
    /// Links and the focus ring.
    pub accent: Colour,
}

impl TextRoles {
    /// Every text role with its name, for checks that must hold on all of them.
    #[must_use]
    pub const fn all(&self) -> [(&'static str, Colour); 8] {
        [
            ("primary", self.primary),
            ("strong", self.strong),
            ("secondary", self.secondary),
            ("error", self.error),
            ("warning", self.warning),
            ("info", self.info),
            ("success", self.success),
            ("accent", self.accent),
        ]
    }
}

/// One variant of the theme as the Workbench uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    /// Which variant this is.
    pub variant: Variant,
    /// Backgrounds.
    pub surfaces: Surfaces,
    /// Text roles.
    pub text: TextRoles,
    /// The edge of an input, a button or a table.
    pub control_border: Colour,
    /// A separator between groups. Decorative: it carries no information, so it is the raw
    /// theme border and is not held to a contrast threshold.
    pub hairline: Colour,
}

/// The dark variant.
pub const DARK: Theme = Theme {
    variant: Variant::Dark,
    surfaces: Surfaces {
        page: "#232326",
        recessed: "#1d1d20",
        raised: "#2a2a2d",
        selected: "#3a3a3d",
    },
    text: TextRoles {
        primary: Colour::token("#d4be98"),
        strong: Colour::token("#e0d2a6"),
        secondary: Colour::derived("#ada291", "#a69a88"),
        error: Colour::derived("#da9090", "#cc6666"),
        warning: Colour::token("#de935f"),
        info: Colour::derived("#88a7c1", "#81a2be"),
        success: Colour::token("#b5bd68"),
        accent: Colour::derived("#86a7c8", "#7a9ec2"),
    },
    control_border: Colour::derived("#838389", "#3a3a3d"),
    hairline: Colour::token("#3a3a3d"),
};

/// The light variant.
pub const LIGHT: Theme = Theme {
    variant: Variant::Light,
    surfaces: Surfaces {
        page: "#f5f3f0",
        recessed: "#eae8e5",
        raised: "#ffffff",
        selected: "#e8e6e3",
    },
    text: TextRoles {
        primary: Colour::token("#5a4a3a"),
        strong: Colour::token("#3a2a1a"),
        secondary: Colour::derived("#746556", "#7a6a5a"),
        error: Colour::derived("#b63d3d", "#cc6666"),
        warning: Colour::derived("#9e5421", "#de935f"),
        info: Colour::derived("#4e698b", "#5e7ea5"),
        success: Colour::derived("#566e4e", "#6b8860"),
        accent: Colour::derived("#4e698b", "#5e7ea5"),
    },
    control_border: Colour::derived("#8a837a", "#d8d6d3"),
    hairline: Colour::token("#d8d6d3"),
};

/// Theme tokens the Workbench never uses for text, because the theme dims them on purpose.
/// They may decorate (separators, disabled states) but never carry information.
pub const DECORATIVE_ONLY: [(&str, &str); 2] = [("fg_dim", "#7c7c7c"), ("comment", "#5e5e62")];

/// The theme for a variant.
#[must_use]
pub const fn theme(variant: Variant) -> &'static Theme {
    match variant {
        Variant::Dark => &DARK,
        Variant::Light => &LIGHT,
    }
}

fn channels(hex: &str) -> Option<[u8; 3]> {
    let digits = hex.strip_prefix('#')?;
    if digits.len() != 6 {
        return None;
    }
    let byte = |range: std::ops::Range<usize>| u8::from_str_radix(digits.get(range)?, 16).ok();
    Some([byte(0..2)?, byte(2..4)?, byte(4..6)?])
}

fn relative_luminance(hex: &str) -> Option<f64> {
    let linear = |channel: u8| {
        let value = f64::from(channel) / 255.0;
        if value <= 0.039_28 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let [r, g, b] = channels(hex)?;
    Some(0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b))
}

/// The WCAG contrast ratio of two `#rrggbb` colours, or `None` when either is not one.
#[must_use]
pub fn contrast_ratio(a: &str, b: &str) -> Option<f64> {
    let (la, lb) = (relative_luminance(a)?, relative_luminance(b)?);
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((lighter + 0.05) / (darker + 0.05))
}

/// The contrast of `colour` on the surface where it is hardest to read.
#[must_use]
pub fn worst_contrast(colour: &str, surfaces: &Surfaces) -> Option<f64> {
    surfaces
        .all()
        .into_iter()
        .filter_map(|surface| contrast_ratio(colour, surface))
        .reduce(f64::min)
}

#[cfg(test)]
mod tests {
    use super::*;

    const THEMES: [&Theme; 2] = [&DARK, &LIGHT];

    fn worst(colour: &str, theme: &Theme) -> f64 {
        worst_contrast(colour, &theme.surfaces).expect("valid colours")
    }

    #[test]
    fn contrast_follows_the_wcag_definition() {
        assert!((contrast_ratio("#000000", "#ffffff").expect("valid") - 21.0).abs() < 1e-9);
        assert!((contrast_ratio("#777777", "#777777").expect("valid") - 1.0).abs() < 1e-9);
        assert_eq!(contrast_ratio("#12345", "#ffffff"), None);
        assert_eq!(contrast_ratio("123456", "#ffffff"), None);
    }

    #[test]
    fn every_text_role_is_readable_on_every_surface() {
        for theme in THEMES {
            for (name, colour) in theme.text.all() {
                let ratio = worst(colour.value, theme);
                assert!(
                    ratio >= TEXT_CONTRAST,
                    "{:?} {name} {} reaches {ratio:.2}:1, below {TEXT_CONTRAST}:1",
                    theme.variant,
                    colour.value
                );
            }
        }
    }

    #[test]
    fn a_control_boundary_stands_out_from_every_surface() {
        for theme in THEMES {
            let ratio = worst(theme.control_border.value, theme);
            assert!(
                ratio >= CONTROL_CONTRAST,
                "{:?} control border reaches {ratio:.2}:1, below {CONTROL_CONTRAST}:1",
                theme.variant
            );
        }
    }

    #[test]
    fn a_derived_role_is_only_used_where_the_raw_token_falls_short() {
        for theme in THEMES {
            for (name, colour) in theme.text.all() {
                let raw = worst(colour.raw, theme);
                assert_eq!(
                    colour.is_derived(),
                    raw < TEXT_CONTRAST,
                    "{:?} {name}: raw {} reaches {raw:.2}:1",
                    theme.variant,
                    colour.raw
                );
            }
            let border = worst(theme.control_border.raw, theme);
            assert!(
                theme.control_border.is_derived() && border < CONTROL_CONTRAST,
                "{:?} raw border {} reaches {border:.2}:1",
                theme.variant,
                theme.control_border.raw
            );
        }
    }

    /// Hue in degrees of a `#rrggbb` colour.
    fn hue(hex: &str) -> f64 {
        let [r, g, b] = channels(hex)
            .expect("valid colour")
            .map(|c| f64::from(c) / 255.0);
        let (max, min) = (r.max(g).max(b), r.min(g).min(b));
        let delta = max - min;
        if delta == 0.0 {
            return 0.0;
        }
        let sector = if (max - r).abs() < f64::EPSILON {
            ((g - b) / delta).rem_euclid(6.0)
        } else if (max - g).abs() < f64::EPSILON {
            (b - r) / delta + 2.0
        } else {
            (r - g) / delta + 4.0
        };
        sector * 60.0
    }

    #[test]
    fn a_derived_role_keeps_the_hue_of_its_theme_token() {
        for theme in THEMES {
            let derived = theme
                .text
                .all()
                .into_iter()
                .chain([("control_border", theme.control_border)])
                .filter(|(_, colour)| colour.is_derived());
            for (name, colour) in derived {
                let mut gap = (hue(colour.value) - hue(colour.raw)).abs();
                if gap > 180.0 {
                    gap = 360.0 - gap;
                }
                assert!(
                    gap <= 8.0,
                    "{:?} {name}: {} drifts {gap:.1}° from {}",
                    theme.variant,
                    colour.value,
                    colour.raw
                );
            }
        }
    }

    #[test]
    fn the_theme_dims_some_tokens_too_far_to_carry_text() {
        // Documents why these are decorative only: they fall short on the darkest variant's
        // hardest surface and on the light variant alike.
        for (name, dark_value) in DECORATIVE_ONLY {
            assert!(
                worst(dark_value, &DARK) < TEXT_CONTRAST,
                "{name} {dark_value} on the dark variant"
            );
        }
        assert!(
            worst("#a19f9e", &LIGHT) < TEXT_CONTRAST,
            "fg_dim on the light variant"
        );
    }

    const VENDORED: &str = include_str!("../assets/palette.json");

    fn token<'a>(json: &'a serde_json::Value, variant: &str, group: &str, name: &str) -> &'a str {
        json[variant][group][name]
            .as_str()
            .unwrap_or_else(|| panic!("palette.json has {variant}.{group}.{name}"))
    }

    #[test]
    fn the_colours_match_the_vendored_theme_file() {
        let json: serde_json::Value = serde_json::from_str(VENDORED).expect("palette.json parses");
        assert_eq!(
            json["meta"]["version"].as_str(),
            Some(THEME_VERSION),
            "THEME_VERSION names the vendored file"
        );
        for (theme, variant) in [(&DARK, "dark"), (&LIGHT, "light")] {
            let t = |group: &str, name: &str| token(&json, variant, group, name);
            assert_eq!(theme.surfaces.page, t("base", "bg"), "{variant} page");
            assert_eq!(
                theme.surfaces.recessed,
                t("base", "bg_dark"),
                "{variant} recessed"
            );
            assert_eq!(
                theme.surfaces.raised,
                t("base", "bg_light"),
                "{variant} raised"
            );
            assert_eq!(
                theme.surfaces.selected,
                t("ui", "selection"),
                "{variant} selected"
            );
            assert_eq!(
                theme.hairline.value,
                t("ui", "border"),
                "{variant} hairline"
            );
            assert_eq!(
                theme.control_border.raw,
                t("ui", "border"),
                "{variant} border"
            );
            for (name, colour) in theme.text.all() {
                let source = match name {
                    "primary" => t("base", "fg"),
                    "strong" => t("base", "fg_light"),
                    "secondary" => t("base", "fg_dark"),
                    "error" => t("status", "error"),
                    "warning" => t("status", "warning"),
                    "info" => t("status", "info"),
                    "success" => t("status", "success"),
                    "accent" => t("accents", "blue"),
                    other => panic!("unmapped role {other}"),
                };
                assert_eq!(colour.raw, source, "{variant} {name}");
            }
        }
        assert_eq!(DECORATIVE_ONLY[0].1, token(&json, "dark", "base", "fg_dim"));
        assert_eq!(
            DECORATIVE_ONLY[1].1,
            token(&json, "dark", "semantic", "comment")
        );
    }

    #[test]
    fn the_two_variants_differ_in_every_surface() {
        for (dark, light) in DARK.surfaces.all().into_iter().zip(LIGHT.surfaces.all()) {
            assert_ne!(dark, light);
        }
    }
}
