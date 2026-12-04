//! Line icons for the Workbench.
//!
//! The shapes are from [Lucide](https://lucide.dev) (ISC licence, `assets/icons/LICENSE`),
//! vendored as inline SVG so the Workbench needs no network and no icon font. Each icon is drawn
//! with a thin 1.5 px stroke in the current text colour. An icon is decoration only: it is hidden
//! from assistive technology and always sits beside the words that carry the meaning.

use dioxus::prelude::*;

/// The icons the Workbench uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconName {
    /// Lucide `layout-dashboard`.
    LayoutDashboard,
    /// Lucide `shield-check`.
    ShieldCheck,
    /// Lucide `play`.
    Play,
    /// Lucide `square`.
    Square,
    /// Lucide `list-filter`.
    ListFilter,
    /// Lucide `sun`.
    Sun,
    /// Lucide `moon`.
    Moon,
    /// Lucide `monitor`.
    Monitor,
    /// Lucide `circle-check`.
    CircleCheck,
    /// Lucide `circle-x`.
    CircleX,
    /// Lucide `circle-help`.
    CircleHelp,
    /// Lucide `circle-dashed`.
    CircleDashed,
    /// Lucide `minus`.
    Minus,
    /// Lucide `eye-off`.
    EyeOff,
    /// Lucide `octagon-alert`.
    OctagonAlert,
    /// Lucide `layers`.
    Layers,
    /// Lucide `arrow-up-right`.
    ArrowUpRight,
    /// Lucide `link-2`.
    Link,
    /// Lucide `triangle-alert`.
    TriangleAlert,
    /// Lucide `info`.
    Info,
    /// Lucide `wrench`.
    Wrench,
    /// Lucide `refresh-cw`.
    RefreshCw,
    /// Lucide `file-search`.
    FileSearch,
    /// Lucide `microscope`.
    Microscope,
    /// Lucide `chevron-right`.
    ChevronRight,
    /// Lucide `history`.
    History,
    /// Lucide `download`.
    Download,
    /// Lucide `chart-column`.
    ChartColumn,
    /// Lucide `users`.
    Users,
}

impl IconName {
    /// Every icon, so a test can check each one.
    pub const ALL: [Self; 29] = [
        Self::LayoutDashboard,
        Self::ShieldCheck,
        Self::Play,
        Self::Square,
        Self::ListFilter,
        Self::Sun,
        Self::Moon,
        Self::Monitor,
        Self::CircleCheck,
        Self::CircleX,
        Self::CircleHelp,
        Self::CircleDashed,
        Self::Minus,
        Self::EyeOff,
        Self::OctagonAlert,
        Self::Layers,
        Self::ArrowUpRight,
        Self::Link,
        Self::TriangleAlert,
        Self::Info,
        Self::Wrench,
        Self::RefreshCw,
        Self::FileSearch,
        Self::Microscope,
        Self::ChevronRight,
        Self::History,
        Self::Download,
        Self::ChartColumn,
        Self::Users,
    ];

    /// The SVG shapes of the icon, on a 24 by 24 grid.
    #[must_use]
    pub const fn shapes(self) -> &'static str {
        match self {
            Self::LayoutDashboard => {
                r#"<rect width="7" height="9" x="3" y="3" rx="1"/> <rect width="7" height="5" x="14" y="3" rx="1"/> <rect width="7" height="9" x="14" y="12" rx="1"/> <rect width="7" height="5" x="3" y="16" rx="1"/>"#
            }
            Self::ShieldCheck => {
                r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/> <path d="m9 12 2 2 4-4"/>"#
            }
            Self::Play => {
                r#"<path d="M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z"/>"#
            }
            Self::Square => r#"<rect width="18" height="18" x="3" y="3" rx="2"/>"#,
            Self::ListFilter => r#"<path d="M2 5h20"/> <path d="M6 12h12"/> <path d="M9 19h6"/>"#,
            Self::Sun => {
                r#"<circle cx="12" cy="12" r="4"/> <path d="M12 2v2"/> <path d="M12 20v2"/> <path d="m4.93 4.93 1.41 1.41"/> <path d="m17.66 17.66 1.41 1.41"/> <path d="M2 12h2"/> <path d="M20 12h2"/> <path d="m6.34 17.66-1.41 1.41"/> <path d="m19.07 4.93-1.41 1.41"/>"#
            }
            Self::Moon => {
                r#"<path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/>"#
            }
            Self::Monitor => {
                r#"<rect width="20" height="14" x="2" y="3" rx="2"/> <line x1="8" x2="16" y1="21" y2="21"/> <line x1="12" x2="12" y1="17" y2="21"/>"#
            }
            Self::CircleCheck => {
                r#"<circle cx="12" cy="12" r="10"/> <path d="m16 9-5.5 5.5L8 12"/>"#
            }
            Self::CircleX => {
                r#"<circle cx="12" cy="12" r="10"/> <path d="m15 9-6 6"/> <path d="m9 9 6 6"/>"#
            }
            Self::CircleHelp => {
                r#"<circle cx="12" cy="12" r="10"/> <path d="M9 9.5a3 2.5 0 0 1 6 0c0 2-2 2-3 3.5"/> <path d="M12 17h.01"/>"#
            }
            Self::CircleDashed => {
                r#"<path d="M10.1 2.182a10 10 0 0 1 3.8 0"/> <path d="M13.9 21.818a10 10 0 0 1-3.8 0"/> <path d="M17.609 3.721a10 10 0 0 1 2.69 2.7"/> <path d="M2.182 13.9a10 10 0 0 1 0-3.8"/> <path d="M20.279 17.609a10 10 0 0 1-2.7 2.69"/> <path d="M21.818 10.1a10 10 0 0 1 0 3.8"/> <path d="M3.721 6.391a10 10 0 0 1 2.7-2.69"/> <path d="M6.391 20.279a10 10 0 0 1-2.69-2.7"/>"#
            }
            Self::Minus => r#"<path d="M5 12h14"/>"#,
            Self::EyeOff => {
                r#"<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.8 10.8 0 0 1-1.444 2.49"/> <path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/> <path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/> <path d="m2 2 20 20"/>"#
            }
            Self::OctagonAlert => {
                r#"<path d="M12 16h.01"/> <path d="M12 8v4"/> <path d="M15.312 2a2 2 0 0 1 1.414.586l4.688 4.688A2 2 0 0 1 22 8.688v6.624a2 2 0 0 1-.586 1.414l-4.688 4.688a2 2 0 0 1-1.414.586H8.688a2 2 0 0 1-1.414-.586l-4.688-4.688A2 2 0 0 1 2 15.312V8.688a2 2 0 0 1 .586-1.414l4.688-4.688A2 2 0 0 1 8.688 2z"/>"#
            }
            Self::Layers => {
                r#"<path d="M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z"/> <path d="M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12"/> <path d="M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17"/>"#
            }
            Self::ArrowUpRight => r#"<path d="M7 7h10v10"/> <path d="M7 17 17 7"/>"#,
            Self::Link => {
                r#"<path d="M9 17H7A5 5 0 0 1 7 7h2"/> <path d="M15 7h2a5 5 0 1 1 0 10h-2"/> <line x1="8" x2="16" y1="12" y2="12"/>"#
            }
            Self::TriangleAlert => {
                r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/> <path d="M12 9v4"/> <path d="M12 17h.01"/>"#
            }
            Self::Info => {
                r#"<circle cx="12" cy="12" r="10"/> <path d="M12 16v-4"/> <path d="M12 8h.01"/>"#
            }
            Self::Wrench => {
                r#"<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.106-3.105c.32-.322.863-.22.983.218a6 6 0 0 1-8.259 7.057l-7.91 7.91a1 1 0 0 1-2.999-3l7.91-7.91a6 6 0 0 1 7.057-8.259c.438.12.54.662.219.984z"/>"#
            }
            Self::RefreshCw => {
                r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/> <path d="M21 3v5h-5"/> <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/> <path d="M8 16H3v5"/>"#
            }
            Self::FileSearch => {
                r#"<path d="M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z"/> <path d="M14 2v5a1 1 0 0 0 1 1h5"/> <circle cx="11.5" cy="14.5" r="2.5"/> <path d="M13.3 16.3 15 18"/>"#
            }
            Self::Microscope => {
                r#"<path d="M6 18h8"/> <path d="M3 22h18"/> <path d="M14 22a7 7 0 1 0 0-14h-1"/> <path d="M9 14h2"/> <path d="M9 12a2 2 0 0 1-2-2V6h6v4a2 2 0 0 1-2 2Z"/> <path d="M12 6V3a1 1 0 0 0-1-1H9a1 1 0 0 0-1 1v3"/>"#
            }
            Self::ChevronRight => r#"<path d="m9 18 6-6-6-6"/>"#,
            Self::History => {
                r#"<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/> <path d="M3 3v5h5"/> <path d="M12 7v5l4 2"/>"#
            }
            Self::Download => {
                r#"<path d="M12 15V3"/> <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/> <path d="m7 10 5 5 5-5"/>"#
            }
            Self::Users => {
                r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/> <path d="M16 3.128a4 4 0 0 1 0 7.744"/> <path d="M22 21v-2a4 4 0 0 0-3-3.87"/> <circle cx="9" cy="7" r="4"/>"#
            }
            Self::ChartColumn => {
                r#"<path d="M3 3v16a2 2 0 0 0 2 2h16"/> <path d="M18 17V9"/> <path d="M13 17V5"/> <path d="M8 17v-3"/>"#
            }
        }
    }
}

/// An icon, 16 px square, in the colour of the surrounding text.
#[component]
pub fn Icon(name: IconName) -> Element {
    rsx! {
        svg {
            class: "nzw-icon",
            width: "16",
            height: "16",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.5",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            "aria-hidden": "true",
            "focusable": "false",
            dangerous_inner_html: name.shapes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(name: IconName) -> String {
        fn app(name: IconName) -> Element {
            rsx! { Icon { name } }
        }
        let mut dom = VirtualDom::new_with_props(app, name);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn every_icon_draws_something_and_is_hidden_from_assistive_technology() {
        for name in IconName::ALL {
            let html = render(name);
            assert!(
                name.shapes().contains("<path")
                    || name.shapes().contains("<circle")
                    || name.shapes().contains("<rect"),
                "{name:?} has a shape"
            );
            assert!(html.contains("aria-hidden=\"true\""), "{html}");
            assert!(html.contains("stroke-width=\"1.5\""), "{html}");
            assert!(
                html.contains(name.shapes()),
                "{name:?} is not escaped: {html}"
            );
        }
    }

    #[test]
    fn the_icons_are_all_different() {
        let shapes: std::collections::BTreeSet<_> =
            IconName::ALL.into_iter().map(IconName::shapes).collect();
        assert_eq!(shapes.len(), IconName::ALL.len());
    }
}
