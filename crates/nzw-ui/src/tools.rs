//! The Tools screen: which instruments the engine drives can be used on this machine.
//!
//! The engine's browser-backed checks, accessibility audit, performance audit and TLS
//! enumeration depend on programs that are not part of the Workbench. This screen shows the
//! result of looking for them, as the engine reports it. A missing instrument lowers what an
//! audit can establish; it never reads as a pass, and the screen says what each one enables.

use dioxus::prelude::*;
use nzw_contracts::workbench::{ToolStatus, ToolView};

use crate::components::{Button, Panel};
use crate::icons::{Icon, IconName};

/// What the Tools screen has to show right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolsState {
    /// The instruments are being looked for.
    Loading,
    /// They could not be checked. Nothing is claimed about any of them.
    Unavailable(String),
    /// What was found, in presentation order.
    Loaded(Vec<ToolView>),
}

/// The words for a status.
#[must_use]
pub const fn tool_status_label(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::Ready => "Ready",
        ToolStatus::Optional => "Not installed (optional)",
        ToolStatus::Missing => "Missing",
        ToolStatus::Unsupported => "Unsupported",
    }
}

/// A style-friendly name for a status.
#[must_use]
pub const fn tool_status_slug(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::Ready => "ready",
        ToolStatus::Optional => "optional",
        ToolStatus::Missing => "missing",
        ToolStatus::Unsupported => "unsupported",
    }
}

/// The line icon beside a status. It repeats the words, never replaces them.
#[must_use]
pub const fn tool_status_icon(status: ToolStatus) -> IconName {
    match status {
        ToolStatus::Ready => IconName::CircleCheck,
        ToolStatus::Optional => IconName::CircleDashed,
        ToolStatus::Missing => IconName::CircleX,
        ToolStatus::Unsupported => IconName::OctagonAlert,
    }
}

/// The Tools screen. `onrecheck` looks for the instruments again, for example after installing
/// one.
#[component]
pub fn ToolsScreen(state: ToolsState, onrecheck: EventHandler<()>) -> Element {
    match state {
        ToolsState::Loading => rsx! {
            Panel { title: "Tools".to_owned(), p { "Looking for the instruments…" } }
        },
        ToolsState::Unavailable(reason) => rsx! {
            Panel { title: "Tools".to_owned(),
                p { class: "nzw-notice",
                    "The instruments could not be checked, so nothing is known about them: {reason}"
                }
                Button {
                    label: "Check again".to_owned(),
                    icon: IconName::RefreshCw,
                    onclick: move |()| onrecheck.call(()),
                }
            }
        },
        ToolsState::Loaded(tools) => loaded(&tools, onrecheck),
    }
}

fn loaded(tools: &[ToolView], onrecheck: EventHandler<()>) -> Element {
    let ready = tools
        .iter()
        .filter(|tool| tool.status == ToolStatus::Ready)
        .count();
    let total = tools.len();
    rsx! {
        Panel { title: "Tools".to_owned(),
            p { "{ready} of {total} instruments are ready." }
            if ready < total {
                p { class: "nzw-notice",
                    "An audit that needs a missing instrument reports that part as not evaluated. It never counts it as passed."
                }
            }
            Button {
                label: "Check again".to_owned(),
                icon: IconName::RefreshCw,
                onclick: move |()| onrecheck.call(()),
            }
        }
        Panel { title: "Instruments".to_owned(),
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Status" }
                        th { scope: "col", "Instrument" }
                        th { scope: "col", "Enables" }
                        th { scope: "col", "Observed" }
                    }
                }
                tbody {
                    for tool in tools.iter() {
                        tr { key: "{tool.id}", "data-tool": "{tool.id}",
                            td {
                                span {
                                    class: "tool-status tool-{tool_status_slug(tool.status)} nzw-with-icon",
                                    Icon { name: tool_status_icon(tool.status) }
                                    "{tool_status_label(tool.status)}"
                                }
                            }
                            td { "{tool.name}" }
                            td { "{tool.enables}" }
                            td {
                                code { "{tool.detail}" }
                                if !tool.hint.is_empty() {
                                    p { class: "nzw-hint", "{tool.hint}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(id: &str, status: ToolStatus, hint: &str) -> ToolView {
        ToolView {
            id: id.to_owned(),
            name: format!("{id} tool"),
            status,
            detail: "found /usr/bin/x".to_owned(),
            hint: hint.to_owned(),
            enables: format!("what {id} enables"),
        }
    }

    fn render_with(state: ToolsState) -> String {
        fn app(state: ToolsState) -> Element {
            rsx! { ToolsScreen { state, onrecheck: |()| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, state);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn every_status_has_its_own_words_slug_and_icon() {
        let all = [
            ToolStatus::Ready,
            ToolStatus::Optional,
            ToolStatus::Missing,
            ToolStatus::Unsupported,
        ];
        let labels: std::collections::BTreeSet<_> =
            all.into_iter().map(tool_status_label).collect();
        let slugs: std::collections::BTreeSet<_> = all.into_iter().map(tool_status_slug).collect();
        let icons: std::collections::BTreeSet<_> = all
            .into_iter()
            .map(|s| tool_status_icon(s).shapes())
            .collect();
        assert_eq!((labels.len(), slugs.len(), icons.len()), (4, 4, 4));
    }

    #[test]
    fn a_missing_instrument_says_so_with_its_hint_and_never_reads_as_a_pass() {
        let html = render_with(ToolsState::Loaded(vec![
            tool("chromium", ToolStatus::Ready, ""),
            tool("axe", ToolStatus::Optional, "install @axe-core/cli"),
        ]));
        assert!(html.contains("1 of 2 instruments are ready."), "{html}");
        assert!(html.contains("Not installed (optional)"), "{html}");
        assert!(html.contains("install @axe-core/cli"), "{html}");
        assert!(html.contains("what axe enables"), "{html}");
        assert!(
            html.contains("reports that part as not evaluated"),
            "{html}"
        );
        assert_eq!(html.matches("class=\"nzw-hint\"").count(), 1, "{html}");
    }

    #[test]
    fn when_everything_is_ready_there_is_no_warning() {
        let html = render_with(ToolsState::Loaded(vec![tool(
            "chromium",
            ToolStatus::Ready,
            "",
        )]));
        assert!(html.contains("1 of 1 instruments are ready."), "{html}");
        assert!(!html.contains("not evaluated"), "{html}");
    }

    #[test]
    fn a_screen_without_an_answer_claims_nothing() {
        let loading = render_with(ToolsState::Loading);
        assert!(loading.contains("Looking for the instruments"), "{loading}");
        let failed = render_with(ToolsState::Unavailable("task panicked".to_owned()));
        assert!(
            failed.contains("nothing is known about them: task panicked"),
            "{failed}"
        );
        for html in [loading, failed] {
            assert!(!html.contains("instruments are ready"), "{html}");
        }
    }
}
