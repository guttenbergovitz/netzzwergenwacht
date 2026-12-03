//! The export control of the Findings screen.
//!
//! The control builds an [`ExportRequest`] from the filters the operator has set and hands it to
//! the host. It writes nothing itself: the host asks the engine for the file, lets the operator
//! choose where it goes and reports back through [`ExportState`].

use dioxus::prelude::*;
use nzw_contracts::export::{ExportFormat, ExportRequest, ExportScope};
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::workbench::RunRef;

use crate::components::{Button, Panel, Select};
use crate::icons::IconName;

/// What happened to the last export, for the screen to say in words.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ExportState {
    /// Nothing was exported yet.
    #[default]
    Idle,
    /// The file is being prepared.
    Working,
    /// The file was written to this path.
    Saved(String),
    /// The operator closed the dialog, so nothing was written.
    Cancelled,
    /// The file could not be built or written.
    Failed(String),
}

impl ExportState {
    /// The words for the state. Empty when there is nothing to say.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::Idle => String::new(),
            Self::Working => "Preparing the file…".to_owned(),
            Self::Saved(path) => format!("Saved to {path}"),
            Self::Cancelled => "Cancelled, nothing was written.".to_owned(),
            Self::Failed(reason) => format!("Could not write the file: {reason}"),
        }
    }
}

/// Export of the run on screen. `shown` is how many findings the filters let through and
/// `total` how many the run has, as far as it was read.
#[component]
pub fn ExportControl(
    run: RunRef,
    filter: FindingFilter,
    shown: usize,
    total: usize,
    state: ExportState,
    onexport: EventHandler<ExportRequest>,
) -> Element {
    let mut format = use_signal(|| 0_usize);
    let mut scope = use_signal(|| 0_usize);
    let words = state.words();
    let busy = state == ExportState::Working;
    let formats: Vec<String> = ExportFormat::ALL
        .iter()
        .map(|f| f.label().to_owned())
        .collect();
    let scopes = vec![
        format!("Whole run ({total})"),
        format!("What you see ({shown})"),
    ];
    rsx! {
        Panel { title: "Export".to_owned(),
            div { class: "nzw-filters",
                Select {
                    id: "export-format".to_owned(),
                    label: "Format".to_owned(),
                    options: formats,
                    selected: format(),
                    onchange: move |index| format.set(index),
                }
                Select {
                    id: "export-scope".to_owned(),
                    label: "What to export".to_owned(),
                    options: scopes,
                    selected: scope(),
                    onchange: move |index| scope.set(index),
                }
            }
            div { class: "nzw-actions",
                Button {
                    label: "Export".to_owned(),
                    icon: IconName::Download,
                    disabled: total == 0 || busy,
                    onclick: move |()| {
                        let chosen = ExportFormat::ALL
                            .get(format())
                            .copied()
                            .unwrap_or(ExportFormat::Csv);
                        let scope = if scope() == 0 {
                            ExportScope::WholeRun
                        } else {
                            ExportScope::Filtered(filter.clone())
                        };
                        onexport.call(ExportRequest {
                            run: run.clone(),
                            format: chosen,
                            scope,
                        });
                    },
                }
            }
            if !words.is_empty() {
                p { role: "status", "{words}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(state: ExportState, shown: usize, total: usize) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            state: ExportState,
            shown: usize,
            total: usize,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| {
                rsx! {
                    ExportControl {
                        run: RunRef("run-1".to_owned()),
                        filter: FindingFilter::default(),
                        shown: p.shown,
                        total: p.total,
                        state: p.state,
                        onexport: |_| {},
                    }
                }
            },
            P {
                state,
                shown,
                total,
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn each_state_is_said_in_words() {
        for (state, words) in [
            (ExportState::Working, "Preparing the file"),
            (
                ExportState::Saved("/tmp/a.csv".to_owned()),
                "Saved to /tmp/a.csv",
            ),
            (ExportState::Cancelled, "Cancelled, nothing was written."),
            (
                ExportState::Failed("denied".to_owned()),
                "Could not write the file: denied",
            ),
        ] {
            let html = render(state, 3, 3);
            assert!(html.contains(words), "{words}: {html}");
            assert!(html.contains("role=\"status\""), "{html}");
        }
        assert!(!render(ExportState::Idle, 3, 3).contains("role=\"status\""));
    }

    #[test]
    fn both_scopes_are_offered_with_their_counts_and_every_format_by_name() {
        let html = render(ExportState::Idle, 12, 61);
        assert!(html.contains("Whole run (61)"), "{html}");
        assert!(html.contains("What you see (12)"), "{html}");
        for format in ExportFormat::ALL {
            assert!(html.contains(format.label()), "{html}");
        }
        assert!(html.contains("for=\"export-format\"") && html.contains("for=\"export-scope\""));
    }

    #[test]
    fn nothing_can_be_exported_from_a_run_without_findings_or_while_preparing() {
        assert!(render(ExportState::Idle, 0, 0).contains("disabled"));
        assert!(render(ExportState::Working, 3, 3).contains("disabled"));
        assert!(!render(ExportState::Idle, 3, 3).contains("disabled"));
    }
}
