//! The Brigade screen: Die Zwergenbrigade, who checks what, and what each Zwerg raised in the run
//! on screen.
//!
//! The members, their words and the motto come from the engine's registry through
//! [`BrigadeView`]. The only number here is a count of the findings the run holds, by the Zwerg
//! that raised them. A Zwerg that is not implemented yet says so and has no count, and a run that
//! is not loaded is said not to be there, so no count ever reads as a result it is not.

use dioxus::prelude::*;
use nzw_contracts::brigade::{BrigadeView, DwarfView};
use nzw_contracts::workbench::FindingView;

use crate::components::Panel;
use crate::findings::FindingsState;

/// How many findings of the run each Zwerg raised, or `None` when no run is loaded.
fn raised(dwarf: &DwarfView, findings: Option<&[FindingView]>) -> Option<usize> {
    findings.map(|all| all.iter().filter(|f| f.dwarf == dwarf.display_name).count())
}

fn raised_words(dwarf: &DwarfView, count: Option<usize>) -> String {
    match (dwarf.implemented, count) {
        (false, _) => "Planned".to_owned(),
        (true, None) => "No run to count".to_owned(),
        (true, Some(n)) => n.to_string(),
    }
}

/// The Brigade screen.
#[component]
pub fn BrigadeScreen(brigade: BrigadeView, findings: FindingsState) -> Element {
    let loaded = match &findings {
        FindingsState::Loaded(data) => Some(data),
        _ => None,
    };
    let all = loaded.map(|data| data.findings.as_slice());
    let cut = loaded.is_some_and(|data| data.truncated);
    rsx! {
        Panel { title: brigade.name.clone(),
            p { class: "nzw-motto", "{brigade.motto}" }
            p {
                "Each Zwerg answers for one area. The last column counts the findings it raised in the run on screen."
            }
            if cut {
                p { class: "nzw-notice",
                    "The run holds more findings than were read, so these counts cover only what was read."
                }
            }
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Zwerg" }
                        th { scope: "col", "Role" }
                        th { scope: "col", "Responsible for" }
                        th { scope: "col", "Raised in this run" }
                    }
                }
                tbody {
                    for dwarf in brigade.dwarfs.iter() {
                        tr { key: "{dwarf.display_name}",
                            td {
                                span { class: "nzw-zwerg", "{dwarf.display_name}" }
                                span { class: "nzw-hint nzw-block", "{dwarf.character}" }
                            }
                            td { "{dwarf.role.label()}" }
                            td { "{dwarf.responsibility}" }
                            td { "{raised_words(dwarf, raised(dwarf, all))}" }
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
    use crate::findings::FindingsData;
    use nzw_contracts::brigade::DwarfRoleView;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::theme::Theme;
    use nzw_contracts::verdict::QualityDomain;
    use nzw_contracts::workbench::RunRef;

    fn finding(dwarf: &str) -> FindingView {
        FindingView {
            page_url: "https://x.test/".to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme: Theme::Other,
            rule_id: "r".to_owned(),
            dwarf: dwarf.to_owned(),
            severity: Severity::High,
            confidence: Confidence::High,
            title: String::new(),
            summary: String::new(),
            remediation: None,
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn data(findings: Vec<FindingView>, truncated: bool) -> FindingsData {
        FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: None,
            findings,
            truncated,
            waived_findings: None,
            waivers_recorded: true,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        }
    }

    fn dwarf(name: &str, implemented: bool) -> DwarfView {
        DwarfView {
            display_name: name.to_owned(),
            responsibility: format!("{name} checks things"),
            character: "The careful one".to_owned(),
            role: DwarfRoleView::Analyser,
            implemented,
        }
    }

    fn brigade() -> BrigadeView {
        BrigadeView {
            name: "Die Zwergenbrigade".to_owned(),
            motto: "Kleine Zwerge. Große Sorgfalt.".to_owned(),
            dwarfs: vec![
                dwarf("SicherheitsZwerg", true),
                dwarf("ZugänglichkeitsZwerg", true),
                dwarf("KommandantZwerg", false),
            ],
        }
    }

    fn render(findings: FindingsState) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            findings: FindingsState,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| rsx! { BrigadeScreen { brigade: brigade(), findings: p.findings } },
            P { findings },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn the_motto_and_every_zwerg_are_shown_with_the_words_of_the_registry() {
        let html = render(FindingsState::NoRun);
        assert!(html.contains("<h2>Die Zwergenbrigade</h2>"), "{html}");
        assert!(html.contains("Kleine Zwerge. Große Sorgfalt."), "{html}");
        for name in [
            "SicherheitsZwerg",
            "ZugänglichkeitsZwerg",
            "KommandantZwerg",
        ] {
            assert!(html.contains(name), "{name} in {html}");
        }
        assert!(html.contains("The careful one"), "{html}");
        assert!(html.contains("SicherheitsZwerg checks things"), "{html}");
    }

    #[test]
    fn without_a_run_nothing_is_counted_and_a_planned_zwerg_is_said_to_be_planned() {
        let html = render(FindingsState::NoRun);
        assert_eq!(html.matches("No run to count").count(), 2, "{html}");
        assert!(html.contains("<td>Planned</td>"), "{html}");
        assert!(
            !html.contains("<td>0</td>"),
            "no zero for a run that is not there: {html}"
        );
    }

    #[test]
    fn the_findings_of_the_run_are_counted_by_the_zwerg_that_raised_them() {
        let findings = vec![
            finding("SicherheitsZwerg"),
            finding("SicherheitsZwerg"),
            finding("ZugänglichkeitsZwerg"),
        ];
        let data = data(findings, false);
        let html = render(FindingsState::Loaded(Box::new(data)));
        let row = |name: &str| {
            let at = html.find(name).expect("row");
            let end = html[at..].find("</tr>").expect("end") + at;
            html[at..end].to_owned()
        };
        assert!(row("SicherheitsZwerg").ends_with("<td>2</td>"), "{html}");
        assert!(
            row("ZugänglichkeitsZwerg").ends_with("<td>1</td>"),
            "{html}"
        );
        assert!(
            row("KommandantZwerg").ends_with("<td>Planned</td>"),
            "{html}"
        );
    }

    #[test]
    fn a_run_cut_short_says_that_the_counts_are_partial() {
        let data = data(vec![finding("SicherheitsZwerg")], true);
        let html = render(FindingsState::Loaded(Box::new(data)));
        assert!(
            html.contains("these counts cover only what was read"),
            "{html}"
        );
    }
}
