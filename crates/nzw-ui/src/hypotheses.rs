//! Investigation hypothesis and evidence navigation screen (`netzzwergenwacht-e34.3.2`).
//!
//! Keeps advisory agent conclusions visually distinct from deterministic audit findings,
//! links every hypothesis to supporting and contradictory evidence, and surfaces missing
//! evidence gaps and ADR 0053 gate downgrades explicitly.

use dioxus::prelude::*;
use nzw_contracts::hypothesis::{
    HypothesisEvidenceItem, HypothesisOutcome, HypothesisView, InvestigationHypothesisBoard,
    InvestigationLaunchRequest, InvestigationLaunchSource, InvestigationProgressStage,
};

use crate::components::Panel;

/// Live lifecycle state shown by [`InvestigationWorkbench`] (`netzzwergenwacht-e34.3.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvestigationState {
    /// Ready to launch a new investigation from a finding or free question.
    Idle,
    /// Investigation is in progress; shows stage and any hypotheses emitted so far.
    Running {
        /// Current execution stage.
        stage: InvestigationProgressStage,
        /// Short factual description of the active step.
        active_detail: String,
        /// Partial hypothesis board accumulated so far, if any.
        partial_board: Option<InvestigationHypothesisBoard>,
    },
    /// Completed (or partially completed) investigation board.
    Done(InvestigationHypothesisBoard),
    /// Investigation failed before producing a conclusion.
    Failed(String),
}

/// Launch form, progress view and advisory hypothesis board for investigations.
#[component]
pub fn InvestigationWorkbench(
    state: InvestigationState,
    #[props(default)] initial_target_url: String,
    #[props(default)] initial_objective: String,
    #[props(default)] seeded_finding: Option<(String, String)>,
    #[props(default)] credential_source: Option<String>,
    #[props(default)] on_save_session_key: Option<EventHandler<String>>,
    #[props(default)] on_clear_session_key: Option<EventHandler<()>>,
    on_launch: EventHandler<InvestigationLaunchRequest>,
) -> Element {
    let mut target_url = use_signal(|| initial_target_url);
    let mut objective = use_signal(|| initial_objective);
    let mut session_key = use_signal(String::new);
    let mut validation_error = use_signal(|| None::<&'static str>);
    let seed_for_submit = seeded_finding.clone();
    let is_running = matches!(state, InvestigationState::Running { .. });

    rsx! {
        div { class: "nzw-investigation-workbench",
            p { class: "nzw-notice",
                "Agentic investigations propose advisory hypotheses backed by evidence. They remain visually separate from deterministic audit findings."
            }
            Panel { title: "Launch investigation".to_owned(),
                if let Some((rule_id, page_url)) = &seeded_finding {
                    p { class: "nzw-notice",
                        "Starting from deterministic finding "
                        code { "{rule_id}" }
                        " on "
                        code { "{page_url}" }
                        "."
                    }
                } else {
                    p { class: "nzw-notice", "Starting from a free operator question." }
                }
                label { r#for: "nzw-inv-target", "Target URL" }
                input {
                    id: "nzw-inv-target",
                    r#type: "url",
                    value: "{target_url}",
                    disabled: is_running,
                    oninput: move |ev| target_url.set(ev.value()),
                }
                label { r#for: "nzw-inv-objective", "Question or objective" }
                input {
                    id: "nzw-inv-objective",
                    r#type: "text",
                    value: "{objective}",
                    disabled: is_running,
                    oninput: move |ev| objective.set(ev.value()),
                }
                if let Some(msg) = validation_error() {
                    p { class: "nzw-notice", "{msg}" }
                }
                if on_save_session_key.is_some() || credential_source.is_some() {
                    div { class: "nzw-session-key",
                        p { class: "nzw-notice",
                            "Credential source: "
                            code { "{credential_source.as_deref().unwrap_or(\"none\")}" }
                            " — session-only key stays in host memory (never saved to disk, reports, history or logs)."
                        }
                        if let Some(on_save) = on_save_session_key {
                            label { r#for: "nzw-inv-session-key", "Session API key (optional)" }
                            input {
                                id: "nzw-inv-session-key",
                                r#type: "password",
                                autocomplete: "off",
                                value: "{session_key}",
                                disabled: is_running,
                                oninput: move |ev| session_key.set(ev.value()),
                            }
                            button {
                                r#type: "button",
                                disabled: is_running,
                                onclick: move |_| {
                                    let val = session_key();
                                    session_key.set(String::new());
                                    if !val.trim().is_empty() {
                                        on_save.call(val);
                                    }
                                },
                                "Use for session"
                            }
                        }
                        if let Some(on_clear) = on_clear_session_key {
                            button {
                                r#type: "button",
                                disabled: is_running,
                                onclick: move |_| {
                                    session_key.set(String::new());
                                    on_clear.call(());
                                },
                                "Clear session key"
                            }
                        }
                    }
                }
                button {
                    r#type: "button",
                    disabled: is_running,
                    onclick: move |_| {
                        let url = target_url().trim().to_owned();
                        let obj = objective().trim().to_owned();
                        if url.is_empty() || obj.is_empty() {
                            validation_error.set(Some("Enter both a target URL and a question or objective."));
                            return;
                        }
                        validation_error.set(None);
                        let source = seed_for_submit.as_ref().map_or(
                            InvestigationLaunchSource::FreeQuestion,
                            |(rule_id, page_url)| InvestigationLaunchSource::Finding {
                                rule_id: rule_id.clone(),
                                page_url: page_url.clone(),
                            },
                        );
                        on_launch.call(InvestigationLaunchRequest {
                            target_url: url,
                            objective: obj,
                            source,
                        });
                    },
                    if is_running { "Running investigation..." } else { "Start investigation" }
                }
            }
            {render_investigation_state(state)}
        }
    }
}

fn render_investigation_state(state: InvestigationState) -> Element {
    match state {
        InvestigationState::Idle => rsx! {},
        InvestigationState::Running {
            stage,
            active_detail,
            partial_board,
        } => {
            let label = stage.label();
            rsx! {
                Panel { title: format!("Progress — {label}"),
                    p { "{active_detail}" }
                }
                if let Some(board) = partial_board {
                    HypothesesBoard { board }
                }
            }
        }
        InvestigationState::Done(board) => rsx! {
            HypothesesBoard { board }
        },
        InvestigationState::Failed(error) => rsx! {
            Panel { title: "Investigation failed".to_owned(),
                p { class: "nzw-notice", "{error}" }
                p { "No agent conclusion was produced. Rely on deterministic findings until evidence collection succeeds." }
            }
        },
    }
}

/// Renders an investigation's hypotheses, linked evidence, contradictions and gaps.
#[component]
pub fn HypothesesBoard(board: InvestigationHypothesisBoard) -> Element {
    let supported = board
        .hypotheses
        .iter()
        .filter(|h| h.outcome == HypothesisOutcome::Supported)
        .count();
    let rejected = board
        .hypotheses
        .iter()
        .filter(|h| h.outcome == HypothesisOutcome::Rejected)
        .count();
    let inconclusive = board
        .hypotheses
        .iter()
        .filter(|h| h.outcome == HypothesisOutcome::Inconclusive)
        .count();
    let proposed = board
        .hypotheses
        .iter()
        .filter(|h| h.outcome == HypothesisOutcome::Proposed)
        .count();

    rsx! {
        div { class: "nzw-hypotheses",
            p { class: "nzw-notice",
                "Advisory agentic hypotheses for investigation {board.investigation_id}. These interpretations are distinct from deterministic findings and require cited evidence."
            }
            Panel { title: "Objective and conclusion".to_owned(),
                p { strong { "Objective: " } "{board.objective}" }
                p { strong { "Advisory conclusion: " } "{board.conclusion}" }
                ul { class: "nzw-tally",
                    li { "Supported: {supported}" }
                    li { "Rejected: {rejected}" }
                    li { "Inconclusive: {inconclusive}" }
                    li { "Proposed: {proposed}" }
                }
            }
            if board.hypotheses.is_empty() {
                Panel { title: "Hypotheses".to_owned(),
                    p { class: "nzw-notice", "No diagnostic hypotheses were recorded for this investigation." }
                }
            } else {
                for hyp in board.hypotheses {
                    {hypothesis_card(&hyp)}
                }
            }
        }
    }
}

fn hypothesis_card(hyp: &HypothesisView) -> Element {
    let outcome_label = hyp.outcome.label();
    let outcome_class = format!("nzw-badge nzw-badge--{}", hyp.outcome.slug());
    let rule_status = if hyp.originating_rule_verified {
        "verified in baseline report"
    } else {
        "not verified in baseline report"
    };
    let card_title = format!("{} — {}", hyp.id, outcome_label);

    rsx! {
        Panel { title: card_title,
            p {
                span { class: "{outcome_class}", "{outcome_label}" }
                " "
                code { "{hyp.originating_rule}" }
                " ({rule_status})"
            }
            p { "{hyp.proposed_explanation}" }
            p { class: "nzw-notice", "Follow-up tool: {hyp.requested_tool}" }
            if let Some(reason) = &hyp.gate_reason {
                p { class: "nzw-notice", strong { "Evidence gate: " } "{reason}" }
            }
            if let Some(summary) = &hyp.evaluation_summary {
                p { strong { "Evaluation: " } "{summary}" }
            }
            {evidence_list("Supporting evidence", &hyp.supporting_evidence, hyp.outcome == HypothesisOutcome::Supported)}
            {evidence_list("Contradictory evidence", &hyp.contradictory_evidence, false)}
            {missing_list(&hyp.missing_evidence)}
        }
    }
}

fn evidence_list(title: &str, items: &[HypothesisEvidenceItem], warn_when_empty: bool) -> Element {
    if items.is_empty() {
        return if warn_when_empty {
            rsx! {
                div {
                    h4 { "{title}" }
                    p { class: "nzw-notice", "None cited." }
                }
            }
        } else {
            rsx! {}
        };
    }
    rsx! {
        div {
            h4 { "{title}" }
            ul {
                for (index, item) in items.iter().enumerate() {
                    li { key: "{index}",
                        code { "[{item.source}]" }
                        " {item.detail}"
                    }
                }
            }
        }
    }
}

fn missing_list(gaps: &[String]) -> Element {
    if gaps.is_empty() {
        return rsx! {};
    }
    rsx! {
        div {
            h4 { "Missing evidence and gaps" }
            ul {
                for (index, gap) in gaps.iter().enumerate() {
                    li { key: "{index}", "{gap}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(board: InvestigationHypothesisBoard) -> String {
        dioxus_ssr::render_element(rsx! {
            HypothesesBoard { board }
        })
    }

    #[test]
    fn renders_advisory_banner_evidence_contradictions_gaps_and_gate_reason() {
        let board = InvestigationHypothesisBoard {
            investigation_id: "inv-42".to_owned(),
            objective: "Diagnose checkout stall".to_owned(),
            conclusion: "Possible third-party timeout".to_owned(),
            hypotheses: vec![
                HypothesisView {
                    id: "hyp-1".to_owned(),
                    originating_rule: "browser.network.failed_requests".to_owned(),
                    originating_rule_verified: true,
                    proposed_explanation: "Payment script blocked".to_owned(),
                    requested_tool: "query_request_chains".to_owned(),
                    outcome: HypothesisOutcome::Inconclusive,
                    gate_reason: Some("no_evidence_cited".to_owned()),
                    evaluation_summary: Some("Downgraded by evidence gate".to_owned()),
                    supporting_evidence: vec![HypothesisEvidenceItem {
                        source: "browser".to_owned(),
                        detail: "request seq=4 returned 504".to_owned(),
                    }],
                    contradictory_evidence: vec![HypothesisEvidenceItem {
                        source: "http".to_owned(),
                        detail: "origin returned 200".to_owned(),
                    }],
                    missing_evidence: vec!["Lighthouse trace unavailable".to_owned()],
                },
                HypothesisView {
                    id: "hyp-2".to_owned(),
                    originating_rule: "sec.headers.csp".to_owned(),
                    originating_rule_verified: false,
                    proposed_explanation: "Uncited supported claim".to_owned(),
                    requested_tool: "inspect_security".to_owned(),
                    outcome: HypothesisOutcome::Supported,
                    gate_reason: None,
                    evaluation_summary: None,
                    supporting_evidence: Vec::new(),
                    contradictory_evidence: Vec::new(),
                    missing_evidence: Vec::new(),
                },
            ],
        };
        let html = render(board);
        for expected in [
            "distinct from deterministic findings",
            "Supported: 1",
            "Inconclusive: 1",
            "Evidence gate: ",
            "no_evidence_cited",
            "Supporting evidence",
            "request seq=4 returned 504",
            "Contradictory evidence",
            "origin returned 200",
            "Missing evidence and gaps",
            "Lighthouse trace unavailable",
            "None cited.",
            "not verified in baseline report",
        ] {
            assert!(html.contains(expected), "missing `{expected}` in:\n{html}");
        }
    }

    #[test]
    fn workbench_renders_launch_modes_progress_and_honest_failure() {
        fn seeded() -> Element {
            rsx! {
                InvestigationWorkbench {
                    state: InvestigationState::Running {
                        stage: InvestigationProgressStage::Acquiring,
                        active_detail: "Running follow-up HTTP probe".to_owned(),
                        partial_board: None,
                    },
                    initial_target_url: "https://example.org/".to_owned(),
                    initial_objective: "Check CSP gap".to_owned(),
                    seeded_finding: Some(("sec.headers.csp".to_owned(), "https://example.org/".to_owned())),
                    on_launch: move |_| {},
                }
            }
        }
        fn failed() -> Element {
            rsx! {
                InvestigationWorkbench {
                    state: InvestigationState::Failed("model timeout".to_owned()),
                    on_launch: move |_| {},
                }
            }
        }
        let mut seeded_dom = VirtualDom::new(seeded);
        seeded_dom.rebuild_in_place();
        let seeded_html = dioxus_ssr::render(&seeded_dom);
        for expected in [
            "Starting from deterministic finding",
            "sec.headers.csp",
            "Progress — Acquiring follow-up evidence",
            "Running follow-up HTTP probe",
            "Running investigation...",
            "visually separate from deterministic audit findings",
        ] {
            assert!(
                seeded_html.contains(expected),
                "missing `{expected}` in:\n{seeded_html}"
            );
        }

        let mut failed_dom = VirtualDom::new(failed);
        failed_dom.rebuild_in_place();
        let failed_html = dioxus_ssr::render(&failed_dom);
        assert!(failed_html.contains("Starting from a free operator question."));
        assert!(failed_html.contains("model timeout"));
        assert!(failed_html.contains("No agent conclusion was produced."));
    }

    #[test]
    fn workbench_renders_masked_session_credential_controls_without_secret_values() {
        fn with_creds() -> Element {
            rsx! {
                InvestigationWorkbench {
                    state: InvestigationState::Idle,
                    credential_source: Some("session (openai)".to_owned()),
                    on_save_session_key: Some(EventHandler::new(|_| {})),
                    on_clear_session_key: Some(EventHandler::new(|()| {})),
                    on_launch: move |_| {},
                }
            }
        }
        let mut dom = VirtualDom::new(with_creds);
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("autocomplete=\"off\""));
        assert!(html.contains("session (openai)"));
        assert!(html.contains("never saved to disk"));
        assert!(html.contains("Clear session key"));
    }
}
