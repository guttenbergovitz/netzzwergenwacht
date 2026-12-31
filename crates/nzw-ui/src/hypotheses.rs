//! Investigation hypothesis and evidence navigation screen (`netzzwergenwacht-e34.3.2`).
//!
//! Keeps advisory agent conclusions visually distinct from deterministic audit findings,
//! links every hypothesis to supporting and contradictory evidence, and surfaces missing
//! evidence gaps and ADR 0053 gate downgrades explicitly.

use dioxus::prelude::*;
use nzw_contracts::hypothesis::{
    HypothesisEvidenceItem, HypothesisOutcome, HypothesisView, InvestigationHypothesisBoard,
};

use crate::components::Panel;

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
}
