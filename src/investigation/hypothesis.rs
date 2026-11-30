//! LLM-assisted hypothesis proposal and evaluation.

use super::tools::registered_tool_definitions;
use crate::analysis::AuditReport;
use crate::domain::{AnalyserResult, EvidenceRef, EvidenceSnapshot, TargetPolicy};
use crate::intelligence::{LlmBudget, LlmProvider};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use super::backend::LiveDiagnosticBackend;
use super::followups::build_offline_query_context;
use super::followups::collect_offline_query_citations;
use super::model::CLOSE_TAG;
use super::model::DiagnosticHypothesis;
use super::model::HypothesisStatus;
use super::model::InvestigationBudget;
use super::model::InvestigationContext;
use super::model::OFFLINE_QUERY_TOOLS;
use super::model::RawEvaluationDecision;
use super::model::RawHypothesisDecision;
use super::model::StepError;
use super::{OPEN_TAG, is_offline_evidence_query_tool};
use super::{browser_timeline, evidence_query, prompts};

pub(super) async fn propose_hypothesis(
    ctx: &InvestigationContext,
    report: &AuditReport,
    used_tools: &HashSet<String>,
    llm: &dyn LlmProvider,
    budget: InvestigationBudget,
    timeout: Duration,
) -> Result<RawHypothesisDecision, StepError> {
    let tool_defs = registered_tool_definitions(
        &ctx.target,
        TargetPolicy::AllowPrivate,
        timeout,
        Arc::new(LiveDiagnosticBackend),
    );
    let mut available: Vec<String> = tool_defs
        .iter()
        .map(|d| d.name.clone())
        .filter(|name| {
            !used_tools.contains(name)
                && name != "inspect_previous_findings"
                && name != "verify_finding"
        })
        .collect();

    if !used_tools.contains("query_browser_timeline") {
        available.push("query_browser_timeline".to_owned());
    }
    for &tool_name in OFFLINE_QUERY_TOOLS {
        if !used_tools.contains(tool_name) && !available.iter().any(|t| t == tool_name) {
            available.push(tool_name.to_owned());
        }
    }

    // Add specialist consultation tools.
    for dwarf in &[
        "Netz",
        "Sicherheits",
        "Leistungs",
        "Struktur",
        "Zugaenglichkeits",
        "Such",
        "Inhalts",
        "Gestaltungs",
        "Browser",
    ] {
        let tool_name = format!("consult_specialist:{dwarf}");
        if !used_tools.contains(&tool_name) {
            available.push(tool_name);
        }
    }
    let available_refs: Vec<&str> = available.iter().map(String::as_str).collect();

    let contract = prompts::kommandant_hypothesis_prompt(&available_refs);
    let sys = contract.system_prompt;

    let summary: Vec<_> = report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter())
        .take(15)
        .map(|f| format!("{}: {}", f.rule_id.as_str(), f.title))
        .collect();
    let prior_hyps: Vec<_> = ctx
        .hypotheses
        .iter()
        .map(|h| format!("{} ({:?})", h.id, h.status))
        .collect();
    let specialist_notes: Vec<_> = ctx
        .specialists
        .iter()
        .map(|s| {
            format!(
                "{:?} [{}]: {} (uncertainty: {})",
                s.dwarf_id,
                s.focus,
                s.observations.join("; "),
                s.uncertainty
            )
        })
        .collect();

    let user = format!(
        "{OPEN_TAG}\nobjective: {}\ntarget: {}\nprior_hypotheses: {}\nspecialist_contributions: {}\nfindings: {}\nsource_content_evidence: {}\nbrowser_timeline: {}\nrendered_content_evidence: {}\n{CLOSE_TAG}",
        ctx.objective.replace(CLOSE_TAG, ""),
        ctx.target.as_str(),
        prior_hyps.join(", "),
        specialist_notes.join(" | ").replace(CLOSE_TAG, ""),
        summary.join(" | ").replace(CLOSE_TAG, ""),
        crate::analysis::segmentation::content_evidence_context(ctx.snapshot.as_ref())
            .replace(CLOSE_TAG, ""),
        browser_timeline::timeline_context(ctx.snapshot.as_ref()),
        evidence_query::rendered_content_context(ctx.snapshot.as_ref())
    );

    let raw = llm
        .complete(
            &sys,
            &user,
            LlmBudget {
                max_tokens: budget.max_tokens,
                max_requests: 1,
                timeout,
            },
        )
        .await?;
    serde_json::from_str(&raw).map_err(|source| StepError::InvalidOutput {
        context: "invalid hypothesis JSON",
        source,
    })
}

/// Which extra evidence contexts a follow-up tool needs in the evaluation prompt and which
/// citations it may therefore be held to.
struct ToolContexts {
    timeline_requested: bool,
    chains_requested: bool,
    rendered_content_requested: bool,
}

impl ToolContexts {
    fn for_tool(tool: &str) -> Self {
        Self {
            timeline_requested: matches!(
                tool,
                "query_browser_timeline" | "inspect_browser_runtime"
            ),
            chains_requested: tool == "query_request_chains",
            rendered_content_requested: matches!(
                tool,
                "query_rendered_content" | "inspect_browser_runtime"
            ),
        }
    }
}

/// Collects the evidence the model's decision may rely on: finding evidence plus the
/// timeline, rendered-block and offline-query citations that resolve against the snapshot.
fn cited_refs(
    new_results: &[AnalyserResult],
    tool: &str,
    snapshot: &EvidenceSnapshot,
    eval: &RawEvaluationDecision,
) -> Vec<EvidenceRef> {
    let contexts = ToolContexts::for_tool(tool);
    let mut refs: Vec<EvidenceRef> = new_results
        .iter()
        .flat_map(|r| r.findings.iter())
        .flat_map(|f| f.evidence_refs.iter().cloned())
        .collect();
    if contexts.chains_requested {
        refs.extend(browser_timeline::cited_chain_event_refs(
            snapshot,
            &eval.timeline_sequences,
        ));
    } else if contexts.timeline_requested {
        refs.extend(browser_timeline::cited_event_refs(
            snapshot,
            &eval.timeline_sequences,
        ));
    }
    if contexts.rendered_content_requested {
        refs.extend(evidence_query::cited_rendered_block_refs(
            snapshot,
            &eval.rendered_block_nodes,
        ));
    }
    refs.extend(collect_offline_query_citations(tool, snapshot, eval));
    refs
}

pub(super) async fn evaluate_hypothesis(
    new_results: &[AnalyserResult],
    tool_succeeded: bool,
    snapshot: &EvidenceSnapshot,
    hypothesis: &mut DiagnosticHypothesis,
    llm: &dyn LlmProvider,
    budget: InvestigationBudget,
    timeout: Duration,
) -> Result<String, StepError> {
    if !tool_succeeded {
        hypothesis.status = HypothesisStatus::Inconclusive;
        let msg = format!(
            "Follow-up tool `{}` failed or produced no usable evidence; hypothesis cannot be confirmed.",
            hypothesis.requested_tool
        );
        hypothesis.evaluation_summary = Some(msg.clone());
        return Ok(msg);
    }

    let contract = prompts::kommandant_evaluation_prompt();
    let sys = &contract.system_prompt;

    let follow_up: Vec<_> = new_results
        .iter()
        .flat_map(|r| r.findings.iter())
        .map(|f| format!("{}: {}", f.rule_id.as_str(), f.title))
        .collect();

    let ToolContexts {
        timeline_requested,
        chains_requested,
        rendered_content_requested,
    } = ToolContexts::for_tool(&hypothesis.requested_tool);
    let timeline = if chains_requested {
        browser_timeline::request_chains_context(Some(snapshot))
    } else if timeline_requested {
        browser_timeline::timeline_context(Some(snapshot))
    } else {
        "not requested".to_owned()
    };
    let rendered_content = if rendered_content_requested {
        evidence_query::rendered_content_context(Some(snapshot))
    } else {
        "not requested".to_owned()
    };
    let offline_query_context = build_offline_query_context(&hypothesis.requested_tool, snapshot);
    let user = format!(
        "{OPEN_TAG}\nhypothesis: {}\nfollow_up_findings: {}\nbrowser_timeline: {timeline}\nrendered_content_evidence: {rendered_content}\nevidence_query_result: {offline_query_context}\n{CLOSE_TAG}",
        hypothesis.proposed_explanation.replace(CLOSE_TAG, ""),
        follow_up.join(" | ").replace(CLOSE_TAG, "")
    );

    let raw = llm
        .complete(
            sys,
            &user,
            LlmBudget {
                max_tokens: budget.max_tokens,
                max_requests: 1,
                timeout,
            },
        )
        .await?;
    let eval: RawEvaluationDecision =
        serde_json::from_str(&raw).map_err(|source| StepError::InvalidOutput {
            context: "invalid evaluation JSON",
            source,
        })?;

    let refs = cited_refs(new_results, &hypothesis.requested_tool, snapshot, &eval);
    if let Some(missing_citation) =
        uncited_query_reason(&hypothesis.requested_tool, eval.status, refs.is_empty())
    {
        hypothesis.status = HypothesisStatus::Inconclusive;
        hypothesis.evaluation_summary = Some(missing_citation.clone());
        return Ok(missing_citation);
    }
    hypothesis.status = eval.status;
    hypothesis.evaluation_summary = Some(eval.evaluation_summary);
    if refs.is_empty() && eval.status == HypothesisStatus::Supported {
        hypothesis.missing_evidence.push(
            "Follow-up tool emitted no supporting findings; treat conclusion with caution."
                .to_owned(),
        );
    }
    match eval.status {
        HypothesisStatus::Supported => hypothesis.supporting_evidence = refs,
        HypothesisStatus::Rejected => hypothesis.contradictory_evidence = refs,
        HypothesisStatus::Proposed | HypothesisStatus::Inconclusive => {}
    }
    Ok(eval.conclusion)
}

pub(super) fn uncited_query_reason(
    requested_tool: &str,
    status: HypothesisStatus,
    refs_empty: bool,
) -> Option<String> {
    if !refs_empty
        || !matches!(
            status,
            HypothesisStatus::Supported | HypothesisStatus::Rejected
        )
    {
        return None;
    }
    match requested_tool {
        "query_browser_timeline" => {
            Some("Timeline evaluation did not cite an event from the supplied page.".to_owned())
        }
        "query_request_chains" => Some(
            "Request chain evaluation did not cite a timeline sequence from the supplied chains."
                .to_owned(),
        ),
        "query_rendered_content" => Some(
            "Rendered content evaluation did not cite a block node from the supplied page."
                .to_owned(),
        ),
        tool if is_offline_evidence_query_tool(tool) => Some(format!(
            "Evidence query `{tool}` evaluation did not cite verifiable evidence from the supplied page."
        )),
        _ => None,
    }
}
