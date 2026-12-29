//! Follow-up diagnostic tools and offline evidence query dispatch.

use super::tools::{
    CrawlAndClusterTool, InspectBrowserRuntimeTool, InspectDocumentStructureTool,
    InspectPagePerformanceTool, InspectRenderedAccessibilityTool, InspectSecurityPostureTool,
    QueryBrowserEvidenceTool, TargetToolArgs,
};
use crate::brigade::DwarfId;
use crate::discovery::PageCrawlStatus;
use crate::domain::{
    AnalyserResult, AuditTarget, CollectorOutcome, EvidenceRef, EvidenceSnapshot, TargetPolicy,
};
use rig_core::tool::Tool;
use std::sync::Arc;
use std::time::Duration;

use super::backend::DiagnosticBackend;
use super::model::BudgetLedger;
use super::model::InvestigationBudget;
use super::model::InvestigationContext;
use super::model::InvestigationId;
use super::model::InvestigationState;
use super::model::RawEvaluationDecision;
use super::model::SpecialistContribution;
use super::model::ToolInvocationRecord;
use super::{
    InvestigationEvent, RenderedBlockFilter, RequestChainFilter, is_offline_evidence_query_tool,
};
use super::{browser_timeline, evidence_query};

/// Executes a single authorised specialist diagnostic tool against `snapshot`.
///
/// Reuses `execute_rig_tool` so scope and target policies are enforced
/// identically to `KommandantZwerg` investigations.
pub async fn run_specialist_tool_on_snapshot(
    tool_id: &str,
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    snapshot: &mut EvidenceSnapshot,
) -> (bool, Vec<AnalyserResult>) {
    let mut ctx = InvestigationContext {
        id: InvestigationId("specialist-delegation".to_owned()),
        target: target.clone(),
        objective: format!("Specialist tool `{tool_id}`"),
        state: InvestigationState::Investigating,
        snapshot: None,
        initial_report: None,
        follow_up_results: Vec::new(),
        discovered_pages: Vec::new(),
        systemic_issues: Vec::new(),
        specialists: Vec::new(),
        hypotheses: Vec::new(),
        tool_trace: Vec::new(),
        events: Vec::new(),
        ledger: BudgetLedger::new(InvestigationBudget::default()),
        catalogue_diagnostics: super::model::CatalogueDiagnostics::default(),
        acquisition_intents: Vec::new(),
        followup_budget: None,
        approval_requests: Vec::new(),
        operator_decisions: Vec::new(),
        boundary_spoof_attempts: 0,
    };
    execute_rig_tool(
        tool_id, target, policy, timeout, backend, snapshot, &mut ctx,
    )
    .await
}

pub(super) fn run_snapshot_page_query(
    tool_id: &str,
    snapshot: &EvidenceSnapshot,
    offset: usize,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let (succeeded, summary) = match tool_id {
        "query_browser_timeline" => {
            let page = browser_timeline::query_browser_timeline(snapshot, offset);
            (
                page.as_ref().is_some_and(|p| !p.events.is_empty()),
                page.map_or_else(
                    || "browser timeline unavailable in snapshot".to_owned(),
                    |p| format!("snapshot timeline page contains {} events", p.events.len()),
                ),
            )
        }
        "query_request_chains" => {
            let page = browser_timeline::query_request_chains(
                snapshot,
                &RequestChainFilter::default(),
                offset,
            );
            (
                !page.chains.is_empty(),
                format!(
                    "snapshot request chains page contains {} chain(s) (total matching: {})",
                    page.chains.len(),
                    page.total_matching
                ),
            )
        }
        _ => {
            let page = evidence_query::query_rendered_content(
                snapshot,
                &RenderedBlockFilter::default(),
                offset,
            );
            (
                !page.blocks.is_empty(),
                format!(
                    "snapshot rendered content page contains {} block(s) (total matching: {})",
                    page.blocks.len(),
                    page.total_matching
                ),
            )
        }
    };
    ctx.tool_trace.push(ToolInvocationRecord {
        tool_id: tool_id.to_owned(),
        acquisition_intent_id: None,
        dwarf_id: if tool_id == "query_rendered_content" {
            DwarfId::Inhalts
        } else {
            DwarfId::Browser
        },
        authorised: true,
        succeeded,
        summary,
        via_search: false,
        retrieved_rank: None,
    });
    (succeeded, Vec::new())
}

pub(super) async fn execute_rig_tool(
    tool_id: &str,
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    snapshot: &mut EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let args = TargetToolArgs {
        url: target.as_str().to_owned(),
    };
    match tool_id {
        "inspect_browser_runtime" => {
            run_browser_tool(target, policy, timeout, backend, args, snapshot, ctx).await
        }
        "inspect_rendered_accessibility" => {
            run_axe_tool(target, policy, timeout, backend, args, snapshot, ctx).await
        }
        "inspect_page_performance" => {
            run_performance_tool(target, policy, timeout, backend, args, snapshot, ctx).await
        }
        "inspect_document_structure" => {
            run_structure_tool(target, policy, timeout, backend, args, ctx).await
        }
        "inspect_security_posture" => {
            run_security_tool(target, policy, timeout, backend, args, ctx).await
        }
        "crawl_and_cluster_site" => {
            run_crawl_tool(target, policy, timeout, backend, args, ctx).await
        }
        "query_browser_evidence" => {
            run_query_browser_tool(target, policy, timeout, backend, args, snapshot, ctx).await
        }
        "query_browser_timeline" | "query_request_chains" | "query_rendered_content" => {
            run_snapshot_page_query(tool_id, snapshot, 0, ctx)
        }
        tool if is_offline_evidence_query_tool(tool) => {
            run_offline_evidence_query_tool(tool, snapshot, ctx)
        }
        _ => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: tool_id.to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Kommandant,
                authorised: false,
                succeeded: false,
                summary: "rejected unrecognised or unauthorised tool request".to_owned(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_query_browser_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    snapshot: &EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    if let Some(out) = evidence_query::query_browser_evidence_from_snapshot(snapshot) {
        let succeeded = out.collection_status != "failed" && out.collection_status != "skipped";
        ctx.tool_trace.push(ToolInvocationRecord {
            tool_id: "query_browser_evidence".to_owned(),
            acquisition_intent_id: None,
            dwarf_id: DwarfId::Browser,
            authorised: true,
            succeeded,
            summary: format!(
                "snapshot: status={}, resources={}, third_party_hosts={}, error_kinds={}",
                out.collection_status,
                out.resource_count,
                out.third_party_hosts.len(),
                out.runtime_error_counts.len()
            ),
            via_search: false,
            retrieved_rank: None,
        });
        return (succeeded, Vec::new());
    }
    let tool = QueryBrowserEvidenceTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(out) => {
            let succeeded = out.collection_status != "failed" && out.collection_status != "skipped";
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "query_browser_evidence".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Browser,
                authorised: true,
                succeeded,
                summary: format!(
                    "status={}, resources={}, third_party_hosts={}, error_kinds={}",
                    out.collection_status,
                    out.resource_count,
                    out.third_party_hosts.len(),
                    out.runtime_error_counts.len()
                ),
                via_search: false,
                retrieved_rank: None,
            });
            (succeeded, Vec::new())
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "query_browser_evidence".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Browser,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) fn record_specialist(
    ctx: &mut InvestigationContext,
    dwarf_id: DwarfId,
    focus: &str,
    results: &[AnalyserResult],
    uncertainty: &str,
) {
    let observations: Vec<String> = results
        .iter()
        .flat_map(|r| r.findings.iter())
        .map(|f| format!("{}: {}", f.rule_id.as_str(), f.title))
        .collect();
    let final_obs = if observations.is_empty() {
        vec!["No defects reported by specialist checks.".to_owned()]
    } else {
        observations
    };
    ctx.specialists.push(SpecialistContribution {
        dwarf_id,
        focus: focus.to_owned(),
        observations: final_obs,
        uncertainty: uncertainty.to_owned(),
    });
    ctx.events.push(InvestigationEvent::SpecialistActivated {
        dwarf_id,
        focus: focus.to_owned(),
    });
}

pub(super) async fn run_browser_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    snapshot: &mut EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = InspectBrowserRuntimeTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(out) => {
            snapshot.browser = out.outcome.clone();
            let succeeded = !matches!(out.outcome, CollectorOutcome::Failed { .. });
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_browser_runtime".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Browser,
                authorised: true,
                succeeded,
                summary: format!(
                    "browser findings: {}, visual findings: {}",
                    out.browser_result.findings.len(),
                    out.visual_result.findings.len()
                ),
                via_search: false,
                retrieved_rank: None,
            });
            let results = vec![out.browser_result, out.visual_result];
            record_specialist(
                ctx,
                DwarfId::Browser,
                "Headless runtime console & layout",
                &results,
                "External observation only; client-side state transitions beyond initial load were not exercised.",
            );
            ctx.follow_up_results.extend(results.clone());
            (succeeded, results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_browser_runtime".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Browser,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_axe_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    snapshot: &mut EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = InspectRenderedAccessibilityTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(out) => {
            snapshot.axe = out.outcome.clone();
            let succeeded = !matches!(out.outcome, CollectorOutcome::Failed { .. });
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_rendered_accessibility".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Zugaenglichkeits,
                authorised: true,
                succeeded,
                summary: format!("rendered a11y findings: {}", out.axe_result.findings.len()),
                via_search: false,
                retrieved_rank: None,
            });
            let results = vec![out.axe_result];
            record_specialist(
                ctx,
                DwarfId::Zugaenglichkeits,
                "Rendered DOM accessibility (axe-core)",
                &results,
                "Automated checks cannot verify keyboard focus order or full WCAG compliance.",
            );
            ctx.follow_up_results.extend(results.clone());
            (succeeded, results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_rendered_accessibility".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Zugaenglichkeits,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_performance_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    snapshot: &mut EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = InspectPagePerformanceTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(out) => {
            snapshot.lighthouse = out.outcome.clone();
            // Re-run performance analysis against the full retained snapshot (HTTP + Lighthouse)
            // because the standalone tool builds a Lighthouse-only snapshot with skipped HTTP.
            let performance_result = crate::analysis::performance::analyse(snapshot);
            let succeeded = !matches!(out.outcome, CollectorOutcome::Failed { .. });
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_page_performance".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Leistungs,
                authorised: true,
                succeeded,
                summary: format!(
                    "Lighthouse CWV findings: {}",
                    performance_result.findings.len()
                ),
                via_search: false,
                retrieved_rank: None,
            });
            let results = vec![performance_result];
            record_specialist(
                ctx,
                DwarfId::Leistungs,
                "Core Web Vitals (Lighthouse laboratory metrics)",
                &results,
                "Laboratory measurements do not replace real-user field telemetry (CrUX/RUM).",
            );
            ctx.follow_up_results.extend(results.clone());
            (succeeded, results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_page_performance".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Leistungs,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_structure_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = InspectDocumentStructureTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(res) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_document_structure".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Struktur,
                authorised: true,
                succeeded: true,
                summary: format!("structural findings: {}", res.findings.len()),
                via_search: false,
                retrieved_rank: None,
            });
            let results = vec![res];
            record_specialist(
                ctx,
                DwarfId::Struktur,
                "Semantic HTML structure and interactive semantics",
                &results,
                "Source-level HTML inspection; client-side DOM mutations require BrowserZwerg.",
            );
            ctx.follow_up_results.extend(results.clone());
            (true, results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_document_structure".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Struktur,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_security_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = InspectSecurityPostureTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(res) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_security_posture".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Sicherheits,
                authorised: true,
                succeeded: true,
                summary: format!("security findings: {}", res.findings.len()),
                via_search: false,
                retrieved_rank: None,
            });
            let results = vec![res];
            record_specialist(
                ctx,
                DwarfId::Sicherheits,
                "Passive transport & security header posture",
                &results,
                "Passive inspection only; not a penetration test.",
            );
            ctx.follow_up_results.extend(results.clone());
            (true, results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "inspect_security_posture".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Sicherheits,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) async fn run_crawl_tool(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    args: TargetToolArgs,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let tool = CrawlAndClusterTool::new(target.clone(), policy, timeout, backend);
    match tool
        .call(&mut rig_core::tool::ToolContext::default(), args)
        .await
    {
        Ok(summary) => {
            let investigated = summary
                .pages
                .iter()
                .filter(|p| p.status == PageCrawlStatus::Investigated)
                .count();
            let succeeded = investigated > 0;
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "crawl_and_cluster_site".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Netz,
                authorised: true,
                succeeded,
                summary: format!(
                    "crawled {}/{} discovered pages; {} systemic issue(s)",
                    investigated,
                    summary.pages.len(),
                    summary.systemic_issues.len()
                ),
                via_search: false,
                retrieved_rank: None,
            });
            ctx.discovered_pages = summary.pages;
            ctx.systemic_issues = summary.systemic_issues;
            ctx.follow_up_results.extend(summary.graph_results.clone());
            (succeeded, summary.graph_results)
        }
        Err(err) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: "crawl_and_cluster_site".to_owned(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Netz,
                authorised: false,
                succeeded: false,
                summary: err.to_string(),
                via_search: false,
                retrieved_rank: None,
            });
            (false, Vec::new())
        }
    }
}

pub(super) fn run_offline_evidence_query_tool(
    tool_id: &str,
    snapshot: &EvidenceSnapshot,
    ctx: &mut InvestigationContext,
) -> (bool, Vec<AnalyserResult>) {
    let context_json = build_offline_query_context(tool_id, snapshot);
    let succeeded = !context_json.contains("\"skipped\"")
        && !context_json.contains("\"failed\"")
        && !context_json.contains("\"unavailable\"");
    let dwarf_id = match tool_id {
        "query_failed_dependencies"
        | "query_interactive_elements"
        | "query_application_state"
        | "query_interaction_trace"
        | "query_service_worker_lifecycle" => DwarfId::Browser,
        "compare_source_and_rendered" => DwarfId::Inhalts,
        "query_element_geometry" | "query_responsive_comparison" | "query_visual_artifacts" => {
            DwarfId::Gestaltungs
        }
        "query_accessibility_nodes" => DwarfId::Zugaenglichkeits,
        "query_storage_and_cookies"
        | "query_third_party_origins"
        | "query_security_posture"
        | "query_security_challenge"
        | "query_tls_and_caa" => DwarfId::Sicherheits,
        "query_performance_attribution" | "query_media_and_fonts" => DwarfId::Leistungs,
        "query_indexability_authority" | "query_structured_data" => DwarfId::Such,
        "query_link_graph" => DwarfId::Struktur,
        _ => DwarfId::Kommandant,
    };
    ctx.tool_trace.push(ToolInvocationRecord {
        tool_id: tool_id.to_owned(),
        acquisition_intent_id: None,
        dwarf_id,
        authorised: true,
        succeeded,
        summary: format!("offline snapshot query `{tool_id}` executed"),
        via_search: false,
        retrieved_rank: None,
    });
    (succeeded, Vec::new())
}

pub(crate) fn build_offline_query_context(
    requested_tool: &str,
    snapshot: &EvidenceSnapshot,
) -> String {
    match requested_tool {
        "query_failed_dependencies" => {
            browser_timeline::failed_dependencies_context(Some(snapshot))
        }
        "compare_source_and_rendered" => evidence_query::source_vs_rendered_context(Some(snapshot)),
        "query_interactive_elements" => {
            evidence_query::interactive_elements_context(Some(snapshot))
        }
        "query_application_state" => evidence_query::application_state_context(Some(snapshot)),
        "query_interaction_trace" => evidence_query::interaction_trace_context(Some(snapshot)),
        "query_element_geometry" => evidence_query::element_geometry_context(Some(snapshot)),
        "query_accessibility_nodes" => evidence_query::accessibility_nodes_context(Some(snapshot)),
        "query_storage_and_cookies" => evidence_query::cookies_and_storage_context(Some(snapshot)),
        "query_third_party_origins" => evidence_query::third_party_origins_context(Some(snapshot)),
        "query_security_posture" => evidence_query::security_posture_context(Some(snapshot)),
        "query_security_challenge" => evidence_query::security_challenges_context(Some(snapshot)),
        "query_performance_attribution" => {
            evidence_query::performance_attribution_context(Some(snapshot))
        }
        "query_media_and_fonts" => evidence_query::media_and_fonts_context(Some(snapshot)),
        "query_indexability_authority" => {
            evidence_query::indexability_authority_context(Some(snapshot))
        }
        "query_structured_data" => evidence_query::structured_entities_context(Some(snapshot)),
        "query_responsive_comparison" => evidence_query::responsive_layout_context(Some(snapshot)),
        "query_link_graph" => evidence_query::link_graph_context(Some(snapshot)),
        "query_visual_artifacts" => evidence_query::visual_artefacts_context(Some(snapshot)),
        "query_service_worker_lifecycle" => evidence_query::service_worker_context(Some(snapshot)),
        "query_tls_and_caa" => evidence_query::tls_and_caa_context(Some(snapshot)),
        _ => "not requested".to_owned(),
    }
}

pub(super) fn collect_offline_query_citations(
    requested_tool: &str,
    snapshot: &EvidenceSnapshot,
    raw: &RawEvaluationDecision,
) -> Vec<EvidenceRef> {
    match requested_tool {
        "query_failed_dependencies" => {
            browser_timeline::cited_failed_dependency_refs(snapshot, &raw.timeline_sequences)
        }
        "compare_source_and_rendered" => {
            evidence_query::cited_source_vs_rendered_refs(snapshot, &raw.source_rendered_roles)
        }
        "query_interactive_elements" => {
            evidence_query::cited_interactive_element_refs(snapshot, &raw.interactive_element_nodes)
        }
        "query_application_state" => {
            evidence_query::cited_application_state_refs(snapshot, raw.application_state_cited)
        }
        "query_interaction_trace" => {
            evidence_query::cited_interaction_step_refs(snapshot, &raw.interaction_step_indices)
        }
        "query_element_geometry" => {
            evidence_query::cited_element_geometry_refs(snapshot, &raw.geometry_element_nodes)
        }
        "query_accessibility_nodes" => {
            evidence_query::cited_accessibility_node_refs(snapshot, &raw.accessibility_node_indices)
        }
        "query_storage_and_cookies" => {
            evidence_query::cited_cookie_or_storage_refs(snapshot, &raw.cookie_or_storage_names)
        }
        "query_third_party_origins" => {
            evidence_query::cited_third_party_origin_refs(snapshot, &raw.third_party_origins)
        }
        "query_security_posture" => {
            evidence_query::cited_security_posture_refs(snapshot, raw.security_posture_cited)
        }
        "query_security_challenge" => {
            evidence_query::cited_security_challenge_refs(snapshot, raw.security_challenge_cited)
        }
        "query_performance_attribution" => evidence_query::cited_performance_attribution_refs(
            snapshot,
            raw.performance_attribution_cited,
        ),
        "query_media_and_fonts" => {
            evidence_query::cited_media_or_font_refs(snapshot, &raw.media_or_font_keys)
        }
        "query_indexability_authority" => evidence_query::cited_indexability_authority_refs(
            snapshot,
            raw.indexability_authority_cited,
        ),
        "query_structured_data" => {
            evidence_query::cited_structured_entity_refs(snapshot, &raw.structured_entity_indices)
        }
        "query_responsive_comparison" => {
            evidence_query::cited_responsive_anomaly_refs(snapshot, &raw.responsive_anomaly_nodes)
        }
        "query_link_graph" => {
            evidence_query::cited_link_or_form_refs(snapshot, &raw.link_or_form_indices)
        }
        "query_visual_artifacts" => {
            evidence_query::cited_visual_artefact_refs(snapshot, raw.visual_artefacts_cited)
        }
        "query_service_worker_lifecycle" => {
            evidence_query::cited_service_worker_refs(snapshot, raw.service_worker_cited)
        }
        "query_tls_and_caa" => {
            evidence_query::cited_tls_and_caa_refs(snapshot, raw.tls_and_caa_cited)
        }
        _ => Vec::new(),
    }
}
