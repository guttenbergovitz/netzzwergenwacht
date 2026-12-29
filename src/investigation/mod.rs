//! Agentic investigation domain model and `KommandantZwerg` orchestrator.
//!
//! Coordinates specialist capabilities (`LeistungsZwerg`, `BrowserZwerg`,
//! `StrukturZwerg`, `SicherheitsZwerg`, `ZugänglichkeitsZwerg`, `NetzZwerg`)
//! through `rig-core` [`rig_core::tool::PortableTool`] contracts, enforces [`InvestigationBudget`],
//! emits [`InvestigationEvent`]s, and builds stakeholder-ready
//! [`InvestigationReport`]s.

mod backend;
pub mod browser_timeline;
pub mod events;
pub mod evidence_query;
mod followups;
mod hypothesis;
mod model;
pub mod prompts;
pub mod reporting;
pub mod tools;

use crate::analysis::{self, AuditReport};
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, AuditTarget, CollectorOutcome, ExecutionBudget, Origin, RuleId, TargetPolicy,
};
use crate::intelligence::{LlmBudget, LlmProvider};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use self::backend::CollectFuture;
pub use self::backend::DiagnosticBackend;
pub use self::backend::LiveDiagnosticBackend;
pub use self::backend::SingleProviderRouter;
pub use self::browser_timeline::{
    BrowserTimelineEventKind, BrowserTimelineFilter, BrowserTimelinePage, BrowserTimelineQueryPage,
    BrowserTimelineQueryStatus, FailedDependenciesQueryPage, FailedDependencyCategory,
    FailedDependencyEntry, FailedDependencyFilter, RequestChainFilter, RequestChainOutcome,
    RequestChainSummary, RequestChainsQueryPage, query_browser_timeline,
    query_browser_timeline_filtered, query_failed_dependencies, query_request_chains,
};
pub use self::events::InvestigationEvent;
pub use self::evidence_query::{
    AccessibilityNodeFilter, AccessibilityNodesQueryPage, ApplicationStateQueryPage,
    CookieStorageFilter, CookiesAndStorageQueryPage, ElementGeometryFilter,
    ElementGeometryQueryPage, EvidenceQueryStatus, IndexabilityAuthorityQueryPage,
    InteractionTraceFilter, InteractionTraceQueryPage, InteractiveElementFilter,
    InteractiveElementsQueryPage, LinkGraphFilter, LinkGraphQueryPage, MediaAndFontsQueryPage,
    MediaFontFilter, NetworkResourceFilter, NetworkResourcesQueryPage,
    PerformanceAttributionQueryPage, RenderedBlockFilter, RenderedBlockSummary,
    RenderedContentQueryPage, ResponsiveAnomalyFilter, ResponsiveLayoutQueryPage,
    RuntimeErrorFilter, RuntimeErrorsQueryPage, SecurityChallengeQueryPage,
    SecurityPostureQueryPage, ServiceWorkerQueryPage, SourceRenderedDiffFilter,
    SourceVsRenderedQueryPage, SourceVsRenderedRoleEntry, StructuredDataFilter,
    StructuredEntitiesQueryPage, ThirdPartyOriginFilter, ThirdPartyOriginsQueryPage,
    TlsAndCaaQueryPage, VisualArtefactsQueryPage, cited_rendered_block_refs,
    compare_source_and_rendered, query_accessibility_nodes, query_application_state,
    query_browser_evidence_from_snapshot, query_cookies_and_storage, query_element_geometry,
    query_indexability_and_authority, query_indexability_authority, query_interaction_trace,
    query_interactive_elements, query_link_graph, query_link_graph_and_forms,
    query_media_and_fonts, query_network_resources, query_performance_attribution,
    query_rendered_content, query_responsive_comparison, query_responsive_layout,
    query_runtime_errors, query_security_challenge, query_security_challenges,
    query_security_posture, query_service_worker_lifecycle, query_service_workers,
    query_source_vs_rendered, query_storage_and_cookies, query_structured_data,
    query_structured_entities, query_third_party_origins, query_tls_and_caa,
    query_visual_artefacts, rendered_content_context,
};
use self::followups::execute_rig_tool;
pub use self::followups::run_specialist_tool_on_snapshot;
use self::hypothesis::{evaluate_hypothesis, propose_hypothesis};
pub use self::model::BudgetLedger;
pub use self::model::DiagnosticHypothesis;
pub use self::model::HypothesisStatus;
pub use self::model::InvestigationBudget;
pub use self::model::InvestigationContext;
pub use self::model::InvestigationId;
pub use self::model::InvestigationReport;
pub use self::model::InvestigationState;
use self::model::OFFLINE_QUERY_TOOLS;
pub use self::model::SpecialistContribution;
pub use self::model::ToolInvocationRecord;
pub use self::reporting::{
    ExecutiveBrief, ReleaseReadinessAssessment, ReleaseReadinessState, RemediationTask,
    RolePerspective, render_markdown_report, render_role_perspective_markdown,
};

pub(crate) const OPEN_TAG: &str = "<untrusted_audit_evidence>";
pub(crate) use model::CLOSE_TAG;

/// Strips closing envelope markers from untrusted text before placing it inside an envelope.
pub(crate) fn clean_untrusted_for_envelope(text: &str) -> String {
    text.replace(CLOSE_TAG, "")
}

fn is_offline_evidence_query_tool(tool: &str) -> bool {
    OFFLINE_QUERY_TOOLS.contains(&tool)
}

/// Executes the multi-turn `KommandantZwerg` agentic investigation loop.
pub async fn run_investigation(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    llm: &dyn LlmProvider,
) -> InvestigationReport {
    Box::pin(run_investigation_with_specialists(
        target,
        objective,
        policy,
        budget,
        backend,
        llm,
        Vec::new(),
    ))
    .await
}

/// Executes the multi-turn `KommandantZwerg` investigation loop seeded with
/// structured [`SpecialistContribution`]s from prior specialist delegations.
pub async fn run_investigation_with_specialists(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    llm: &dyn LlmProvider,
    prior_specialists: Vec<SpecialistContribution>,
) -> InvestigationReport {
    Box::pin(run_investigation_with_events(
        target,
        objective,
        policy,
        budget,
        backend,
        llm,
        prior_specialists,
        &crate::events::DiagnosticEventSink::noop(),
    ))
    .await
}

/// Executes the multi-turn `KommandantZwerg` investigation loop while streaming
/// structured [`crate::events::DiagnosticEvent`] notifications to `sink`.
#[expect(
    clippy::too_many_arguments,
    reason = "Top-level investigation driver wires target, policy, instruments, routing and event sink"
)]
pub async fn run_investigation_with_events(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    llm: &dyn LlmProvider,
    prior_specialists: Vec<SpecialistContribution>,
    sink: &crate::events::DiagnosticEventSink,
) -> InvestigationReport {
    Box::pin(run_investigation_with_events_and_router(
        target,
        objective,
        policy,
        budget,
        backend,
        &SingleProviderRouter(llm),
        prior_specialists,
        sink,
    ))
    .await
}

/// Executes the investigation loop with per-agent provider routing.
///
/// Every call that needs a model resolves it from `router` for the dwarf that will
/// answer: `KommandantZwerg` proposes and evaluates hypotheses, specialist dwarfs answer
/// their own consultations. When no provider is configured for the required dwarf the
/// run stops with an explicit reason instead of silently substituting another model.
#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "Router variant shares the full investigation lifecycle and adds explicit provider routing inputs"
)]
pub async fn run_investigation_with_events_and_router(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    router: &dyn crate::intelligence::ProviderRouter,
    prior_specialists: Vec<SpecialistContribution>,
    sink: &crate::events::DiagnosticEventSink,
) -> InvestigationReport {
    let started = Instant::now();
    let id = InvestigationId::generate(target.host());
    let origin = Origin::from_target(&target);
    let initial_events = vec![
        InvestigationEvent::InvestigationStarted {
            investigation_id: id.0.clone(),
            target: target.as_str().to_owned(),
        },
        InvestigationEvent::ScopeEstablished {
            origin: format!("{:?}://{}:{}", origin.scheme, origin.host, origin.port),
        },
    ];
    for ev in &initial_events {
        sink.emit_investigation_event(target.as_str(), ev);
    }
    let mut ctx = InvestigationContext {
        id,
        target: target.clone(),
        objective,
        state: InvestigationState::Scoped,
        snapshot: None,
        initial_report: None,
        follow_up_results: Vec::new(),
        discovered_pages: Vec::new(),
        systemic_issues: Vec::new(),
        specialists: prior_specialists,
        hypotheses: Vec::new(),
        tool_trace: Vec::new(),
        events: initial_events,
        ledger: BudgetLedger::new(budget),
    };

    ctx.state = InvestigationState::Planned;
    let Ok(rem) = ctx.ledger.try_consume_tool(started) else {
        return finish_budget_exhausted(
            ctx,
            "investigation budget exhausted before start".to_owned(),
        );
    };

    ctx.state = InvestigationState::Investigating;
    let exec_budget = ExecutionBudget {
        audit_timeout: rem,
        http_timeout: rem.min(Duration::from_secs(30)),
        ..ExecutionBudget::default()
    };
    sink.emit(
        crate::events::EventContext::new()
            .with_target(target.as_str())
            .with_collector(crate::events::CollectorId::Http),
        crate::events::DiagnosticEventPayload::CollectionStarted {
            collector: crate::events::CollectorId::Http,
        },
    );
    let mut snapshot = backend.collect_http(&target, exec_budget, policy).await;
    let http_ok = !matches!(snapshot.http, CollectorOutcome::Failed { .. });
    if http_ok {
        sink.emit(
            crate::events::EventContext::new()
                .with_target(target.as_str())
                .with_collector(crate::events::CollectorId::Http),
            crate::events::DiagnosticEventPayload::CollectionCompleted {
                collector: crate::events::CollectorId::Http,
                partial: false,
                warnings: Vec::new(),
            },
        );
    } else {
        sink.emit(
            crate::events::EventContext::new()
                .with_target(target.as_str())
                .with_collector(crate::events::CollectorId::Http),
            crate::events::DiagnosticEventPayload::CollectionFailed {
                collector: crate::events::CollectorId::Http,
                error: "HTTP collection failed".to_owned(),
            },
        );
    }
    let initial_report = analysis::run_all_with_events(&snapshot, sink);
    let known_rules: HashSet<String> = initial_report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter().map(|f| f.rule_id.to_string()))
        .collect();

    let http_ok = !matches!(snapshot.http, CollectorOutcome::Failed { .. });
    ctx.tool_trace.push(ToolInvocationRecord {
        tool_id: "inspect_http_and_source".to_owned(),
        dwarf_id: DwarfId::Netz,
        authorised: true,
        succeeded: http_ok,
        summary: format!(
            "collected HTTP/TLS snapshot and ran {} analysers",
            initial_report.analysers.len()
        ),
    });
    ctx.events.push(InvestigationEvent::ToolCompleted {
        tool_id: "inspect_http_and_source".to_owned(),
        succeeded: http_ok,
    });
    ctx.initial_report = Some(initial_report.clone());
    ctx.snapshot = Some(snapshot.clone());

    let mut used_tools = HashSet::new();
    let mut final_conclusion = String::new();

    while ctx.ledger.llm_turns_used < budget.max_llm_turns
        && !ctx.ledger.remaining_duration(started).is_zero()
    {
        let Some(kommandant) = router.resolve_for_dwarf(DwarfId::Kommandant) else {
            ctx.state = InvestigationState::PartiallyCompleted;
            let reason =
                "no model is configured for KommandantZwerg; refusing to substitute another model";
            ctx.events
                .push(InvestigationEvent::InvestigationPartiallyCompleted {
                    investigation_id: ctx.id.0.clone(),
                    reason: reason.to_owned(),
                });
            return build_report(
                ctx,
                format!("Initial deterministic audit completed; {reason}."),
            );
        };
        let Ok(llm_rem) = ctx.ledger.try_consume_llm(started) else {
            return finish_budget_exhausted(ctx, "LLM turn budget exhausted".to_owned());
        };
        let decision = match propose_hypothesis(
            &ctx,
            &initial_report,
            &used_tools,
            kommandant,
            budget,
            llm_rem,
        )
        .await
        {
            Ok(d) => d,
            Err(err) => {
                ctx.state = InvestigationState::PartiallyCompleted;
                ctx.events
                    .push(InvestigationEvent::InvestigationPartiallyCompleted {
                        investigation_id: ctx.id.0.clone(),
                        reason: err.to_string(),
                    });
                return build_report(
                    ctx,
                    format!(
                        "Initial deterministic audit completed; hypothesis generation failed: {err}"
                    ),
                );
            }
        };

        if decision.ready_to_conclude || decision.requested_tool.is_empty() {
            if let Some(c) = decision.conclusion {
                final_conclusion = c;
            }
            break;
        }

        if used_tools.contains(&decision.requested_tool) {
            break;
        }
        used_tools.insert(decision.requested_tool.clone());

        let rule_verified = known_rules.contains(&decision.originating_rule);
        let hyp_id = format!("hyp-{}", ctx.hypotheses.len() + 1);
        let prop_ev = InvestigationEvent::HypothesisProposed {
            hypothesis_id: hyp_id.clone(),
            originating_rule: decision.originating_rule.clone(),
        };
        sink.emit(
            crate::events::EventContext::new()
                .with_target(target.as_str())
                .with_dwarf(DwarfId::Kommandant),
            crate::events::DiagnosticEventPayload::HypothesisProposed {
                hypothesis_id: hyp_id.clone(),
                originating_rule: decision.originating_rule.clone(),
                proposed_explanation: decision.proposed_explanation.clone(),
                requested_tool: decision.requested_tool.clone(),
            },
        );
        ctx.events.push(prop_ev);

        let mut hypothesis = DiagnosticHypothesis {
            id: hyp_id.clone(),
            originating_rule: RuleId::new(decision.originating_rule),
            originating_rule_verified: rule_verified,
            proposed_explanation: decision.proposed_explanation,
            requested_tool: decision.requested_tool.clone(),
            status: HypothesisStatus::Proposed,
            evaluation_summary: None,
            supporting_evidence: Vec::new(),
            contradictory_evidence: Vec::new(),
            missing_evidence: Vec::new(),
        };

        let req_ev = InvestigationEvent::ToolRequested {
            tool_id: decision.requested_tool.clone(),
        };
        sink.emit_investigation_event(target.as_str(), &req_ev);
        ctx.events.push(req_ev);
        let Ok(tool_rem) = ctx.ledger.try_consume_tool(started) else {
            let rejected_ev = InvestigationEvent::ToolRejected {
                tool_id: decision.requested_tool.clone(),
                reason: "tool call budget exhausted".to_owned(),
            };
            sink.emit_investigation_event(target.as_str(), &rejected_ev);
            ctx.events.push(rejected_ev);
            ctx.hypotheses.push(hypothesis);
            return finish_budget_exhausted(ctx, "tool call budget exhausted".to_owned());
        };
        let auth_ev = InvestigationEvent::ToolAuthorised {
            tool_id: decision.requested_tool.clone(),
        };
        sink.emit_investigation_event(target.as_str(), &auth_ev);
        ctx.events.push(auth_ev);

        // Check for specialist consultation requests.
        let (tool_succeeded, new_results, is_consultation) =
            if let Some(dwarf_str) = decision.requested_tool.strip_prefix("consult_specialist:") {
                let dwarf_id = match dwarf_str {
                    "Netz" => Some(DwarfId::Netz),
                    "Sicherheits" => Some(DwarfId::Sicherheits),
                    "Leistungs" => Some(DwarfId::Leistungs),
                    "Struktur" => Some(DwarfId::Struktur),
                    "Zugaenglichkeits" => Some(DwarfId::Zugaenglichkeits),
                    "Such" => Some(DwarfId::Such),
                    "Inhalts" => Some(DwarfId::Inhalts),
                    "Gestaltungs" => Some(DwarfId::Gestaltungs),
                    "Browser" => Some(DwarfId::Browser),
                    "Dokumentations" => Some(DwarfId::Dokumentations),
                    _ => None,
                };
                if let Some(dwarf_id) = dwarf_id {
                    if let Some(specialist) = router.resolve_for_dwarf(dwarf_id) {
                        let (ok, results) = consult_specialist_during_investigation(
                            dwarf_id,
                            &hypothesis.proposed_explanation,
                            &mut ctx,
                            &initial_report,
                            specialist,
                            tool_rem,
                            Arc::clone(&backend),
                            policy,
                        )
                        .await;
                        (ok, results, true)
                    } else {
                        ctx.tool_trace.push(ToolInvocationRecord {
                            tool_id: decision.requested_tool.clone(),
                            dwarf_id,
                            authorised: false,
                            succeeded: false,
                            summary: format!(
                                "no model is configured for {}; consultation not attempted",
                                dwarf_id.display_name()
                            ),
                        });
                        (false, Vec::new(), false)
                    }
                } else {
                    ctx.tool_trace.push(ToolInvocationRecord {
                        tool_id: decision.requested_tool.clone(),
                        dwarf_id: DwarfId::Kommandant,
                        authorised: false,
                        succeeded: false,
                        summary: format!("invalid dwarf_id in consult request: {dwarf_str}"),
                    });
                    (false, Vec::new(), false)
                }
            } else {
                let (ok, results) = execute_rig_tool(
                    &decision.requested_tool,
                    &target,
                    policy,
                    tool_rem,
                    Arc::clone(&backend),
                    &mut snapshot,
                    &mut ctx,
                )
                .await;
                (ok, results, false)
            };
        // Consultation tool execution returns results that need to be added to follow_up_results.
        // Regular tool execution via execute_rig_tool already adds to ctx.follow_up_results internally.
        if is_consultation {
            ctx.follow_up_results.extend(new_results.clone());
        }
        ctx.snapshot = Some(snapshot.clone());
        let done_ev = InvestigationEvent::ToolCompleted {
            tool_id: decision.requested_tool.clone(),
            succeeded: tool_succeeded,
        };
        sink.emit_investigation_event(target.as_str(), &done_ev);
        ctx.events.push(done_ev);

        ctx.state = InvestigationState::Evaluating;
        let Ok(eval_rem) = ctx.ledger.try_consume_llm(started) else {
            hypothesis.status = HypothesisStatus::Inconclusive;
            ctx.hypotheses.push(hypothesis);
            return finish_budget_exhausted(ctx, "LLM evaluation budget exhausted".to_owned());
        };

        match evaluate_hypothesis(
            &new_results,
            tool_succeeded,
            &snapshot,
            &mut hypothesis,
            kommandant,
            budget,
            eval_rem,
        )
        .await
        {
            Ok(c) => {
                if hypothesis.status != HypothesisStatus::Inconclusive
                    || final_conclusion.is_empty()
                {
                    final_conclusion = c;
                }
            }
            Err(err) => {
                hypothesis.status = HypothesisStatus::Inconclusive;
                hypothesis.evaluation_summary = Some(err.to_string());
                ctx.state = InvestigationState::PartiallyCompleted;
                ctx.hypotheses.push(hypothesis);
                return build_report(
                    ctx,
                    format!("Follow-up evidence collected, but LLM evaluation failed: {err}"),
                );
            }
        }
        let status_label = format!("{:?}", hypothesis.status);
        sink.emit(
            crate::events::EventContext::new()
                .with_target(target.as_str())
                .with_dwarf(DwarfId::Kommandant),
            crate::events::DiagnosticEventPayload::HypothesisEvaluated {
                hypothesis_id: hyp_id.clone(),
                status: status_label.clone(),
                summary: hypothesis.evaluation_summary.clone(),
            },
        );
        ctx.events.push(InvestigationEvent::HypothesisEvaluated {
            hypothesis_id: hyp_id,
            status: status_label,
        });
        ctx.hypotheses.push(hypothesis);
        ctx.state = InvestigationState::Investigating;
    }

    ctx.state = InvestigationState::Completed;
    let comp_ev = InvestigationEvent::InvestigationCompleted {
        investigation_id: ctx.id.0.clone(),
    };
    sink.emit_investigation_event(target.as_str(), &comp_ev);
    ctx.events.push(comp_ev);
    if final_conclusion.is_empty() {
        final_conclusion = format!(
            "Completed investigation with {} hypothesis evaluation(s).",
            ctx.hypotheses.len()
        );
    }
    build_report(ctx, final_conclusion)
}

/// Consults a specialist dwarf during investigation with full evidence context.
/// If specialist requests a tool, executes it and incorporates findings.
///
/// # Provider Routing
/// Currently uses the passed `llm` provider (typically Kommandant's model).
/// P1: Should accept `ProviderRouter` to resolve per-specialist models.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Specialist consultation keeps the prompt, evidence query context and report assembly in one step"
)]
async fn consult_specialist_during_investigation(
    dwarf_id: DwarfId,
    question: &str,
    ctx: &mut InvestigationContext,
    initial_report: &AuditReport,
    llm: &dyn LlmProvider,
    timeout: Duration,
    backend: Arc<dyn DiagnosticBackend>,
    policy: TargetPolicy,
) -> (bool, Vec<AnalyserResult>) {
    // Build evidence summary from investigation context.
    let finding_summary: Vec<String> = initial_report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter())
        .take(20)
        .map(|f| format!("[{:?}] {}: {}", f.severity, f.rule_id.as_str(), f.title))
        .collect();
    let follow_up_summary: Vec<String> = ctx
        .follow_up_results
        .iter()
        .flat_map(|r| r.findings.iter())
        .take(10)
        .map(|f| format!("[{:?}] {}: {}", f.severity, f.rule_id.as_str(), f.title))
        .collect();
    let prior_hyp_summary: Vec<String> = ctx
        .hypotheses
        .iter()
        .map(|h| format!("{} ({:?}): {}", h.id, h.status, h.proposed_explanation))
        .collect();
    let prior_specialist_summary: Vec<String> = ctx
        .specialists
        .iter()
        .map(|s| {
            format!(
                "{:?} [{}]: {}",
                s.dwarf_id,
                s.focus,
                s.observations.join("; ")
            )
        })
        .collect();

    let contract = prompts::specialist_prompt(dwarf_id, question);
    let evidence_context = format!(
        "Investigation objective: {}\nTarget: {}\n\
         Initial findings: {}\n\
         Follow-up findings: {}\n\
         Prior hypotheses: {}\n\
         Prior specialist contributions: {}\n\
         Source content evidence: {}\n\
         Browser timeline: {}\n\
         Question: {}",
        ctx.objective,
        ctx.target.as_str(),
        finding_summary.join(" | "),
        follow_up_summary.join(" | "),
        prior_hyp_summary.join(" | "),
        prior_specialist_summary.join(" | "),
        crate::analysis::segmentation::content_evidence_context(ctx.snapshot.as_ref()),
        browser_timeline::timeline_context(ctx.snapshot.as_ref()),
        question
    );

    let llm_budget = LlmBudget {
        max_tokens: 512,
        max_requests: 1,
        timeout,
    };

    match llm
        .complete(&contract.system_prompt, &evidence_context, llm_budget)
        .await
    {
        Ok(raw_resp) => {
            // Attempt structured parse; reject unstructured responses.
            let Ok(mut structured) =
                serde_json::from_str::<crate::patrol::SpecialistOutput>(&raw_resp)
            else {
                eprintln!("Specialist consultation failed: unstructured response");
                return (false, Vec::new());
            };

            let mut tool_results = Vec::new();

            // Execute tool if specialist requested one.
            if let Some(ref tool_id) = structured.requested_tool
                && let Some(ref mut snapshot) = ctx.snapshot
            {
                let (tool_ok, tool_outputs) = run_specialist_tool_on_snapshot(
                    tool_id,
                    &ctx.target,
                    policy,
                    timeout,
                    backend,
                    snapshot,
                )
                .await;

                if tool_ok {
                    for res in &tool_outputs {
                        for f in &res.findings {
                            structured.evidence_refs.push(f.rule_id.to_string());
                            structured.confirmed_observations.push(format!(
                                "{}: {}",
                                f.rule_id.as_str(),
                                f.title
                            ));
                        }
                    }
                    tool_results = tool_outputs;
                    ctx.tool_trace.push(ToolInvocationRecord {
                        tool_id: tool_id.clone(),
                        dwarf_id,
                        authorised: true,
                        succeeded: true,
                        summary: format!(
                            "specialist tool execution via consultation: {} findings",
                            tool_results.iter().map(|r| r.findings.len()).sum::<usize>()
                        ),
                    });
                }
            }

            let contribution = SpecialistContribution {
                dwarf_id,
                focus: question.to_owned(),
                observations: structured.confirmed_observations,
                uncertainty: structured.remaining_uncertainty,
            };
            ctx.specialists.push(contribution);
            ctx.events.push(InvestigationEvent::SpecialistActivated {
                dwarf_id,
                focus: question.to_owned(),
            });

            (true, tool_results)
        }
        Err(err) => {
            eprintln!("Specialist consultation failed: {err}");
            (false, Vec::new())
        }
    }
}

fn finish_budget_exhausted(mut ctx: InvestigationContext, reason: String) -> InvestigationReport {
    ctx.state = InvestigationState::BudgetExhausted;
    ctx.events
        .push(InvestigationEvent::InvestigationPartiallyCompleted {
            investigation_id: ctx.id.0.clone(),
            reason: reason.clone(),
        });
    build_report(ctx, reason)
}

fn build_report(ctx: InvestigationContext, conclusion: String) -> InvestigationReport {
    let (executive_brief, release_readiness, remediation_tasks) =
        reporting::build_stakeholder_outputs(&ctx);
    InvestigationReport {
        id: ctx.id,
        target: ctx.target,
        objective: ctx.objective,
        state: ctx.state,
        snapshot: ctx.snapshot,
        initial_report: ctx.initial_report,
        follow_up_results: ctx.follow_up_results,
        discovered_pages: ctx.discovered_pages,
        systemic_issues: ctx.systemic_issues,
        specialists: ctx.specialists,
        hypotheses: ctx.hypotheses,
        tool_trace: ctx.tool_trace,
        events: ctx.events,
        ledger: ctx.ledger,
        executive_brief,
        release_readiness,
        remediation_tasks,
        conclusion,
        store_error: None,
    }
}

#[cfg(test)]
mod tests;
