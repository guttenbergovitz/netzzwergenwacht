//! Agentic investigation domain model and `KommandantZwerg` orchestrator.
//!
//! Coordinates specialist capabilities (`LeistungsZwerg`, `BrowserZwerg`,
//! `StrukturZwerg`, `SicherheitsZwerg`, `ZugänglichkeitsZwerg`, `NetzZwerg`)
//! through `rig-core` [`rig_core::tool::Tool`] contracts, enforces [`InvestigationBudget`],
//! emits [`InvestigationEvent`]s, and builds stakeholder-ready
//! [`InvestigationReport`]s.

pub mod acquisition;
pub mod asset_graph;
mod backend;
pub mod browser_timeline;
pub mod catalogue;
pub mod clean_room;
pub mod escalation;
pub mod events;
pub mod evidence_gate;
pub mod evidence_query;
pub mod evidence_version;
mod followups;
mod hypothesis;
pub mod lineage;
mod loop_acquisition;
mod loop_catalogue;
mod model;
pub mod planner_worker;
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

pub use self::acquisition::AcquisitionRequest;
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
pub use self::catalogue::{CostClass, SafetyTier, ToolId};
pub use self::escalation::{ApprovalRequest, DecisionOutcome, OperatorCommand, OperatorDecision};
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
pub use self::model::CatalogueDiagnostics;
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

pub(crate) use model::CLOSE_TAG;

/// Strips legacy closing envelope markers from untrusted text before placing it inside an envelope.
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
    Box::pin(run_investigation_cancellable(
        target,
        objective,
        policy,
        budget,
        backend,
        router,
        prior_specialists,
        sink,
        &crate::cancellation::CancellationSignal::never(),
    ))
    .await
}

/// Runs an agentic investigation with cooperative cancellation support.
///
/// Observes `cancel` before and across every long-running collection, model and tool await.
/// When cancelled, returns promptly with [`InvestigationState::Cancelled`] and cancels any
/// pending Level 3 approval requests so resuming never auto-approves them.
#[expect(
    clippy::too_many_arguments,
    reason = "Cancellable variant shares the full investigation lifecycle with explicit signal propagation"
)]
pub async fn run_investigation_cancellable(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    router: &dyn crate::intelligence::ProviderRouter,
    prior_specialists: Vec<SpecialistContribution>,
    sink: &crate::events::DiagnosticEventSink,
    cancel: &crate::cancellation::CancellationSignal,
) -> InvestigationReport {
    Box::pin(run_investigation_inner(
        target,
        objective,
        policy,
        budget,
        backend,
        router,
        prior_specialists,
        sink,
        cancel,
        None,
        None,
    ))
    .await
}

/// Runs an agentic investigation receiving live operator approval and steering commands (ADR 0056).
#[expect(
    clippy::too_many_arguments,
    reason = "Live operator-control variant shares the full investigation lifecycle with explicit signal propagation"
)]
pub async fn run_investigation_with_operator_rx(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    router: &dyn crate::intelligence::ProviderRouter,
    prior_specialists: Vec<SpecialistContribution>,
    sink: &crate::events::DiagnosticEventSink,
    cancel: &crate::cancellation::CancellationSignal,
    operator_rx: tokio::sync::mpsc::Receiver<OperatorCommand>,
) -> InvestigationReport {
    Box::pin(run_investigation_inner(
        target,
        objective,
        policy,
        budget,
        backend,
        router,
        prior_specialists,
        sink,
        cancel,
        None,
        Some(operator_rx),
    ))
    .await
}

/// Runs an agentic investigation with an optional loopback HTTP tool-catalogue embedder (ADR 0060).
///
/// When `embedder` is `None` or lacks `base_url`, behaves identically to [`run_investigation`].
/// Public embedder hosts are rejected during catalogue setup and fall back to the offline
/// feature-hash index; unreachable loopback endpoints also fall back with `fallback_ranking: true`.
pub async fn run_investigation_with_embedder(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    llm: &dyn LlmProvider,
    embedder: Option<&crate::config::EmbedderConfig>,
) -> InvestigationReport {
    let sink = crate::events::DiagnosticEventSink::noop();
    Box::pin(run_investigation_inner(
        target,
        objective,
        policy,
        budget,
        backend,
        &SingleProviderRouter(llm),
        Vec::new(),
        &sink,
        &crate::cancellation::CancellationSignal::never(),
        embedder,
        None,
    ))
    .await
}

#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "Shared investigation lifecycle orchestrator with explicit signal and embedder propagation"
)]
async fn run_investigation_inner(
    target: AuditTarget,
    objective: String,
    policy: TargetPolicy,
    budget: InvestigationBudget,
    backend: Arc<dyn DiagnosticBackend>,
    router: &dyn crate::intelligence::ProviderRouter,
    prior_specialists: Vec<SpecialistContribution>,
    sink: &crate::events::DiagnosticEventSink,
    cancel: &crate::cancellation::CancellationSignal,
    embedder: Option<&crate::config::EmbedderConfig>,
    mut operator_rx: Option<tokio::sync::mpsc::Receiver<OperatorCommand>>,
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
        catalogue_diagnostics: model::CatalogueDiagnostics::default(),
        acquisition_intents: Vec::new(),
        followup_budget: None,
        approval_requests: Vec::new(),
        operator_decisions: Vec::new(),
        boundary_spoof_attempts: 0,
    };

    let envelope = match crate::intelligence::NonceEnvelope::generate() {
        Ok(env) => env,
        Err(err) => {
            ctx.state = InvestigationState::PartiallyCompleted;
            let reason = err.to_string();
            ctx.events
                .push(InvestigationEvent::InvestigationPartiallyCompleted {
                    investigation_id: ctx.id.0.clone(),
                    reason: reason.clone(),
                });
            return build_report(ctx, reason);
        }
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
    let initial_fetch_started = Instant::now();
    let mut snapshot = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return finish_cancelled(ctx, "investigation cancelled by operator".to_owned());
        }
        snap = backend.collect_http(&target, exec_budget, policy) => snap,
    };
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
        acquisition_intent_id: None,
        dwarf_id: DwarfId::Netz,
        authorised: true,
        succeeded: http_ok,
        summary: format!(
            "collected HTTP/TLS snapshot and ran {} analysers",
            initial_report.analysers.len()
        ),
        via_search: false,
        retrieved_rank: None,
    });
    ctx.events.push(InvestigationEvent::ToolCompleted {
        tool_id: "inspect_http_and_source".to_owned(),
        succeeded: http_ok,
    });
    ctx.initial_report = Some(initial_report.clone());
    ctx.snapshot = Some(snapshot.clone());

    let mut used_tools = HashSet::new();
    let mut loop_cat = match loop_catalogue::LoopCatalogueState::new_with_embedder(
        &target,
        policy,
        Arc::clone(&backend),
        embedder,
    )
    .await
    {
        Ok(state) => state,
        Err(err) => {
            ctx.state = InvestigationState::Failed;
            let reason = err.to_string();
            return build_report(ctx, reason);
        }
    };
    let mut loop_acq = loop_acquisition::LoopAcquisition::new(&target, policy, &budget, started);
    loop_acq.record_baseline(initial_fetch_started.elapsed(), 1);
    let mut final_conclusion = String::new();

    while ctx.ledger.llm_turns_used < budget.max_llm_turns
        && !ctx.ledger.remaining_duration(started).is_zero()
    {
        loop_acq.drain_operator_commands(operator_rx.as_mut(), sink, &target, &mut ctx);
        if cancel.is_cancelled() {
            loop_acq.cancel_pending_approvals();
            loop_acq.sync_ctx(&mut ctx);
            return finish_cancelled(ctx, "investigation cancelled by operator".to_owned());
        }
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
        loop_cat
            .refresh_shortlist(&ctx.objective, &ctx.hypotheses)
            .await;
        let cat_input = loop_cat.prompt_input();
        let decision = match tokio::select! {
            biased;
            () = cancel.cancelled() => {
                loop_acq.cancel_pending_approvals();
                loop_acq.sync_ctx(&mut ctx);
                return finish_cancelled(ctx, "investigation cancelled by operator".to_owned());
            }
            res = propose_hypothesis(
                &ctx,
                &initial_report,
                &used_tools,
                &cat_input,
                hypothesis::TurnCall {
                    llm: kommandant,
                    budget,
                    timeout: llm_rem,
                    envelope: &envelope,
                },
            ) => res,
        } {
            Ok((d, prompt_bytes)) => {
                ctx.ledger.record_input_bytes(prompt_bytes);
                ctx.boundary_spoof_attempts = envelope.spoof_attempts();
                d
            }
            Err(err) => {
                ctx.boundary_spoof_attempts = envelope.spoof_attempts();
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

        if decision.requested_tool == "search_tools" || decision.requested_tool == "describe_tool" {
            match run_discovery_turn(&decision, started, &target, &mut ctx, &mut loop_cat, sink)
                .await
            {
                DiscoveryStep::Continue => continue,
                DiscoveryStep::BudgetExhausted => {
                    return finish_budget_exhausted(ctx, "tool call budget exhausted".to_owned());
                }
            }
        }
        if decision.requested_tool == "acquire" {
            loop_acq.drain_operator_commands(operator_rx.as_mut(), sink, &target, &mut ctx);
            let flow = {
                let mut acq_env = loop_acquisition::AcquireTurnEnv {
                    started,
                    kommandant,
                    backend: Arc::clone(&backend),
                    snapshot: &mut snapshot,
                    ctx: &mut ctx,
                    loop_cat: &mut loop_cat,
                    sink,
                    target: &target,
                    budget,
                    envelope: &envelope,
                    cancel,
                };
                loop_acq.handle_turn(&decision, &mut acq_env).await
            };
            match flow {
                loop_acquisition::AcquireFlow::Continue => {
                    ctx.state = InvestigationState::Investigating;
                    continue;
                }
                loop_acquisition::AcquireFlow::BudgetExhausted => {
                    return finish_budget_exhausted(
                        ctx,
                        "follow-up acquisition budget exhausted".to_owned(),
                    );
                }
            }
        }
        let parsed_invoke = parse_invoke_decision(&decision, &mut loop_cat);
        if decision.requested_tool == "invoke_tool" && parsed_invoke.is_none() {
            if loop_cat.duplicate_refusals >= loop_catalogue::MAX_DUPLICATE_REFUSALS {
                break;
            }
            continue;
        }
        if decision.requested_tool != "invoke_tool" && used_tools.contains(&decision.requested_tool)
        {
            break;
        }
        used_tools.insert(decision.requested_tool.clone());
        if let Some(inv) = &parsed_invoke {
            used_tools.insert(inv.tool_id.clone());
        }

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

        let guard_branch = decision.originating_rule.clone();
        let mut hypothesis = DiagnosticHypothesis {
            id: hyp_id.clone(),
            originating_rule: RuleId::new(decision.originating_rule),
            originating_rule_verified: rule_verified,
            proposed_explanation: decision.proposed_explanation,
            requested_tool: decision.requested_tool.clone(),
            acquisition_intent_id: None,
            catalog_tool_id: parsed_invoke.as_ref().map(|inv| inv.tool_id.clone()),
            status: HypothesisStatus::Proposed,
            evaluation_summary: None,
            supporting_evidence: Vec::new(),
            contradictory_evidence: Vec::new(),
            missing_evidence: Vec::new(),
            evidence_requirement: evidence_gate::EvidenceRequirement::default(),
            gate_reason: None,
        };

        let guard_tool_id = parsed_invoke.as_ref().map_or_else(
            || decision.requested_tool.clone(),
            |inv| inv.tool_id.clone(),
        );
        let guard_args = parsed_invoke.as_ref().map_or_else(
            || {
                decision
                    .tool_arguments
                    .clone()
                    .unwrap_or_else(|| serde_json::json!({}))
            },
            |inv| inv.arguments.clone(),
        );
        if let Some(stop) = loop_acq.check_loop_guards(&guard_tool_id, &guard_args) {
            ctx.events.push(InvestigationEvent::ToolRejected {
                tool_id: guard_tool_id,
                reason: stop.reason.clone(),
            });
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: decision.requested_tool.clone(),
                acquisition_intent_id: None,
                dwarf_id: DwarfId::Kommandant,
                authorised: false,
                succeeded: false,
                summary: stop.reason.clone(),
                via_search: false,
                retrieved_rank: None,
            });
            hypothesis.status = HypothesisStatus::Inconclusive;
            hypothesis.evaluation_summary = Some(stop.reason);
            ctx.hypotheses.push(hypothesis);
            ctx.state = InvestigationState::Investigating;
            loop_acq.sync_ctx(&mut ctx);
            continue;
        }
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
        let mut invoke_extra_observation: Option<String> = None;
        let mut evaluate_tool_result = true;
        let is_consultation_req = decision.requested_tool.starts_with("consult_specialist:");
        let mut direct_budget_grant: Option<(Duration, usize, usize)> = None;
        if !is_consultation_req {
            match loop_acq.admit_direct_tool(&guard_tool_id, Instant::now()) {
                Ok(grant) => direct_budget_grant = Some(grant),
                Err(reason) => {
                    let msg = format!("follow-up scheduler refused `{guard_tool_id}`: {reason:?}");
                    ctx.events.push(InvestigationEvent::ToolRejected {
                        tool_id: guard_tool_id.clone(),
                        reason: msg.clone(),
                    });
                    ctx.tool_trace.push(ToolInvocationRecord {
                        tool_id: decision.requested_tool.clone(),
                        acquisition_intent_id: None,
                        dwarf_id: DwarfId::Kommandant,
                        authorised: false,
                        succeeded: false,
                        summary: msg.clone(),
                        via_search: false,
                        retrieved_rank: None,
                    });
                    hypothesis.status = HypothesisStatus::Inconclusive;
                    hypothesis.evaluation_summary = Some(msg.clone());
                    hypothesis.gate_reason = Some(evidence_gate::GateReason::ToolFailed);
                    loop_cat.push_observation(
                        &serde_json::json!({
                            "error": "followup_budget_exhausted",
                            "tool_id": guard_tool_id,
                            "reason": msg
                        })
                        .to_string(),
                    );
                    ctx.hypotheses.push(hypothesis);
                    ctx.state = InvestigationState::Investigating;
                    loop_acq.sync_ctx(&mut ctx);
                    continue;
                }
            }
        }
        let tool_started = Instant::now();
        let bounded_tool_rem =
            direct_budget_grant.map_or(tool_rem, |(rem, _, _)| tool_rem.min(rem));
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
                            started,
                            Arc::clone(&backend),
                            policy,
                            &envelope,
                        )
                        .await;
                        (ok, results, true)
                    } else {
                        ctx.tool_trace.push(ToolInvocationRecord {
                            tool_id: decision.requested_tool.clone(),
                            acquisition_intent_id: None,
                            dwarf_id,
                            authorised: false,
                            succeeded: false,
                            summary: format!(
                                "no model is configured for {}; consultation not attempted",
                                dwarf_id.display_name()
                            ),
                            via_search: false,
                            retrieved_rank: None,
                        });
                        (false, Vec::new(), false)
                    }
                } else {
                    ctx.tool_trace.push(ToolInvocationRecord {
                        tool_id: decision.requested_tool.clone(),
                        acquisition_intent_id: None,
                        dwarf_id: DwarfId::Kommandant,
                        authorised: false,
                        succeeded: false,
                        summary: format!("invalid dwarf_id in consult request: {dwarf_str}"),
                        via_search: false,
                        retrieved_rank: None,
                    });
                    (false, Vec::new(), false)
                }
            } else if let Some(inv) = &parsed_invoke {
                let in_search = loop_cat.search_ids.contains(&inv.tool_id);
                let in_shortlist = loop_cat.shortlist_ids.contains(&inv.tool_id);
                if in_search {
                    ctx.catalogue_diagnostics.invoke_from_search_count = ctx
                        .catalogue_diagnostics
                        .invoke_from_search_count
                        .saturating_add(1);
                }
                if in_shortlist {
                    ctx.catalogue_diagnostics.invoke_from_shortlist_count = ctx
                        .catalogue_diagnostics
                        .invoke_from_shortlist_count
                        .saturating_add(1);
                }
                let rank = loop_cat.search_ranks.get(&inv.tool_id).copied();
                let res = {
                    let mut dispatch_env = catalogue::DispatchContext {
                        catalogue: &loop_cat.catalogue,
                        policy,
                        shared: &loop_cat.shared,
                        remaining: bounded_tool_rem,
                        snapshot: &mut snapshot,
                        ctx: &mut ctx,
                        retrieval: catalogue::RetrievalTag {
                            via_search: in_search || in_shortlist,
                            retrieved_rank: rank,
                        },
                    };
                    catalogue::invoke_with_context(inv, &mut dispatch_env).await
                };
                evaluate_tool_result = res.evaluate;
                invoke_extra_observation = res
                    .extra_observation
                    .clone()
                    .or_else(|| Some(res.output.summary.clone()));
                (res.output.succeeded, res.new_results, false)
            } else {
                let (ok, results) = execute_rig_tool(
                    &decision.requested_tool,
                    &target,
                    policy,
                    bounded_tool_rem,
                    Arc::clone(&backend),
                    &mut snapshot,
                    &mut ctx,
                )
                .await;
                (ok, results, false)
            };
        if let Some((_, pages, renders)) = direct_budget_grant {
            loop_acq.record_direct_tool_spend(tool_started.elapsed(), pages, renders);
        }
        // Consultation tool execution returns results that need to be added to follow_up_results.
        // Regular tool execution via execute_rig_tool already adds to ctx.follow_up_results internally.
        if is_consultation {
            ctx.follow_up_results.extend(new_results.clone());
        }
        let semantic_obs = invoke_extra_observation
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
        let guard_outcome = loop_acq.record_loop_guards(&escalation::ToolOutcomeInput {
            tool_id: &guard_tool_id,
            args: &guard_args,
            error_class: if tool_succeeded {
                None
            } else {
                Some("tool_failed")
            },
            semantic: semantic_obs.as_ref(),
            branch_key: guard_branch.as_str(),
            had_sleep_before: false,
            is_pollable_read: false,
        });
        match guard_outcome {
            escalation::LoopGuardOutcome::Continue => {}
            escalation::LoopGuardOutcome::WarnStagnation { tier, count } => {
                loop_cat.push_observation(
                    &serde_json::json!({
                        "stagnation_warning": { "tier": tier, "count": count }
                    })
                    .to_string(),
                );
            }
            escalation::LoopGuardOutcome::StopLoop(stop) => {
                evaluate_tool_result = false;
                invoke_extra_observation = Some(
                    serde_json::json!({
                        "loop_guard_stop": stop.kind,
                        "reason": stop.reason,
                    })
                    .to_string(),
                );
            }
        }
        ctx.snapshot = Some(snapshot.clone());
        let done_ev = InvestigationEvent::ToolCompleted {
            tool_id: decision.requested_tool.clone(),
            succeeded: tool_succeeded,
        };
        sink.emit_investigation_event(target.as_str(), &done_ev);
        ctx.events.push(done_ev);

        if let Some(obs) = invoke_extra_observation.as_deref() {
            loop_cat.push_observation(obs);
        }
        if !evaluate_tool_result {
            hypothesis.status = HypothesisStatus::Inconclusive;
            hypothesis.evaluation_summary = invoke_extra_observation.clone();
            ctx.hypotheses.push(hypothesis);
            ctx.state = InvestigationState::Investigating;
            continue;
        }

        ctx.state = InvestigationState::Evaluating;
        let Ok(eval_rem) = ctx.ledger.try_consume_llm(started) else {
            hypothesis.status = HypothesisStatus::Inconclusive;
            ctx.hypotheses.push(hypothesis);
            return finish_budget_exhausted(ctx, "LLM evaluation budget exhausted".to_owned());
        };

        match tokio::select! {
            biased;
            () = cancel.cancelled() => {
                loop_acq.cancel_pending_approvals();
                loop_acq.sync_ctx(&mut ctx);
                hypothesis.status = HypothesisStatus::Inconclusive;
                ctx.hypotheses.push(hypothesis);
                return finish_cancelled(ctx, "investigation cancelled by operator".to_owned());
            }
            res = evaluate_hypothesis(
                hypothesis::FollowUpEvidence {
                    new_results: &new_results,
                    tool_succeeded,
                    snapshot: &snapshot,
                    extra_observation: invoke_extra_observation.as_deref(),
                },
                &mut hypothesis,
                kommandant,
                budget,
                eval_rem,
                ctx.ledger.remaining_input_tokens(),
                &envelope,
            ) => res,
        } {
            Ok((c, prompt_bytes)) => {
                ctx.ledger.record_input_bytes(prompt_bytes);
                ctx.boundary_spoof_attempts = envelope.spoof_attempts();
                if hypothesis.status != HypothesisStatus::Inconclusive
                    || final_conclusion.is_empty()
                {
                    final_conclusion = c;
                }
            }
            Err(err) => {
                ctx.boundary_spoof_attempts = envelope.spoof_attempts();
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
    started: Instant,
    backend: Arc<dyn DiagnosticBackend>,
    policy: TargetPolicy,
    envelope: &crate::intelligence::NonceEnvelope,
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

    // Keep hypothesis/page-derived text out of system instructions and inside the per-run nonce envelope.
    let contract = prompts::specialist_prompt(
        dwarf_id,
        "Analyse the proposed question from the supplied evidence and distinguish confirmed observations from uncertainty",
    );
    let finding_text = finding_summary.join(" | ");
    let follow_up_text = follow_up_summary.join(" | ");
    let prior_hyp_text = prior_hyp_summary.join(" | ");
    let prior_spec_text = prior_specialist_summary.join(" | ");
    let redacted_target = crate::domain::redacted_url(ctx.target.as_str());
    let source_evidence =
        crate::analysis::segmentation::content_evidence_context(ctx.snapshot.as_ref());
    let timeline = browser_timeline::timeline_context(ctx.snapshot.as_ref());
    let evidence_context = envelope.frame_fields(
        &[
            ("objective", &ctx.objective),
            ("target", &redacted_target),
            ("initial_findings", &finding_text),
            ("follow_up_findings", &follow_up_text),
            ("prior_hypotheses", &prior_hyp_text),
            ("prior_specialist_contributions", &prior_spec_text),
            ("source_content_evidence", &source_evidence),
            ("browser_timeline", &timeline),
            ("question", question),
        ],
        crate::intelligence::DEFAULT_FIELD_BYTE_CAP,
        crate::intelligence::DEFAULT_TURN_BYTE_CAP,
    );
    ctx.boundary_spoof_attempts = envelope.spoof_attempts();

    let prompt_bytes = contract.system_prompt.len() + evidence_context.len();
    let llm_rem = match ctx.ledger.try_consume_llm_with_input(started, prompt_bytes) {
        Ok(rem) => rem,
        Err(why) => {
            ctx.tool_trace.push(ToolInvocationRecord {
                tool_id: format!("consult_specialist:{dwarf_id:?}"),
                acquisition_intent_id: None,
                dwarf_id,
                authorised: false,
                succeeded: false,
                summary: format!("specialist consultation blocked: {why}"),
                via_search: false,
                retrieved_rank: None,
            });
            return (false, Vec::new());
        }
    };

    let llm_budget = LlmBudget {
        max_tokens: 512.min(ctx.ledger.budget.max_tokens),
        max_requests: 1,
        timeout: llm_rem,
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

            // Execute tool if specialist requested one and budget remains.
            if let Some(ref tool_id) = structured.requested_tool
                && let Some(ref mut snapshot) = ctx.snapshot
            {
                let Ok(spec_tool_rem) = ctx.ledger.try_consume_tool(started) else {
                    ctx.tool_trace.push(ToolInvocationRecord {
                        tool_id: tool_id.clone(),
                        acquisition_intent_id: None,
                        dwarf_id,
                        authorised: false,
                        succeeded: false,
                        summary: "specialist tool skipped: investigation budget exhausted"
                            .to_owned(),
                        via_search: false,
                        retrieved_rank: None,
                    });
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
                    return (true, Vec::new());
                };
                let (tool_ok, tool_outputs) = run_specialist_tool_on_snapshot(
                    tool_id,
                    &ctx.target,
                    policy,
                    spec_tool_rem,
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
                        acquisition_intent_id: None,
                        dwarf_id,
                        authorised: true,
                        succeeded: true,
                        summary: format!(
                            "specialist tool execution via consultation: {} findings",
                            tool_results.iter().map(|r| r.findings.len()).sum::<usize>()
                        ),
                        via_search: false,
                        retrieved_rank: None,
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

fn emit_loop_event(
    ctx: &mut InvestigationContext,
    target: &AuditTarget,
    sink: &crate::events::DiagnosticEventSink,
    ev: InvestigationEvent,
) {
    sink.emit_investigation_event(target.as_str(), &ev);
    ctx.events.push(ev);
}

enum DiscoveryStep {
    Continue,
    BudgetExhausted,
}

async fn run_discovery_turn(
    decision: &model::RawHypothesisDecision,
    started: Instant,
    target: &AuditTarget,
    ctx: &mut InvestigationContext,
    loop_cat: &mut loop_catalogue::LoopCatalogueState,
    sink: &crate::events::DiagnosticEventSink,
) -> DiscoveryStep {
    let tool_name = decision.requested_tool.clone();
    emit_loop_event(
        ctx,
        target,
        sink,
        InvestigationEvent::ToolRequested {
            tool_id: tool_name.clone(),
        },
    );
    if ctx.ledger.try_consume_tool(started).is_err() {
        emit_loop_event(
            ctx,
            target,
            sink,
            InvestigationEvent::ToolRejected {
                tool_id: tool_name,
                reason: "tool call budget exhausted on discovery".to_owned(),
            },
        );
        return DiscoveryStep::BudgetExhausted;
    }
    let args_val = decision
        .tool_arguments
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let outcome = loop_cat
        .run_discovery(&decision.requested_tool, args_val)
        .await;
    match outcome.kind {
        loop_catalogue::DiscoveryKind::Search { fallback } => {
            ctx.catalogue_diagnostics.search_calls =
                ctx.catalogue_diagnostics.search_calls.saturating_add(1);
            if fallback {
                ctx.catalogue_diagnostics.embedder_fallbacks = ctx
                    .catalogue_diagnostics
                    .embedder_fallbacks
                    .saturating_add(1);
            }
        }
        loop_catalogue::DiscoveryKind::Describe => {
            ctx.catalogue_diagnostics.describe_calls =
                ctx.catalogue_diagnostics.describe_calls.saturating_add(1);
        }
        loop_catalogue::DiscoveryKind::Refused => {}
    }
    ctx.tool_trace.push(ToolInvocationRecord {
        tool_id: decision.requested_tool.clone(),
        acquisition_intent_id: None,
        dwarf_id: DwarfId::Kommandant,
        authorised: outcome.authorised,
        succeeded: outcome.ok,
        summary: outcome.summary,
        via_search: false,
        retrieved_rank: None,
    });
    emit_loop_event(
        ctx,
        target,
        sink,
        InvestigationEvent::ToolCompleted {
            tool_id: decision.requested_tool.clone(),
            succeeded: outcome.ok,
        },
    );
    loop_cat.push_observation(&outcome.observation_json);
    DiscoveryStep::Continue
}

fn parse_invoke_decision(
    decision: &model::RawHypothesisDecision,
    loop_cat: &mut loop_catalogue::LoopCatalogueState,
) -> Option<catalogue::InvokeToolArgs> {
    if decision.requested_tool != "invoke_tool" {
        return None;
    }
    let raw = decision
        .tool_arguments
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let Ok(inv) = serde_json::from_value::<catalogue::InvokeToolArgs>(raw) else {
        loop_cat.push_observation(
            &serde_json::json!({
                "error": "invalid_invoke_arguments",
                "expected": "object with tool_id and optional arguments",
            })
            .to_string(),
        );
        return None;
    };
    let key = format!(
        "{}\u{1f}{}",
        inv.tool_id,
        catalogue::canonical_json(&inv.arguments)
    );
    if loop_cat.invoked_keys.contains(&key) {
        loop_cat.duplicate_refusals = loop_cat.duplicate_refusals.saturating_add(1);
        loop_cat.push_observation(
            &serde_json::json!({
                "error": "duplicate_invoke_refused",
                "tool_id": inv.tool_id,
            })
            .to_string(),
        );
        return None;
    }
    loop_cat.invoked_keys.insert(key);
    Some(inv)
}

fn finish_cancelled(mut ctx: InvestigationContext, reason: String) -> InvestigationReport {
    ctx.state = InvestigationState::Cancelled;
    ctx.events
        .push(InvestigationEvent::InvestigationPartiallyCompleted {
            investigation_id: ctx.id.0.clone(),
            reason: reason.clone(),
        });
    build_report(ctx, reason)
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
    let cited_refs: Vec<crate::domain::EvidenceRef> = ctx
        .hypotheses
        .iter()
        .flat_map(|h| {
            h.supporting_evidence
                .iter()
                .chain(h.contradictory_evidence.iter())
                .cloned()
        })
        .collect();
    let hyp_revs: Vec<(&str, HypothesisStatus)> = ctx
        .hypotheses
        .iter()
        .map(|h| (h.id.as_str(), h.status))
        .collect();
    let evidence_digest = evidence_version::compute_evidence_digest(&cited_refs, &hyp_revs, &[]);
    let evidence_partial = ctx.snapshot.is_none();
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
        catalogue_diagnostics: ctx.catalogue_diagnostics,
        acquisition_intents: ctx.acquisition_intents,
        followup_budget: ctx.followup_budget,
        approval_requests: ctx.approval_requests,
        operator_decisions: ctx.operator_decisions,
        boundary_spoof_attempts: ctx.boundary_spoof_attempts,
        evidence_version: 1,
        evidence_digest,
        evidence_partial,
        executive_brief,
        release_readiness,
        remediation_tasks,
        conclusion,
        store_error: None,
    }
}

#[cfg(test)]
mod tests;
