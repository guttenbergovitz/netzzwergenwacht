//! Bridges `KommandantZwerg` loop turns to the ADR 0055 `AcquisitionScheduler`.

use std::sync::Arc;
use std::time::Instant;

use serde_json::json;

use super::acquisition::{
    AcquisitionRequest, AcquisitionScheduler, ExecutionContext, FollowUpBudgetLimits,
    IntentObservation, IntentOrigin, IntentState, ValidationContext,
};
use super::asset_graph::AssetGraph;
use super::catalogue;
use super::escalation::{LoopGuardOutcome, LoopGuardStop, OperatorCommand, ToolOutcomeInput};
use super::events::InvestigationEvent;
use super::hypothesis::{FollowUpEvidence, evaluate_hypothesis};
use super::loop_catalogue::LoopCatalogueState;
use super::model::RawHypothesisDecision;
use super::planner_worker::{PlannerRoundScope, PlannerWorkerCoordinator};
use super::{
    DiagnosticBackend, DiagnosticHypothesis, HypothesisStatus, InvestigationBudget,
    InvestigationContext, InvestigationState, ToolInvocationRecord,
};
use crate::brigade::DwarfId;
use crate::cancellation::CancellationSignal;
use crate::domain::{AuditTarget, EvidenceSnapshot, RuleId, TargetPolicy};
use crate::events::DiagnosticEventSink;
use crate::intelligence::{LlmProvider, NonceEnvelope};

/// Flow instruction returned from an `acquire` turn back to the main loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AcquireFlow {
    /// Continue to the next loop turn.
    Continue,
    /// Investigation budget exhausted; terminate with budget-exhausted report.
    BudgetExhausted,
}

/// Inputs threaded through one `acquire` turn.
pub(super) struct AcquireTurnEnv<'a> {
    /// Run start instant for `BudgetLedger` accounting.
    pub started: Instant,
    /// Coordinator model used for hypothesis evaluation of satisfied intents.
    pub kommandant: &'a dyn LlmProvider,
    /// Diagnostic backend executing network/browser acquisition.
    pub backend: Arc<dyn DiagnosticBackend>,
    /// Mutable retained evidence snapshot view passed to evaluation.
    pub snapshot: &'a mut EvidenceSnapshot,
    /// Mutable investigation context.
    pub ctx: &'a mut InvestigationContext,
    /// Shared RAG observation buffer so the model sees acquisition outcomes next turn.
    pub loop_cat: &'a mut LoopCatalogueState,
    /// Event sink for TUI/diagnostics streaming.
    pub sink: &'a DiagnosticEventSink,
    /// Mission target.
    pub target: &'a AuditTarget,
    /// Configured investigation budget.
    pub budget: InvestigationBudget,
    /// Per-run nonce envelope for framing untrusted model input.
    pub envelope: &'a NonceEnvelope,
    /// Cooperative cancellation signal checked across acquisition work.
    pub cancel: &'a CancellationSignal,
}

impl AcquireTurnEnv<'_> {
    fn emit(&mut self, ev: InvestigationEvent) {
        self.sink
            .emit_investigation_event(self.target.as_str(), &ev);
        self.ctx.events.push(ev);
    }

    fn push_trace(
        &mut self,
        intent_id: Option<String>,
        dwarf: DwarfId,
        authorised: bool,
        succeeded: bool,
        summary: &str,
    ) {
        self.ctx.tool_trace.push(ToolInvocationRecord {
            tool_id: "acquire".to_owned(),
            acquisition_intent_id: intent_id,
            dwarf_id: dwarf,
            authorised,
            succeeded,
            summary: summary.to_owned(),
            via_search: false,
            retrieved_rank: None,
        });
    }
}

fn direct_tool_footprint(tool_id: &str) -> (usize, usize) {
    if tool_id.starts_with("query_")
        || matches!(
            tool_id,
            "compare_source_and_rendered"
                | "inspect_waivers"
                | "inspect_patrol_memory"
                | "inspect_previous_findings"
                | "calculate_distribution"
        )
    {
        return (0, 0);
    }
    if matches!(
        tool_id,
        "inspect_browser_runtime" | "inspect_page_performance" | "inspect_rendered_accessibility"
    ) {
        return (1, 1);
    }
    (1, 0)
}

struct ProposedTurn {
    intent_id: String,
    request: AcquisitionRequest,
    rationale: String,
    originating_rule: String,
    validation_state: IntentState,
}

/// Holds one `AcquisitionScheduler`, dual-graph `AssetGraph` and `PlannerWorkerCoordinator` for a loop run.
pub(super) struct LoopAcquisition {
    scheduler: AcquisitionScheduler,
    asset_graph: AssetGraph,
    coordinator: PlannerWorkerCoordinator,
    vctx: ValidationContext,
    policy: TargetPolicy,
}

impl LoopAcquisition {
    /// Builds loop acquisition state with explicit or default follow-up budget caps.
    pub fn new(
        target: &AuditTarget,
        policy: TargetPolicy,
        budget: &InvestigationBudget,
        started: Instant,
    ) -> Self {
        let limits = budget
            .followup_limits
            .unwrap_or_else(|| FollowUpBudgetLimits::for_investigation(budget));
        let max_concurrency = crate::domain::ExecutionBudget::default()
            .max_concurrency
            .clamp(1, 4);
        Self {
            scheduler: AcquisitionScheduler::new(budget, limits, started),
            asset_graph: AssetGraph::new(),
            coordinator: PlannerWorkerCoordinator::new(max_concurrency),
            vctx: ValidationContext {
                policy,
                scope: crate::domain::InvestigationScope::for_target(target, policy),
                allowed_path_prefixes: vec!["/".to_owned()],
                available_instruments: catalogue::detect_instruments(),
                snapshot_present: true,
                baseline_report_present: false,
            },
            policy,
        }
    }

    /// Cancels all still-pending Level 3 approval requests when the mission is cancelled.
    pub fn cancel_pending_approvals(&mut self) {
        let _ = self.scheduler.cancel_pending_approvals();
    }

    /// Drains up to 64 queued live operator approval/steering commands without blocking.
    ///
    /// Invalid principals, mismatched spec hashes, version conflicts and forbidden L3 steering
    /// unblocks are refused by [`AcquisitionScheduler`] and recorded as `ToolRejected` events.
    pub fn drain_operator_commands(
        &mut self,
        rx: Option<&mut tokio::sync::mpsc::Receiver<OperatorCommand>>,
        sink: &DiagnosticEventSink,
        target: &AuditTarget,
        ctx: &mut InvestigationContext,
    ) {
        let Some(rx) = rx else {
            return;
        };
        let mut applied = false;
        for _ in 0..64 {
            let Ok(cmd) = rx.try_recv() else {
                break;
            };
            applied = true;
            match cmd {
                OperatorCommand::ApprovalDecision {
                    approval_id,
                    principal,
                    outcome,
                    note,
                    decided_at_unix_secs,
                } => {
                    match self.scheduler.submit_operator_decision(
                        &approval_id,
                        &principal,
                        outcome,
                        note,
                        decided_at_unix_secs,
                        self.policy,
                    ) {
                        Ok(_) => {
                            let ev = InvestigationEvent::ToolAuthorised {
                                tool_id: format!("approval:{approval_id}"),
                            };
                            sink.emit_investigation_event(target.as_str(), &ev);
                            ctx.events.push(ev);
                        }
                        Err(err) => {
                            let ev = InvestigationEvent::ToolRejected {
                                tool_id: format!("approval:{approval_id}"),
                                reason: err.to_string(),
                            };
                            sink.emit_investigation_event(target.as_str(), &ev);
                            ctx.events.push(ev);
                        }
                    }
                }
                OperatorCommand::Steer(action) => match self.scheduler.apply_steering(&action) {
                    Ok(()) => {
                        let ev = InvestigationEvent::ToolAuthorised {
                            tool_id: "steer".to_owned(),
                        };
                        sink.emit_investigation_event(target.as_str(), &ev);
                        ctx.events.push(ev);
                    }
                    Err(err) => {
                        let ev = InvestigationEvent::ToolRejected {
                            tool_id: "steer".to_owned(),
                            reason: err.to_string(),
                        };
                        sink.emit_investigation_event(target.as_str(), &ev);
                        ctx.events.push(ev);
                    }
                },
            }
        }
        if applied {
            self.sync_ctx(ctx);
        }
    }

    /// Records deterministic baseline spend in the baseline pool only.
    pub fn record_baseline(&mut self, duration: std::time::Duration, pages: usize) {
        self.scheduler.record_baseline_spend(duration, pages);
    }

    /// Mirrors scheduler state onto `InvestigationContext` for `build_report`.
    pub fn sync_ctx(&self, ctx: &mut InvestigationContext) {
        ctx.acquisition_intents = self.scheduler.intents().to_vec();
        ctx.followup_budget = Some(self.scheduler.budget_snapshot(Instant::now()));
        ctx.approval_requests = self.scheduler.approvals().requests().to_vec();
        ctx.operator_decisions = self.scheduler.approvals().decisions().to_vec();
    }

    pub fn check_loop_guards(
        &self,
        tool_id: &str,
        args: &serde_json::Value,
    ) -> Option<LoopGuardStop> {
        self.scheduler.loop_guards().check_tool(tool_id, args)
    }

    pub fn record_loop_guards(&mut self, input: &ToolOutcomeInput<'_>) -> LoopGuardOutcome {
        self.scheduler.loop_guards_mut().record_tool_outcome(input)
    }

    /// Estimates cost and checks follow-up budget admission for direct/`invoke_tool` calls
    /// so no non-`acquire` path can bypass `AcquisitionScheduler` budgets or timeouts.
    pub fn admit_direct_tool(
        &self,
        tool_id: &str,
        now: Instant,
    ) -> Result<(std::time::Duration, usize, usize), super::acquisition::ExhaustionReason> {
        let (pages, renders) = direct_tool_footprint(tool_id);
        let est = super::acquisition::CostEstimate {
            wall_time: std::time::Duration::ZERO,
            pages,
            browser_renders: renders,
        };
        let rem = self.scheduler.admit_direct_followup(now, &est)?;
        Ok((rem, pages, renders))
    }

    /// Records follow-up spend after a direct/`invoke_tool` execution finishes.
    pub fn record_direct_tool_spend(
        &mut self,
        elapsed: std::time::Duration,
        pages: usize,
        renders: usize,
    ) {
        self.scheduler
            .record_direct_followup_spend(elapsed, pages, renders);
    }

    /// Handles one `requested_tool == "acquire"` model decision end-to-end.
    pub async fn handle_turn(
        &mut self,
        decision: &RawHypothesisDecision,
        env: &mut AcquireTurnEnv<'_>,
    ) -> AcquireFlow {
        if env.ctx.ledger.try_consume_tool(env.started).is_err() {
            self.sync_ctx(env.ctx);
            return AcquireFlow::BudgetExhausted;
        }
        env.emit(InvestigationEvent::ToolRequested {
            tool_id: "acquire".to_owned(),
        });

        let raw_args = decision.tool_arguments.clone().unwrap_or_else(|| json!({}));
        let req: AcquisitionRequest = match serde_json::from_value(raw_args) {
            Ok(r) => r,
            Err(err) => {
                let msg = format!("invalid AcquisitionRequest schema: {err}");
                env.push_trace(None, DwarfId::Kommandant, false, false, &msg);
                env.emit(InvestigationEvent::ToolRejected {
                    tool_id: "acquire".to_owned(),
                    reason: msg.clone(),
                });
                env.loop_cat.push_observation(
                    &json!({"error": "invalid_acquisition_request", "detail": msg}).to_string(),
                );
                self.sync_ctx(env.ctx);
                return AcquireFlow::Continue;
            }
        };

        let proposed = self.propose_and_validate(
            req,
            &decision.proposed_explanation,
            &decision.originating_rule,
        );
        if proposed.validation_state != IntentState::Authorised {
            self.finish_unexecuted(&proposed, env);
            return AcquireFlow::Continue;
        }
        self.run_authorised_intent(&proposed, env).await
    }

    fn propose_and_validate(
        &mut self,
        req: AcquisitionRequest,
        rationale: &str,
        originating_rule: &str,
    ) -> ProposedTurn {
        let intent_id = self.scheduler.propose(
            IntentOrigin::Kommandant,
            req.clone(),
            rationale,
            100,
            Vec::new(),
        );
        self.vctx.snapshot_present = true;
        let validation_state = self
            .scheduler
            .validate_and_authorise(&intent_id, &self.vctx, Instant::now())
            .unwrap_or(IntentState::Rejected);
        ProposedTurn {
            intent_id,
            request: req,
            rationale: rationale.to_owned(),
            originating_rule: originating_rule.to_owned(),
            validation_state,
        }
    }

    fn finish_unexecuted(&mut self, p: &ProposedTurn, env: &mut AcquireTurnEnv<'_>) {
        let (reason_code, detail) = self
            .scheduler
            .intent(&p.intent_id)
            .map_or((None, None), |i| {
                (i.rejection_reason, i.rejection_detail.clone())
            });
        let summary = format!(
            "acquisition intent {} {}: {}",
            p.intent_id,
            p.validation_state,
            detail.as_deref().unwrap_or("budget or policy gate")
        );
        env.push_trace(
            Some(p.intent_id.clone()),
            p.request.dwarf_id(),
            false,
            false,
            &summary,
        );
        env.emit(InvestigationEvent::ToolCompleted {
            tool_id: "acquire".to_owned(),
            succeeded: false,
        });
        let approval = self.scheduler.pending_approval_for(&p.intent_id).map(|r| {
            json!({
                "approval_id": r.approval_id,
                "spec_sha256": r.spec_sha256,
                "scope_diff": r.scope_diff,
                "spec": r.spec,
            })
        });
        env.loop_cat.push_observation(
            &json!({
                "intent_id": p.intent_id,
                "state": p.validation_state,
                "rejection_code": reason_code,
                "detail": detail,
                "approval_request": approval,
            })
            .to_string(),
        );
        self.sync_ctx(env.ctx);
    }

    async fn run_authorised_intent(
        &mut self,
        p: &ProposedTurn,
        env: &mut AcquireTurnEnv<'_>,
    ) -> AcquireFlow {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let round = {
            let exec_ctx = ExecutionContext {
                backend: Arc::clone(&env.backend),
                policy: self.policy,
                snapshot: env.snapshot,
                current_report: env.ctx.initial_report.as_ref(),
                baseline_report: None,
                cancel: env.cancel.clone(),
                branch_key: Some(format!("rule:{}", p.originating_rule)),
            };
            self.coordinator
                .run_round(
                    &mut self.scheduler,
                    &mut self.asset_graph,
                    &self.vctx,
                    &exec_ctx,
                    PlannerRoundScope {
                        application: env.target.as_str(),
                        run_id: &env.ctx.id.0,
                        recorded_at_unix_secs: now_secs,
                    },
                )
                .await
        };
        if round.woke_planner {
            let overview = self.asset_graph.overview(8);
            env.loop_cat.push_observation(
                &json!({
                    "wake_fingerprint": format!("{:016x}", round.wake_fingerprint),
                    "asset_overview": overview,
                })
                .to_string(),
            );
        }
        let obs_opt = round
            .observations
            .into_iter()
            .find(|o| o.intent_id == p.intent_id);
        if let Some(o) = &obs_opt {
            env.push_trace(
                Some(p.intent_id.clone()),
                p.request.dwarf_id(),
                true,
                o.state == IntentState::Satisfied,
                &format!("{}: {}", p.intent_id, o.summary),
            );
        }
        let Some(obs) = obs_opt else {
            env.emit(InvestigationEvent::ToolCompleted {
                tool_id: "acquire".to_owned(),
                succeeded: false,
            });
            self.sync_ctx(env.ctx);
            return AcquireFlow::Continue;
        };

        let satisfied = obs.state == IntentState::Satisfied;
        env.emit(InvestigationEvent::ToolCompleted {
            tool_id: "acquire".to_owned(),
            succeeded: satisfied,
        });
        self.finish_hypothesis(p, &obs, satisfied, env).await
    }

    async fn finish_hypothesis(
        &mut self,
        p: &ProposedTurn,
        obs: &IntentObservation,
        satisfied: bool,
        env: &mut AcquireTurnEnv<'_>,
    ) -> AcquireFlow {
        let rule = if p.originating_rule.is_empty() {
            "acquisition.followup".to_owned()
        } else {
            p.originating_rule.clone()
        };
        let mut hyp = DiagnosticHypothesis {
            id: format!("hyp-{}", env.ctx.hypotheses.len() + 1),
            originating_rule: RuleId::new(rule),
            originating_rule_verified: false,
            proposed_explanation: p.rationale.clone(),
            requested_tool: "acquire".to_owned(),
            acquisition_intent_id: Some(p.intent_id.clone()),
            catalog_tool_id: None,
            status: HypothesisStatus::Proposed,
            evaluation_summary: None,
            supporting_evidence: Vec::new(),
            contradictory_evidence: Vec::new(),
            missing_evidence: Vec::new(),
            evidence_requirement: super::evidence_gate::EvidenceRequirement::default(),
            gate_reason: None,
        };
        if !satisfied {
            hyp.status = HypothesisStatus::Inconclusive;
            hyp.evaluation_summary = Some(obs.summary.clone());
            env.ctx.hypotheses.push(hyp);
            self.sync_ctx(env.ctx);
            env.ctx.state = InvestigationState::Investigating;
            return AcquireFlow::Continue;
        }

        let Ok(eval_rem) = env.ctx.ledger.try_consume_llm(env.started) else {
            hyp.status = HypothesisStatus::Inconclusive;
            env.ctx.hypotheses.push(hyp);
            self.sync_ctx(env.ctx);
            return AcquireFlow::BudgetExhausted;
        };
        let payload = json!({
            "intent_id": p.intent_id,
            "state": obs.state,
            "summary": obs.summary,
            "http_status": obs.http_status,
            "observation": obs.detail_json,
        })
        .to_string();
        let rem_input = env.ctx.ledger.remaining_input_tokens();
        let outcome = evaluate_hypothesis(
            FollowUpEvidence {
                new_results: &[],
                tool_succeeded: true,
                snapshot: &*env.snapshot,
                extra_observation: Some(&payload),
            },
            &mut hyp,
            env.kommandant,
            env.budget,
            eval_rem,
            rem_input,
            env.envelope,
        )
        .await;
        if let Ok((_, prompt_bytes)) = outcome {
            env.ctx.ledger.record_input_bytes(prompt_bytes);
        }
        env.ctx.boundary_spoof_attempts = env.envelope.spoof_attempts();
        env.ctx.hypotheses.push(hyp);
        env.ctx.state = InvestigationState::Investigating;
        self.sync_ctx(env.ctx);
        AcquireFlow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::TargetPolicy;
    use crate::investigation::{InvestigationContext, InvestigationId};

    #[tokio::test]
    async fn drain_operator_commands_records_refusal_for_unknown_approval() {
        let target = AuditTarget::parse("https://example.org", TargetPolicy::PublicOnly).unwrap();
        let budget = InvestigationBudget::default();
        let mut loop_acq =
            LoopAcquisition::new(&target, TargetPolicy::PublicOnly, &budget, Instant::now());
        let mut ctx = InvestigationContext {
            id: InvestigationId("inv-test".to_owned()),
            target: target.clone(),
            objective: "test".to_owned(),
            state: InvestigationState::Investigating,
            snapshot: None,
            initial_report: None,
            follow_up_results: Vec::new(),
            discovered_pages: Vec::new(),
            systemic_issues: Vec::new(),
            ledger: super::super::BudgetLedger::new(budget),
            hypotheses: Vec::new(),
            tool_trace: Vec::new(),
            specialists: Vec::new(),
            events: Vec::new(),
            boundary_spoof_attempts: 0,
            catalogue_diagnostics: super::super::model::CatalogueDiagnostics::default(),
            acquisition_intents: Vec::new(),
            followup_budget: None,
            approval_requests: Vec::new(),
            operator_decisions: Vec::new(),
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        tx.send(OperatorCommand::ApprovalDecision {
            approval_id: "apr-missing".to_owned(),
            principal: "op-1".to_owned(),
            outcome: super::super::DecisionOutcome::Approved,
            note: None,
            decided_at_unix_secs: 100,
        })
        .await
        .unwrap();
        let sink = DiagnosticEventSink::noop();
        loop_acq.drain_operator_commands(Some(&mut rx), &sink, &target, &mut ctx);
        assert!(ctx.events.iter().any(|ev| matches!(
            ev,
            InvestigationEvent::ToolRejected { tool_id, .. } if tool_id == "approval:apr-missing"
        )));
    }
}
