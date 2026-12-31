//! Orchestrator-only intent scheduler, execution, quiet wake fingerprint and steering.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::cancellation::CancellationSignal;
use crate::domain::{
    AuditTarget, EvidenceRef, EvidenceSnapshot, EvidenceSource, TargetPolicy, redacted_url,
};
use crate::investigation::{DiagnosticBackend, InvestigationBudget, SafetyTier};

use super::super::analysis;
use super::super::escalation::{
    ApprovalActionType, ApprovalError, ApprovalRegistry, ApprovalRequest, BudgetClass,
    DecisionOutcome, DeepBudget, LoopGuardKind, LoopGuardOutcome, LoopGuards, OperatorDecision,
    ToolOutcomeInput, verify_approved_target, verify_decision_for_request,
};
use super::budget::{DualBudget, ExhaustionReason, FollowUpBudgetLimits, FollowUpBudgetSnapshot};
use super::types::{
    AcquisitionIntent, AcquisitionRequest, CostEstimate, EvidenceQuerySpec, IntentObservation,
    IntentOrigin, IntentState, RejectionReason, SteeringAction, TransitionError,
};
use super::validate::{ValidationContext, validate_request};

const MAX_OBSERVATION_DETAIL_CHARS: usize = 16_384;

/// Inputs supplied by orchestrator code to execute one authorised intent.
pub struct ExecutionContext<'a> {
    /// Diagnostic backend used for HTTP/browser/axe/Lighthouse acquisition.
    pub backend: Arc<dyn DiagnosticBackend>,
    /// Network target policy (re-checked before execution).
    pub policy: TargetPolicy,
    /// Retained mission snapshot (offline queries run against latest retained snapshot).
    pub snapshot: &'a EvidenceSnapshot,
    /// Current baseline report for run comparison (if no fresh report is derived).
    pub current_report: Option<&'a crate::analysis::AuditReport>,
    /// Orchestrator-loaded baseline report for `CompareWithRetainedRun`.
    pub baseline_report: Option<&'a crate::analysis::AuditReport>,
    /// Cooperative cancellation signal honoured by network/browser executions.
    pub cancel: CancellationSignal,
    /// Hypothesis/branch grouping key for semantic stagnation (defaults to call label).
    pub branch_key: Option<String>,
}

/// Outcome of executing one `AcquisitionRequest` without scheduler bookkeeping.
struct RawExecution {
    ok: bool,
    cancelled: bool,
    summary: String,
    detail_json: String,
    evidence_refs: Vec<EvidenceRef>,
    http_status: Option<u16>,
    pages_done: usize,
    renders_done: usize,
    captured_snapshot: Option<EvidenceSnapshot>,
}

struct PreparedIntent {
    order_idx: usize,
    pos: usize,
    intent_id: String,
    req: AcquisitionRequest,
    budget_class: BudgetClass,
    reserved: Option<CostEstimate>,
    remaining: Duration,
    call_label: String,
    args_value: Value,
}

enum PrepareResult {
    Ready(PreparedIntent),
    Terminal(IntentObservation),
    Skip,
}

/// Purely re-orders `Authorised` intents by priority (FIFO for equal priorities).
#[must_use]
pub fn next_authorised_priority_order(intents: &[AcquisitionIntent]) -> Vec<&AcquisitionIntent> {
    let mut candidates: Vec<&AcquisitionIntent> = intents
        .iter()
        .filter(|i| i.state() == IntentState::Authorised && !i.paused)
        .collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.intent_id.cmp(&b.intent_id))
    });
    candidates
}

/// Schedules, validates, executes and tracks typed follow-up acquisition intents.
pub struct AcquisitionScheduler {
    intents: Vec<AcquisitionIntent>,
    budgets: DualBudget,
    next_seq: u64,
    observations: Vec<IntentObservation>,
    retained_snapshots: Vec<EvidenceSnapshot>,
    last_wake_fingerprint: Option<u64>,
    steering_revision: u64,
    approvals: ApprovalRegistry,
    deep_budget: DeepBudget,
    loop_guards: LoopGuards,
}

impl AcquisitionScheduler {
    /// Creates a scheduler with disjoint baseline/follow-up pools under `deadline`.
    #[must_use]
    pub fn new(budget: &InvestigationBudget, limits: FollowUpBudgetLimits, now: Instant) -> Self {
        let deadline = now.checked_add(budget.max_duration).unwrap_or(now);
        Self {
            intents: Vec::new(),
            budgets: DualBudget::new(budget, limits, deadline),
            next_seq: 0,
            observations: Vec::new(),
            retained_snapshots: Vec::new(),
            last_wake_fingerprint: None,
            steering_revision: 0,
            approvals: ApprovalRegistry::new(),
            deep_budget: DeepBudget::default_for(budget.max_duration, budget.max_tool_calls),
            loop_guards: LoopGuards::default(),
        }
    }

    /// Approval request and operator decision registry (read-only).
    #[must_use]
    pub const fn approvals(&self) -> &ApprovalRegistry {
        &self.approvals
    }

    /// Deep-budget pool usage for Level 2 and approved Level 3 work.
    #[must_use]
    pub const fn deep_budget(&self) -> &DeepBudget {
        &self.deep_budget
    }

    /// Deterministic loop guards engine (read-only).
    #[must_use]
    pub const fn loop_guards(&self) -> &LoopGuards {
        &self.loop_guards
    }

    /// Deterministic loop guards engine (orchestrator-only mutation).
    pub fn loop_guards_mut(&mut self) -> &mut LoopGuards {
        &mut self.loop_guards
    }

    /// Checks follow-up budget admission for a direct or catalogue tool call and returns
    /// the remaining follow-up wall time (never exceeding the shared mission deadline).
    ///
    /// # Errors
    ///
    /// Returns [`super::budget::ExhaustionReason`] when the shared deadline or follow-up
    /// pool prevents execution.
    pub fn admit_direct_followup(
        &self,
        now: Instant,
        est: &super::types::CostEstimate,
    ) -> Result<Duration, super::budget::ExhaustionReason> {
        if let Some(reason) = self.budgets.check_followup(now, est) {
            return Err(reason);
        }
        Ok(self.budgets.remaining_followup_time(now))
    }

    /// Records elapsed follow-up spend for a direct or catalogue tool invocation that
    /// completed outside `execute_next`.
    pub fn record_direct_followup_spend(
        &mut self,
        elapsed: Duration,
        pages: usize,
        renders: usize,
    ) {
        self.budgets.record_followup_spend(elapsed, pages, renders);
    }

    /// Pending (undecided and uncancelled) approval request for `intent_id`.
    #[must_use]
    pub fn pending_approval_for(&self, intent_id: &str) -> Option<&ApprovalRequest> {
        self.approvals
            .requests()
            .iter()
            .find(|r| r.intent_id == intent_id && self.pending_request(&r.approval_id))
    }

    fn pending_request(&self, approval_id: &str) -> bool {
        !self.approvals.is_cancelled(approval_id)
            && self.approvals.latest_decision(approval_id).is_none()
    }

    /// All tracked intents in proposal order (read-only).
    #[must_use]
    pub fn intents(&self) -> &[AcquisitionIntent] {
        &self.intents
    }

    /// Recorded terminal observations (read-only).
    #[must_use]
    pub fn observations(&self) -> &[IntentObservation] {
        &self.observations
    }

    /// Looks up one intent by opaque ID.
    #[must_use]
    pub fn intent(&self, intent_id: &str) -> Option<&AcquisitionIntent> {
        self.intents.iter().find(|i| i.intent_id == intent_id)
    }

    /// Shared budget pools (read-only view for inspection).
    #[must_use]
    pub fn budgets(&self) -> &DualBudget {
        &self.budgets
    }

    /// Records deterministic baseline spend (orchestrator baseline path only).
    pub fn record_baseline_spend(&mut self, duration: Duration, pages: usize) {
        self.budgets.record_baseline_spend(duration, pages);
    }

    /// Enqueues a typed proposal in `Proposed` state (deduplicates open identical requests).
    pub fn propose(
        &mut self,
        origin: IntentOrigin,
        request: AcquisitionRequest,
        reason: &str,
        priority: u32,
        originating_evidence: Vec<EvidenceRef>,
    ) -> String {
        if let Some(existing) = self.intents.iter().find(|i| {
            i.request == request && !i.state().is_terminal() && i.state() != IntentState::Satisfied
        }) {
            return existing.intent_id.clone();
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let id = format!("acq-{:04}", self.next_seq);
        self.intents.push(AcquisitionIntent::new_proposed(
            id.clone(),
            request,
            origin,
            priority,
            reason,
            originating_evidence,
        ));
        id
    }

    /// Runs pure policy/scope/instrument validation and follow-up budget admission.
    ///
    /// Failing requests transition to `Rejected` (policy/instrument) or `Exhausted`
    /// (budget); passing requests move `Proposed` to `Authorised`. Never sends packets.
    ///
    /// # Errors
    ///
    /// Returns `TransitionError` if an illegal lifecycle transition is requested.
    pub fn validate_and_authorise(
        &mut self,
        intent_id: &str,
        vctx: &ValidationContext,
        now: Instant,
    ) -> Result<IntentState, TransitionError> {
        let Some(pos) = self.intents.iter().position(|i| i.intent_id == intent_id) else {
            return Ok(IntentState::Rejected);
        };
        if self.intents[pos].state() != IntentState::Proposed {
            return Ok(self.intents[pos].state());
        }
        if self.intents[pos].rung == SafetyTier::L3 {
            return self.admit_l3_approval(pos, vctx);
        }
        let req = self.intents[pos].request.clone();
        if let Err(rej) = validate_request(&req, vctx) {
            self.intents[pos].transition(
                IntentState::Rejected,
                Some(rej.detail),
                Some(rej.code),
            )?;
            return Ok(IntentState::Rejected);
        }
        if let Some(label) = self.admission_exhaustion(pos, now) {
            self.intents[pos].transition(IntentState::Exhausted, None, None)?;
            self.intents[pos].set_exhaustion_reason(label);
            if self.intents[pos].budget_class == BudgetClass::FollowUp {
                self.expire_open_intents();
            }
            return Ok(IntentState::Exhausted);
        }
        self.intents[pos].transition(IntentState::Authorised, None, None)?;
        Ok(IntentState::Authorised)
    }

    fn admission_exhaustion(&self, pos: usize, now: Instant) -> Option<&'static str> {
        match self.intents[pos].budget_class {
            BudgetClass::Offline => (now >= self.budgets.deadline()).then_some("shared_deadline"),
            BudgetClass::Deep => {
                let est = self.intents[pos].request.estimate();
                (!self.deep_budget.can_spend(
                    now,
                    self.budgets.deadline(),
                    est.wall_time,
                    est.browser_renders,
                ))
                .then_some("deep_budget")
            }
            BudgetClass::FollowUp => self
                .budgets
                .check_followup(now, &self.intents[pos].request.estimate())
                .map(exhaustion_label),
        }
    }

    fn admit_l3_approval(
        &mut self,
        pos: usize,
        vctx: &ValidationContext,
    ) -> Result<IntentState, TransitionError> {
        let intent_id = self.intents[pos].intent_id.clone();
        let AcquisitionRequest::RequestL3Approval { spec, context_note } =
            &self.intents[pos].request
        else {
            return Ok(IntentState::Blocked);
        };
        let (Ok(canon), now_unix) = (spec.canonicalised(), now_unix_secs()) else {
            self.intents[pos].transition(
                IntentState::Rejected,
                Some("invalid Level 3 approval specification".to_owned()),
                Some(RejectionReason::InvalidRequest),
            )?;
            return Ok(IntentState::Rejected);
        };
        let current_origin = vctx.scope.primary_origin.canonical_string();
        let approval = ApprovalRequest::new(
            &intent_id,
            None,
            &canon,
            &current_origin,
            context_note.as_deref(),
            now_unix,
        );
        let Ok(approval) = approval else {
            self.intents[pos].transition(
                IntentState::Rejected,
                Some("Level 3 approval specification rejected".to_owned()),
                Some(RejectionReason::InvalidRequest),
            )?;
            return Ok(IntentState::Rejected);
        };
        if self.approvals.register(approval).is_err() {
            self.intents[pos].transition(
                IntentState::Rejected,
                Some("approval registry capacity exhausted".to_owned()),
                Some(RejectionReason::InvalidRequest),
            )?;
            return Ok(IntentState::Rejected);
        }
        self.intents[pos].transition(
            IntentState::Blocked,
            Some("level_3_requires_approval".to_owned()),
            None,
        )?;
        Ok(IntentState::Blocked)
    }

    /// Records an attributed operator decision and unblocks/rejects its L3 intent.
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError` on unknown/cancelled approval, invalid principal,
    /// non-approved target policy, or intent not in `Blocked` awaiting approval.
    pub fn submit_operator_decision(
        &mut self,
        approval_id: &str,
        principal: &str,
        outcome: DecisionOutcome,
        note: Option<String>,
        now_unix: i64,
        policy: TargetPolicy,
    ) -> Result<OperatorDecision, ApprovalError> {
        let decision =
            self.approvals
                .record_decision(approval_id, principal, outcome, note, now_unix)?;
        let req = self
            .approvals
            .get(approval_id)
            .cloned()
            .ok_or_else(|| ApprovalError::UnknownApproval(approval_id.to_owned()))?;
        match outcome {
            DecisionOutcome::Approved => {
                verify_decision_for_request(&req, &decision)?;
                AuditTarget::parse(&req.spec.origin, policy)
                    .map_err(|e| ApprovalError::PolicyRefused(e.to_string()))?;
                let intent = self
                    .intents
                    .iter_mut()
                    .find(|i| i.intent_id == req.intent_id && i.state() == IntentState::Blocked)
                    .ok_or(ApprovalError::IntentNotAuthorised)?;
                intent
                    .transition(IntentState::Authorised, None, None)
                    .map_err(|_| ApprovalError::IntentNotAuthorised)?;
            }
            DecisionOutcome::Rejected => {
                if let Some(intent) = self
                    .intents
                    .iter_mut()
                    .find(|i| i.intent_id == req.intent_id && i.state() == IntentState::Blocked)
                {
                    intent
                        .transition(
                            IntentState::Rejected,
                            Some("operator rejected Level 3 approval".to_owned()),
                            Some(RejectionReason::OperatorRejected),
                        )
                        .map_err(|_| ApprovalError::IntentNotAuthorised)?;
                }
            }
        }
        self.steering_revision = self.steering_revision.saturating_add(1);
        Ok(decision)
    }

    /// Cancels all pending approvals and their `Blocked` intents (mission pause/cancel).
    pub fn cancel_pending_approvals(&mut self) -> usize {
        let count = self.approvals.cancel_pending();
        let cancelled_intent_ids: BTreeSet<&str> = self
            .approvals
            .requests()
            .iter()
            .filter(|r| self.approvals.is_cancelled(&r.approval_id))
            .map(|r| r.intent_id.as_str())
            .collect();
        for intent in &mut self.intents {
            if intent.state() == IntentState::Blocked
                && cancelled_intent_ids.contains(intent.intent_id.as_str())
            {
                let _ = intent.transition(IntentState::Cancelled, None, None);
            }
        }
        count
    }

    /// Executes an exact, operator-approved Level 3 specification with send-time checks.
    ///
    /// First slice executes bounded read-only `GET` verification (one GET per approved
    /// path prefix, capped by `estimated_requests` and 5 URLs). `MutatingJourney` and
    /// non-`GET` methods return `DedicatedEngineRequired` without executing or marking
    /// `Satisfied`. Every target is checked against `TargetPolicy` and the exact
    /// approved origin/prefixes before any packet is sent.
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError` on intent/decision mismatch, tampered spec hash,
    /// `TargetPolicy` refusal, scope mismatch, budget exhaustion or unwired engine.
    pub async fn execute_approved_l3(
        &mut self,
        intent_id: &str,
        decision: &OperatorDecision,
        inputs: &mut ExecutionContext<'_>,
    ) -> Result<IntentObservation, ApprovalError> {
        let pos = self
            .intents
            .iter()
            .position(|i| i.intent_id == intent_id)
            .ok_or(ApprovalError::IntentNotAuthorised)?;
        if self.intents[pos].state() != IntentState::Authorised {
            return Err(ApprovalError::IntentNotAuthorised);
        }
        let req = self
            .approvals
            .get(&decision.approval_id)
            .filter(|r| r.intent_id == intent_id)
            .cloned()
            .ok_or_else(|| ApprovalError::UnknownApproval(decision.approval_id.clone()))?;
        verify_decision_for_request(&req, decision)?;
        if req.spec.action_type == ApprovalActionType::MutatingJourney || req.spec.method != "GET" {
            return Err(ApprovalError::DedicatedEngineRequired(
                "mutating or non-GET journeys require the dedicated journey engine",
            ));
        }
        let targets = Self::prepare_approved_targets(&req, decision, inputs.policy)?;
        let wall_cap = Duration::from_secs(req.spec.max_duration_secs);
        let now = Instant::now();
        if !self.deep_budget.can_spend(
            now,
            self.budgets.deadline(),
            wall_cap.min(Duration::from_secs(30)),
            0,
        ) {
            return Err(ApprovalError::BudgetExceeded(
                "deep budget or shared deadline exhausted".to_owned(),
            ));
        }

        self.intents[pos]
            .transition(IntentState::Running, None, None)
            .map_err(|_| ApprovalError::IntentNotAuthorised)?;
        let started = Instant::now();
        let mut statuses = Vec::with_capacity(targets.len());
        let mut evidence_refs = Vec::new();
        let mut all_ok = true;
        let mut cancelled = false;
        for t in &targets {
            let remaining = wall_cap.min(
                self.budgets
                    .deadline()
                    .saturating_duration_since(Instant::now()),
            );
            let raw = exec_http(t.as_str(), inputs, remaining).await;
            all_ok &= raw.ok;
            cancelled |= raw.cancelled;
            statuses.push(raw.http_status);
            evidence_refs.extend(raw.evidence_refs);
            if cancelled {
                break;
            }
        }
        self.deep_budget.spend(started.elapsed(), 0);
        let (state, rej) = if cancelled {
            (IntentState::Cancelled, None)
        } else if all_ok {
            (IntentState::Satisfied, None)
        } else {
            (
                IntentState::Rejected,
                Some((
                    "approved Level 3 GET verification failed".to_owned(),
                    RejectionReason::ExecutionFailed,
                )),
            )
        };
        let _ = self.intents[pos].transition(
            state,
            rej.as_ref().map(|(r, _)| r.clone()),
            rej.map(|(_, c)| c),
        );
        let summary = format!(
            "approved Level 3 GET verification on {} URL(s): statuses={statuses:?}",
            targets.len()
        );
        let obs = self.build_observation(
            pos,
            state,
            RawExecution {
                summary,
                detail_json: json!({
                    "approval_id": req.approval_id,
                    "spec_sha256": req.spec_sha256,
                    "statuses": statuses,
                })
                .to_string(),
                evidence_refs,
                http_status: statuses.iter().flatten().next().copied(),
                ..failure_raw("approved execution")
            },
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        self.observations.push(obs.clone());
        Ok(obs)
    }

    fn prepare_approved_targets(
        req: &ApprovalRequest,
        decision: &OperatorDecision,
        policy: TargetPolicy,
    ) -> Result<Vec<AuditTarget>, ApprovalError> {
        let max_urls = usize::try_from(req.spec.estimated_requests)
            .unwrap_or(1)
            .min(5);
        let mut targets = Vec::with_capacity(max_urls);
        for prefix in req.spec.path_prefixes.iter().take(max_urls) {
            let url = format!("{}{}", req.spec.origin, prefix);
            let parsed = AuditTarget::parse(&url, policy)
                .map_err(|e| ApprovalError::PolicyRefused(e.to_string()))?;
            verify_approved_target(req, decision, policy, &parsed)?;
            targets.push(parsed);
        }
        Ok(targets)
    }

    /// Places a proposed/authorised intent into `Blocked` (for ADR 0056 approval waits).
    ///
    /// # Errors
    ///
    /// Returns `TransitionError` if the intent is terminal or state forbids blocking.
    pub fn block_intent(&mut self, intent_id: &str, reason: &str) -> Result<(), TransitionError> {
        let intent = self.find_mut(intent_id)?;
        intent.transition(IntentState::Blocked, Some(reason.to_owned()), None)
    }

    /// Applies non-destructive operator steering guarded by optimistic concurrency.
    ///
    /// Version mismatches return `VersionConflict` and mutate nothing. Completed
    /// baseline observations and terminal intents are never altered.
    ///
    /// # Errors
    ///
    /// Returns `TransitionError` (`VersionConflict`, `AlreadyTerminal`, `AlreadyRunning`
    /// or `InvalidTransition`) without partial mutation.
    pub fn apply_steering(&mut self, action: &SteeringAction) -> Result<(), TransitionError> {
        let (id, expected) = match &action {
            SteeringAction::Reprioritise {
                intent_id,
                expected_version,
                ..
            }
            | SteeringAction::Cancel {
                intent_id,
                expected_version,
            }
            | SteeringAction::Pause {
                intent_id,
                expected_version,
            }
            | SteeringAction::Resume {
                intent_id,
                expected_version,
            }
            | SteeringAction::Unblock {
                intent_id,
                expected_version,
            } => (intent_id.as_str(), *expected_version),
        };
        let actual = self
            .intent(id)
            .map(AcquisitionIntent::content_version)
            .ok_or(TransitionError::AlreadyTerminal(IntentState::Rejected))?;
        if actual != expected {
            return Err(TransitionError::VersionConflict { expected, actual });
        }
        match action {
            SteeringAction::Reprioritise { priority, .. } => {
                self.find_mut(id)?.reprioritise(*priority)?;
            }
            SteeringAction::Cancel { .. } => {
                self.find_mut(id)?
                    .transition(IntentState::Cancelled, None, None)?;
            }
            SteeringAction::Pause { .. } => {
                self.find_mut(id)?.set_paused(true)?;
            }
            SteeringAction::Resume { .. } => {
                if self.find_mut(id)?.rung == SafetyTier::L3
                    && self.find_mut(id)?.state() == IntentState::Blocked
                {
                    return Err(TransitionError::L3ApprovalRequired);
                }
                self.find_mut(id)?.set_paused(false)?;
            }
            SteeringAction::Unblock { .. } => {
                if self.find_mut(id)?.rung == SafetyTier::L3 {
                    return Err(TransitionError::L3ApprovalRequired);
                }
                self.find_mut(id)?
                    .transition(IntentState::Authorised, None, None)?;
            }
        }
        self.steering_revision = self.steering_revision.saturating_add(1);
        Ok(())
    }

    /// Moves every non-running open intent (`Proposed`, `Authorised`, `Blocked`) to `Exhausted`.
    pub fn expire_open_intents(&mut self) {
        for intent in &mut self.intents {
            let s = intent.state();
            if matches!(
                s,
                IntentState::Proposed | IntentState::Authorised | IntentState::Blocked
            ) {
                let _ = intent.transition(IntentState::Exhausted, None, None);
            }
        }
    }

    /// Computes whether the planner should be woken given new evidence/outcomes/steering.
    ///
    /// Fingerprint covers the set of `EvidenceRef`s, terminal intent outcomes, operator
    /// steering revision and open hypothesis statuses. Returns `true` (and records the
    /// new fingerprint) only when it differs from the last wake fingerprint.
    #[must_use]
    pub fn should_wake_planner(
        &mut self,
        evidence_refs: &[EvidenceRef],
        hypothesis_statuses: &[(String, IntentState)],
    ) -> bool {
        let mut ref_parts: Vec<String> = evidence_refs
            .iter()
            .map(|r| serde_json::to_string(r).unwrap_or_default())
            .collect();
        ref_parts.sort();
        ref_parts.dedup();

        let mut term_parts: Vec<String> = self
            .intents
            .iter()
            .filter(|i| i.state().is_terminal())
            .map(|i| format!("{}:{:?}:{}", i.intent_id, i.state(), i.content_version()))
            .collect();
        term_parts.sort();

        let mut open_hyps: Vec<String> = hypothesis_statuses
            .iter()
            .map(|(id, st)| format!("{id}:{st:?}"))
            .collect();
        open_hyps.sort();

        let material = format!(
            "refs=[{}];term=[{}];steer={};hyps=[{}]",
            ref_parts.join(","),
            term_parts.join(","),
            self.steering_revision,
            open_hyps.join(",")
        );
        let fp = fingerprint_hash(&material);
        if self.last_wake_fingerprint == Some(fp) {
            return false;
        }
        self.last_wake_fingerprint = Some(fp);
        true
    }

    /// Budget usage snapshot at `now`.
    #[must_use]
    pub fn budget_snapshot(&self, now: Instant) -> FollowUpBudgetSnapshot {
        self.budgets.snapshot(now)
    }

    /// Executes the highest-priority `Authorised` intent (or returns `None` when none remain).
    pub async fn run_next(
        &mut self,
        vctx: &ValidationContext,
        inputs: &mut ExecutionContext<'_>,
    ) -> Option<IntentObservation> {
        let next_id = next_authorised_priority_order(&self.intents)
            .first()
            .map(|i| i.intent_id.clone());
        let id = next_id?;
        self.run_intent(&id, vctx, inputs).await
    }

    /// Executes all currently `Authorised` intents concurrently up to `max_concurrency`.
    ///
    /// Workers execute read-only/network acquisitions against borrowed backend handles
    /// without mutating scheduler state. Once finished, the single-writer scheduler
    /// commits budget spend, loop guards, snapshots and observations deterministically
    /// in original priority order.
    pub async fn run_authorised_batch(
        &mut self,
        vctx: &ValidationContext,
        inputs: &ExecutionContext<'_>,
        max_concurrency: usize,
    ) -> Vec<IntentObservation> {
        use futures::stream::{self, StreamExt as _};

        let ordered_ids: Vec<String> = next_authorised_priority_order(&self.intents)
            .into_iter()
            .filter(|i| !matches!(i.request, AcquisitionRequest::RequestL3Approval { .. }))
            .map(|i| i.intent_id.clone())
            .collect();

        let mut immediate = Vec::new();
        let mut ready = Vec::new();
        let mut followup_exhausted = false;
        for (order_idx, id) in ordered_ids.into_iter().enumerate() {
            match self.prepare_intent_for_run(&id, order_idx, vctx) {
                PrepareResult::Ready(prep) => ready.push(prep),
                PrepareResult::Terminal(obs) => {
                    if obs.state == IntentState::Exhausted {
                        followup_exhausted = true;
                    }
                    immediate.push((order_idx, obs));
                }
                PrepareResult::Skip => {}
            }
        }
        if followup_exhausted {
            self.expire_open_intents();
        }

        let concurrency = max_concurrency.max(1);
        let mut finished: Vec<(PreparedIntent, Duration, RawExecution)> = stream::iter(ready)
            .map(|prep| async move {
                let started = Instant::now();
                let raw = execute_request(&prep.req, inputs, prep.remaining).await;
                let elapsed = started.elapsed();
                (prep, elapsed, raw)
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        finished.sort_by_key(|(prep, _, _)| prep.order_idx);
        let mut committed: Vec<(usize, IntentObservation)> = immediate;
        for (prep, elapsed, raw) in finished {
            let idx = prep.order_idx;
            let obs =
                self.commit_executed_intent(&prep, elapsed, raw, inputs.branch_key.as_deref());
            committed.push((idx, obs));
        }
        committed.sort_by_key(|(idx, _)| *idx);
        committed.into_iter().map(|(_, obs)| obs).collect()
    }

    fn prepare_intent_for_run(
        &mut self,
        intent_id: &str,
        order_idx: usize,
        vctx: &ValidationContext,
    ) -> PrepareResult {
        let Some(pos) = self.intents.iter().position(|i| i.intent_id == intent_id) else {
            return PrepareResult::Skip;
        };
        if self.intents[pos].state() != IntentState::Authorised
            || self.intents[pos].paused
            || matches!(
                self.intents[pos].request,
                AcquisitionRequest::RequestL3Approval { .. }
            )
        {
            return PrepareResult::Skip;
        }
        let now = Instant::now();
        if let Some(label) = self.admission_exhaustion(pos, now) {
            let _ = self.intents[pos].transition(IntentState::Exhausted, None, None);
            self.intents[pos].set_exhaustion_reason(label);
            let obs = self.build_observation(pos, IntentState::Exhausted, failure_raw(label), 0);
            self.observations.push(obs.clone());
            return PrepareResult::Terminal(obs);
        }

        let req = self.intents[pos].request.clone();
        let call_label = request_call_label(&req);
        let args_value = serde_json::to_value(&req).unwrap_or_else(|_| json!({}));
        if let Some(stop) = self.loop_guards.check_tool(&call_label, &args_value) {
            let _ =
                self.intents[pos].transition(IntentState::Blocked, Some(stop.reason.clone()), None);
            let obs =
                self.build_observation(pos, IntentState::Blocked, failure_raw(&stop.reason), 0);
            self.observations.push(obs.clone());
            return PrepareResult::Terminal(obs);
        }

        let _ = self.intents[pos].transition(IntentState::Running, None, None);
        if let Err(rej) = validate_request(&self.intents[pos].request, vctx) {
            let _ = self.intents[pos].transition(
                IntentState::Rejected,
                Some(rej.detail.clone()),
                Some(rej.code),
            );
            let obs =
                self.build_observation(pos, IntentState::Rejected, failure_raw(&rej.detail), 0);
            self.observations.push(obs.clone());
            return PrepareResult::Terminal(obs);
        }

        let budget_class = self.intents[pos].budget_class;
        let remaining = self.budgets.deadline().saturating_duration_since(now).min(
            if budget_class == BudgetClass::FollowUp {
                self.budgets.remaining_followup_time(now)
            } else {
                Duration::from_secs(60)
            },
        );
        let reserved = match self.reserve_intent_budget(pos, now, budget_class) {
            Ok(est) => est,
            Err(obs) => return PrepareResult::Terminal(obs),
        };
        PrepareResult::Ready(PreparedIntent {
            order_idx,
            pos,
            intent_id: intent_id.to_owned(),
            req,
            budget_class,
            reserved,
            remaining,
            call_label,
            args_value,
        })
    }

    fn reserve_intent_budget(
        &mut self,
        pos: usize,
        now: Instant,
        budget_class: BudgetClass,
    ) -> Result<Option<CostEstimate>, IntentObservation> {
        let est = self.intents[pos].request.estimate();
        // Reserve budget atomically before dispatching concurrent workers so a batch
        // cannot overshoot shared caps via check-before/spend-after races.
        match budget_class {
            BudgetClass::Offline => Ok(None),
            BudgetClass::Deep => {
                if !self.deep_budget.try_reserve(
                    now,
                    self.budgets.deadline(),
                    est.wall_time,
                    est.browser_renders,
                ) {
                    let _ = self.intents[pos].transition(IntentState::Exhausted, None, None);
                    self.intents[pos].set_exhaustion_reason("deep_budget");
                    let obs = self.build_observation(
                        pos,
                        IntentState::Exhausted,
                        failure_raw("deep_budget"),
                        0,
                    );
                    self.observations.push(obs.clone());
                    return Err(obs);
                }
                Ok(Some(est))
            }
            BudgetClass::FollowUp => {
                if let Some(reason) = self.budgets.reserve_followup(now, &est) {
                    let label = exhaustion_label(reason);
                    let _ = self.intents[pos].transition(IntentState::Exhausted, None, None);
                    self.intents[pos].set_exhaustion_reason(label);
                    let obs =
                        self.build_observation(pos, IntentState::Exhausted, failure_raw(label), 0);
                    self.observations.push(obs.clone());
                    return Err(obs);
                }
                Ok(Some(est))
            }
        }
    }

    fn commit_executed_intent(
        &mut self,
        prep: &PreparedIntent,
        elapsed: Duration,
        mut raw: RawExecution,
        branch_key: Option<&str>,
    ) -> IntentObservation {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.reconcile_spend(prep.budget_class, prep.reserved.as_ref(), elapsed, &raw);

        let semantic_value: Option<Value> = serde_json::from_str(&raw.detail_json).ok();
        let guard_outcome = self.loop_guards.record_tool_outcome(&ToolOutcomeInput {
            tool_id: &prep.call_label,
            args: &prep.args_value,
            error_class: if raw.ok {
                None
            } else {
                Some("execution_failed")
            },
            semantic: semantic_value.as_ref(),
            branch_key: branch_key.unwrap_or(prep.call_label.as_str()),
            had_sleep_before: false,
            is_pollable_read: matches!(prep.req, AcquisitionRequest::FetchHttpObservation { .. }),
        });
        let pos = self
            .intents
            .iter()
            .position(|i| i.intent_id == prep.intent_id)
            .unwrap_or(prep.pos);
        let state = self.apply_execution_guards(pos, &mut raw, guard_outcome);
        if let Some(snap) = raw.captured_snapshot.take() {
            self.retained_snapshots.push(snap);
            if self.retained_snapshots.len() > 16 {
                self.retained_snapshots.remove(0);
            }
        }
        let obs = self.build_observation(pos, state, raw, elapsed_ms);
        self.observations.push(obs.clone());
        obs
    }

    /// Executes one `Authorised` intent after re-checking policy, budget and deadline.
    pub async fn run_intent(
        &mut self,
        intent_id: &str,
        vctx: &ValidationContext,
        inputs: &mut ExecutionContext<'_>,
    ) -> Option<IntentObservation> {
        let prep = match self.prepare_intent_for_run(intent_id, 0, vctx) {
            PrepareResult::Ready(p) => p,
            PrepareResult::Terminal(obs) => {
                if obs.state == IntentState::Exhausted {
                    self.expire_open_intents();
                }
                return Some(obs);
            }
            PrepareResult::Skip => return None,
        };
        let started = Instant::now();
        let raw = execute_request(&prep.req, inputs, prep.remaining).await;
        let elapsed = started.elapsed();
        Some(self.commit_executed_intent(&prep, elapsed, raw, inputs.branch_key.as_deref()))
    }

    fn reconcile_spend(
        &mut self,
        budget_class: BudgetClass,
        reserved: Option<&CostEstimate>,
        elapsed: Duration,
        raw: &RawExecution,
    ) {
        match (budget_class, reserved) {
            (BudgetClass::Offline, _) => {}
            (BudgetClass::Deep, Some(est)) => {
                self.deep_budget.reconcile(
                    est.wall_time,
                    est.browser_renders,
                    elapsed,
                    raw.renders_done,
                );
            }
            (BudgetClass::Deep, None) => self.deep_budget.spend(elapsed, raw.renders_done),
            (BudgetClass::FollowUp, Some(est)) => {
                self.budgets
                    .reconcile_followup(est, elapsed, raw.pages_done, raw.renders_done);
            }
            (BudgetClass::FollowUp, None) => {
                self.budgets
                    .record_followup_spend(elapsed, raw.pages_done, raw.renders_done);
            }
        }
    }

    fn apply_execution_guards(
        &mut self,
        pos: usize,
        raw: &mut RawExecution,
        guard: LoopGuardOutcome,
    ) -> IntentState {
        match guard {
            LoopGuardOutcome::Continue => {
                let state = default_terminal(raw);
                let reason = (state == IntentState::Rejected).then(|| raw.summary.clone());
                let rej =
                    (state == IntentState::Rejected).then_some(RejectionReason::ExecutionFailed);
                let _ = self.intents[pos].transition(state, reason, rej);
                state
            }
            LoopGuardOutcome::WarnStagnation { tier, count } => {
                let _ = write!(
                    raw.summary,
                    " [stagnation warning tier {tier} count {count}]"
                );
                self.apply_execution_guards(pos, raw, LoopGuardOutcome::Continue)
            }
            LoopGuardOutcome::StopLoop(stop) if stop.kind == LoopGuardKind::Stagnant => {
                raw.summary = stop.reason;
                let _ = self.intents[pos].transition(IntentState::Exhausted, None, None);
                self.intents[pos].set_exhaustion_reason("stagnant");
                IntentState::Exhausted
            }
            LoopGuardOutcome::StopLoop(stop) => {
                let reason = stop.reason.clone();
                raw.summary = stop.reason;
                let _ = self.intents[pos].transition(IntentState::Blocked, Some(reason), None);
                IntentState::Blocked
            }
        }
    }

    fn find_mut(&mut self, id: &str) -> Result<&mut AcquisitionIntent, TransitionError> {
        self.intents
            .iter_mut()
            .find(|i| i.intent_id == id)
            .ok_or(TransitionError::AlreadyTerminal(IntentState::Rejected))
    }

    fn build_observation(
        &self,
        pos: usize,
        state: IntentState,
        raw: RawExecution,
        elapsed_ms: u64,
    ) -> IntentObservation {
        IntentObservation {
            intent_id: self.intents[pos].intent_id.clone(),
            state,
            summary: raw.summary.chars().take(500).collect(),
            detail_json: raw
                .detail_json
                .chars()
                .take(MAX_OBSERVATION_DETAIL_CHARS)
                .collect(),
            evidence_refs: raw.evidence_refs,
            http_status: raw.http_status,
            duration_ms: elapsed_ms,
        }
    }
}

fn default_terminal(raw: &RawExecution) -> IntentState {
    if raw.cancelled {
        IntentState::Cancelled
    } else if raw.ok {
        IntentState::Satisfied
    } else {
        IntentState::Rejected
    }
}

fn exhaustion_label(reason: ExhaustionReason) -> &'static str {
    match reason {
        ExhaustionReason::SharedDeadline => "shared_deadline",
        _ => "followup_budget",
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn request_call_label(req: &AcquisitionRequest) -> String {
    match req {
        AcquisitionRequest::FetchHttpObservation { .. } => "fetch_http_observation".to_owned(),
        AcquisitionRequest::RenderPageWithBrowser { .. } => "render_page_with_browser".to_owned(),
        AcquisitionRequest::RunDiagnosticQuery { query } => query.tool_id().to_owned(),
        AcquisitionRequest::CompareWithRetainedRun { .. } => "compare_with_retained_run".to_owned(),
        AcquisitionRequest::RequestL3Approval { .. } => "request_l3_approval".to_owned(),
    }
}

fn fingerprint_hash(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

async fn execute_request(
    req: &AcquisitionRequest,
    inputs: &ExecutionContext<'_>,
    remaining: Duration,
) -> RawExecution {
    match req {
        AcquisitionRequest::FetchHttpObservation { url } => {
            exec_http(url.as_str(), inputs, remaining).await
        }
        AcquisitionRequest::RenderPageWithBrowser {
            url,
            with_axe,
            with_lighthouse,
        } => exec_render(url.as_str(), *with_axe, *with_lighthouse, inputs, remaining).await,
        AcquisitionRequest::RunDiagnosticQuery { query } => exec_offline_query(query, inputs),
        AcquisitionRequest::CompareWithRetainedRun {
            baseline_run_id,
            max_pages,
        } => exec_compare(baseline_run_id, *max_pages, inputs),
        AcquisitionRequest::RequestL3Approval { .. } => {
            failure_raw("level 3 approval request cannot execute via unapproved path")
        }
    }
}

fn timeout_budget(remaining: Duration) -> Duration {
    remaining
        .min(Duration::from_secs(60))
        .max(Duration::from_millis(500))
}

async fn exec_http(url: &str, inputs: &ExecutionContext<'_>, remaining: Duration) -> RawExecution {
    let Ok(parsed) = AuditTarget::parse(url, inputs.policy) else {
        return failure_raw("target refused by policy at execution");
    };
    let t = timeout_budget(remaining);
    let budget = crate::domain::ExecutionBudget {
        audit_timeout: t,
        http_timeout: t.min(Duration::from_secs(15)),
        ..crate::domain::ExecutionBudget::default()
    };
    let fut = inputs.backend.collect_http(&parsed, budget, inputs.policy);
    tokio::pin!(fut);
    let snap = tokio::select! {
        biased;
        () = inputs.cancel.cancelled() => return cancelled_raw("HTTP acquisition cancelled by operator signal"),
        snap = &mut fut => snap,
    };
    summarise_snapshot_acquisition(snap, 1, 0)
}

async fn exec_render(
    url: &str,
    with_axe: bool,
    with_lighthouse: bool,
    inputs: &ExecutionContext<'_>,
    remaining: Duration,
) -> RawExecution {
    let Ok(parsed) = AuditTarget::parse(url, inputs.policy) else {
        return failure_raw("target refused by policy at execution");
    };
    let t = timeout_budget(remaining);
    let mut snap = inputs.snapshot.clone();
    let mut renders = 0usize;

    let browser_fut = inputs.backend.collect_browser(&parsed, t);
    tokio::pin!(browser_fut);
    snap.browser = tokio::select! {
        biased;
        () = inputs.cancel.cancelled() => return cancelled_raw("browser render cancelled by operator signal"),
        b = &mut browser_fut => b,
    };
    renders += 1;

    if with_axe {
        let axe_fut = inputs
            .backend
            .collect_axe(&parsed, t.min(Duration::from_secs(45)));
        tokio::pin!(axe_fut);
        let axe = tokio::select! {
        biased;
            () = inputs.cancel.cancelled() => return cancelled_raw("axe stage cancelled by operator signal"),
            a = &mut axe_fut => a,
        };
        snap.axe = axe;
    }
    if with_lighthouse {
        let lh_fut = inputs
            .backend
            .collect_lighthouse(&parsed, t.min(Duration::from_secs(60)));
        tokio::pin!(lh_fut);
        let lh = tokio::select! {
        biased;
            () = inputs.cancel.cancelled() => return cancelled_raw("Lighthouse stage cancelled by operator signal"),
            l = &mut lh_fut => l,
        };
        snap.lighthouse = lh;
        renders += 1;
    }
    summarise_snapshot_acquisition(snap, 1, renders)
}

fn exec_offline_query(query: &EvidenceQuerySpec, inputs: &ExecutionContext<'_>) -> RawExecution {
    let text = query_context_text(query, inputs.snapshot);
    let clean = super::super::clean_untrusted_for_envelope(&text);
    RawExecution {
        ok: true,
        cancelled: false,
        summary: format!(
            "offline query `{}` executed over retained snapshot",
            query.tool_id()
        ),
        detail_json: clean,
        evidence_refs: Vec::new(),
        http_status: None,
        pages_done: 0,
        renders_done: 0,
        captured_snapshot: None,
    }
}

fn exec_compare(
    baseline_run_id: &str,
    max_pages: Option<u32>,
    inputs: &ExecutionContext<'_>,
) -> RawExecution {
    let Some(baseline) = inputs.baseline_report else {
        return failure_raw("baseline report unavailable");
    };
    let derived;
    let current = if let Some(r) = inputs.current_report {
        r
    } else {
        derived = analysis::run_all(inputs.snapshot);
        &derived
    };
    let diff = crate::persistence::diff_reports(baseline, current);
    let mut value = serde_json::to_value(&diff).unwrap_or_else(|_| json!({}));
    let cap = max_pages.unwrap_or(20).clamp(1, 100) as usize;
    if let Value::Object(map) = &mut value {
        for v in map.values_mut() {
            if let Value::Array(items) = v {
                items.truncate(items.len().min(cap));
            }
        }
    }
    RawExecution {
        ok: true,
        cancelled: false,
        summary: format!("compared with retained baseline `{baseline_run_id}` (diff computed)"),
        detail_json: value.to_string(),
        evidence_refs: Vec::new(),
        http_status: None,
        pages_done: 0,
        renders_done: 0,
        captured_snapshot: None,
    }
}

fn query_context_text(query: &EvidenceQuerySpec, snapshot: &EvidenceSnapshot) -> String {
    match query {
        EvidenceQuerySpec::QueryBrowserTimeline { offset } => {
            super::super::browser_timeline::query_browser_timeline(snapshot, *offset).map_or_else(
                || "null".to_owned(),
                |p| serde_json::to_string(&p).unwrap_or_default(),
            )
        }
        EvidenceQuerySpec::QueryRequestChains { offset } => {
            serde_json::to_string(&super::super::browser_timeline::query_request_chains(
                snapshot,
                &super::super::RequestChainFilter::default(),
                *offset,
            ))
            .unwrap_or_default()
        }
        EvidenceQuerySpec::QueryRenderedContent { offset } => {
            serde_json::to_string(&super::super::evidence_query::query_rendered_content(
                snapshot,
                &super::super::RenderedBlockFilter::default(),
                *offset,
            ))
            .unwrap_or_default()
        }
        other => super::super::followups::build_offline_query_context(other.tool_id(), snapshot),
    }
}

fn summarise_snapshot_acquisition(
    snap: EvidenceSnapshot,
    pages: usize,
    renders: usize,
) -> RawExecution {
    let http_status = match &snap.http {
        crate::domain::CollectorOutcome::Captured { data }
        | crate::domain::CollectorOutcome::Partial { data, .. } => Some(data.status_code),
        _ => None,
    };
    let state_label = snap.http.status_summary().0.as_str();
    let report = analysis::run_all(&snap);
    let findings_count: usize = report.analysers.iter().map(|a| a.findings.len()).sum();
    let rule_samples: Vec<&str> = report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter())
        .take(8)
        .map(|f| f.rule_id.as_str())
        .collect();
    let mut refs: Vec<EvidenceRef> = report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter())
        .flat_map(|f| f.evidence_refs.iter().cloned())
        .take(8)
        .collect();
    if http_status.is_some() && refs.is_empty() {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpStatus,
            format!("HTTP status {state_label}"),
        ));
    }
    let ok = http_status.is_some() || renders > 0;
    let summary = format!(
        "follow-up acquisition captured (http_state={state_label}, http_status={http_status:?}, findings={findings_count})"
    );
    RawExecution {
        ok,
        cancelled: false,
        summary,
        detail_json: json!({
            "http_state": state_label,
            "http_status": http_status,
            "target": redacted_url(snap.target.as_str()),
            "findings_count": findings_count,
            "sample_rule_ids": rule_samples,
        })
        .to_string(),
        evidence_refs: refs,
        http_status,
        pages_done: pages,
        renders_done: renders,
        captured_snapshot: Some(snap),
    }
}

fn failure_raw(summary: &str) -> RawExecution {
    RawExecution {
        ok: false,
        cancelled: false,
        summary: summary.to_owned(),
        detail_json: json!({ "error": summary }).to_string(),
        evidence_refs: Vec::new(),
        http_status: None,
        pages_done: 0,
        renders_done: 0,
        captured_snapshot: None,
    }
}

fn cancelled_raw(summary: &str) -> RawExecution {
    RawExecution {
        cancelled: true,
        ..failure_raw(summary)
    }
}
