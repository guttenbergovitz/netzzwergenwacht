//! Orchestrator-only intent scheduler, execution, quiet wake fingerprint and steering.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::cancellation::CancellationSignal;
use crate::domain::{
    AuditTarget, EvidenceRef, EvidenceSnapshot, EvidenceSource, TargetPolicy, redacted_url,
};
use crate::investigation::{DiagnosticBackend, InvestigationBudget};

use super::super::analysis;
use super::budget::{DualBudget, FollowUpBudgetLimits, FollowUpBudgetSnapshot};
use super::types::{
    AcquisitionIntent, AcquisitionRequest, EvidenceQuerySpec, IntentObservation, IntentOrigin,
    IntentState, RejectionReason, SteeringAction, TransitionError,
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

/// Purely re-orders `Authorised` intents by priority (FIFO for equal priorities).
#[must_use]
pub fn next_authorised_priority_order(intents: &[AcquisitionIntent]) -> Vec<&AcquisitionIntent> {
    let mut candidates: Vec<&AcquisitionIntent> = intents
        .iter()
        .filter(|i| i.state() == IntentState::Authorised)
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
        }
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
        let req = self.intents[pos].request.clone();
        if let Err(rej) = validate_request(&req, vctx) {
            self.intents[pos].transition(
                IntentState::Rejected,
                Some(rej.detail),
                Some(rej.code),
            )?;
            return Ok(IntentState::Rejected);
        }
        if self.budgets.check_followup(now, &req.estimate()).is_some() {
            self.expire_open_intents();
            return Ok(IntentState::Exhausted);
        }
        self.intents[pos].transition(IntentState::Authorised, None, None)?;
        Ok(IntentState::Authorised)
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
            SteeringAction::Unblock { .. } => {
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

    /// Executes one `Authorised` intent after re-checking policy, budget and deadline.
    pub async fn run_intent(
        &mut self,
        intent_id: &str,
        vctx: &ValidationContext,
        inputs: &mut ExecutionContext<'_>,
    ) -> Option<IntentObservation> {
        let pos = self.intents.iter().position(|i| i.intent_id == intent_id)?;
        if self.intents[pos].state() != IntentState::Authorised {
            return None;
        }
        let now = Instant::now();
        let est = self.intents[pos].request.estimate();
        if self.budgets.check_followup(now, &est).is_some() {
            let _ = self.intents[pos].transition(IntentState::Exhausted, None, None);
            self.expire_open_intents();
            let obs = self.build_observation(
                pos,
                IntentState::Exhausted,
                failure_raw("follow-up budget or shared deadline exhausted before execution"),
                0,
            );
            self.observations.push(obs.clone());
            return Some(obs);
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
            return Some(obs);
        }

        let started = Instant::now();
        let req = self.intents[pos].request.clone();
        let remaining = self.budgets.remaining_followup_time(started);
        let mut raw = execute_request(&req, inputs, remaining).await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let state = if raw.cancelled {
            IntentState::Cancelled
        } else if raw.ok {
            IntentState::Satisfied
        } else {
            IntentState::Rejected
        };
        let (reason, rej_code) = if state == IntentState::Rejected {
            (
                Some(raw.summary.clone()),
                Some(RejectionReason::ExecutionFailed),
            )
        } else {
            (None, None)
        };
        let _ = self.intents[pos].transition(state, reason, rej_code);
        self.budgets
            .record_followup_spend(started.elapsed(), raw.pages_done, raw.renders_done);
        if let Some(snap) = raw.captured_snapshot.take() {
            self.retained_snapshots.push(snap);
            if self.retained_snapshots.len() > 16 {
                self.retained_snapshots.remove(0);
            }
        }
        let obs = self.build_observation(pos, state, raw, elapsed_ms);
        self.observations.push(obs.clone());
        Some(obs)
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
