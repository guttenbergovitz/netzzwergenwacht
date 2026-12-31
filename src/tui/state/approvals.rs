//! Pure TUI state for Level 3 operator approvals and per-intent steering (ADR 0056).
//!
//! All displayed text is sanitised before reaching Ratatui. Decisions are always
//! created and hash-verified via [`ApprovalRegistry`] and [`verify_decision_for_request`].

use crate::investigation::InvestigationReport;
use crate::investigation::acquisition::{AcquisitionIntent, IntentState};
use crate::investigation::catalogue::SafetyTier;
use crate::investigation::escalation::{
    ApprovalRegistry, ApprovalRequest, DecisionOutcome, OperatorDecision,
    verify_decision_for_request,
};
use crate::tui::sanitize::sanitize_line;

/// Operator steering action targeting one queued or active acquisition intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentSteeringOp {
    /// Pause a proposed or authorised intent before execution.
    Pause,
    /// Resume a previously paused intent (never unblocks L3 approvals).
    Resume,
    /// Cancel a non-terminal intent without affecting completed baseline evidence.
    Cancel,
    /// Increase intent priority by 10 (capped at 1000).
    RaisePriority,
    /// Decrease intent priority by 10 (floored at 0).
    LowerPriority,
}

/// Sanitised display and steering state for one [`AcquisitionIntent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentControlRow {
    /// Opaque intent identifier (`acq-0001`, ...).
    pub intent_id: String,
    /// Lifecycle state recorded by the scheduler.
    pub state: IntentState,
    /// Escalation rung (`L0`–`L3`).
    pub rung: SafetyTier,
    /// Operator-steered priority value.
    pub priority: u32,
    /// Optimistic concurrency version expected by `AcquisitionScheduler::apply_steering`.
    pub content_version: u64,
    /// Sanitised rationale string.
    pub reason: String,
    /// Whether the operator paused this intent.
    pub paused: bool,
    /// Whether the operator cancelled this intent.
    pub cancelled: bool,
}

impl IntentControlRow {
    fn from_intent(intent: &AcquisitionIntent) -> Self {
        Self {
            intent_id: sanitize_line(&intent.intent_id, 48),
            state: intent.state(),
            rung: intent.rung,
            priority: intent.priority,
            content_version: intent.content_version(),
            reason: sanitize_line(&intent.reason, 120),
            paused: intent.paused,
            cancelled: intent.state() == IntentState::Cancelled,
        }
    }

    const fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            IntentState::Satisfied
                | IntentState::Exhausted
                | IntentState::Rejected
                | IntentState::Cancelled
        )
    }
}

/// Interactive state for Level 3 approval requests, audit log and intent steering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalQueueState {
    /// Pending approval requests awaiting operator action.
    pub pending: Vec<ApprovalRequest>,
    /// Chronological audit trail of recorded decisions.
    pub decisions: Vec<OperatorDecision>,
    /// Per-intent steering rows synced from the current investigation report.
    pub intents: Vec<IntentControlRow>,
    /// Selected index in `pending`.
    pub selected_approval_index: usize,
    /// Selected index in `intents`.
    pub selected_intent_index: usize,
    /// Whether the interactive approval/steering modal is open.
    pub modal_open: bool,
    /// Attributed operator principal name attached to new decisions.
    pub operator_principal: String,
    /// Latest validation or refusal error shown in the modal footer.
    pub last_error: Option<String>,
}

impl Default for ApprovalQueueState {
    fn default() -> Self {
        let user = std::env::var("USER")
            .ok()
            .map(|u| sanitize_line(&u, 64))
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "local-operator".to_owned());
        Self {
            pending: Vec::new(),
            decisions: Vec::new(),
            intents: Vec::new(),
            selected_approval_index: 0,
            selected_intent_index: 0,
            modal_open: false,
            operator_principal: user,
            last_error: None,
        }
    }
}

impl ApprovalQueueState {
    /// Loads pending L3 requests, recorded decisions and intents from an investigation report.
    pub fn sync_from_report(&mut self, report: &InvestigationReport) {
        self.decisions.clone_from(&report.operator_decisions);
        self.pending = report
            .approval_requests
            .iter()
            .filter(|req| {
                !self
                    .decisions
                    .iter()
                    .any(|d| d.approval_id == req.approval_id)
            })
            .cloned()
            .collect();
        self.intents = report
            .acquisition_intents
            .iter()
            .map(IntentControlRow::from_intent)
            .collect();
        self.selected_approval_index = 0;
        self.selected_intent_index = 0;
        self.last_error = None;
    }

    /// Moves selection within pending approvals (wraps cleanly at bounds).
    pub fn step_approval(&mut self, delta: isize) {
        if self.pending.is_empty() {
            self.selected_approval_index = 0;
            return;
        }
        let max = self.pending.len() - 1;
        let cur = isize::try_from(self.selected_approval_index).unwrap_or(0);
        let max_i = isize::try_from(max).unwrap_or(0);
        let next = cur.saturating_add(delta).clamp(0, max_i);
        self.selected_approval_index = usize::try_from(next).unwrap_or(0);
    }

    /// Moves selection within acquisition intents.
    pub fn step_intent(&mut self, delta: isize) {
        if self.intents.is_empty() {
            self.selected_intent_index = 0;
            return;
        }
        let max = self.intents.len() - 1;
        let cur = isize::try_from(self.selected_intent_index).unwrap_or(0);
        let max_i = isize::try_from(max).unwrap_or(0);
        let next = cur.saturating_add(delta).clamp(0, max_i);
        self.selected_intent_index = usize::try_from(next).unwrap_or(0);
    }

    /// Records an attributed `Approve` or `Reject` decision for the selected pending request.
    ///
    /// Recomputes and verifies `spec_sha256` before accepting a decision. A tampered request
    /// or invalid principal is refused cleanly, leaving the request pending.
    ///
    /// # Errors
    ///
    /// Returns a sanitised human-readable refusal message when no request is pending,
    /// integrity verification fails, or the operator principal is invalid.
    pub fn decide_selected(
        &mut self,
        outcome: DecisionOutcome,
        now_unix: i64,
    ) -> Result<OperatorDecision, String> {
        let Some(req) = self.pending.get(self.selected_approval_index).cloned() else {
            let msg = "No pending Level 3 approval request selected.".to_owned();
            self.last_error = Some(msg.clone());
            return Err(msg);
        };
        if req.recomputed_spec_sha256() != req.spec_sha256 {
            let msg = "Approval refused: specification SHA-256 integrity check failed.".to_owned();
            self.last_error = Some(msg.clone());
            return Err(msg);
        }
        let mut registry = ApprovalRegistry::new();
        registry.register(req.clone()).map_err(|err| {
            let msg = sanitize_line(&err.to_string(), 140);
            self.last_error = Some(msg.clone());
            msg
        })?;
        let decision = registry
            .record_decision(
                &req.approval_id,
                &self.operator_principal,
                outcome,
                None,
                now_unix,
            )
            .map_err(|err| {
                let msg = sanitize_line(&err.to_string(), 140);
                self.last_error = Some(msg.clone());
                msg
            })?;
        if outcome == DecisionOutcome::Approved {
            verify_decision_for_request(&req, &decision).map_err(|err| {
                let msg = sanitize_line(&err.to_string(), 140);
                self.last_error = Some(msg.clone());
                msg
            })?;
        }
        self.pending.remove(self.selected_approval_index);
        if self.selected_approval_index >= self.pending.len() && !self.pending.is_empty() {
            self.selected_approval_index = self.pending.len() - 1;
        }
        self.decisions.push(decision.clone());
        self.last_error = None;
        Ok(decision)
    }

    /// Applies one non-destructive steering operation to the selected acquisition intent.
    ///
    /// Terminal intents (`Satisfied`, `Exhausted`, `Rejected`, `Cancelled`) are immutable,
    /// and blocked Level 3 intents can never be resumed without an [`OperatorDecision`].
    ///
    /// # Errors
    ///
    /// Returns a human-readable refusal message when no intent is selected or the
    /// requested transition is forbidden.
    pub fn steer_selected_intent(&mut self, op: IntentSteeringOp) -> Result<(), String> {
        let Some(row) = self.intents.get_mut(self.selected_intent_index) else {
            let msg = "No acquisition intent selected.".to_owned();
            self.last_error = Some(msg.clone());
            return Err(msg);
        };
        if row.is_terminal() || row.cancelled {
            let msg = format!(
                "Intent `{}` is terminal ({:?}); completed or cancelled items cannot be steered.",
                row.intent_id, row.state
            );
            self.last_error = Some(msg.clone());
            return Err(msg);
        }
        match op {
            IntentSteeringOp::Pause => {
                row.paused = true;
                row.content_version = row.content_version.saturating_add(1);
            }
            IntentSteeringOp::Resume => {
                if row.rung == SafetyTier::L3 && row.state == IntentState::Blocked {
                    let msg = format!(
                        "Intent `{}` requires an attributed Level 3 OperatorDecision before running.",
                        row.intent_id
                    );
                    self.last_error = Some(msg.clone());
                    return Err(msg);
                }
                row.paused = false;
                row.content_version = row.content_version.saturating_add(1);
            }
            IntentSteeringOp::Cancel => {
                row.paused = false;
                row.cancelled = true;
                row.state = IntentState::Cancelled;
                row.content_version = row.content_version.saturating_add(1);
            }
            IntentSteeringOp::RaisePriority => {
                row.priority = row.priority.saturating_add(10).min(1_000);
                row.content_version = row.content_version.saturating_add(1);
            }
            IntentSteeringOp::LowerPriority => {
                row.priority = row.priority.saturating_sub(10);
                row.content_version = row.content_version.saturating_add(1);
            }
        }
        self.last_error = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::escalation::{ApprovalActionType, ApprovalSpec, ScopeDiff};

    fn sample_request(id: &str, intent_id: &str) -> ApprovalRequest {
        let spec = ApprovalSpec {
            action_type: ApprovalActionType::ActiveProbe,
            method: "GET".to_owned(),
            origin: "https://example.org".to_owned(),
            path_prefixes: vec!["/api/orders".to_owned()],
            probe_file_diff: None,
            estimated_requests: 6,
            max_duration_secs: 30,
        };
        let mut req = ApprovalRequest {
            approval_id: id.to_owned(),
            intent_id: intent_id.to_owned(),
            hypothesis_id: Some("hyp-1".to_owned()),
            spec,
            spec_sha256: String::new(),
            scope_diff: ScopeDiff {
                current_origin: "https://example.org".to_owned(),
                requested_origin: "https://example.org".to_owned(),
                origin_changed: false,
                requested_path_prefixes: vec!["/api/orders".to_owned()],
            },
            context_note: Some("model note \x1b[31m\u{202E}evil".to_owned()),
            created_at_unix_secs: 1_700_000_000,
        };
        req.spec_sha256 = req.recomputed_spec_sha256();
        req
    }

    #[test]
    fn approve_and_reject_produce_attributed_decisions_with_exact_hash() {
        let mut state = ApprovalQueueState {
            operator_principal: "alice@example.org".to_owned(),
            pending: vec![
                sample_request("apr-1", "acq-0001"),
                sample_request("apr-2", "acq-0002"),
            ],
            ..ApprovalQueueState::default()
        };
        let expected_hash = state.pending[0].spec_sha256.clone();

        let approved = state
            .decide_selected(DecisionOutcome::Approved, 1_700_000_010)
            .unwrap();
        assert_eq!(approved.actor_principal, "alice@example.org");
        assert_eq!(approved.approved_spec_sha256, expected_hash);
        assert_eq!(approved.outcome, DecisionOutcome::Approved);
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.decisions.len(), 1);

        let rejected = state
            .decide_selected(DecisionOutcome::Rejected, 1_700_000_020)
            .unwrap();
        assert_eq!(rejected.outcome, DecisionOutcome::Rejected);
        assert_eq!(state.pending.len(), 0);
        assert_eq!(state.decisions.len(), 2);
    }

    #[test]
    fn tampered_spec_hash_and_invalid_principal_are_refused() {
        let mut req = sample_request("apr-bad", "acq-0001");
        req.spec_sha256 = "0".repeat(64);
        let mut state = ApprovalQueueState {
            operator_principal: "alice".to_owned(),
            pending: vec![req],
            ..ApprovalQueueState::default()
        };
        assert!(
            state
                .decide_selected(DecisionOutcome::Approved, 1_700_000_010)
                .is_err()
        );
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.decisions.len(), 0);
        assert!(state.last_error.is_some());

        let mut bad_principal = ApprovalQueueState {
            operator_principal: "bad\x1bprincipal".to_owned(),
            pending: vec![sample_request("apr-2", "acq-0002")],
            ..ApprovalQueueState::default()
        };
        assert!(
            bad_principal
                .decide_selected(DecisionOutcome::Approved, 1_700_000_010)
                .is_err()
        );
        assert_eq!(bad_principal.decisions.len(), 0);
    }

    #[test]
    fn steering_protects_terminal_and_blocked_l3_intents() {
        let mut state = ApprovalQueueState {
            intents: vec![
                IntentControlRow {
                    intent_id: "acq-0001".to_owned(),
                    state: IntentState::Authorised,
                    rung: SafetyTier::L1,
                    priority: 50,
                    content_version: 1,
                    reason: "follow up".to_owned(),
                    paused: false,
                    cancelled: false,
                },
                IntentControlRow {
                    intent_id: "acq-0002".to_owned(),
                    state: IntentState::Blocked,
                    rung: SafetyTier::L3,
                    priority: 80,
                    content_version: 1,
                    reason: "active probe".to_owned(),
                    paused: false,
                    cancelled: false,
                },
                IntentControlRow {
                    intent_id: "acq-0003".to_owned(),
                    state: IntentState::Satisfied,
                    rung: SafetyTier::L1,
                    priority: 40,
                    content_version: 1,
                    reason: "baseline".to_owned(),
                    paused: false,
                    cancelled: false,
                },
            ],
            ..ApprovalQueueState::default()
        };

        state
            .steer_selected_intent(IntentSteeringOp::Pause)
            .unwrap();
        assert!(state.intents[0].paused);
        state
            .steer_selected_intent(IntentSteeringOp::RaisePriority)
            .unwrap();
        assert_eq!(state.intents[0].priority, 60);
        state
            .steer_selected_intent(IntentSteeringOp::LowerPriority)
            .unwrap();
        assert_eq!(state.intents[0].priority, 50);
        state
            .steer_selected_intent(IntentSteeringOp::Resume)
            .unwrap();
        assert!(!state.intents[0].paused);
        state
            .steer_selected_intent(IntentSteeringOp::Cancel)
            .unwrap();
        assert_eq!(state.intents[0].state, IntentState::Cancelled);

        // Blocked L3 intent cannot be resumed without OperatorDecision.
        state.selected_intent_index = 1;
        assert!(
            state
                .steer_selected_intent(IntentSteeringOp::Resume)
                .is_err()
        );

        // Satisfied baseline intent cannot be cancelled or altered.
        state.selected_intent_index = 2;
        assert!(
            state
                .steer_selected_intent(IntentSteeringOp::Cancel)
                .is_err()
        );
        assert_eq!(state.intents[2].state, IntentState::Satisfied);
    }
}
