//! Approval request registry and `OperatorDecision` verification (ADR 0056 rules 3–5).

use std::collections::BTreeSet;

static DECISION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

use crate::domain::{AuditTarget, TargetPolicy};

use super::hash::sha256_hex_bytes;
use super::types::{ApprovalError, ApprovalRequest, DecisionOutcome, OperatorDecision};

const MAX_TRACKED_REQUESTS: usize = 256;
const MAX_TRACKED_DECISIONS: usize = 1024;

/// Pure verification that a decision approves the exact, untampered specification.
///
/// # Errors
///
/// Returns `ApprovalError` on mismatched approval/intent/hash, invalid principal,
/// tampered stored spec hash, or when `outcome` is `Rejected`.
pub fn verify_decision_for_request(
    request: &ApprovalRequest,
    decision: &OperatorDecision,
) -> Result<(), ApprovalError> {
    if decision.approval_id != request.approval_id
        || decision.intent_id != request.intent_id
        || decision.approved_spec_sha256 != request.spec_sha256
    {
        return Err(ApprovalError::DecisionMismatch);
    }
    if !is_valid_principal(&decision.actor_principal) {
        return Err(ApprovalError::InvalidPrincipal);
    }
    if request.recomputed_spec_sha256() != request.spec_sha256 {
        return Err(ApprovalError::SpecIntegrityFailure);
    }
    if decision.outcome != DecisionOutcome::Approved {
        return Err(ApprovalError::OperatorRejected);
    }
    Ok(())
}

/// Re-checks `TargetPolicy` and exact approved origin/path prefixes at send time.
///
/// # Errors
///
/// Returns `ApprovalError` if decision verification fails, `TargetPolicy` refuses
/// `target`, or `target` origin/path falls outside `request.spec` exact scope.
pub fn verify_approved_target(
    request: &ApprovalRequest,
    decision: &OperatorDecision,
    policy: TargetPolicy,
    target: &AuditTarget,
) -> Result<(), ApprovalError> {
    verify_decision_for_request(request, decision)?;
    let checked = AuditTarget::parse(target.as_str(), policy)
        .map_err(|e| ApprovalError::PolicyRefused(e.to_string()))?;
    let origin_now = url::Url::parse(checked.as_str())
        .map(|u| u.origin().ascii_serialization())
        .map_err(|e| ApprovalError::PolicyRefused(e.to_string()))?;
    if origin_now != request.spec.origin {
        return Err(ApprovalError::OutsideApprovedScope);
    }
    let path =
        url::Url::parse(checked.as_str()).map_or_else(|_| "/".to_owned(), |u| u.path().to_owned());
    let allowed = request
        .spec
        .path_prefixes
        .iter()
        .any(|p| path.starts_with(p.as_str()));
    if !allowed {
        return Err(ApprovalError::OutsideApprovedScope);
    }
    Ok(())
}

/// Registry holding approval requests, recorded `OperatorDecision`s and cancellations.
///
/// Persisted in `InvestigationReport` via snapshot vectors so human decisions remain
/// auditable with principal, timestamp and exact specification hash.
pub struct ApprovalRegistry {
    requests: Vec<ApprovalRequest>,
    decisions: Vec<OperatorDecision>,
    cancelled_ids: BTreeSet<String>,
}

impl Default for ApprovalRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            requests: Vec::new(),
            decisions: Vec::new(),
            cancelled_ids: BTreeSet::new(),
        }
    }

    /// Registers a new `ApprovalRequest` (bounded registry cap).
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError::BudgetExceeded` when registry capacity is full.
    pub fn register(&mut self, req: ApprovalRequest) -> Result<(), ApprovalError> {
        if self.requests.len() >= MAX_TRACKED_REQUESTS {
            return Err(ApprovalError::BudgetExceeded(
                "approval registry request cap reached".to_owned(),
            ));
        }
        self.requests.push(req);
        Ok(())
    }

    /// Looks up an approval request by ID.
    #[must_use]
    pub fn get(&self, approval_id: &str) -> Option<&ApprovalRequest> {
        self.requests.iter().find(|r| r.approval_id == approval_id)
    }

    /// All registered requests in insertion order.
    #[must_use]
    pub fn requests(&self) -> &[ApprovalRequest] {
        &self.requests
    }

    /// All recorded decisions in chronological recording order.
    #[must_use]
    pub fn decisions(&self) -> &[OperatorDecision] {
        &self.decisions
    }

    /// Finds the latest decision recorded for an `approval_id`.
    #[must_use]
    pub fn latest_decision(&self, approval_id: &str) -> Option<&OperatorDecision> {
        self.decisions
            .iter()
            .rev()
            .find(|d| d.approval_id == approval_id)
    }

    /// Whether a request was cancelled and may never be approved on resume.
    #[must_use]
    pub fn is_cancelled(&self, approval_id: &str) -> bool {
        self.cancelled_ids.contains(approval_id)
    }

    /// Records an attributed human decision against the exact stored request spec.
    ///
    /// The decision hashes `request.spec_sha256` from the stored request, so an
    /// operator can never accidentally approve a hash they were not shown.
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError` on unknown/cancelled approval, invalid principal or
    /// decision history capacity.
    pub fn record_decision(
        &mut self,
        approval_id: &str,
        principal: &str,
        outcome: DecisionOutcome,
        note: Option<String>,
        now_unix: i64,
    ) -> Result<OperatorDecision, ApprovalError> {
        let req = self
            .get(approval_id)
            .ok_or_else(|| ApprovalError::UnknownApproval(approval_id.to_owned()))?;
        if self.is_cancelled(approval_id) {
            return Err(ApprovalError::RequestCancelled);
        }
        let principal_clean = principal.trim();
        if !is_valid_principal(principal_clean) {
            return Err(ApprovalError::InvalidPrincipal);
        }
        if self.decisions.len() >= MAX_TRACKED_DECISIONS {
            return Err(ApprovalError::BudgetExceeded(
                "operator decision log capacity reached".to_owned(),
            ));
        }
        let seq = DECISION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let decision_id = format!(
            "dec-{}",
            &sha256_hex_bytes(
                format!("{approval_id}:{principal_clean}:{now_unix}:{seq}").as_bytes()
            )[16..32]
        );
        let decision = OperatorDecision {
            decision_id,
            approval_id: approval_id.to_owned(),
            intent_id: req.intent_id.clone(),
            approved_spec_sha256: req.spec_sha256.clone(),
            actor_principal: principal_clean.to_owned(),
            decided_at_unix_secs: now_unix,
            outcome,
            note: note.map(|n| n.chars().take(1000).collect()),
        };
        self.decisions.push(decision.clone());
        Ok(decision)
    }

    /// Cancels all still-pending approval requests (mission cancellation/pause).
    ///
    /// Cancelled requests stay cancelled on resume: later `record_decision` calls
    /// return `RequestCancelled`, so resuming never auto-approves them. Returns the
    /// number of newly cancelled requests.
    pub fn cancel_pending(&mut self) -> usize {
        let mut count = 0usize;
        for req in &self.requests {
            let already_decided = self.latest_decision(&req.approval_id).is_some();
            if !already_decided && self.cancelled_ids.insert(req.approval_id.clone()) {
                count += 1;
            }
        }
        count
    }
}

fn is_valid_principal(p: &str) -> bool {
    !p.is_empty() && p.chars().count() <= 128 && !p.chars().any(char::is_control)
}
