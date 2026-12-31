//! Typed approval specifications, requests and operator decisions (ADR 0056).

use serde::{Deserialize, Serialize};

static REQUEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Maximum `estimated_requests` accepted on an `ApprovalSpec`.
pub const MAX_SPEC_REQUESTS: u32 = 10_000;
/// Maximum `max_duration_secs` accepted on an `ApprovalSpec`.
pub const MAX_SPEC_DURATION_SECS: u64 = 3600;

/// Kind of Level 3 action requiring operator approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalActionType {
    /// Active access-control probe (`nzw probe` style; `GET` in ADR 0051 first slice).
    ActiveProbe,
    /// Mutating user journey (`JourneySafetyPolicy::AuthorisedTestEnvironment` actions).
    MutatingJourney,
    /// Widening approved origin or path prefix scope.
    ScopeExpansion,
}

/// Concrete, bounded specification shown to and approved by the operator.
///
/// Contains executable parameters only. Model free-text appeals live separately on
/// `ApprovalRequest::context_note` and are never hashed into `spec_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSpec {
    /// Level 3 action category.
    pub action_type: ApprovalActionType,
    /// HTTP method (`GET` for active probes in this slice; bounded ASCII uppercase token).
    pub method: String,
    /// Canonical origin (`scheme://host:port`); canonicalised before hashing.
    pub origin: String,
    /// Approved path prefixes (`/...`, no `..`, `?` or `#`; max 20 entries).
    pub path_prefixes: Vec<String>,
    /// Optional probe file diff or summary for operator review (context parameter,
    /// bounded to 4096 characters, never executed by shell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_file_diff: Option<String>,
    /// Estimated maximum requests this action may send (1..=10000).
    pub estimated_requests: u32,
    /// Maximum duration in seconds for the action (1..=3600).
    pub max_duration_secs: u64,
}

impl ApprovalSpec {
    /// Validates and canonicalises the specification (normalises origin form).
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError::InvalidSpec` with a non-secret reason when method,
    /// origin, path prefixes or bounded counts violate limits.
    pub fn canonicalised(&self) -> Result<Self, ApprovalError> {
        if !(1..=16).contains(&self.method.len())
            || !self
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_')
        {
            return Err(ApprovalError::InvalidSpec(
                "method must be 1..=16 ASCII uppercase letters or `_`".to_owned(),
            ));
        }
        if self.action_type == ApprovalActionType::ActiveProbe && self.method != "GET" {
            return Err(ApprovalError::InvalidSpec(
                "active probe specifications in this slice are GET-only (ADR 0051)".to_owned(),
            ));
        }
        let parsed = url::Url::parse(&self.origin)
            .map_err(|e| ApprovalError::InvalidSpec(format!("invalid origin URL: {e}")))?;
        if (parsed.scheme() != "https" && parsed.scheme() != "http")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ApprovalError::InvalidSpec(
                "origin must be http(s) without embedded credentials".to_owned(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(ApprovalError::InvalidSpec(
                "origin must not contain a query or fragment".to_owned(),
            ));
        }
        let canonical_origin = parsed.origin().ascii_serialization();
        if self.path_prefixes.is_empty()
            || self.path_prefixes.len() > 20
            || !self.path_prefixes.iter().all(|p| {
                p.starts_with('/')
                    && p.len() <= 120
                    && !p.contains("..")
                    && !p.contains('?')
                    && !p.contains('#')
                    && !p.chars().any(char::is_control)
            })
        {
            return Err(ApprovalError::InvalidSpec(
                "path_prefixes must contain 1..=20 clean prefixes starting with `/`".to_owned(),
            ));
        }
        if !(1..=MAX_SPEC_REQUESTS).contains(&self.estimated_requests)
            || !(1..=MAX_SPEC_DURATION_SECS).contains(&self.max_duration_secs)
        {
            return Err(ApprovalError::InvalidSpec(
                "estimated_requests or max_duration_secs exceeds bounded limits".to_owned(),
            ));
        }
        Ok(Self {
            action_type: self.action_type,
            method: self.method.clone(),
            origin: canonical_origin,
            path_prefixes: self.path_prefixes.clone(),
            probe_file_diff: self
                .probe_file_diff
                .as_ref()
                .map(|d| d.chars().take(4096).collect()),
            estimated_requests: self.estimated_requests,
            max_duration_secs: self.max_duration_secs,
        })
    }
}

/// Explicit diff view between current mission scope and requested specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ScopeDiff {
    /// Origin the mission currently holds authorisation for.
    pub current_origin: String,
    /// Origin named in the proposed specification.
    pub requested_origin: String,
    /// Whether origin changes relative to current mission scope.
    pub origin_changed: bool,
    /// Path prefixes requested by the specification.
    pub requested_path_prefixes: Vec<String>,
}

/// Structured Level 3 authorisation request presented to the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    /// Opaque approval identifier.
    pub approval_id: String,
    /// Originating `AcquisitionIntent` identifier.
    pub intent_id: String,
    /// Optional originating hypothesis identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    /// Canonical, bounded specification (executable parameters only).
    pub spec: ApprovalSpec,
    /// SHA-256 hex over canonical JSON of `spec`.
    pub spec_sha256: String,
    /// Rust-computed scope diff shown to operator.
    pub scope_diff: ScopeDiff,
    /// Optional free-text model appeal — displayed as context only, never hashed
    /// into `spec_sha256` and never parsed as executable parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_note: Option<String>,
    /// Creation timestamp (Unix seconds supplied by orchestrator clock).
    pub created_at_unix_secs: u64,
}

impl ApprovalRequest {
    /// Builds a request after canonicalising `spec` and hashing canonical spec JSON.
    ///
    /// # Errors
    ///
    /// Returns `ApprovalError::InvalidSpec` if `spec` fails validation.
    pub fn new(
        intent_id: &str,
        hypothesis_id: Option<String>,
        spec: &ApprovalSpec,
        current_origin: &str,
        context_note: Option<&str>,
        now_unix: u64,
    ) -> Result<Self, ApprovalError> {
        let seq = REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let canon = spec.canonicalised()?;
        let spec_sha256 = super::hash::approval_spec_sha256(&canon)?;
        let approval_id = format!(
            "appr-{}",
            &super::hash::sha256_hex_bytes(
                format!("{spec_sha256}:{intent_id}:{now_unix}:{seq}").as_bytes()
            )[..16]
        );
        let current_norm = url::Url::parse(current_origin).ok().map_or_else(
            || current_origin.to_owned(),
            |u| u.origin().ascii_serialization(),
        );
        let scope_diff = ScopeDiff {
            origin_changed: current_norm != canon.origin,
            current_origin: current_norm,
            requested_origin: canon.origin.clone(),
            requested_path_prefixes: canon.path_prefixes.clone(),
        };
        Ok(Self {
            approval_id,
            intent_id: intent_id.to_owned(),
            hypothesis_id,
            spec: canon,
            spec_sha256,
            scope_diff,
            context_note: context_note.map(|n| n.chars().take(2000).collect()),
            created_at_unix_secs: now_unix,
        })
    }

    /// Recomputes SHA-256 over the currently stored `spec` to detect tampering.
    #[must_use]
    pub fn recomputed_spec_sha256(&self) -> String {
        super::hash::sha256_canonical_json(
            &serde_json::to_value(&self.spec).unwrap_or_else(|_| serde_json::json!({})),
        )
    }
}

/// Operator decision outcome (`approved` or `rejected` in JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DecisionOutcome {
    /// Operator approved the exact specification.
    Approved,
    /// Operator rejected the specification.
    Rejected,
}

/// Typed, attributed and auditable human decision (ADR 0056 rule 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperatorDecision {
    /// Opaque decision identifier.
    pub decision_id: String,
    /// `ApprovalRequest` identifier this decision answers.
    pub approval_id: String,
    /// Originating intent identifier.
    pub intent_id: String,
    /// Hash of the exact rendered specification acted upon.
    pub approved_spec_sha256: String,
    /// Attributed principal (username, local operator ID or chat user ID).
    pub actor_principal: String,
    /// Decision timestamp in Unix seconds.
    pub decided_at_unix_secs: i64,
    /// Approved or rejected.
    pub outcome: DecisionOutcome,
    /// Optional operator note (context only, not executable parameters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Error in approval creation, recording, verification or execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    /// Specification failed bounds or canonicalisation validation.
    #[error("invalid approval specification: {0}")]
    InvalidSpec(String),
    /// Unknown approval identifier.
    #[error("unknown approval_id `{0}`")]
    UnknownApproval(String),
    /// Approval request was cancelled and cannot be decided or resumed.
    #[error("approval request is cancelled; resuming never auto-approves")]
    RequestCancelled,
    /// Operator principal string is empty or contains control characters.
    #[error("operator principal must be 1..=128 non-control characters")]
    InvalidPrincipal,
    /// Decision outcome is `Rejected`, not `Approved`.
    #[error("operator rejected this specification")]
    OperatorRejected,
    /// Decision does not belong to this approval, intent or exact spec hash.
    #[error("decision does not match approval, intent or exact specification hash")]
    DecisionMismatch,
    /// Stored spec was tampered with and no longer hashes to `spec_sha256`.
    #[error("stored approval specification hash integrity check failed")]
    SpecIntegrityFailure,
    /// Execution URL or method failed `TargetPolicy`.
    #[error("TargetPolicy refused approved execution: {0}")]
    PolicyRefused(String),
    /// Execution URL falls outside the exact approved origin/path prefixes.
    #[error("execution target is outside the exact approved origin or path prefixes")]
    OutsideApprovedScope,
    /// Execution budget or request cap would be exceeded.
    #[error("approved execution exceeds budget or request cap: {0}")]
    BudgetExceeded(String),
    /// Action type's mutating execution engine is not wired for direct execution.
    #[error("approved action requires its dedicated engine and was not executed: {0}")]
    DedicatedEngineRequired(&'static str),
    /// Intent is not currently in an executable approved state.
    #[error("intent is not authorised to execute this approval")]
    IntentNotAuthorised,
}

/// Loop guard kind that stopped or warned on a call pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoopGuardKind {
    /// Three identical `(tool_id, sha256(args))` returning same error class.
    FailureLoop,
    /// Three identical results with sleeps interleaved.
    PollLoop,
    /// Semantic outcome fingerprint unchanged at tier 3 threshold (30).
    Stagnant,
}

/// Budget pool class an intent's rung spends from.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BudgetClass {
    /// Offline reads over retained evidence (spend LLM token budget only).
    #[default]
    Offline,
    /// Level 1 HTTP follow-up pool.
    FollowUp,
    /// Level 2 (and approved Level 3) deep budget pool.
    Deep,
}

/// Live operator control command delivered into a running investigation loop (ADR 0056).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorCommand {
    /// Attributed human decision answering a pending Level 3 `ApprovalRequest`.
    ApprovalDecision {
        /// Identifier of the pending approval request.
        approval_id: String,
        /// Attributed operator principal name.
        principal: String,
        /// Approved or rejected outcome.
        outcome: DecisionOutcome,
        /// Optional operator note (context only, never executable parameters).
        note: Option<String>,
        /// Decision timestamp in Unix seconds.
        decided_at_unix_secs: i64,
    },
    /// Non-destructive steering command targeting a queued or blocked acquisition intent.
    Steer(crate::investigation::acquisition::SteeringAction),
}
