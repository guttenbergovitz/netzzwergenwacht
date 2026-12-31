//! Typed acquisition requests, intent lifecycle and observation records (ADR 0055).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use super::super::escalation::ApprovalSpec;
use crate::brigade::DwarfId;
use crate::domain::{EvidenceRef, RuleId};

use super::super::CostClass;
use super::super::SafetyTier;
use super::super::escalation::BudgetClass;
use super::super::escalation::{budget_class_for_rung, rung_for_request};

/// Maximum characters accepted in an `HttpUrl` string.
pub const MAX_HTTP_URL_CHARS: usize = 2048;

/// A validated HTTP or HTTPS URL without embedded credentials.
///
/// Validation happens at deserialisation, so malformed URLs, non-HTTP schemes
/// (`file:`, `javascript:`) and `user:pass@` credentials never construct a request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, schemars::JsonSchema)]
#[serde(transparent)]
pub struct HttpUrl(String);

impl HttpUrl {
    /// Parses and validates an HTTP/HTTPS URL without embedded credentials.
    ///
    /// # Errors
    ///
    /// Returns a static reason when `raw` is not a valid URL, exceeds 2048 characters,
    /// uses a non-HTTP(S) scheme, lacks a host or contains URL credentials.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.trim().is_empty() || raw.chars().count() > MAX_HTTP_URL_CHARS {
            return Err("URL must be 1..=2048 characters");
        }
        let url = url::Url::parse(raw).map_err(|_| "URL is not syntactically valid")?;
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err("URL scheme must be http or https");
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err("URL must name a host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("URL must not contain embedded credentials");
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the URL string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for HttpUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Closed typed specification for an offline evidence query over a retained snapshot.
///
/// Only these 23 allowlisted variants exist (`OFFLINE_QUERY_TOOLS`); no unlisted tool
/// identifier or generic JSON parameter blob can be expressed. Unit variants carry no
/// fields, and the three paged variants accept an optional 0-based `offset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "tool", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceQuerySpec {
    /// Browser runtime timeline page.
    QueryBrowserTimeline {
        /// 0-based event offset.
        #[serde(default)]
        offset: usize,
    },
    /// Multi-hop request chains page.
    QueryRequestChains {
        /// 0-based chain offset.
        #[serde(default)]
        offset: usize,
    },
    /// Rendered DOM blocks page.
    QueryRenderedContent {
        /// 0-based block offset.
        #[serde(default)]
        offset: usize,
    },
    /// Failed subresource dependencies.
    QueryFailedDependencies,
    /// Source versus rendered DOM comparison.
    CompareSourceAndRendered,
    /// Interactive elements inventory.
    QueryInteractiveElements,
    /// Application state summary.
    QueryApplicationState,
    /// Interaction trace steps.
    QueryInteractionTrace,
    /// Element geometry measurements.
    QueryElementGeometry,
    /// Accessibility tree nodes.
    QueryAccessibilityNodes,
    /// Storage and cookies observations.
    QueryStorageAndCookies,
    /// Third-party origins summary.
    QueryThirdPartyOrigins,
    /// Security posture observations.
    QuerySecurityPosture,
    /// Security challenge observations.
    QuerySecurityChallenge,
    /// Performance attribution summary.
    QueryPerformanceAttribution,
    /// Media and font inventory.
    QueryMediaAndFonts,
    /// Indexability and authority signals.
    QueryIndexabilityAuthority,
    /// Structured data blocks.
    QueryStructuredData,
    /// Responsive layout comparison.
    QueryResponsiveComparison,
    /// Link graph and form endpoints.
    QueryLinkGraph,
    /// Visual artefact summaries.
    QueryVisualArtifacts,
    /// Service worker lifecycle.
    QueryServiceWorkerLifecycle,
    /// TLS and CAA diagnostics.
    QueryTlsAndCaa,
}

impl EvidenceQuerySpec {
    pub(crate) fn from_tag_and_offset(tool: &str, offset: usize) -> Option<Self> {
        let q = match tool {
            "query_browser_timeline" => Self::QueryBrowserTimeline { offset },
            "query_request_chains" => Self::QueryRequestChains { offset },
            "query_rendered_content" => Self::QueryRenderedContent { offset },
            "query_failed_dependencies" => Self::QueryFailedDependencies,
            "compare_source_and_rendered" => Self::CompareSourceAndRendered,
            "query_interactive_elements" => Self::QueryInteractiveElements,
            "query_application_state" => Self::QueryApplicationState,
            "query_interaction_trace" => Self::QueryInteractionTrace,
            "query_element_geometry" => Self::QueryElementGeometry,
            "query_accessibility_nodes" => Self::QueryAccessibilityNodes,
            "query_storage_and_cookies" => Self::QueryStorageAndCookies,
            "query_third_party_origins" => Self::QueryThirdPartyOrigins,
            "query_security_posture" => Self::QuerySecurityPosture,
            "query_security_challenge" => Self::QuerySecurityChallenge,
            "query_performance_attribution" => Self::QueryPerformanceAttribution,
            "query_media_and_fonts" => Self::QueryMediaAndFonts,
            "query_indexability_authority" => Self::QueryIndexabilityAuthority,
            "query_structured_data" => Self::QueryStructuredData,
            "query_responsive_comparison" => Self::QueryResponsiveComparison,
            "query_link_graph" => Self::QueryLinkGraph,
            "query_visual_artifacts" => Self::QueryVisualArtifacts,
            "query_service_worker_lifecycle" => Self::QueryServiceWorkerLifecycle,
            "query_tls_and_caa" => Self::QueryTlsAndCaa,
            _ => return None,
        };
        Some(q)
    }
}

impl<'de> Deserialize<'de> for EvidenceQuerySpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Serde's internally-tagged visitor ignores extra keys on unit variants;
        // enforce an explicit per-variant key allowlist before constructing the enum.
        let value = serde_json::Value::deserialize(deserializer)?;
        let obj = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("evidence query spec must be a JSON object"))?;
        let tool = obj
            .get("tool")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                serde::de::Error::custom("evidence query spec requires a string `tool` tag")
            })?;
        let paged = matches!(
            tool,
            "query_browser_timeline" | "query_request_chains" | "query_rendered_content"
        );
        for key in obj.keys() {
            let allowed = key == "tool" || (paged && key == "offset");
            if !allowed {
                return Err(serde::de::Error::custom(format!(
                    "unknown field `{key}` in evidence query spec for `{tool}`"
                )));
            }
        }
        let offset = obj
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        if obj.contains_key("offset") && !obj["offset"].is_u64() {
            return Err(serde::de::Error::custom(
                "`offset` must be a non-negative integer",
            ));
        }
        Self::from_tag_and_offset(tool, offset)
            .ok_or_else(|| serde::de::Error::custom("unlisted offline query tool name"))
    }
}

impl EvidenceQuerySpec {
    /// Canonical offline query tool identifier in `OFFLINE_QUERY_TOOLS`.
    #[must_use]
    pub const fn tool_id(&self) -> &'static str {
        match self {
            Self::QueryBrowserTimeline { .. } => "query_browser_timeline",
            Self::QueryRequestChains { .. } => "query_request_chains",
            Self::QueryRenderedContent { .. } => "query_rendered_content",
            Self::QueryFailedDependencies => "query_failed_dependencies",
            Self::CompareSourceAndRendered => "compare_source_and_rendered",
            Self::QueryInteractiveElements => "query_interactive_elements",
            Self::QueryApplicationState => "query_application_state",
            Self::QueryInteractionTrace => "query_interaction_trace",
            Self::QueryElementGeometry => "query_element_geometry",
            Self::QueryAccessibilityNodes => "query_accessibility_nodes",
            Self::QueryStorageAndCookies => "query_storage_and_cookies",
            Self::QueryThirdPartyOrigins => "query_third_party_origins",
            Self::QuerySecurityPosture => "query_security_posture",
            Self::QuerySecurityChallenge => "query_security_challenge",
            Self::QueryPerformanceAttribution => "query_performance_attribution",
            Self::QueryMediaAndFonts => "query_media_and_fonts",
            Self::QueryIndexabilityAuthority => "query_indexability_authority",
            Self::QueryStructuredData => "query_structured_data",
            Self::QueryResponsiveComparison => "query_responsive_comparison",
            Self::QueryLinkGraph => "query_link_graph",
            Self::QueryVisualArtifacts => "query_visual_artifacts",
            Self::QueryServiceWorkerLifecycle => "query_service_worker_lifecycle",
            Self::QueryTlsAndCaa => "query_tls_and_caa",
        }
    }
}

/// Closed, serde-tagged follow-up work proposal (ADR 0055 rule 1).
///
/// Active probes (`nzw probe`), shell commands, arbitrary scripts and mutating
/// interactions are deliberately absent from this type. They may only be
/// proposed for human authorisation under ADR 0056.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AcquisitionRequest {
    /// Fetch one HTTP observation for an in-scope URL within `TargetPolicy`.
    FetchHttpObservation {
        /// Validated HTTP(S) URL.
        url: HttpUrl,
    },
    /// Render an in-scope URL in the browser with bounded optional instruments.
    RenderPageWithBrowser {
        /// Validated HTTP(S) URL.
        url: HttpUrl,
        /// Also run `axe-core` on the render (requires `axe` instrument).
        #[serde(default)]
        with_axe: bool,
        /// Also run Lighthouse on the render (requires `lighthouse` instrument).
        #[serde(default)]
        with_lighthouse: bool,
    },
    /// Run an allowlisted offline evidence query over the retained snapshot.
    RunDiagnosticQuery {
        /// Closed typed query specification (no network I/O).
        query: EvidenceQuerySpec,
    },
    /// Compare the current report with an orchestrator-retained baseline run.
    CompareWithRetainedRun {
        /// Safe opaque run reference (alphanumeric, `-` or `_`; no path separators).
        baseline_run_id: String,
        /// Maximum list entries retained in the diff observation (default 20, cap 100).
        #[serde(default)]
        max_pages: Option<u32>,
    },
    /// Request for human authorisation of a Level 3 action (ADR 0056).
    ///
    /// Never executed directly: moves intent to `Blocked` with an `ApprovalRequest`.
    RequestL3Approval {
        /// Concrete, bounded specification for operator review.
        spec: ApprovalSpec,
        /// Optional model context appeal (never hashed into approved spec hash).
        #[serde(default)]
        context_note: Option<String>,
    },
}

/// Estimated resource demand used to admit an intent against follow-up budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CostEstimate {
    /// Estimated wall time for the follow-up operation.
    pub wall_time: std::time::Duration,
    /// New pages acquired from the network.
    pub pages: usize,
    /// Browser render sessions started.
    pub browser_renders: usize,
}

impl AcquisitionRequest {
    /// Shared cost class of this request (reuses ADR 0060 `CostClass`).
    #[must_use]
    pub const fn cost_class(&self) -> CostClass {
        match self {
            Self::FetchHttpObservation { .. } => CostClass::Medium,
            Self::RenderPageWithBrowser { .. } | Self::RequestL3Approval { .. } => CostClass::High,
            Self::RunDiagnosticQuery { .. } | Self::CompareWithRetainedRun { .. } => CostClass::Low,
        }
    }

    /// Conservative resource estimate used by admission control.
    #[must_use]
    pub fn estimate(&self) -> CostEstimate {
        match self {
            Self::FetchHttpObservation { .. } => CostEstimate {
                wall_time: std::time::Duration::from_secs(15),
                pages: 1,
                browser_renders: 0,
            },
            Self::RenderPageWithBrowser {
                with_lighthouse, ..
            } => CostEstimate {
                wall_time: std::time::Duration::from_secs(30),
                pages: 1,
                browser_renders: 1 + usize::from(*with_lighthouse),
            },
            Self::RunDiagnosticQuery { .. } | Self::CompareWithRetainedRun { .. } => CostEstimate {
                wall_time: std::time::Duration::from_secs(2),
                pages: 0,
                browser_renders: 0,
            },
            Self::RequestL3Approval { .. } => CostEstimate {
                wall_time: std::time::Duration::ZERO,
                pages: 0,
                browser_renders: 0,
            },
        }
    }

    /// Owning specialist for trace and reporting attribution.
    #[must_use]
    pub const fn dwarf_id(&self) -> DwarfId {
        match self {
            Self::FetchHttpObservation { .. } => DwarfId::Netz,
            Self::RenderPageWithBrowser { .. } => DwarfId::Browser,
            Self::RunDiagnosticQuery { .. } => DwarfId::Kommandant,
            Self::CompareWithRetainedRun { .. } => DwarfId::Dokumentations,
            Self::RequestL3Approval { .. } => DwarfId::Sicherheits,
        }
    }
}

/// Who proposed an acquisition intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "origin", rename_all = "snake_case")]
pub enum IntentOrigin {
    /// Triggered by a deterministic rule (`RuleId`).
    Rule {
        /// Originating rule identifier.
        rule_id: RuleId,
    },
    /// Proposed by `KommandantZwerg` (LLM planner).
    Kommandant,
    /// Submitted or amended by the human operator.
    Human,
}

/// Lifecycle state of an `AcquisitionIntent` (managed only by orchestrator code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntentState {
    /// Accepted proposal awaiting policy/budget validation.
    Proposed,
    /// Passed policy, scope and instrument checks; queued to run.
    Authorised,
    /// Currently executing against backend or retained evidence.
    Running,
    /// Completed with usable observation (set only by orchestrator after execution).
    Satisfied,
    /// Waiting on deeper operator authorisation or external prerequisite.
    Blocked,
    /// Not run because follow-up budget or shared deadline was exhausted.
    Exhausted,
    /// Refused by pure policy/scope/instrument validation before any side effect.
    Rejected,
    /// Cancelled by operator steering or run cancellation before completion.
    Cancelled,
}

impl IntentState {
    /// Whether no further transitions are permitted from this state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Satisfied | Self::Exhausted | Self::Rejected | Self::Cancelled
        )
    }
}

/// Legal lifecycle transitions enforced in Rust (`Proposed` starts via `Authorised`).
#[must_use]
pub const fn can_transition(from: IntentState, to: IntentState) -> bool {
    use IntentState::{
        Authorised, Blocked, Cancelled, Exhausted, Proposed, Rejected, Running, Satisfied,
    };
    matches!(
        (from, to),
        (
            Proposed,
            Authorised | Blocked | Rejected | Exhausted | Cancelled
        ) | (
            Authorised,
            Running | Blocked | Rejected | Exhausted | Cancelled
        ) | (Blocked, Authorised | Rejected | Exhausted | Cancelled)
            | (
                Running,
                Satisfied | Blocked | Exhausted | Rejected | Cancelled
            )
    )
}

/// Typed reason an intent was rejected by the policy gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    /// Target URL refused by `TargetPolicy` (for example private address without permission).
    TargetPolicy,
    /// Target origin is outside the authorised mission `InvestigationScope`.
    OutsideScope,
    /// URL path falls outside mission `allowed_path_prefixes`.
    PathOutsideScope,
    /// Required external instrument (Chromium, axe, Lighthouse) is not installed.
    InstrumentUnavailable,
    /// Required retained snapshot or baseline report is not present.
    BaselineUnavailable,
    /// `baseline_run_id` is not a safe opaque identifier (for example path traversal).
    InvalidBaselineRef,
    /// Other invalid bounded parameter (for example `max_pages = 0`).
    InvalidRequest,
    /// Execution was attempted and failed (distinct from pre-execution gate rejection).
    ExecutionFailed,
    /// Operator rejected the L3 approval request for this intent.
    OperatorRejected,
}

/// Error from an illegal lifecycle transition or version conflict.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    /// Illegal edge in the lifecycle state machine.
    #[error("invalid intent transition from {from:?} to {to:?}")]
    InvalidTransition {
        /// Current state.
        from: IntentState,
        /// Attempted next state.
        to: IntentState,
    },
    /// Attempted steering or transition on an already terminal intent.
    #[error("intent is already terminal in state {0:?}")]
    AlreadyTerminal(IntentState),
    /// Attempted to mutate a currently running intent without cancellation token.
    #[error("intent is currently running; cancel via run cancellation token")]
    AlreadyRunning,
    /// Level 3 intents may only be unblocked by a verified `OperatorDecision`.
    #[error(
        "level 3 intent requires an OperatorDecision with matching spec hash; steering unblock refused"
    )]
    L3ApprovalRequired,
    /// Optimistic-concurrency mismatch: content changed since caller last read it.
    #[error("content version conflict: expected {expected}, actual {actual}")]
    VersionConflict {
        /// Version the caller expected.
        expected: u64,
        /// Current version of the intent.
        actual: u64,
    },
}

/// One tracked unit of follow-up acquisition work (ADR 0055 rule 2).
///
/// `state` is private: external callers read it via [`Self::state`] and mutate it
/// only through `AcquisitionScheduler` orchestrator methods in this module. A model
/// response deserialised into report JSON can never be executed from arbitrary state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AcquisitionIntent {
    /// Opaque deterministic identifier assigned by the scheduler (`acq-0001`, ...).
    pub intent_id: String,
    /// Closed typed work specification.
    pub request: AcquisitionRequest,
    /// Proposer origin (rule, `Kommandant` or human).
    pub origin: IntentOrigin,
    /// Priority (higher runs earlier among `Authorised` intents).
    pub priority: u32,
    /// Shared cost band.
    pub cost_class: CostClass,
    /// Escalation rung L0–L3 (ADR 0056 rule 2).
    #[serde(default)]
    pub rung: SafetyTier,
    /// Budget pool class this intent spends from.
    #[serde(default)]
    pub budget_class: BudgetClass,
    /// Reason when `state` is `Exhausted` (for example `stagnant` or `followup_budget`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhaustion_reason: Option<String>,
    /// Short human/model rationale (not authority to bypass gates).
    pub reason: String,
    /// Evidence references motivating the request.
    #[serde(default)]
    pub originating_evidence: Vec<EvidenceRef>,
    /// Why the intent is `Blocked`, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    /// Typed rejection code, when `state` is `Rejected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<RejectionReason>,
    /// Human-readable rejection detail (never carries secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_detail: Option<String>,
    /// Whether an operator temporarily paused this non-running intent (never bypasses L3 approval).
    #[serde(default)]
    pub paused: bool,
    /// Current lifecycle state (private mutability).
    state: IntentState,
    /// Monotonic content/state revision for non-destructive steering.
    content_version: u64,
}

impl AcquisitionIntent {
    pub(crate) fn new_proposed(
        intent_id: String,
        request: AcquisitionRequest,
        origin: IntentOrigin,
        priority: u32,
        reason: &str,
        originating_evidence: Vec<EvidenceRef>,
    ) -> Self {
        let cost_class = request.cost_class();
        let rung = rung_for_request(&request);
        let budget_class = budget_class_for_rung(rung);
        Self {
            intent_id,
            request,
            origin,
            priority,
            cost_class,
            rung,
            budget_class,
            exhaustion_reason: None,
            reason: reason.chars().take(500).collect(),
            originating_evidence,
            blocked_reason: None,
            rejection_reason: None,
            rejection_detail: None,
            paused: false,
            state: IntentState::Proposed,
            content_version: 1,
        }
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> IntentState {
        self.state
    }

    pub(crate) fn set_exhaustion_reason(&mut self, reason: &str) {
        if self.state == IntentState::Exhausted {
            self.exhaustion_reason = Some(reason.chars().take(160).collect());
        }
    }

    /// Current monotonic content revision.
    #[must_use]
    pub const fn content_version(&self) -> u64 {
        self.content_version
    }

    pub(crate) fn transition(
        &mut self,
        next: IntentState,
        reason: Option<String>,
        rejection: Option<RejectionReason>,
    ) -> Result<(), TransitionError> {
        if self.state.is_terminal() {
            return Err(TransitionError::AlreadyTerminal(self.state));
        }
        if !can_transition(self.state, next) {
            return Err(TransitionError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        self.content_version = self.content_version.saturating_add(1);
        self.blocked_reason = if next == IntentState::Blocked {
            reason.clone()
        } else {
            None
        };
        self.rejection_reason = if next == IntentState::Rejected {
            rejection
        } else {
            None
        };
        self.rejection_detail = if next == IntentState::Rejected {
            reason
        } else {
            None
        };
        if next != IntentState::Exhausted {
            self.exhaustion_reason = None;
        }
        Ok(())
    }

    pub(crate) fn reprioritise(&mut self, priority: u32) -> Result<(), TransitionError> {
        if self.state.is_terminal() {
            return Err(TransitionError::AlreadyTerminal(self.state));
        }
        if self.state == IntentState::Running {
            return Err(TransitionError::AlreadyRunning);
        }
        self.priority = priority;
        self.content_version = self.content_version.saturating_add(1);
        Ok(())
    }

    pub(crate) fn set_paused(&mut self, paused: bool) -> Result<(), TransitionError> {
        if self.state.is_terminal() {
            return Err(TransitionError::AlreadyTerminal(self.state));
        }
        if self.state == IntentState::Running {
            return Err(TransitionError::AlreadyRunning);
        }
        self.paused = paused;
        self.content_version = self.content_version.saturating_add(1);
        Ok(())
    }
}

impl fmt::Display for IntentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_string(self).unwrap_or_else(|_| "\"unknown\"".to_owned());
        f.write_str(s.trim_matches('"'))
    }
}

/// Operator steering action on not-yet-running intents (ADR 0055 rule 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SteeringAction {
    /// Reorder priority of a queued intent (`expected_version` guards races).
    Reprioritise {
        /// Target intent identifier.
        intent_id: String,
        /// New priority value.
        priority: u32,
        /// Expected `content_version` of the intent.
        expected_version: u64,
    },
    /// Cancel a not-yet-running intent.
    Cancel {
        /// Target intent identifier.
        intent_id: String,
        /// Expected `content_version` of the intent.
        expected_version: u64,
    },
    /// Pause a non-running intent without changing its underlying lifecycle state.
    Pause {
        /// Target intent identifier.
        intent_id: String,
        /// Expected `content_version` of the intent.
        expected_version: u64,
    },
    /// Resume a previously paused intent (never unblocks `Blocked` Level 3 intents).
    Resume {
        /// Target intent identifier.
        intent_id: String,
        /// Expected `content_version` of the intent.
        expected_version: u64,
    },
    /// Release a `Blocked` intent back to `Authorised` by explicit human action.
    Unblock {
        /// Target intent identifier.
        intent_id: String,
        /// Expected `content_version` of the intent.
        expected_version: u64,
    },
}

/// One completed or terminal observation record produced by the scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntentObservation {
    /// Source `AcquisitionIntent` identifier.
    pub intent_id: String,
    /// Terminal or interim state when recorded.
    pub state: IntentState,
    /// Short summary for trace and prompt context.
    pub summary: String,
    /// Structured observation payload (bounded to 16 KiB characters), JSON-encoded.
    pub detail_json: String,
    /// Evidence references supporting what was observed (never fabricated on failure).
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceRef>,
    /// Observed HTTP status when the intent fetched HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Wall time spent in execution in milliseconds.
    pub duration_ms: u64,
}
