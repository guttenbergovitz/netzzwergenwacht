//! Interactive elements, application state, interaction traces, geometry and accessibility nodes.

use crate::domain::{
    AccessibilityNodeObs, ApplicationStateSnapshot, CandidateJourneyScenario, CookieSameSiteMode,
    ElementGeometryObs, EvidenceRef, EvidenceSnapshot, EvidenceSource, InteractionActionKind,
    InteractionProbePolicy, InteractionTraceStep, InteractiveElementObs, WebStorageArea,
};
use serde::Serialize;

use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;
use super::source_diff::InteractiveElementFilter;
use super::{EvidenceQueryStatus, PAGE_SIZE};

/// Paginated offline view over [`crate::domain::BrowserEvidence::interactive_inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InteractiveElementsQueryPage<'a> {
    /// Availability status of the interactive element inventory collector.
    pub status: EvidenceQueryStatus,
    /// Total elements matching the filter.
    pub total_matching: usize,
    /// Current page of matching interactive elements (capped at [`PAGE_SIZE`]).
    pub elements: Vec<&'a InteractiveElementObs>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
    /// Whether the collector cap (`256`) truncated additional elements.
    pub truncated: bool,
}

/// Queries up to [`PAGE_SIZE`] interactive elements from [`EvidenceSnapshot`].
#[must_use]
pub fn query_interactive_elements<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &InteractiveElementFilter,
    offset: usize,
) -> InteractiveElementsQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return InteractiveElementsQueryPage {
                status,
                total_matching: 0,
                elements: Vec::new(),
                next_offset: None,
                truncated: false,
            };
        }
    };

    let Some(inv) = browser.interactive_inventory.as_ref() else {
        return InteractiveElementsQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "interactive element inventory was not captured".to_owned(),
            },
            total_matching: 0,
            elements: Vec::new(),
            next_offset: None,
            truncated: false,
        };
    };

    let matching: Vec<&'a InteractiveElementObs> = inv
        .elements
        .iter()
        .filter(|el| {
            filter
                .functional_kind
                .is_none_or(|k| el.functional_kind == k)
                && filter.safety_class.is_none_or(|s| el.safety_class == s)
                && filter.visible.is_none_or(|v| el.visible == v)
                && (!filter.only_unnamed || !el.name_present)
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    InteractiveElementsQueryPage {
        status,
        total_matching,
        elements: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
        truncated: inv.limits.elements_truncated,
    }
}

pub(crate) fn interactive_elements_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "interactive elements unavailable".to_owned();
    };
    let page = query_interactive_elements(snapshot, &InteractiveElementFilter::default(), 0);
    serialize_prompt_context(&page, "interactive elements unavailable")
}

pub(crate) fn cited_interactive_element_refs(
    snapshot: &EvidenceSnapshot,
    nodes: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_interactive_elements(snapshot, &InteractiveElementFilter::default(), 0);
    let mut allowed: Vec<u32> = page
        .elements
        .iter()
        .filter(|el| nodes.contains(&el.node))
        .map(|el| el.node)
        .collect();
    allowed.sort_unstable();
    allowed.dedup();
    allowed
        .into_iter()
        .filter_map(|node| {
            page.elements.iter().find(|el| el.node == node).map(|el| {
                EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!(
                        "interactive-element={}:tag={}:kind={:?}",
                        el.node, el.tag, el.functional_kind
                    ),
                )
            })
        })
        .collect()
}

/// Offline view over [`crate::domain::BrowserEvidence::application_state`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationStateQueryPage<'a> {
    /// Availability status of the application state collector.
    pub status: EvidenceQueryStatus,
    /// Captured application state snapshot, if available.
    pub state: Option<&'a ApplicationStateSnapshot>,
}

/// Queries the captured application state snapshot without starting a browser.
#[must_use]
pub fn query_application_state(snapshot: &EvidenceSnapshot) -> ApplicationStateQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return ApplicationStateQueryPage {
                status,
                state: None,
            };
        }
    };
    let Some(state) = browser.application_state.as_ref() else {
        return ApplicationStateQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "application state snapshot was not captured".to_owned(),
            },
            state: None,
        };
    };
    ApplicationStateQueryPage {
        status,
        state: Some(state),
    }
}

pub(crate) fn application_state_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "application state unavailable".to_owned();
    };
    let page = query_application_state(snapshot);
    serialize_prompt_context(&page, "application state unavailable")
}

pub(crate) fn cited_application_state_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_application_state(snapshot);
    let Some(state) = page.state else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "application-state:ready={}:dialogs={}:invalid={}",
            state.document_ready_state, state.active_dialog_count, state.invalid_input_count
        ),
    )]
}

/// Filter predicates for [`query_interaction_trace`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InteractionStepFilter {
    /// Match only steps of a specific action kind.
    pub action: Option<InteractionActionKind>,
    /// Match only steps where a state change or runtime error was observed in the window.
    ///
    /// Selection is an observation of co-occurrence within the probe window, not
    /// a claim that the action caused the change.
    pub only_state_changing: bool,
}

/// Type alias for interaction trace filter.
pub type InteractionTraceFilter = InteractionStepFilter;

/// Paginated offline view over [`crate::domain::BrowserEvidence::user_journey_trace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InteractionTraceQueryPage<'a> {
    /// Availability status of the user journey interaction trace collector.
    pub status: EvidenceQueryStatus,
    /// Candidate scenarios discovered from the interactive inventory.
    pub candidate_scenarios: &'a [CandidateJourneyScenario],
    /// Total trace steps matching the filter.
    pub total_matching: usize,
    /// Current page of interaction trace steps (capped at [`PAGE_SIZE`]).
    pub steps: Vec<&'a InteractionTraceStep>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
    /// Whether the 16-step cap truncated additional steps.
    pub truncated: bool,
    /// Safety classification of the probes that produced these steps.
    pub probe_policy: InteractionProbePolicy,
    /// Whether network activity was suppressed while probing.
    ///
    /// `false` means the steps observed live application behaviour and must not be
    /// presented as an isolated scenario.
    pub network_requests_suppressed: bool,
}

/// Queries the bounded read-only interaction trace from [`EvidenceSnapshot`].
#[must_use]
pub fn query_interaction_trace<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &InteractionStepFilter,
    offset: usize,
) -> InteractionTraceQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return InteractionTraceQueryPage {
                status,
                candidate_scenarios: &[],
                total_matching: 0,
                steps: Vec::new(),
                next_offset: None,
                truncated: false,
                probe_policy: InteractionProbePolicy::PassiveOnly,
                network_requests_suppressed: false,
            };
        }
    };
    let Some(trace) = browser.user_journey_trace.as_ref() else {
        return InteractionTraceQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "user journey interaction trace was not captured".to_owned(),
            },
            candidate_scenarios: &[],
            total_matching: 0,
            steps: Vec::new(),
            next_offset: None,
            truncated: false,
            probe_policy: InteractionProbePolicy::PassiveOnly,
            network_requests_suppressed: false,
        };
    };

    let matching: Vec<&'a InteractionTraceStep> = trace
        .steps
        .iter()
        .filter(|s| {
            filter.action.is_none_or(|a| s.action == a)
                && (!filter.only_state_changing
                    || s.state_changed
                    || s.focus_changed
                    || s.expanded_changed
                    || s.dialog_changed
                    || s.dom_fingerprint_changed
                    || s.runtime_errors_observed_in_window.is_some_and(|n| n > 0))
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    InteractionTraceQueryPage {
        status,
        candidate_scenarios: &trace.candidate_scenarios,
        total_matching,
        steps: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
        truncated: trace.truncated,
        probe_policy: trace.probe_policy,
        network_requests_suppressed: trace.network_requests_suppressed,
    }
}

pub(crate) fn interaction_trace_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "interaction trace unavailable".to_owned();
    };
    let page = query_interaction_trace(snapshot, &InteractionStepFilter::default(), 0);
    serialize_prompt_context(&page, "interaction trace unavailable")
}

pub(crate) fn cited_interaction_step_refs(
    snapshot: &EvidenceSnapshot,
    steps: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_interaction_trace(snapshot, &InteractionStepFilter::default(), 0);
    page.steps
        .iter()
        .filter(|s| steps.contains(&s.step_index))
        .map(|s| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("interaction-step={}:action={:?}", s.step_index, s.action),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-C: Presentation & Accessibility (Element Geometry & AX Nodes)
// ============================================================================

/// Filter predicates for [`query_element_geometry`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElementGeometryFilter {
    /// Match only elements whose content is clipped by overflow.
    pub only_clipped: bool,
    /// Match only elements occluded at their centre point by another element.
    pub only_occluded: bool,
    /// Match only elements with horizontal overflow (`horizontal_overflow_px > 0`).
    pub only_horizontal_overflow: bool,
}

/// Paginated offline view over [`crate::domain::BrowserEvidence::visual_geometry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElementGeometryQueryPage<'a> {
    /// Availability status of the visual geometry collector.
    pub status: EvidenceQueryStatus,
    /// Viewport width in CSS pixels.
    pub viewport_width: u32,
    /// Viewport height in CSS pixels.
    pub viewport_height: u32,
    /// Total elements matching the filter.
    pub total_matching: usize,
    /// Current page of matching element geometry records (capped at [`PAGE_SIZE`]).
    pub elements: Vec<&'a ElementGeometryObs>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
    /// Whether the 256-element cap truncated additional elements.
    pub truncated: bool,
}

/// Queries up to [`PAGE_SIZE`] element geometry records from [`EvidenceSnapshot`].
#[must_use]
pub fn query_element_geometry<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &ElementGeometryFilter,
    offset: usize,
) -> ElementGeometryQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return ElementGeometryQueryPage {
                status,
                viewport_width: 0,
                viewport_height: 0,
                total_matching: 0,
                elements: Vec::new(),
                next_offset: None,
                truncated: false,
            };
        }
    };
    let Some(geom) = browser.visual_geometry.as_ref() else {
        return ElementGeometryQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "visual geometry inventory was not captured".to_owned(),
            },
            viewport_width: 0,
            viewport_height: 0,
            total_matching: 0,
            elements: Vec::new(),
            next_offset: None,
            truncated: false,
        };
    };

    let matching: Vec<&'a ElementGeometryObs> = geom
        .elements
        .iter()
        .filter(|el| {
            (!filter.only_clipped || el.clipped_by_overflow)
                && (!filter.only_occluded || el.occluded_at_center)
                && (!filter.only_horizontal_overflow || el.horizontal_overflow_px > 0)
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    ElementGeometryQueryPage {
        status,
        viewport_width: geom.viewport_width,
        viewport_height: geom.viewport_height,
        total_matching,
        elements: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
        truncated: geom.limits.elements_truncated,
    }
}

pub(crate) fn element_geometry_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "element geometry unavailable".to_owned();
    };
    let page = query_element_geometry(snapshot, &ElementGeometryFilter::default(), 0);
    serialize_prompt_context(&page, "element geometry unavailable")
}

pub(crate) fn cited_element_geometry_refs(
    snapshot: &EvidenceSnapshot,
    nodes: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_element_geometry(snapshot, &ElementGeometryFilter::default(), 0);
    page.elements
        .iter()
        .filter(|el| nodes.contains(&el.node))
        .map(|el| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("geometry-element={}:tag={}", el.node, el.tag),
            )
        })
        .collect()
}

/// Filter predicates for [`query_accessibility_nodes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessibilityNodeFilter<'a> {
    /// Case-insensitive exact match on AX role (`button`, `link`, `dialog`, etc.).
    pub role: Option<&'a str>,
    /// Match only interactive AX nodes.
    pub only_interactive: bool,
    /// Match only interactive AX nodes lacking an accessible name (`interactive && !name_present`).
    pub only_unnamed_interactive: bool,
    /// Match only focusable AX nodes inside an ignored subtree (`ignored && focusable`).
    pub only_ignored_focusable: bool,
}

/// Paginated offline view over [`crate::domain::BrowserEvidence::ax_node_inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessibilityNodesQueryPage<'a> {
    /// Availability status of the accessibility node inventory collector.
    pub status: EvidenceQueryStatus,
    /// Total AX nodes matching the filter.
    pub total_matching: usize,
    /// Current page of matching AX nodes (capped at [`PAGE_SIZE`]).
    pub nodes: Vec<&'a AccessibilityNodeObs>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
    /// Whether the 256-node cap truncated additional AX nodes.
    pub truncated: bool,
}

/// Queries up to [`PAGE_SIZE`] Accessibility (`AX`) tree nodes from [`EvidenceSnapshot`].
#[must_use]
pub fn query_accessibility_nodes<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &AccessibilityNodeFilter<'_>,
    offset: usize,
) -> AccessibilityNodesQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return AccessibilityNodesQueryPage {
                status,
                total_matching: 0,
                nodes: Vec::new(),
                next_offset: None,
                truncated: false,
            };
        }
    };
    let Some(ax) = browser.ax_node_inventory.as_ref() else {
        return AccessibilityNodesQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "accessibility node inventory was not captured".to_owned(),
            },
            total_matching: 0,
            nodes: Vec::new(),
            next_offset: None,
            truncated: false,
        };
    };

    let matching: Vec<&'a AccessibilityNodeObs> = ax
        .nodes
        .iter()
        .filter(|n| {
            filter.role.is_none_or(|r| n.role.eq_ignore_ascii_case(r))
                && (!filter.only_interactive || n.interactive)
                && (!filter.only_unnamed_interactive || (n.interactive && !n.name_present))
                && (!filter.only_ignored_focusable || (n.ignored && n.focusable))
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    AccessibilityNodesQueryPage {
        status,
        total_matching,
        nodes: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
        truncated: ax.limits.nodes_truncated,
    }
}

pub(crate) fn accessibility_nodes_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "accessibility nodes unavailable".to_owned();
    };
    let page = query_accessibility_nodes(snapshot, &AccessibilityNodeFilter::default(), 0);
    serialize_prompt_context(&page, "accessibility nodes unavailable")
}

pub(crate) fn cited_accessibility_node_refs(
    snapshot: &EvidenceSnapshot,
    indices: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_accessibility_nodes(snapshot, &AccessibilityNodeFilter::default(), 0);
    page.nodes
        .iter()
        .filter(|n| indices.contains(&n.node_index))
        .map(|n| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("ax-node={}:role={}", n.node_index, n.role),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-D: Security, Privacy, Third-Party Capability & Anti-Bot Challenge
// ============================================================================

/// Filter predicates for [`super::query_storage_and_cookies`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageCookieFilter {
    /// Match only third-party cookies.
    pub only_third_party_cookies: bool,
    /// Match only cookies missing `Secure` or `HttpOnly`.
    pub only_insecure_cookies: bool,
    /// Match only cookies with a specific `SameSite` policy.
    pub same_site: Option<CookieSameSiteMode>,
    /// Match only storage keys from a specific Web Storage area.
    pub storage_area: Option<WebStorageArea>,
}
