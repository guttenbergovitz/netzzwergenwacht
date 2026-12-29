//! Network resources, runtime errors and the browser outcome summary.

use crate::domain::{
    BrowserEvidence, CollectorOutcome, ConsoleErrorEvent, EvidenceSnapshot, ResourceTimingObs,
};
use crate::investigation::tools::QueryBrowserEvidenceOutput;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::rendered::NetworkResourceFilter;
use super::{DEFAULT_NOT_COLLECTED_REASON, EvidenceQueryStatus, PAGE_SIZE};

/// One bounded page of subresource network observations from [`EvidenceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkResourcesQueryPage<'a> {
    /// Availability and completeness status of browser resource observations.
    pub status: EvidenceQueryStatus,
    /// Whether the underlying collector truncated `BrowserEvidence::resources`.
    pub resources_truncated: bool,
    /// Total number of captured resources matching the filter.
    pub total_matching: usize,
    /// Bounded page of matching resources (at most [`PAGE_SIZE`]).
    pub resources: Vec<&'a ResourceTimingObs>,
    /// Offset of the next matching page, if additional resources remain.
    pub next_offset: Option<usize>,
}

/// Queries up to [`PAGE_SIZE`] captured subresource timing records without starting a browser.
#[must_use]
pub fn query_network_resources<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &NetworkResourceFilter<'_>,
    offset: usize,
) -> NetworkResourcesQueryPage<'a> {
    let (data, mut warnings) = match &snapshot.browser {
        CollectorOutcome::Captured { data } => (data, Vec::new()),
        CollectorOutcome::Partial { data, warnings } => (data, warnings.clone()),
        CollectorOutcome::Failed { error } => {
            return NetworkResourcesQueryPage {
                status: EvidenceQueryStatus::Failed {
                    error: error.clone(),
                },
                resources_truncated: false,
                total_matching: 0,
                resources: Vec::new(),
                next_offset: None,
            };
        }
        CollectorOutcome::Unavailable { reason } => {
            return NetworkResourcesQueryPage {
                status: EvidenceQueryStatus::Unavailable {
                    reason: reason.clone(),
                },
                resources_truncated: false,
                total_matching: 0,
                resources: Vec::new(),
                next_offset: None,
            };
        }
        CollectorOutcome::Skipped { reason } => {
            return NetworkResourcesQueryPage {
                status: EvidenceQueryStatus::Skipped {
                    reason: reason.clone(),
                },
                resources_truncated: false,
                total_matching: 0,
                resources: Vec::new(),
                next_offset: None,
            };
        }
    };

    if data.resources_truncated {
        warnings.push("browser resources list was truncated at collector sampling cap".to_owned());
    }

    let matching: Vec<&'a ResourceTimingObs> = data
        .resources
        .iter()
        .filter(|res| filter.matches(res))
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);
    let status = if warnings.is_empty() {
        EvidenceQueryStatus::Captured
    } else {
        EvidenceQueryStatus::Partial { warnings }
    };

    NetworkResourcesQueryPage {
        status,
        resources_truncated: data.resources_truncated,
        total_matching,
        resources: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
    }
}

/// Filter predicates for [`query_runtime_errors`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeErrorFilter<'a> {
    /// Case-insensitive error kind filter (e.g. `"csp_violation"`, `"uncaught_exception"`).
    pub error_kind: Option<&'a str>,
}

/// One bounded page of browser console/runtime error observations from [`EvidenceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeErrorsQueryPage<'a> {
    /// Availability and completeness status of browser runtime error observations.
    pub status: EvidenceQueryStatus,
    /// Total number of console error events matching the filter.
    pub total_matching: usize,
    /// Bounded page of matching console error events (at most [`PAGE_SIZE`]).
    pub console_errors: Vec<&'a ConsoleErrorEvent>,
    /// Total failed subresource requests observed in `BrowserEvidence::failed_requests`.
    pub failed_requests_count: usize,
    /// Total hydration mismatch errors observed in `BrowserEvidence::hydration_errors`.
    pub hydration_errors_count: usize,
    /// Offset of the next matching page, if additional console errors remain.
    pub next_offset: Option<usize>,
}

/// Queries up to [`PAGE_SIZE`] captured browser console/runtime errors without starting a browser.
#[must_use]
pub fn query_runtime_errors<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &RuntimeErrorFilter<'_>,
    offset: usize,
) -> RuntimeErrorsQueryPage<'a> {
    let (data, warnings) = match &snapshot.browser {
        CollectorOutcome::Captured { data } => (data, Vec::new()),
        CollectorOutcome::Partial { data, warnings } => (data, warnings.clone()),
        CollectorOutcome::Failed { error } => {
            return RuntimeErrorsQueryPage {
                status: EvidenceQueryStatus::Failed {
                    error: error.clone(),
                },
                total_matching: 0,
                console_errors: Vec::new(),
                failed_requests_count: 0,
                hydration_errors_count: 0,
                next_offset: None,
            };
        }
        CollectorOutcome::Unavailable { reason } => {
            return RuntimeErrorsQueryPage {
                status: EvidenceQueryStatus::Unavailable {
                    reason: reason.clone(),
                },
                total_matching: 0,
                console_errors: Vec::new(),
                failed_requests_count: 0,
                hydration_errors_count: 0,
                next_offset: None,
            };
        }
        CollectorOutcome::Skipped { reason } => {
            return RuntimeErrorsQueryPage {
                status: EvidenceQueryStatus::Skipped {
                    reason: reason.clone(),
                },
                total_matching: 0,
                console_errors: Vec::new(),
                failed_requests_count: 0,
                hydration_errors_count: 0,
                next_offset: None,
            };
        }
    };

    let matching: Vec<&'a ConsoleErrorEvent> = data
        .console_errors
        .iter()
        .filter(|err| filter.matches(err))
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);
    let status = if warnings.is_empty() {
        EvidenceQueryStatus::Captured
    } else {
        EvidenceQueryStatus::Partial { warnings }
    };

    RuntimeErrorsQueryPage {
        status,
        total_matching,
        console_errors: matching[start..end].to_vec(),
        failed_requests_count: data.failed_requests.len(),
        hydration_errors_count: data.hydration_errors.len(),
        next_offset: (end < total_matching).then_some(end),
    }
}

/// Summarises a [`CollectorOutcome<BrowserEvidence>`] into [`QueryBrowserEvidenceOutput`].
///
/// Shared between offline snapshot queries and live `QueryBrowserEvidenceTool`
/// executions so waterfall, third-party host, and runtime-error aggregations stay
/// identical.
#[must_use]
pub fn summarise_browser_outcome(
    outcome: &CollectorOutcome<BrowserEvidence>,
) -> QueryBrowserEvidenceOutput {
    let (status, detail) = outcome.status_summary();
    let warnings = detail.into_iter().collect();

    let Some(data) = (match outcome {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => Some(data),
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    }) else {
        return QueryBrowserEvidenceOutput {
            collection_status: status.as_str().to_owned(),
            warnings,
            resource_count: 0,
            resources_truncated: false,
            total_transfer_bytes: None,
            third_party_hosts: Vec::new(),
            runtime_error_counts: BTreeMap::new(),
            slowest_resources: Vec::new(),
        };
    };

    let page_host = url::Url::parse(&data.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    let mut third_party_hosts = BTreeSet::new();
    let mut total_transfer_bytes = Some(0_u64);
    for res in &data.resources {
        total_transfer_bytes = match (total_transfer_bytes, res.transfer_size) {
            (Some(total), Some(transfer)) => Some(total.saturating_add(transfer)),
            _ => None,
        };
        if let Ok(u) = url::Url::parse(&res.url)
            && let Some(h) = u.host_str().map(str::to_ascii_lowercase)
            && page_host.as_deref() != Some(h.as_str())
        {
            third_party_hosts.insert(h);
        }
    }

    let mut runtime_error_counts = BTreeMap::new();
    for err in &data.console_errors {
        let kind = err.error_kind.clone().unwrap_or_else(|| err.level.clone());
        *runtime_error_counts.entry(kind).or_insert(0) += 1;
    }

    let mut slowest: Vec<_> = data
        .resources
        .iter()
        .filter(|res| res.duration_ms.is_some())
        .cloned()
        .collect();
    slowest.sort_by_key(|resource| Reverse(resource.duration_ms));
    slowest.truncate(10);

    QueryBrowserEvidenceOutput {
        collection_status: status.as_str().to_owned(),
        warnings,
        resource_count: data.resources.len(),
        resources_truncated: data.resources_truncated,
        total_transfer_bytes,
        third_party_hosts: third_party_hosts.into_iter().collect(),
        runtime_error_counts,
        slowest_resources: slowest,
    }
}

/// Builds a [`QueryBrowserEvidenceOutput`] directly from `snapshot` when browser
/// collection has already been attempted or explicitly skipped by policy.
///
/// Returns `None` only when `snapshot.browser` is still in its initial default
/// `CollectorOutcome::Skipped { reason: "not collected" }` state.
#[must_use]
pub fn query_browser_evidence_from_snapshot(
    snapshot: &EvidenceSnapshot,
) -> Option<QueryBrowserEvidenceOutput> {
    if matches!(
        &snapshot.browser,
        CollectorOutcome::Skipped { reason } if reason == DEFAULT_NOT_COLLECTED_REASON
    ) {
        return None;
    }
    Some(summarise_browser_outcome(&snapshot.browser))
}

pub(super) fn extract_browser_with_status(
    snapshot: &EvidenceSnapshot,
) -> Result<(&BrowserEvidence, EvidenceQueryStatus), EvidenceQueryStatus> {
    match &snapshot.browser {
        CollectorOutcome::Captured { data } => Ok((data, EvidenceQueryStatus::Captured)),
        CollectorOutcome::Partial { data, warnings } => Ok((
            data,
            EvidenceQueryStatus::Partial {
                warnings: warnings.clone(),
            },
        )),
        CollectorOutcome::Failed { error } => Err(EvidenceQueryStatus::Failed {
            error: error.clone(),
        }),
        CollectorOutcome::Unavailable { reason } => Err(EvidenceQueryStatus::Unavailable {
            reason: reason.clone(),
        }),
        CollectorOutcome::Skipped { reason } => Err(EvidenceQueryStatus::Skipped {
            reason: reason.clone(),
        }),
    }
}

pub(super) fn serialize_prompt_context<T: Serialize>(value: &T, fallback: &str) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| fallback.to_owned())
        .replace('<', "\\u003c")
}

// ============================================================================
// Wave IV-A2.3: Source HTML vs Rendered DOM Structural Comparison
// ============================================================================

/// High-level rendering architecture classification comparing raw HTTP HTML and rendered DOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceVsRenderedClassification {
    /// Source HTML and rendered DOM have closely aligned block and word counts.
    ServerRenderedParity,
    /// Source HTML is a minimal shell; primary content appears only after client execution.
    ClientRenderedShell,
    /// Server-rendered HTML is significantly augmented by client-side DOM hydration.
    HybridClientAugmented,
    /// Source HTML contains content that was removed, collapsed, or hidden in the rendered DOM.
    RenderedContentReducedOrHidden,
    /// Neither source nor rendered blocks contained primary textual content.
    EmptyOrNonTextual,
}
