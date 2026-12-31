//! Views of what the evidence store holds, in the types an interface can use without the engine.
//!
//! Each function copies facts; none of them computes a verdict. A value the store does not hold
//! stays absent.

use nzw_contracts::finding::FindingLifecycleStatus;
use nzw_contracts::workbench::{
    AcceptanceView, BlastRadiusView, CoverageGapView, CoverageView, DomainView, EvidenceView,
    ExcerptView, FindingView, HighlightView, ResourceKindView, ResourceStatusView, ResourceView,
    RunRef, RunSummaryView, ScreenshotDiffKindView, ScreenshotDiffView, ToolStatus, ToolView,
    TopologyRiskSummaryView, VerdictsView, VisualPixelDiffView, WaiverView,
};

use std::collections::HashMap;

use crate::analysis::assessment::domain_for_rule;
use crate::analysis::themes::theme_for_rule;
use crate::config::PolicyEvaluation;
use crate::discovery::{ResourceKind, ResourceObservation, ResourceStatus};
use crate::doctor::{DoctorCheck, DoctorStatus};
use crate::evidence_store::{
    ScreenshotDiffEntry, ScreenshotDiffStatus, StoredCoverage, StoredFinding, StoredRun,
    StoredVerdicts,
};
use crate::remediation::FindingLifecycleState;
use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};

/// A summary of a stored run, with the verdicts it was recorded with when it has any.
pub(super) fn summary(run: &StoredRun, verdicts: Option<&StoredVerdicts>) -> RunSummaryView {
    RunSummaryView {
        run: RunRef(run.run_id.clone()),
        application: run.application.clone(),
        seed_url: crate::domain::redacted_url(&run.seed_url),
        recorded_at_unix_secs: run.recorded_at_unix_secs,
        complete: run.complete,
        discovered_urls: run.discovered_urls,
        overall: verdicts.map(|v| v.assessment.overall_verdict),
        acceptance: verdicts
            .and_then(|v| v.acceptance.as_ref())
            .map(|acceptance| acceptance.outcome),
    }
}

/// The page counts of a stored run.
pub(super) const fn coverage(stored: &StoredCoverage) -> CoverageView {
    CoverageView {
        discovered: stored.discovered_urls,
        fetched: stored.fetched_urls,
        analysed: stored.analysed_urls,
        failed: stored.failed_urls,
        skipped_budget: stored.skipped_budget_urls,
        cancelled: stored.cancelled_urls,
        robots_blocked: stored.robots_blocked_urls,
        complete: stored.complete,
        budget_exhausted: stored.budget_exhausted,
        deadline_reached: stored.deadline_reached,
        cancelled_by_request: stored.cancelled_by_request,
    }
}

/// The verdicts a run was recorded with.
pub(super) fn verdicts(stored: &StoredVerdicts) -> VerdictsView {
    VerdictsView {
        overall: stored.assessment.overall_verdict,
        domains: stored
            .assessment
            .domains
            .iter()
            .map(|d| DomainView {
                domain: d.domain,
                verdict: d.verdict,
                critical_high: d.critical_high_count,
                medium: d.medium_count,
                low_info: d.low_info_count,
                checks_unavailable: d.checks_unavailable,
                rationale: d.rationale.clone(),
            })
            .collect(),
        blockers: stored.assessment.blockers.clone(),
        limitations: stored.assessment.limitations.clone(),
        acceptance: stored.acceptance.as_ref().map(|a| AcceptanceView {
            outcome: a.outcome,
            violations: a.violations.clone(),
            waived_findings: a.waived_findings,
        }),
    }
}

/// How long a cleaned snippet, label or help line may be.
const EXCERPT_TEXT_CHARS: usize = 240;

/// An excerpt as an interface may show it. The text comes from the audited application, so
/// control and bidirectional characters are removed and credentials in the location are
/// redacted, the same cleaning the terminal workbench applies.
///
/// Cleaning can change the snippet, which would move the highlighted span onto the wrong text.
/// The span is kept only when the snippet came through unchanged.
pub(super) fn excerpt(raw: &crate::domain::EvidenceExcerpt) -> ExcerptView {
    let snippet = sanitize_line(&raw.snippet, EXCERPT_TEXT_CHARS);
    let highlight = match (raw.highlight_start, raw.highlight_len) {
        (Some(start), Some(len)) if snippet == raw.snippet => {
            let fits = start
                .checked_add(len)
                .is_some_and(|end| end <= snippet.chars().count());
            fits.then_some(HighlightView { start, len })
        }
        _ => None,
    };
    ExcerptView {
        location: sanitize_url_for_display(&raw.location, 160),
        line: raw.line,
        column: raw.column,
        snippet,
        highlight,
        label: raw
            .label
            .as_deref()
            .map(|text| sanitize_line(text, EXCERPT_TEXT_CHARS)),
        help: raw
            .help
            .as_deref()
            .map(|text| sanitize_line(text, EXCERPT_TEXT_CHARS)),
    }
}

/// Which findings of a run an active waiver suppressed, as the run recorded it.
pub(super) struct Waivers {
    /// Whether the run says which findings were waived. A run evaluated before that was
    /// recorded has a count and no list, and then no finding can be called waived or not.
    pub recorded: bool,
    by_finding: HashMap<(Option<String>, String, String), WaiverView>,
}

impl Waivers {
    /// What the run recorded about waivers, from the policy outcome it was given.
    pub(super) fn of(acceptance: Option<&PolicyEvaluation>) -> Self {
        let Some(policy) = acceptance else {
            // No policy was evaluated, so no waiver could have applied.
            return Self {
                recorded: true,
                by_finding: HashMap::new(),
            };
        };
        let by_finding = policy
            .waived
            .iter()
            .map(|waived| {
                (
                    (
                        waived.page_url.clone(),
                        waived.rule_id.clone(),
                        waived.fingerprint.clone(),
                    ),
                    WaiverView {
                        reason: waived.reason.clone(),
                        expires_at_unix_secs: waived.expires_at_unix_secs,
                    },
                )
            })
            .collect();
        Self {
            recorded: policy.waived_findings == policy.waived.len(),
            by_finding,
        }
    }

    fn covering(&self, stored: &StoredFinding) -> Option<WaiverView> {
        let fingerprint = stored.fingerprint.clone()?;
        self.by_finding
            .get(&(
                Some(stored.page_url.clone()),
                stored.rule_id.clone(),
                fingerprint,
            ))
            .cloned()
    }
}

/// How long a cleaned header value or error may be.
const RESOURCE_TEXT_CHARS: usize = 240;

/// A subresource observation as an interface may show it. Its URL, the headers the audited server
/// sent and the error text come from outside, so they are cleaned like an excerpt is.
pub(super) fn resource(
    observed: ResourceObservation,
    referring_pages: Vec<String>,
    referring_pages_truncated: bool,
) -> ResourceView {
    let clean = |text: String| sanitize_line(&text, RESOURCE_TEXT_CHARS);
    ResourceView {
        url: sanitize_url_for_display(&observed.url, 300),
        kind: match observed.kind {
            ResourceKind::Script => ResourceKindView::Script,
            ResourceKind::Stylesheet => ResourceKindView::Stylesheet,
            ResourceKind::Image => ResourceKindView::Image,
            ResourceKind::Font => ResourceKindView::Font,
            ResourceKind::Manifest => ResourceKindView::Manifest,
        },
        status: match observed.status {
            ResourceStatus::Fetched => ResourceStatusView::Fetched,
            ResourceStatus::Failed => ResourceStatusView::Failed,
            ResourceStatus::SkippedBudget => ResourceStatusView::SkippedBudget,
        },
        http_status: observed.http_status,
        content_type: observed.content_type.map(clean),
        content_encoding: observed.content_encoding.map(clean),
        byte_len: observed.byte_len,
        cache_control: observed.cache_control.map(clean),
        etag_present: observed.etag_present,
        last_modified_present: observed.last_modified_present,
        truncated: observed.truncated,
        error: observed.error.map(clean),
        sniffed_mime: observed.sniffed_mime.map(clean),
        image_dimensions: observed.image_dimensions,
        referring_pages: referring_pages
            .into_iter()
            .map(|page| sanitize_url_for_display(&page, 300))
            .collect(),
        referring_pages_truncated,
    }
}

/// Maps a persisted remediation lifecycle state into the shared contract vocabulary.
pub(super) const fn lifecycle_status(state: FindingLifecycleState) -> FindingLifecycleStatus {
    match state {
        FindingLifecycleState::Open => FindingLifecycleStatus::Open,
        FindingLifecycleState::Claimed => FindingLifecycleStatus::Claimed,
        FindingLifecycleState::FixedPendingVerification => {
            FindingLifecycleStatus::FixedPendingVerification
        }
        FindingLifecycleState::Verified => FindingLifecycleStatus::Verified,
        FindingLifecycleState::Unverified => FindingLifecycleStatus::Unverified,
        FindingLifecycleState::Regressed => FindingLifecycleStatus::Regressed,
        FindingLifecycleState::Waived => FindingLifecycleStatus::Waived,
    }
}

/// Projects ranked coverage gaps, authentication boundaries and highest-impact blast-radius nodes
/// from an [`AssetGraph`](crate::investigation::asset_graph::AssetGraph).
#[must_use]
pub fn topology_risk(
    graph: &crate::investigation::asset_graph::AssetGraph,
) -> TopologyRiskSummaryView {
    use crate::investigation::asset_graph::{AssetNodeKind, kind_label, observation_state_label};
    let overview = graph.overview(12);
    let auth_boundaries = overview
        .counts_by_kind
        .get("auth_boundary")
        .copied()
        .unwrap_or(0);
    let top_gaps = overview
        .coverage_gaps
        .into_iter()
        .map(|gap| CoverageGapView {
            node_id: gap.node_id,
            kind: kind_label(gap.kind).to_owned(),
            state: observation_state_label(gap.state).to_owned(),
            canonical_key: gap.canonical_key,
            reason: gap.reason,
            priority_score: gap.priority_score,
        })
        .collect();
    let mut top_blast_radius: Vec<BlastRadiusView> = graph
        .nodes
        .values()
        .filter(|node| !matches!(node.kind, AssetNodeKind::Origin))
        .map(|node| {
            let blast = graph.blast_radius(&node.node_id, 5);
            BlastRadiusView {
                root_key: node.canonical_key.clone(),
                kind: kind_label(node.kind).to_owned(),
                affected_nodes: blast.affected_nodes,
                affected_endpoints: blast.affected_endpoints,
            }
        })
        .filter(|row| row.affected_nodes > 0)
        .collect();
    top_blast_radius.sort_by(|a, b| {
        b.affected_nodes
            .cmp(&a.affected_nodes)
            .then_with(|| b.affected_endpoints.cmp(&a.affected_endpoints))
            .then_with(|| a.root_key.cmp(&b.root_key))
    });
    top_blast_radius.truncate(8);
    TopologyRiskSummaryView {
        total_nodes: overview.total_nodes,
        total_edges: overview.total_edges,
        auth_boundaries,
        top_gaps,
        top_blast_radius,
    }
}

/// Converts stored screenshot diff entries into shared contract rows for UI comparisons.
pub(super) fn screenshot_diffs(entries: &[ScreenshotDiffEntry]) -> Vec<ScreenshotDiffView> {
    entries
        .iter()
        .map(|entry| {
            let status = match &entry.status {
                ScreenshotDiffStatus::Unchanged { .. } => ScreenshotDiffKindView::Unchanged,
                ScreenshotDiffStatus::Changed {
                    byte_delta,
                    pixel_diff,
                    ..
                } => ScreenshotDiffKindView::Changed {
                    byte_delta: *byte_delta,
                    pixel_diff: pixel_diff.as_ref().map(|d| VisualPixelDiffView {
                        baseline_width: d.baseline_width,
                        baseline_height: d.baseline_height,
                        current_width: d.current_width,
                        current_height: d.current_height,
                        dimensions_changed: d.dimensions_changed,
                        compared_pixels: d.compared_pixels,
                        changed_pixels: d.changed_pixels,
                        changed_ratio_bps: d.changed_ratio_bps,
                        changed_bbox: d.changed_bbox,
                    }),
                },
                ScreenshotDiffStatus::Added { .. } => ScreenshotDiffKindView::Added,
                ScreenshotDiffStatus::MissingInCurrent { .. } => {
                    ScreenshotDiffKindView::MissingInCurrent
                }
            };
            ScreenshotDiffView {
                url: entry.url.clone(),
                viewport_kind: format!("{:?}", entry.viewport_kind).to_lowercase(),
                status,
            }
        })
        .collect()
}

/// A stored finding with the evidence references recorded with it.
pub(super) fn finding(
    stored: StoredFinding,
    waivers: &Waivers,
    lifecycles: &HashMap<String, FindingLifecycleStatus>,
) -> FindingView {
    let lifecycle_state = stored
        .fingerprint
        .as_deref()
        .and_then(|fp| lifecycles.get(fp).copied());
    FindingView {
        waiver: waivers.covering(&stored),
        lifecycle_state,
        domain: domain_for_rule(stored.dwarf_id, &stored.rule_id),
        theme: theme_for_rule(&stored.rule_id),
        finding_index: stored.finding_index,
        page_url: crate::domain::redacted_url(&stored.page_url),
        rule_id: stored.rule_id,
        dwarf: stored.dwarf_id.display_name().to_owned(),
        severity: stored.severity,
        confidence: stored.confidence,
        title: stored.title,
        summary: stored.summary,
        remediation: stored.remediation,
        evidence: stored
            .evidence_refs
            .into_iter()
            .map(|reference| EvidenceView {
                source: match serde_json::to_value(reference.source) {
                    Ok(serde_json::Value::String(name)) => name,
                    _ => String::from("unknown"),
                },
                detail: reference.detail,
                excerpt: reference.excerpt.as_ref().map(excerpt),
            })
            .collect(),
    }
}

/// What an instrument makes possible. A missing one lowers coverage; it never counts as a pass.
fn enables(id: &str) -> &'static str {
    match id {
        "chromium" => {
            "Browser-backed collection: rendered DOM, layout, interaction and runtime errors."
        }
        "node" => "The browser harness that drives Chromium.",
        "axe" => "Rendered accessibility checks with axe-core.",
        "lighthouse" => "Lighthouse performance and best-practice audits.",
        "vnu" => "HTML conformance validation with the Nu HTML Checker.",
        "testssl" => "TLS protocol and cipher enumeration with testssl.sh.",
        _ => "",
    }
}

/// An instrument check, as an interface shows it.
pub(super) fn tool(check: &DoctorCheck) -> ToolView {
    ToolView {
        id: check.id.to_owned(),
        name: check.name.to_owned(),
        status: match check.status {
            DoctorStatus::Ready => ToolStatus::Ready,
            DoctorStatus::Optional => ToolStatus::Optional,
            DoctorStatus::Missing => ToolStatus::Missing,
            DoctorStatus::Unsupported => ToolStatus::Unsupported,
        },
        detail: check.detail.clone(),
        hint: check.hint.clone(),
        enables: enables(check.id).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::EvidenceExcerpt;

    fn raw(snippet: &str, start: Option<usize>, len: Option<usize>) -> EvidenceExcerpt {
        EvidenceExcerpt {
            location: "https://user:pw@example.org/".to_owned(),
            line: Some(4),
            column: Some(9),
            snippet: snippet.to_owned(),
            highlight_start: start,
            highlight_len: len,
            label: Some("missing alt".to_owned()),
            help: None,
        }
    }

    #[test]
    fn a_clean_excerpt_keeps_its_position_and_its_highlighted_span() {
        let view = excerpt(&raw("<img src=a.png>", Some(1), Some(3)));
        assert_eq!(view.snippet, "<img src=a.png>");
        assert_eq!((view.line, view.column), (Some(4), Some(9)));
        assert_eq!(view.highlight, Some(HighlightView { start: 1, len: 3 }));
        assert_eq!(view.label.as_deref(), Some("missing alt"));
        assert!(!view.location.contains("pw"), "{}", view.location);
    }

    #[test]
    fn a_snippet_that_had_to_be_cleaned_loses_a_span_that_would_now_point_at_other_text() {
        let view = excerpt(&raw("<a\u{202E}b>", Some(2), Some(1)));
        assert_eq!(view.snippet, "<ab>", "the bidirectional override is gone");
        assert_eq!(view.highlight, None);
    }

    #[test]
    fn a_span_that_does_not_fit_the_snippet_is_dropped() {
        assert_eq!(excerpt(&raw("<br>", Some(2), Some(9))).highlight, None);
        assert_eq!(
            excerpt(&raw("<br>", Some(usize::MAX), Some(2))).highlight,
            None
        );
        assert_eq!(excerpt(&raw("<br>", Some(1), None)).highlight, None);
    }

    #[test]
    fn a_resource_that_was_not_acquired_claims_no_header_and_outside_text_is_cleaned() {
        let skipped = resource(
            ResourceObservation {
                url: "https://user:pw@example.org/a.js".to_owned(),
                kind: ResourceKind::Script,
                status: ResourceStatus::SkippedBudget,
                ..ResourceObservation::default()
            },
            vec!["https://user:pw@example.org/page".to_owned()],
            false,
        );
        assert_eq!(skipped.status, ResourceStatusView::SkippedBudget);
        assert_eq!(skipped.etag_present, None);
        assert_eq!(skipped.http_status, None);
        assert!(!skipped.url.contains("pw"), "{}", skipped.url);
        assert_eq!(
            skipped.referring_pages,
            vec!["https://REDACTED:REDACTED@example.org/page"]
        );

        let hostile = resource(
            ResourceObservation {
                content_type: Some("text/css\u{202E}\x1b[31m".to_owned()),
                error: Some("boom\nsecond line".to_owned()),
                ..ResourceObservation::default()
            },
            Vec::new(),
            false,
        );
        assert_eq!(hostile.content_type.as_deref(), Some("text/css"));
        assert_eq!(hostile.error.as_deref(), Some("boom second line"));
    }
}
