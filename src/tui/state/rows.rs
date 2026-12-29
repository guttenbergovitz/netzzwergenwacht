//! Row builders that turn reports into display rows.

use crate::brigade::DwarfId;
use crate::domain::{CollectorOutcome, EvidenceLevel, EvidenceRef, EvidenceSource, Finding};
use crate::persistence::RenderedTextDiff;
use crate::tui::sanitize::{sanitize_line, sanitize_multiline, sanitize_url_for_display};
use crate::tui::theme::OperationalStatus;

use super::types::EvidenceCategory;
use super::types::FindingRow;

pub(super) fn outcome_status<T>(outcome: &CollectorOutcome<T>) -> OperationalStatus {
    match outcome {
        CollectorOutcome::Captured { .. } => OperationalStatus::Done,
        CollectorOutcome::Partial { .. } => OperationalStatus::Partial,
        CollectorOutcome::Failed { .. } => OperationalStatus::Failed,
        CollectorOutcome::Unavailable { .. } => OperationalStatus::Unavailable,
        CollectorOutcome::Skipped { .. } => OperationalStatus::Skipped,
    }
}

pub(super) fn outcome_summary<T>(outcome: &CollectorOutcome<T>) -> String {
    match outcome {
        CollectorOutcome::Captured { .. } => String::from("Captured"),
        CollectorOutcome::Partial { warnings, .. } => {
            format!("Partial ({} warning(s))", warnings.len())
        }
        CollectorOutcome::Failed { error } => sanitize_line(error, 72),
        CollectorOutcome::Unavailable { reason } => {
            sanitize_line(&format!("Unavailable: {reason}"), 72)
        }
        CollectorOutcome::Skipped { reason } => sanitize_line(reason, 72),
    }
}

pub(super) fn sanitize_excerpt(
    excerpt: &crate::domain::EvidenceExcerpt,
) -> crate::domain::EvidenceExcerpt {
    crate::domain::EvidenceExcerpt {
        location: sanitize_url_for_display(&excerpt.location, 120),
        line: excerpt.line,
        column: excerpt.column,
        snippet: sanitize_line(&excerpt.snippet, 140),
        highlight_start: excerpt.highlight_start,
        highlight_len: excerpt.highlight_len,
        label: excerpt.label.as_deref().map(|l| sanitize_line(l, 80)),
        help: excerpt.help.as_deref().map(|h| sanitize_line(h, 120)),
    }
}

pub(super) fn build_systemic_finding_rows(
    issues: &[crate::discovery::SystemicIssue],
    page_diagnostics: &[crate::discovery::PageDiagnostics],
) -> Vec<FindingRow> {
    issues
        .iter()
        .enumerate()
        .map(|(index, issue)| {
            let affected = issue.affected_urls.len();
            let affected_preview = issue
                .affected_urls
                .iter()
                .take(3)
                .map(|u| sanitize_url_for_display(u, 60))
                .collect::<Vec<_>>()
                .join(", ");
            let source = if issue.dwarf_id == DwarfId::Browser
                || issue.rule_id.as_str().starts_with("browser.")
            {
                EvidenceSource::BrowserRuntime
            } else if issue.dwarf_id == DwarfId::Sicherheits {
                EvidenceSource::HttpHeaders
            } else {
                EvidenceSource::HttpBody
            };
            let representative_excerpt = page_diagnostics
                .iter()
                .filter(|page| issue.affected_urls.iter().any(|u| u == &page.url))
                .flat_map(|page| page.findings.iter())
                .filter(|f| f.rule_id == issue.rule_id)
                .flat_map(|f| f.evidence_refs.iter())
                .find_map(|ev| ev.excerpt.as_ref())
                .map(sanitize_excerpt);
            let mut evidence_refs = vec![EvidenceRef {
                source,
                detail: sanitize_line(
                    &format!(
                        "cluster={} classification={:?} affected_pages={affected}",
                        issue.id, issue.classification
                    ),
                    160,
                ),
                excerpt: representative_excerpt,
            }];
            for url in issue.affected_urls.iter().take(6) {
                evidence_refs.push(EvidenceRef {
                    source,
                    detail: format!("affected_url={}", sanitize_url_for_display(url, 120)),
                    excerpt: None,
                });
            }
            let primary_evidence_category =
                evidence_category_for(source, issue.rule_id.as_str());
            FindingRow {
                index,
                dwarf_id: issue.dwarf_id,
                rule_id: sanitize_line(issue.rule_id.as_str(), 80),
                severity: issue.severity,
                confidence: issue.recurrence_confidence,
                evidence_level: if source == EvidenceSource::BrowserRuntime {
                    EvidenceLevel::Rendered
                } else {
                    EvidenceLevel::Source
                },
                target_url: sanitize_url_for_display(
                    issue.affected_urls.first().map_or("", String::as_str),
                    120,
                ),
                title: sanitize_line(
                    &format!("[{affected}p] {}", issue.summary),
                    120,
                ),
                description: sanitize_multiline(
                    &format!("{} Affected: {affected_preview}", issue.summary),
                    360,
                ),
                recommendation: String::from(
                    "Correct the shared template, configuration, or dependency rather than each affected page.",
                ),
                evidence_refs,
                primary_evidence_category,
            }
        })
        .collect()
}

pub(super) fn append_graph_finding_rows(
    rows: &mut Vec<FindingRow>,
    graph_results: &[crate::domain::AnalyserResult],
    seed_url: &str,
) {
    let target_url = sanitize_url_for_display(seed_url, 120);
    for analyser in graph_results {
        for finding in &analyser.findings {
            let index = rows.len();
            let category = finding
                .evidence_refs
                .first()
                .map_or(EvidenceCategory::Http, |reference| {
                    evidence_category_for(reference.source, &reference.detail)
                });
            rows.push(FindingRow {
                index,
                dwarf_id: analyser.dwarf_id,
                rule_id: sanitize_line(finding.rule_id.as_str(), 80),
                severity: finding.severity,
                confidence: finding.confidence,
                evidence_level: finding.evidence_level,
                target_url: target_url.clone(),
                title: sanitize_line(&finding.title, 120),
                description: sanitize_multiline(&finding.summary, 360),
                recommendation: sanitize_multiline(
                    finding
                        .remediation
                        .as_deref()
                        .unwrap_or("No specific remediation guidance."),
                    360,
                ),
                evidence_refs: finding
                    .evidence_refs
                    .iter()
                    .map(|reference| EvidenceRef {
                        source: reference.source,
                        detail: sanitize_line(&reference.detail, 140),
                        excerpt: reference.excerpt.as_ref().map(sanitize_excerpt),
                    })
                    .collect(),
                primary_evidence_category: category,
            });
        }
    }
}

pub(super) fn evidence_category_for(source: EvidenceSource, detail: &str) -> EvidenceCategory {
    match source {
        EvidenceSource::HttpStatus
        | EvidenceSource::HttpFinalUrl
        | EvidenceSource::HttpRedirectChain
        | EvidenceSource::HttpHeaders
        | EvidenceSource::HttpTiming
        | EvidenceSource::HttpBody
        | EvidenceSource::ProbeExchange => EvidenceCategory::Http,
        EvidenceSource::TlsCertificate => EvidenceCategory::Tls,
        EvidenceSource::BrowserRuntime | EvidenceSource::VisualLayout => {
            if detail.starts_with("rendered-block") {
                EvidenceCategory::RenderedContent
            } else if detail.starts_with("source-vs-rendered") {
                EvidenceCategory::SourceRenderedDiff
            } else if detail.starts_with("timeline-event") {
                EvidenceCategory::BrowserTimeline
            } else if detail.starts_with("interactive-element")
                || detail.starts_with("application-state")
                || detail.starts_with("interaction-step")
            {
                EvidenceCategory::InteractiveAndState
            } else if detail.starts_with("geometry-element") || detail.starts_with("ax-node") {
                EvidenceCategory::VisualGeometryAndAx
            } else if detail.starts_with("cookie=")
                || detail.starts_with("third-party-origin=")
                || detail.starts_with("security-posture")
                || detail.starts_with("security-challenge")
            {
                EvidenceCategory::SecurityAndPrivacy
            } else if detail.starts_with("performance-attribution")
                || detail.starts_with("media-asset")
                || detail.starts_with("font-asset")
            {
                EvidenceCategory::PerformanceAndMedia
            } else if detail.starts_with("indexability-authority")
                || detail.starts_with("structured-entity")
            {
                EvidenceCategory::SeoAndStructuredData
            } else if detail.starts_with("responsive-anomaly") || detail.starts_with("link-graph") {
                EvidenceCategory::ResponsiveAndLinks
            } else if detail.starts_with("visual-artifacts")
                || detail.starts_with("service-worker")
                || detail.starts_with("tls-caa")
            {
                EvidenceCategory::VisualSwAndTlsCaa
            } else if detail.contains("console") || detail.contains("runtime") {
                EvidenceCategory::RuntimeErrors
            } else if detail.contains("ax") || detail.contains("focus") {
                EvidenceCategory::Accessibility
            } else if detail.contains("lcp") || detail.contains("cls") || detail.contains("cpu") {
                EvidenceCategory::Performance
            } else {
                EvidenceCategory::NetworkResources
            }
        }
        EvidenceSource::AxeReport => EvidenceCategory::Axe,
        EvidenceSource::LighthouseReport => EvidenceCategory::Lighthouse,
    }
}

pub(super) fn finding_to_row(
    index: usize,
    dwarf_id: DwarfId,
    target_url: &str,
    finding: &Finding,
) -> FindingRow {
    let primary_evidence_category = finding
        .evidence_refs
        .first()
        .map_or(EvidenceCategory::Http, |reference| {
            evidence_category_for(reference.source, &reference.detail)
        });

    let sanitized_refs = finding
        .evidence_refs
        .iter()
        .map(|ev| EvidenceRef {
            source: ev.source,
            detail: sanitize_line(&ev.detail, 140),
            excerpt: ev.excerpt.as_ref().map(sanitize_excerpt),
        })
        .collect();

    FindingRow {
        index,
        dwarf_id,
        rule_id: sanitize_line(finding.rule_id.as_str(), 80),
        severity: finding.severity,
        confidence: finding.confidence,
        evidence_level: finding.evidence_level,
        target_url: target_url.to_owned(),
        title: sanitize_line(&finding.title, 120),
        description: sanitize_multiline(&finding.summary, 360),
        recommendation: sanitize_multiline(
            finding
                .remediation
                .as_deref()
                .unwrap_or("No specific remediation guidance."),
            360,
        ),
        evidence_refs: sanitized_refs,
        primary_evidence_category,
    }
}

/// Formats a [`RenderedTextDiff`] summary for display in `8:History`.
#[must_use]
pub fn format_rendered_diff_summary(diff: Option<&RenderedTextDiff>) -> String {
    match diff {
        None => String::from("Not evaluated"),
        Some(RenderedTextDiff::Compared {
            changed_count,
            unchanged_count,
            not_comparable_count,
            ..
        }) => format!(
            "Compared ({changed_count} changed, {unchanged_count} unchanged, {not_comparable_count} not comparable)"
        ),
        Some(RenderedTextDiff::Unavailable { reason }) => format!("Unavailable ({reason})"),
    }
}
