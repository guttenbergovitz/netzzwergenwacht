//! Grouping of findings into fixable components.

use crate::brigade::DwarfId;
use crate::domain::{EvidenceRef, RuleId, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::CrawlSummary;

/// Remediation scope for a grouped finding cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixScope {
    /// Origin-wide or cross-page graph/server finding (`site.*`, `graph.*`).
    SiteWide,
    /// Shared template or component defect recurring across 2+ pages.
    SharedComponent,
    /// Isolated defect observed on a single page.
    PerPage,
}

/// Fix-oriented remediation group aggregating findings by component signature or site-wide scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixGroup {
    /// Deterministic group identifier (`"FIX-1"`, `"FIX-2"`, ...).
    pub group_id: String,
    /// Scope classification (`site_wide`, `shared_component`, or `per_page`).
    pub scope: FixScope,
    /// Normalised component or evidence signature used for grouping.
    pub component_signature: String,
    /// Underlying deterministic rule identifier.
    pub rule_id: RuleId,
    /// Responsible specialist in **Die Zwergenbrigade**.
    pub dwarf_id: DwarfId,
    /// Highest impact severity observed across grouped occurrences.
    pub severity: Severity,
    /// Representative finding title.
    pub title: String,
    /// Sorted list of affected page URLs (empty for pure site-wide graph items without page refs).
    pub affected_urls: Vec<String>,
    /// Optional remediation guidance.
    pub remediation: Option<String>,
}

pub(super) fn is_site_wide_or_transport_rule(rule_id: &str) -> bool {
    rule_id.starts_with("site.")
        || rule_id.starts_with("graph.")
        || rule_id.starts_with("sec.headers.")
        || rule_id.starts_with("sec.transport.")
        || rule_id.starts_with("sec.tls.")
        || rule_id.starts_with("netz.http.")
}

pub(super) fn component_signature_for_finding(
    rule_id: &str,
    evidence_refs: &[EvidenceRef],
    title: &str,
) -> String {
    if is_site_wide_or_transport_rule(rule_id) {
        return format!("{rule_id}::site-wide");
    }
    if let Some(first) = evidence_refs.first() {
        let trimmed = first.detail.trim();
        let is_page_url = trimmed.starts_with("http://") || trimmed.starts_with("https://");
        let is_count_only = trimmed.contains('=') && !trimmed.contains('/');
        if !trimmed.is_empty() && !is_page_url && !is_count_only {
            return format!("{rule_id}::{trimmed}");
        }
    }
    format!("{rule_id}::{title}")
}

/// Groups page-level and graph/site-wide findings in `summary` into fix-oriented
/// [`FixGroup`] items keyed by component signature and ordered by severity and impact.
#[must_use]
pub fn group_fixes_by_component(summary: &CrawlSummary) -> Vec<FixGroup> {
    type GroupKey = (bool, String, String);
    struct Accumulator {
        rule_id: RuleId,
        dwarf_id: DwarfId,
        severity: Severity,
        title: String,
        remediation: Option<String>,
        urls: Vec<String>,
    }

    let mut groups: BTreeMap<GroupKey, Accumulator> = BTreeMap::new();

    for page in &summary.page_diagnostics {
        for f in &page.findings {
            let sig =
                component_signature_for_finding(f.rule_id.as_str(), &f.evidence_refs, &f.title);
            let is_site_header_or_graph = is_site_wide_or_transport_rule(f.rule_id.as_str());
            let key = (is_site_header_or_graph, f.rule_id.to_string(), sig);
            let entry = groups.entry(key).or_insert_with(|| Accumulator {
                rule_id: f.rule_id.clone(),
                dwarf_id: f.dwarf_id,
                severity: f.severity,
                title: f.title.clone(),
                remediation: f.remediation.clone(),
                urls: Vec::new(),
            });
            if f.severity > entry.severity {
                entry.severity = f.severity;
            }
            if !entry.urls.contains(&page.url) {
                entry.urls.push(page.url.clone());
            }
        }
    }

    for analyser in &summary.graph_results {
        for f in &analyser.findings {
            let sig =
                component_signature_for_finding(f.rule_id.as_str(), &f.evidence_refs, &f.title);
            let key = (true, f.rule_id.to_string(), sig);
            let entry = groups.entry(key).or_insert_with(|| Accumulator {
                rule_id: f.rule_id.clone(),
                dwarf_id: analyser.dwarf_id,
                severity: f.severity,
                title: f.title.clone(),
                remediation: f.remediation.clone(),
                urls: Vec::new(),
            });
            if f.severity > entry.severity {
                entry.severity = f.severity;
            }
        }
    }

    let mut out: Vec<FixGroup> = groups
        .into_iter()
        .map(|((is_site, _, sig), mut acc)| {
            acc.urls.sort();
            let scope = if is_site {
                FixScope::SiteWide
            } else if acc.urls.len() >= 2 {
                FixScope::SharedComponent
            } else {
                FixScope::PerPage
            };
            FixGroup {
                group_id: String::new(),
                scope,
                component_signature: sig,
                rule_id: acc.rule_id,
                dwarf_id: acc.dwarf_id,
                severity: acc.severity,
                title: acc.title,
                affected_urls: acc.urls,
                remediation: acc.remediation,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.affected_urls.len().cmp(&a.affected_urls.len()))
            .then_with(|| a.rule_id.as_str().cmp(b.rule_id.as_str()))
            .then_with(|| a.component_signature.cmp(&b.component_signature))
    });
    for (idx, group) in out.iter_mut().enumerate() {
        group.group_id = format!("FIX-{}", idx + 1);
    }
    out
}
