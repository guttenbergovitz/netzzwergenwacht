//! Resource dependency and shared-asset checks.

use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    ApplicationGraph, GraphPageInput, RULE_HEAVY_SHARED_ASSET, RULE_SHARED_FAILED_DEPENDENCY,
    RULE_THIRD_PARTY_CONCENTRATION,
};

pub(super) fn check_resource_graph_dependencies(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let pages_with_res: Vec<&GraphPageInput> = graph
        .pages
        .values()
        .filter(|p| !p.resources.is_empty())
        .collect();
    if pages_with_res.len() < 2 {
        for rule in [
            RULE_SHARED_FAILED_DEPENDENCY,
            RULE_THIRD_PARTY_CONCENTRATION,
        ] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "fewer than 2 pages with subresource telemetry".to_owned(),
            });
        }
        return;
    }

    let mut failed_by_url: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut host_pages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for page in &pages_with_res {
        let page_host = url::Url::parse(&page.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        for res in &page.resources {
            if res.status_code.is_some_and(|s| s >= 400) {
                failed_by_url
                    .entry(res.url.clone())
                    .or_default()
                    .insert(page.url.clone());
            }
            if let Ok(u) = url::Url::parse(&res.url)
                && let Some(h) = u.host_str().map(str::to_ascii_lowercase)
                && page_host.as_deref() != Some(h.as_str())
            {
                host_pages.entry(h).or_default().insert(page.url.clone());
            }
        }
    }

    let shared_failed: Vec<String> = failed_by_url
        .into_iter()
        .filter(|(_, pages)| pages.len() >= 2)
        .map(|(url, pages)| format!("{url} ({} pages)", pages.len()))
        .collect();
    if shared_failed.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SHARED_FAILED_DEPENDENCY),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SHARED_FAILED_DEPENDENCY),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!(
                "Shared failing subresource dependencies ({})",
                shared_failed.len()
            ),
            summary: format!(
                "{} subresource(s) failed across multiple pages: {}.",
                shared_failed.len(),
                shared_failed
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("shared_failed_resources={}", shared_failed.len()),
            )],
            remediation: Some(
                "Repair or remove broken shared template dependencies affecting multiple routes."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SHARED_FAILED_DEPENDENCY),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    emit_third_party_concentration(host_pages, pages_with_res.len(), findings, checks);
}

pub(super) fn emit_third_party_concentration(
    host_pages: BTreeMap<String, BTreeSet<String>>,
    total_pages: usize,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let concentrated: Vec<String> = host_pages
        .into_iter()
        .filter(|(_, pages)| pages.len() * 2 >= total_pages)
        .map(|(host, pages)| format!("{host} ({}/{total_pages})", pages.len()))
        .collect();
    if concentrated.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_THIRD_PARTY_CONCENTRATION),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_THIRD_PARTY_CONCENTRATION),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: format!(
                "High third-party origin concentration ({})",
                concentrated.len()
            ),
            summary: format!(
                "External host(s) loaded across >= 50% of inspected pages: {}.",
                concentrated
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("concentrated_third_party_hosts={}", concentrated.len()),
            )],
            remediation: Some(
                "Assess availability and latency risk of widely shared third-party origins."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_THIRD_PARTY_CONCENTRATION),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

pub(super) fn check_heavy_shared_assets(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut asset_pages: BTreeMap<String, (BTreeSet<String>, u64, bool)> = BTreeMap::new();
    let mut any_resources = false;
    for page in graph.pages.values() {
        for res in &page.resources {
            any_resources = true;
            if let Some(bytes) = res.transfer_size {
                let entry = asset_pages
                    .entry(res.url.clone())
                    .or_insert_with(|| (BTreeSet::new(), 0, false));
                entry.0.insert(page.url.clone());
                entry.1 = entry.1.max(bytes);
                let weak_cache = res
                    .cache_control
                    .as_deref()
                    .is_some_and(is_weak_cache_control);
                entry.2 |= weak_cache;
            }
        }
    }

    if !any_resources {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_HEAVY_SHARED_ASSET),
            evidence_level: EvidenceLevel::Rendered,
            reason: "no browser subresource observations in graph".to_owned(),
        });
        return;
    }

    let mut any_weak_cache = false;
    let heavy: Vec<String> = asset_pages
        .into_iter()
        .filter(|(_, (pages, max_bytes, _))| pages.len() >= 2 && *max_bytes > 512_000)
        .map(|(url, (pages, max_bytes, weak_cache))| {
            any_weak_cache |= weak_cache;
            let cache_note = if weak_cache { ", weak/uncached" } else { "" };
            format!(
                "{url} ({} KiB, {} pages{cache_note})",
                max_bytes / 1024,
                pages.len()
            )
        })
        .collect();
    if heavy.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_HEAVY_SHARED_ASSET),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HEAVY_SHARED_ASSET),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: if any_weak_cache {
                Severity::Medium
            } else {
                Severity::Low
            },
            confidence: Confidence::High,
            title: format!("Heavy shared subresource dependencies ({})", heavy.len()),
            summary: format!(
                "{} subresource(s) > 500 KiB are shared across multiple pages: {}.",
                heavy.len(),
                heavy[0]
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("heavy_shared_assets={}", heavy.len()),
            )],
            remediation: Some(
                "Code-split or compress heavy shared bundles/media referenced across multiple routes."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_HEAVY_SHARED_ASSET),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

pub(super) fn is_weak_cache_control(raw: &str) -> bool {
    let mut max_age_secs: Option<u64> = None;
    for directive in raw.split(',') {
        let token = directive.trim().to_ascii_lowercase();
        if matches!(token.as_str(), "no-store" | "no-cache") {
            return true;
        }
        if let Some(val) = token.strip_prefix("max-age=")
            && let Ok(secs) = val.trim().trim_matches('"').parse::<u64>()
        {
            max_age_secs = Some(secs);
        }
    }
    max_age_secs.is_none_or(|secs| secs < 3_600)
}
