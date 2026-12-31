//! Resource dependency and shared-asset checks.

use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    ApplicationGraph, GraphPageInput, RULE_HEAVY_SHARED_ASSET, RULE_OVERSIZED_IMAGES,
    RULE_OVERSIZED_JS, RULE_RESOURCE_BLAST_RADIUS, RULE_SHARED_FAILED_DEPENDENCY,
    RULE_SITE_WEAK_CACHING, RULE_THIRD_PARTY_CONCENTRATION,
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
            checks.push(CheckStatus::skipped(
                (*rule).to_owned(),
                EvidenceLevel::Rendered,
                "fewer than 2 pages with subresource telemetry".to_owned(),
            ));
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
        checks.push(CheckStatus::passed(
            RULE_SHARED_FAILED_DEPENDENCY,
            EvidenceLevel::Rendered,
        ));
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
        checks.push(CheckStatus::failed(
            RULE_SHARED_FAILED_DEPENDENCY,
            EvidenceLevel::Rendered,
        ));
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
        checks.push(CheckStatus::passed(
            RULE_THIRD_PARTY_CONCENTRATION,
            EvidenceLevel::Rendered,
        ));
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
        checks.push(CheckStatus::failed(
            RULE_THIRD_PARTY_CONCENTRATION,
            EvidenceLevel::Rendered,
        ));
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
        checks.push(CheckStatus::skipped(
            RULE_HEAVY_SHARED_ASSET,
            EvidenceLevel::Rendered,
            "no browser subresource observations in graph".to_owned(),
        ));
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
        checks.push(CheckStatus::passed(
            RULE_HEAVY_SHARED_ASSET,
            EvidenceLevel::Rendered,
        ));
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
        checks.push(CheckStatus::failed(
            RULE_HEAVY_SHARED_ASSET,
            EvidenceLevel::Rendered,
        ));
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

pub(super) fn check_site_weak_caching(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut seen: BTreeMap<&str, bool> = BTreeMap::new();
    for page in graph.pages.values() {
        for res in &page.resources {
            if let Some(cc) = res.cache_control.as_deref() {
                seen.entry(res.url.as_str())
                    .or_insert_with(|| is_weak_cache_control(cc));
            }
        }
    }
    if seen.len() < 5 {
        checks.push(CheckStatus::skipped(
            RULE_SITE_WEAK_CACHING,
            EvidenceLevel::Rendered,
            "fewer than 5 unique subresources with Cache-Control observed".to_owned(),
        ));
        return;
    }
    let total = seen.len();
    let weak = seen.values().filter(|is_weak| **is_weak).count();
    if weak.saturating_mul(5) >= total.saturating_mul(3) {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SITE_WEAK_CACHING),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Medium,
            title: format!("Site-wide weak subresource caching ({weak}/{total} assets)"),
            summary: format!(
                "{weak} of {total} unique subresource(s) with observed `Cache-Control` headers use `no-cache`, `no-store`, or `max-age < 3600`."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("weak_cached_assets={weak};total_assets={total}"),
            )],
            remediation: Some(
                "Serve fingerprinted static assets with long-lived `Cache-Control: public, max-age=31536000, immutable`.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_SITE_WEAK_CACHING,
            EvidenceLevel::Rendered,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_SITE_WEAK_CACHING,
            EvidenceLevel::Rendered,
        ));
    }
}

fn url_has_ext(raw_url: &str, exts: &[&str]) -> bool {
    let path = raw_url.split(['?', '#']).next().unwrap_or(raw_url);
    let lower = path.to_ascii_lowercase();
    exts.iter().any(|ext| lower.ends_with(ext))
}

pub(super) fn check_oversized_js_and_images(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const JS_LIMIT_BYTES: u64 = 250 * 1024;
    const IMG_LIMIT_BYTES: u64 = 500 * 1024;
    let mut js_seen = 0usize;
    let mut img_seen = 0usize;
    let mut big_js: BTreeMap<&str, u64> = BTreeMap::new();
    let mut big_img: BTreeMap<&str, u64> = BTreeMap::new();

    for page in graph.pages.values() {
        for res in &page.resources {
            let Some(size) = res.transfer_size else {
                continue;
            };
            if url_has_ext(&res.url, &[".js", ".mjs"]) {
                js_seen += 1;
                if size > JS_LIMIT_BYTES {
                    big_js
                        .entry(res.url.as_str())
                        .and_modify(|s| *s = (*s).max(size))
                        .or_insert(size);
                }
            } else if url_has_ext(&res.url, &[".jpg", ".jpeg", ".png", ".webp", ".gif"]) {
                img_seen += 1;
                if size > IMG_LIMIT_BYTES {
                    big_img
                        .entry(res.url.as_str())
                        .and_modify(|s| *s = (*s).max(size))
                        .or_insert(size);
                }
            }
        }
    }

    emit_oversized_asset_rule(
        RULE_OVERSIZED_JS,
        js_seen,
        &big_js,
        "JavaScript bundle(s) exceed 250 KiB",
        "Code-split, tree-shake and minify large JavaScript bundles.",
        findings,
        checks,
    );
    emit_oversized_asset_rule(
        RULE_OVERSIZED_IMAGES,
        img_seen,
        &big_img,
        "Image asset(s) exceed 500 KiB",
        "Compress oversized images and serve modern responsive formats (WebP/AVIF with `srcset`).",
        findings,
        checks,
    );
}

fn emit_oversized_asset_rule(
    rule_id: &'static str,
    seen: usize,
    oversized: &BTreeMap<&str, u64>,
    title_prefix: &str,
    remediation: &str,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if seen == 0 {
        checks.push(CheckStatus::skipped(
            rule_id,
            EvidenceLevel::Rendered,
            "no matching subresource transfer sizes observed".to_owned(),
        ));
        return;
    }
    if oversized.is_empty() {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Rendered));
        return;
    }
    let sample = oversized
        .iter()
        .take(5)
        .map(|(url, sz)| format!("{url} ({} KiB)", sz / 1024))
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: format!("{title_prefix} ({})", oversized.len()),
        summary: format!(
            "{} observed asset(s) exceed the transfer budget: {sample}.",
            oversized.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!("oversized_count={}", oversized.len()),
        )],
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Rendered));
}

pub(super) fn check_resource_blast_radius(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let pages_with_res: Vec<&GraphPageInput> = graph
        .pages
        .values()
        .filter(|p| !p.resources.is_empty())
        .collect();
    if pages_with_res.len() < 4 {
        checks.push(CheckStatus::skipped(
            RULE_RESOURCE_BLAST_RADIUS,
            EvidenceLevel::Rendered,
            "fewer than 4 pages with subresource telemetry".to_owned(),
        ));
        return;
    }
    let mut callers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for page in &pages_with_res {
        for res in &page.resources {
            callers
                .entry(res.url.as_str())
                .or_default()
                .insert(page.url.as_str());
        }
    }
    let total = pages_with_res.len();
    let mut spofs: Vec<(&str, usize)> = callers
        .into_iter()
        .filter_map(|(url, pages)| {
            (pages.len().saturating_mul(10) >= total.saturating_mul(3))
                .then_some((url, pages.len()))
        })
        .collect();
    spofs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if spofs.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_RESOURCE_BLAST_RADIUS,
            EvidenceLevel::Rendered,
        ));
        return;
    }
    let sample = spofs
        .iter()
        .take(3)
        .map(|(url, cnt)| format!("{url} ({cnt}/{total} pages)"))
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_RESOURCE_BLAST_RADIUS),
        category: FindingCategory::Reliability,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::High,
        title: format!(
            "High blast-radius shared dependencies ({})",
            spofs.len()
        ),
        summary: format!(
            "{} shared subresource(s) affect >= 30% of observed pages (failure impacts wide surface): {sample}.",
            spofs.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!("high_blast_radius_assets={};pages={total}", spofs.len()),
        )],
        remediation: Some(
            "Verify redundancy, subresource integrity and graceful degradation for widely shared scripts, styles and third-party dependencies.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_RESOURCE_BLAST_RADIUS,
        EvidenceLevel::Rendered,
    ));
}
