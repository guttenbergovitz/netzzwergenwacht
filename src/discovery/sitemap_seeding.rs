//! robots.txt sitemap directives, sitemap parsing and sitemap seeding.

use crate::collection;
use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, Origin, TargetPolicy};
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

use super::sitemap;
use super::{
    MAX_CHILD_SITEMAPS, effective_canonical_base, is_canonical_origin_alias,
    prioritise_representative_urls,
};

/// Extracts same-origin `Sitemap:` URLs from `robots.txt`.
#[must_use]
pub fn parse_robots_sitemaps(
    robots_txt: &str,
    base: &AuditTarget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let base_origin = Origin::from_target(base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in robots_txt.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("sitemap") {
            continue;
        }
        if let Ok(target) = AuditTarget::parse(val.trim(), policy)
            && Origin::from_target(&target) == base_origin
            && seen.insert(target.as_str().to_owned())
        {
            out.push(target);
        }
    }
    out
}

/// Extracts and normalises same-origin URLs from an XML sitemap `<loc>` list.
#[must_use]
pub fn parse_sitemap_urls(xml: &str, base: &AuditTarget, policy: TargetPolicy) -> Vec<AuditTarget> {
    let ev = sitemap::SitemapEvidence::parse(xml, base, policy);
    if ev.kind != sitemap::SitemapKind::UrlSet {
        return Vec::new();
    }
    ev.urls
        .into_iter()
        .filter_map(|e| AuditTarget::parse(&e.loc, policy).ok())
        .collect()
}

/// Extracts same-origin child sitemap URLs from an XML `<sitemapindex>` document.
#[must_use]
pub fn parse_sitemap_index_urls(
    xml: &str,
    base: &AuditTarget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let ev = sitemap::SitemapEvidence::parse(xml, base, policy);
    if ev.kind != sitemap::SitemapKind::SitemapIndex {
        return Vec::new();
    }
    ev.child_sitemaps
        .into_iter()
        .filter_map(|e| AuditTarget::parse(&e.loc, policy).ok())
        .collect()
}

pub(super) fn path_has_segment(path: &str, keyword: &str) -> bool {
    path.split('/').any(|seg| {
        let stem = seg.split('.').next().unwrap_or(seg);
        stem == keyword
            || stem.starts_with(&format!("{keyword}-"))
            || stem.starts_with(&format!("{keyword}_"))
    })
}

/// Maximum `<sitemapindex>` nesting depth.
pub(super) const MAX_SITEMAP_INDEX_DEPTH: usize = 3;

/// Fetches `/sitemap.xml` (plus any `Sitemap:` directives already observed in `robots.txt`),
/// decoding XML entities, `.xml.gz` payloads, and nested `<sitemapindex>` trees.
pub async fn seed_sitemap_urls(
    seed: &AuditTarget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    seed_sitemap_urls_with_robots(seed, &[], exec_budget, policy).await
}

/// Variant of [`seed_sitemap_urls`] that reuses `Sitemap:` directives already parsed from
/// `robots.txt` without fetching `/robots.txt` a second time.
pub async fn seed_sitemap_urls_with_robots(
    seed: &AuditTarget,
    robots_sitemaps: &[AuditTarget],
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    seed_sitemap_urls_and_evidence_with_robots(seed, robots_sitemaps, exec_budget, policy)
        .await
        .0
}

/// Like [`seed_sitemap_urls_with_robots`] but also returns the structured
/// [`sitemap::SitemapEvidence`] of every sitemap that was actually fetched and parsed, so
/// site-wide rules can judge sitemap hygiene from observed data.
pub async fn seed_sitemap_urls_and_evidence_with_robots(
    seed: &AuditTarget,
    robots_sitemaps: &[AuditTarget],
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> (Vec<AuditTarget>, Vec<sitemap::SitemapEvidence>) {
    let Ok(seed_url) = Url::parse(seed.as_str()) else {
        return (Vec::new(), Vec::new());
    };
    let sm_budget = ExecutionBudget {
        audit_timeout: exec_budget.audit_timeout.min(Duration::from_secs(5)),
        http_timeout: exec_budget.http_timeout.min(Duration::from_secs(5)),
        ..exec_budget
    };

    let mut roots = Vec::new();
    let mut seen_roots = HashSet::new();
    if let Ok(sm_url) = seed_url.join("/sitemap.xml")
        && let Ok(sm_target) = AuditTarget::parse(sm_url.as_str(), policy)
        && Origin::from_target(&sm_target) == Origin::from_target(seed)
        && seen_roots.insert(sm_target.as_str().to_owned())
    {
        roots.push(sm_target);
    }
    for sm in robots_sitemaps {
        if is_canonical_origin_alias(seed, sm) && seen_roots.insert(sm.as_str().to_owned()) {
            roots.push(sm.clone());
        }
    }
    if roots.is_empty() {
        return (Vec::new(), Vec::new());
    }

    collect_child_sitemaps(roots, seed, &sm_budget, policy).await
}

pub(super) async fn collect_child_sitemaps(
    initial_sitemaps: Vec<AuditTarget>,
    seed: &AuditTarget,
    sm_budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> (Vec<AuditTarget>, Vec<sitemap::SitemapEvidence>) {
    let mut all_urls = Vec::new();
    let mut evidences = Vec::new();
    let mut visited_urls = HashSet::new();
    let mut visited_sitemaps = HashSet::new();
    let mut queue: std::collections::VecDeque<(AuditTarget, usize)> = initial_sitemaps
        .into_iter()
        .filter(|sm| visited_sitemaps.insert(sm.as_str().to_owned()))
        .map(|sm| (sm, 0))
        .collect();
    let mut fetched_count = 0usize;

    while let Some((sitemap_target, depth)) = queue.pop_front() {
        if fetched_count >= MAX_CHILD_SITEMAPS {
            break;
        }
        fetched_count += 1;
        let snap = collection::collect_http(&sitemap_target, sm_budget, policy).await;
        let data = match snap.http {
            CollectorOutcome::Captured { data } => data,
            CollectorOutcome::Partial { data, warnings } => {
                tracing::warn!(
                    sitemap = sitemap_target.as_str(),
                    warnings = ?warnings,
                    "sitemap truncated at response byte cap; parsing observed entries"
                );
                data
            }
            CollectorOutcome::Failed { .. }
            | CollectorOutcome::Unavailable { .. }
            | CollectorOutcome::Skipped { .. } => continue,
        };
        if !(200..=299).contains(&data.status_code) {
            continue;
        }
        let final_in_scope = AuditTarget::parse(&data.final_url, policy)
            .is_ok_and(|final_target| is_canonical_origin_alias(seed, &final_target));
        if !final_in_scope {
            continue;
        }
        let effective_base = effective_canonical_base(seed, &data.final_url, policy);
        evidences.push(sitemap::SitemapEvidence::parse(
            &data.body_text,
            &effective_base,
            policy,
        ));
        let child_indices = parse_sitemap_index_urls(&data.body_text, &effective_base, policy);
        if !child_indices.is_empty() && depth < MAX_SITEMAP_INDEX_DEPTH {
            for child in child_indices {
                if visited_sitemaps.insert(child.as_str().to_owned()) {
                    queue.push_back((child, depth + 1));
                }
            }
        }
        for u in parse_sitemap_urls(&data.body_text, &effective_base, policy) {
            if visited_urls.insert(u.as_str().to_owned()) {
                all_urls.push(u);
            }
        }
    }
    (prioritise_representative_urls(all_urls), evidences)
}
