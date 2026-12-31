//! Link graph checks: broken links, redirects, orphans, anchors, depth and traps.

use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    ApplicationGraph, GraphPageInput, RULE_ANCHOR_MISMATCH, RULE_BROKEN_ANCHORS,
    RULE_BROKEN_INTERNAL_LINKS, RULE_CANONICAL_GRAPH, RULE_CRAWL_TRAP_CANDIDATE,
    RULE_DEAD_END_PAGES, RULE_DEEP_CRAWL_DEPTH, RULE_EXCESSIVE_INTERNAL_REDIRECTS,
    RULE_HREFLANG_RECIPROCITY, RULE_HREFLANG_TARGETS, RULE_HTTP_HTTPS_MIXED_PAGES,
    RULE_LINKS_TO_NON_INDEXABLE, RULE_LINKS_TO_REDIRECTS, RULE_ORPHAN_CANDIDATES,
    RULE_SENSITIVE_ROUTE_DISCOVERED, RULE_SLUG_CONVENTION, RULE_TRAILING_SLASH_INCONSISTENCY,
};

pub(super) fn check_broken_internal_links(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut broken = Vec::new();
    for page in graph.pages.values() {
        for link in &page.internal_links {
            let target_url = graph.redirect_map.get(link).unwrap_or(link);
            if let Some(target_page) = graph.pages.get(target_url) {
                let is_broken = match target_page.status_code {
                    Some(code) => code >= 400,
                    None => true,
                };
                if is_broken {
                    broken.push(format!(
                        "{} -> {} ({:?})",
                        page.url, link, target_page.status_code
                    ));
                }
            }
        }
    }

    if broken.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_BROKEN_INTERNAL_LINKS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_BROKEN_INTERNAL_LINKS),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Broken internal links ({})", broken.len()),
            summary: format!(
                "Detected {} internal link(s) resolving to 4xx/5xx or unreachable pages: {}.",
                broken.len(),
                broken
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpStatus,
                format!("broken_internal_links={}", broken.len()),
            )],
            remediation: Some(
                "Update or remove internal links pointing to failing or missing URLs.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_BROKEN_INTERNAL_LINKS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_links_to_redirects(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut redirected_links = Vec::new();
    for page in graph.pages.values() {
        for link in &page.internal_links {
            if let Some(final_dest) = graph.redirect_map.get(link) {
                redirected_links.push(format!("{} -> {} => {}", page.url, link, final_dest));
            }
        }
    }

    if redirected_links.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_LINKS_TO_REDIRECTS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LINKS_TO_REDIRECTS),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Internal links pointing to redirects ({})",
                redirected_links.len()
            ),
            summary: format!(
                "{} internal link(s) point to redirecting URLs instead of final destinations.",
                redirected_links.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpRedirectChain,
                format!("links_to_redirects={}", redirected_links.len()),
            )],
            remediation: Some(
                "Point internal links directly to canonical final URLs to avoid extra hops."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_LINKS_TO_REDIRECTS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_orphan_candidates(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let sitemap_pages: Vec<&GraphPageInput> = graph
        .pages
        .values()
        .filter(|p| p.in_sitemap && p.depth > 0)
        .collect();

    if sitemap_pages.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_ORPHAN_CANDIDATES,
            EvidenceLevel::Source,
            "no non-seed sitemap pages in graph".to_owned(),
        ));
        return;
    }

    let orphans: Vec<&str> = sitemap_pages
        .into_iter()
        .filter(|p| {
            graph
                .incoming_links
                .get(&p.url)
                .is_none_or(BTreeSet::is_empty)
        })
        .map(|p| p.url.as_str())
        .collect();

    if orphans.is_empty() {
        if graph.coverage_complete {
            checks.push(CheckStatus::passed(
                RULE_ORPHAN_CANDIDATES,
                EvidenceLevel::Source,
            ));
        } else {
            checks.push(CheckStatus::skipped(
                RULE_ORPHAN_CANDIDATES,
                EvidenceLevel::Source,
                "incomplete crawl coverage; absence of orphans cannot be verified".to_owned(),
            ));
        }
    } else {
        let confidence = if graph.coverage_complete {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ORPHAN_CANDIDATES),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence,
            title: format!("Orphan sitemap page candidates ({})", orphans.len()),
            summary: format!(
                "{} sitemap URL(s) had zero observed incoming internal links (coverage_complete={}).",
                orphans.len(),
                graph.coverage_complete
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("orphan_candidates={}", orphans.len()),
            )],
            remediation: Some(
                "Ensure important sitemap pages are linked from site navigation or hub pages."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_ORPHAN_CANDIDATES,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_links_to_non_indexable(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut hits = Vec::new();
    for page in graph.pages.values() {
        for link in &page.internal_links {
            let target_url = graph.redirect_map.get(link).unwrap_or(link);
            if let Some(target_page) = graph.pages.get(target_url)
                && target_page.status_code == Some(200)
                && !target_page.indexable
            {
                hits.push(format!("{} -> {}", page.url, target_url));
            }
        }
    }

    if hits.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_LINKS_TO_NON_INDEXABLE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LINKS_TO_NON_INDEXABLE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Internal links to noindex pages ({})", hits.len()),
            summary: format!(
                "{} internal link(s) target pages marked `noindex`.",
                hits.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("links_to_noindex={}", hits.len()),
            )],
            remediation: Some(
                "Review whether `noindex` targets should be linked or marked `rel=\"nofollow\"`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_LINKS_TO_NON_INDEXABLE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_canonical_graph(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut issues = Vec::new();
    for page in graph.pages.values() {
        let Some(canon) = page.canonical_url.as_deref() else {
            continue;
        };
        if canon == page.url {
            continue;
        }
        if let Some(target_page) = graph.pages.get(canon) {
            if target_page.status_code.is_some_and(|c| c >= 400) || !target_page.indexable {
                issues.push(format!(
                    "{} canonicalises to non-indexable/error {}",
                    page.url, canon
                ));
            } else if let Some(next_canon) = target_page.canonical_url.as_deref()
                && next_canon != canon
            {
                if next_canon == page.url {
                    issues.push(format!("canonical loop: {} <-> {}", page.url, canon));
                } else {
                    issues.push(format!(
                        "canonical chain: {} -> {} -> {}",
                        page.url, canon, next_canon
                    ));
                }
            }
        }
    }

    if issues.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_CANONICAL_GRAPH,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CANONICAL_GRAPH),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Canonical graph anomalies ({})", issues.len()),
            summary: issues.iter().take(3).cloned().collect::<Vec<_>>().join("; "),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("canonical_graph_issues={}", issues.len()),
            )],
            remediation: Some(
                "Ensure canonical links point directly to indexable HTTP-200 self-canonical targets without chains or loops."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_CANONICAL_GRAPH,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_hreflang_reciprocity(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let pages_with_hreflang: Vec<&GraphPageInput> = graph
        .pages
        .values()
        .filter(|p| !p.hreflangs.is_empty())
        .collect();

    if pages_with_hreflang.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_HREFLANG_RECIPROCITY,
            EvidenceLevel::Source,
            "no pages with hreflang declarations in graph".to_owned(),
        ));
        return;
    }

    let mut issues = Vec::new();
    for page in &pages_with_hreflang {
        let has_self = page.hreflangs.iter().any(|h| h.href == page.url);
        if !has_self {
            issues.push(format!("{} missing self-referential hreflang", page.url));
        }
        for alt in &page.hreflangs {
            if alt.href == page.url {
                continue;
            }
            if let Some(target) = graph.pages.get(&alt.href) {
                let reciprocal = target.hreflangs.iter().any(|t| t.href == page.url);
                if !reciprocal {
                    issues.push(format!(
                        "{} -> {} missing reciprocal return tag",
                        page.url, alt.href
                    ));
                }
            }
        }
    }

    if issues.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_HREFLANG_RECIPROCITY,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HREFLANG_RECIPROCITY),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Hreflang reciprocity/self-reference gaps ({})",
                issues.len()
            ),
            summary: issues
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join("; "),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("hreflang_graph_issues={}", issues.len()),
            )],
            remediation: Some(
                "Ensure every `hreflang` cluster includes self-references and mutual return links."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_HREFLANG_RECIPROCITY,
            EvidenceLevel::Source,
        ));
    }
}

/// Verifies that crawled `hreflang` targets return HTTP 200, are indexable, and
/// canonicalise to themselves (`SquirrelScan` `i18n/hreflang-targets` parity).
pub(super) fn check_hreflang_targets(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut evaluated = 0usize;
    let mut issues = Vec::new();
    for page in graph.pages.values() {
        for alt in &page.hreflangs {
            let Some(target) = graph.pages.get(&alt.href) else {
                continue;
            };
            evaluated += 1;
            if target.status_code != Some(200) {
                issues.push(format!(
                    "{} -> {} returned status {:?}",
                    page.url, alt.href, target.status_code
                ));
            } else if !target.indexable {
                issues.push(format!("{} -> {} is non-indexable", page.url, alt.href));
            } else if let Some(ref canon) = target.canonical_url
                && canon != &target.url
            {
                issues.push(format!(
                    "{} -> {} canonicalises to {}",
                    page.url, alt.href, canon
                ));
            }
        }
    }

    let rule_id = RuleId::new(RULE_HREFLANG_TARGETS);
    if evaluated == 0 {
        checks.push(CheckStatus::skipped(
            rule_id,
            EvidenceLevel::Source,
            "no crawled hreflang target pages in graph".to_owned(),
        ));
        return;
    }

    if issues.is_empty() {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: rule_id.clone(),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Hreflang targets are non-200 or non-canonical ({})", issues.len()),
            summary: issues
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join("; "),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("hreflang_target_issues={}", issues.len()),
            )],
            remediation: Some(
                "Ensure every `hreflang` URL points directly to an HTTP 200, indexable, self-canonical page."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
    }
}

pub(super) fn check_broken_anchors(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut broken = Vec::new();
    let mut total_checked = 0usize;

    for page in graph.pages.values() {
        for frag in &page.same_page_fragments {
            if frag.is_empty() || frag.eq_ignore_ascii_case("top") {
                continue;
            }
            total_checked += 1;
            if !page.all_ids.contains(frag) {
                broken.push(format!("{}#{}", page.url, frag));
            }
        }
    }

    if total_checked == 0 {
        checks.push(CheckStatus::skipped(
            RULE_BROKEN_ANCHORS,
            EvidenceLevel::Source,
            "no same-page fragment anchors observed".to_owned(),
        ));
        return;
    }

    if broken.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_BROKEN_ANCHORS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_BROKEN_ANCHORS),
            category: FindingCategory::Semantics,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Broken same-page fragment anchors ({})", broken.len()),
            summary: format!(
                "{} `#fragment` link(s) reference non-existent element IDs: {}.",
                broken.len(),
                broken
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("broken_anchors={}", broken.len()),
            )],
            remediation: Some(
                "Ensure every `#fragment` target matches an existing `id` in the document."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_BROKEN_ANCHORS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_deep_crawl_depth(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let deep: Vec<String> = graph
        .pages
        .values()
        .filter_map(|p| {
            let effective_depth = graph.click_depth(&p.url).unwrap_or(p.depth);
            (effective_depth > 3).then(|| format!("{} (click_depth={effective_depth})", p.url))
        })
        .collect();

    if deep.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_DEEP_CRAWL_DEPTH,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DEEP_CRAWL_DEPTH),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Pages buried at crawl depth > 3 ({})", deep.len()),
            summary: format!(
                "{} page(s) require more than 3 clicks from the seed URL: {}.",
                deep.len(),
                deep.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("deep_pages={}", deep.len()),
            )],
            remediation: Some(
                "Flatten site navigation and add internal links to important deep pages."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_DEEP_CRAWL_DEPTH,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_excessive_internal_redirects(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let multi_hop: Vec<String> = graph
        .pages
        .values()
        .filter(|p| p.redirect_targets.len() >= 2)
        .map(|p| format!("{} ({} hops)", p.requested_url, p.redirect_targets.len()))
        .collect();

    if multi_hop.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_EXCESSIVE_INTERNAL_REDIRECTS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_EXCESSIVE_INTERNAL_REDIRECTS),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Multi-hop internal redirect chains ({})", multi_hop.len()),
            summary: format!(
                "{} URL(s) traverse 2 or more redirect hops: {}.",
                multi_hop.len(),
                multi_hop
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpStatus,
                format!("multi_hop_redirects={}", multi_hop.len()),
            )],
            remediation: Some(
                "Collapse multi-hop redirects into a single 301/308 hop and update internal links."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_EXCESSIVE_INTERNAL_REDIRECTS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_crawl_trap_candidates(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut path_variants: BTreeMap<String, usize> = BTreeMap::new();
    for url_str in graph.pages.keys() {
        if let Ok(parsed) = url::Url::parse(url_str)
            && parsed.query().is_some()
        {
            let base = format!(
                "{}://{}{}",
                parsed.scheme(),
                parsed.host_str().unwrap_or(""),
                parsed.path()
            );
            *path_variants.entry(base).or_insert(0) += 1;
        }
    }
    let traps: Vec<String> = path_variants
        .into_iter()
        .filter(|(_, count)| *count >= 5)
        .map(|(base, count)| format!("{base} ({count} query variants)"))
        .collect();

    if traps.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_CRAWL_TRAP_CANDIDATE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CRAWL_TRAP_CANDIDATE),
            category: FindingCategory::Reliability,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Potential parameterised crawl trap(s) ({})", traps.len()),
            summary: format!(
                "Detected path(s) generating >= 5 parameterised URL variants: {}.",
                traps.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("crawl_trap_paths={}", traps.len()),
            )],
            remediation: Some(
                "Canonicalise faceted/filter query URLs or disallow unbounded parameter combinations in robots.txt."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_CRAWL_TRAP_CANDIDATE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_trailing_slash_and_scheme_consistency(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut path_variants: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut host_schemes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for url_str in graph.pages.keys() {
        let Ok(parsed) = url::Url::parse(url_str) else {
            continue;
        };
        let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        host_schemes
            .entry(host.clone())
            .or_default()
            .insert(parsed.scheme().to_ascii_lowercase());

        let path = parsed.path();
        if path != "/" {
            let trimmed = path.trim_end_matches('/').to_owned();
            path_variants
                .entry((host, trimmed))
                .or_default()
                .insert(path.to_owned());
        }
    }

    report_trailing_slash_conflicts(path_variants, findings, checks);
    report_mixed_scheme_hosts(host_schemes, findings, checks);
}

pub(super) fn report_trailing_slash_conflicts(
    path_variants: BTreeMap<(String, String), BTreeSet<String>>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let slash_conflicts: Vec<String> = path_variants
        .into_iter()
        .filter(|(_, variants)| variants.len() > 1)
        .map(|((host, base), _)| format!("{host}{base}"))
        .collect();
    if slash_conflicts.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_TRAILING_SLASH_INCONSISTENCY,
            EvidenceLevel::Source,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_TRAILING_SLASH_INCONSISTENCY),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: format!(
            "Trailing-slash URL inconsistencies ({})",
            slash_conflicts.len()
        ),
        summary: format!(
            "{} path(s) exist both with and without a trailing slash (for example `{}`).",
            slash_conflicts.len(),
            slash_conflicts[0]
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpStatus,
            format!("trailing_slash_conflicts={}", slash_conflicts.len()),
        )],
        remediation: Some(
            "Enforce a single trailing-slash convention via 301 redirects and canonical tags."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_TRAILING_SLASH_INCONSISTENCY,
        EvidenceLevel::Source,
    ));
}

pub(super) fn report_mixed_scheme_hosts(
    host_schemes: BTreeMap<String, BTreeSet<String>>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mixed_hosts: Vec<String> = host_schemes
        .into_iter()
        .filter(|(_, schemes)| schemes.contains("http") && schemes.contains("https"))
        .map(|(host, _)| host)
        .collect();
    if mixed_hosts.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_HTTP_HTTPS_MIXED_PAGES,
            EvidenceLevel::Source,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_HTTP_HTTPS_MIXED_PAGES),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!(
            "Mixed HTTP and HTTPS pages on same host ({})",
            mixed_hosts.len()
        ),
        summary: format!(
            "Application graph observed both `http://` and `https://` pages on host(s): {}.",
            mixed_hosts.join(", ")
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpStatus,
            format!("mixed_scheme_hosts={}", mixed_hosts.len()),
        )],
        remediation: Some(
            "Redirect all `http://` URLs permanently (301) to `https://` and enable HSTS."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_HTTP_HTTPS_MIXED_PAGES,
        EvidenceLevel::Source,
    ));
}

pub(super) fn check_slug_convention_consistency(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut kebab = 0usize;
    let mut snake = 0usize;
    let mut camel = 0usize;
    let mut inspected = 0usize;

    for page in graph.pages.values().filter(|p| p.indexable) {
        let Ok(parsed) = url::Url::parse(&page.url) else {
            continue;
        };
        let Some(segments) = parsed.path_segments() else {
            continue;
        };
        for seg in segments {
            if seg.is_empty() || seg.contains('.') {
                continue;
            }
            inspected += 1;
            let has_hyphen = seg.contains('-');
            let has_underscore = seg.contains('_');
            let has_camel = seg
                .as_bytes()
                .windows(2)
                .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
            if has_hyphen && !has_underscore {
                kebab += 1;
            } else if has_underscore && !has_hyphen {
                snake += 1;
            } else if has_camel {
                camel += 1;
            }
        }
    }

    if inspected < 4 {
        checks.push(CheckStatus::skipped(
            RULE_SLUG_CONVENTION,
            EvidenceLevel::Source,
            "fewer than 4 indexable path segments observed".to_owned(),
        ));
        return;
    }

    let styles = usize::from(kebab > 0) + usize::from(snake > 0) + usize::from(camel > 0);
    if styles <= 1 {
        checks.push(CheckStatus::passed(
            RULE_SLUG_CONVENTION,
            EvidenceLevel::Source,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_SLUG_CONVENTION),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        title: format!("Inconsistent URL slug conventions across {styles} styles"),
        summary: format!(
            "Indexable path segments mix naming conventions (kebab-case={kebab}, snake_case={snake}, camelCase={camel})."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpStatus,
            format!("kebab={kebab};snake={snake};camel={camel}"),
        )],
        remediation: Some(
            "Standardise on lowercase hyphenated URL slugs (kebab-case) and redirect legacy variants with HTTP 301.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_SLUG_CONVENTION,
        EvidenceLevel::Source,
    ));
}

fn significant_tokens(raw: &str) -> BTreeSet<String> {
    const GENERIC: &[&str] = &[
        "more", "read", "click", "here", "learn", "details", "link", "page", "home", "mehr",
        "wiecej", "więcej", "tutaj", "kliknij", "view", "open", "menu", "next", "prev",
    ];
    raw.split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.chars().count() >= 4)
        .map(str::to_lowercase)
        .filter(|t| !GENERIC.contains(&t.as_str()))
        .collect()
}

pub(super) fn check_anchor_mismatch(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut evaluated = 0usize;
    let mut mismatches: Vec<String> = Vec::new();
    for page in graph.pages.values() {
        for (target_url, anchor_text) in &page.internal_link_anchors {
            let resolved_url = graph.redirect_map.get(target_url).unwrap_or(target_url);
            let Some(target_page) = graph.pages.get(resolved_url) else {
                continue;
            };
            let anchor_tokens = significant_tokens(anchor_text);
            if anchor_tokens.is_empty() {
                continue;
            }
            let mut target_tokens = BTreeSet::new();
            if let Some(title) = target_page.title.as_deref() {
                target_tokens.extend(significant_tokens(title));
            }
            if let Ok(parsed) = url::Url::parse(resolved_url) {
                target_tokens.extend(significant_tokens(parsed.path()));
            }
            if target_tokens.is_empty() {
                continue;
            }
            evaluated += 1;
            if anchor_tokens.is_disjoint(&target_tokens) {
                mismatches.push(format!("{anchor_text} -> {resolved_url}"));
            }
        }
    }
    if evaluated == 0 {
        checks.push(CheckStatus::skipped(
            RULE_ANCHOR_MISMATCH,
            EvidenceLevel::Source,
            "no internal link anchor pairs with target title or slug observed".to_owned(),
        ));
        return;
    }
    if mismatches.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_ANCHOR_MISMATCH,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = mismatches
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_ANCHOR_MISMATCH),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        title: format!(
            "Internal link anchors mismatch target title/slug ({}/{evaluated})",
            mismatches.len()
        ),
        summary: format!(
            "{} of {evaluated} internal link(s) share no significant word with the destination title or URL slug: {sample}.",
            mismatches.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("anchor_mismatches={};evaluated={evaluated}", mismatches.len()),
        )],
        remediation: Some(
            "Align internal anchor text with the destination page's topic, title or slug for clearer navigation and SEO.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_ANCHOR_MISMATCH,
        EvidenceLevel::Source,
    ));
}

pub(super) fn check_dead_end_pages(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let indexable: Vec<_> = graph
        .pages
        .values()
        .filter(|p| p.indexable && p.status_code == Some(200))
        .collect();
    if indexable.len() < 2 {
        checks.push(CheckStatus::skipped(
            RULE_DEAD_END_PAGES,
            EvidenceLevel::Source,
            "fewer than 2 indexable HTTP 200 pages observed".to_owned(),
        ));
        return;
    }
    let dead_ends: Vec<&str> = indexable
        .iter()
        .filter(|p| p.internal_links.is_empty())
        .map(|p| p.url.as_str())
        .collect();
    if dead_ends.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_DEAD_END_PAGES,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = dead_ends
        .iter()
        .take(5)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_DEAD_END_PAGES),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: format!("Dead-end indexable pages ({})", dead_ends.len()),
        summary: format!(
            "{} indexable HTTP 200 page(s) emit zero outgoing internal links (for example: {sample}).",
            dead_ends.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("dead_end_pages={}", dead_ends.len()),
        )],
        remediation: Some(
            "Add contextual navigation, related links or breadcrumb links so users and crawlers can continue exploring.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_DEAD_END_PAGES,
        EvidenceLevel::Source,
    ));
}

pub(super) fn check_sensitive_routes_discovered(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const SENSITIVE_SEGMENTS: &[&str] = &[
        "/admin",
        "/debug",
        "/graphql",
        "/swagger",
        "/openapi.json",
        "/metrics",
        "/actuator",
        "/.env",
        "/.git",
    ];
    let exposed: Vec<&str> = graph
        .pages
        .values()
        .filter(|p| p.status_code == Some(200))
        .filter(|p| {
            url::Url::parse(&p.url).is_ok_and(|u| {
                let path = u.path().to_ascii_lowercase();
                SENSITIVE_SEGMENTS
                    .iter()
                    .any(|seg| path == *seg || path.starts_with(&format!("{seg}/")))
            })
        })
        .map(|p| p.url.as_str())
        .collect();
    if exposed.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_SENSITIVE_ROUTE_DISCOVERED,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = exposed
        .iter()
        .take(5)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_SENSITIVE_ROUTE_DISCOVERED),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        title: format!(
            "Sensitive operational route(s) responded HTTP 200 ({})",
            exposed.len()
        ),
        summary: format!(
            "{} route(s) matching administrative, introspection or debug prefixes returned HTTP 200 without redirecting: {sample}.",
            exposed.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpStatus,
            format!("sensitive_routes_200={}", exposed.len()),
        )],
        remediation: Some(
            "Verify access control and network exposure for admin, debug, schema-introspection and telemetry endpoints.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_SENSITIVE_ROUTE_DISCOVERED,
        EvidenceLevel::Source,
    ));
}
