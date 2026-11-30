//! Near-duplicate detection by text simhash.

use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use std::collections::BTreeSet;

use super::{ApplicationGraph, RULE_EXACT_DUPLICATE_CONTENT, RULE_NEAR_DUPLICATE_SIMHASH};

/// Computes a 64-bit FNV-1a `SimHash` over distinct normalised 3-word shingles when `text` has >= 25 tokens.
#[must_use]
pub fn compute_text_simhash(text: &str) -> Option<u64> {
    let tokens: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
        .map(str::to_ascii_lowercase)
        .collect();
    if tokens.len() < 25 {
        return None;
    }

    let mut distinct_shingles: BTreeSet<u64> = BTreeSet::new();
    for window in tokens.windows(3) {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for tok in window {
            for b in tok.as_bytes() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        distinct_shingles.insert(h);
    }

    if distinct_shingles.is_empty() {
        return None;
    }

    let mut weights = [0_i32; 64];
    for h in distinct_shingles {
        for (bit, weight) in weights.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *weight += 1;
            } else {
                *weight -= 1;
            }
        }
    }

    let mut fingerprint = 0_u64;
    for (bit, &w) in weights.iter().enumerate() {
        if w > 0 {
            fingerprint |= 1_u64 << bit;
        }
    }
    Some(fingerprint)
}

pub(super) fn connected_components(node_count: usize, edges: &[(usize, usize)]) -> Vec<Vec<usize>> {
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    for &(u, v) in edges {
        adj[u].push(v);
        adj[v].push(u);
    }
    let mut visited = vec![false; node_count];
    let mut clusters = Vec::new();
    for start in 0..node_count {
        if visited[start] || adj[start].is_empty() {
            continue;
        }
        let mut stack = vec![start];
        visited[start] = true;
        let mut component = Vec::new();
        while let Some(node) = stack.pop() {
            component.push(node);
            for &next in &adj[node] {
                if !visited[next] {
                    visited[next] = true;
                    stack.push(next);
                }
            }
        }
        if component.len() >= 2 {
            component.sort_unstable();
            clusters.push(component);
        }
    }
    clusters
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_duplicate_cluster_finding(
    hashed: &[(&str, u64)],
    clusters: &[Vec<usize>],
    rule_id: &'static str,
    kind: FindingKind,
    severity: Severity,
    confidence: Confidence,
    title_prefix: &str,
    summary_desc: &str,
    remediation: &str,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if clusters.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(rule_id.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }

    let first_cluster = clusters[0]
        .iter()
        .map(|&idx| hashed[idx].0)
        .collect::<Vec<_>>()
        .join(", ");
    let evidence_refs: Vec<EvidenceRef> = clusters
        .iter()
        .flat_map(|c| c.iter().map(|&idx| hashed[idx].0))
        .take(10)
        .map(|url| EvidenceRef::new(EvidenceSource::HttpBody, url.to_owned()))
        .collect();
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind,
        severity,
        confidence,
        title: format!("{title_prefix} ({})", clusters.len()),
        summary: format!(
            "{} {summary_desc} (for example [{first_cluster}]).",
            clusters.len()
        ),
        evidence_refs,
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(rule_id),
        evidence_level: EvidenceLevel::Source,
    });
}

pub(super) fn check_near_duplicate_simhash(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let hashed: Vec<(&str, u64)> = graph
        .pages
        .values()
        .filter(|p| p.indexable)
        .filter_map(|p| p.text_simhash.map(|h| (p.url.as_str(), h)))
        .collect();
    if hashed.len() < 2 {
        for rule_id in [RULE_NEAR_DUPLICATE_SIMHASH, RULE_EXACT_DUPLICATE_CONTENT] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new(rule_id),
                evidence_level: EvidenceLevel::Source,
                reason: "fewer than two indexable pages with text_simhash".to_owned(),
            });
        }
        return;
    }

    let mut exact_edges: Vec<(usize, usize)> = Vec::new();
    let mut near_edges: Vec<(usize, usize)> = Vec::new();
    let mut has_near_edge = vec![false; hashed.len()];

    for i in 0..hashed.len() {
        for j in (i + 1)..hashed.len() {
            let dist = (hashed[i].1 ^ hashed[j].1).count_ones();
            if dist == 0 {
                exact_edges.push((i, j));
                near_edges.push((i, j));
            } else if dist <= 6 {
                near_edges.push((i, j));
                has_near_edge[i] = true;
                has_near_edge[j] = true;
            }
        }
    }

    let exact_clusters = connected_components(hashed.len(), &exact_edges);
    record_duplicate_cluster_finding(
        &hashed,
        &exact_clusters,
        RULE_EXACT_DUPLICATE_CONTENT,
        FindingKind::Deterministic,
        Severity::High,
        Confidence::High,
        "Exact duplicate primary content clusters detected",
        "exact-duplicate content cluster(s) share identical distinct-shingle SimHash",
        "Consolidate exact-duplicate pages with canonical tags, 301 redirects, or distinct primary content.",
        findings,
        checks,
    );

    let near_clusters: Vec<Vec<usize>> = connected_components(hashed.len(), &near_edges)
        .into_iter()
        .filter(|c| c.iter().any(|&idx| has_near_edge[idx]))
        .collect();
    record_duplicate_cluster_finding(
        &hashed,
        &near_clusters,
        RULE_NEAR_DUPLICATE_SIMHASH,
        FindingKind::Heuristic,
        Severity::Medium,
        Confidence::Medium,
        "Near-duplicate content clusters detected",
        "transitive near-duplicate content cluster(s) share distinct-shingle SimHash distance <= 6",
        "Consolidate near-duplicate pages with canonical tags or differentiate page copy.",
        findings,
        checks,
    );
}
