//! Metadata, entity and sitemap consistency checks.

use crate::analysis::schema::SchemaEntitySummary;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use std::collections::{BTreeMap, HashSet};

use super::{
    ApplicationGraph, RULE_DANGLING_ENTITIES, RULE_DUPLICATE_METADATA, RULE_ENTITY_CONFLICTS,
    RULE_ENTITY_IDENTITY, RULE_LOCAL_BUSINESS_PER_PAGE, RULE_SITEMAP_NON_INDEXABLE,
};

pub(super) fn check_duplicate_metadata(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut by_title: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut by_desc: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for page in graph.pages.values() {
        if !page.indexable || page.status_code != Some(200) {
            continue;
        }
        if let Some(title) = page.title.as_deref()
            && !title.is_empty()
        {
            by_title.entry(title).or_default().push(&page.url);
        }
        if let Some(desc) = page.meta_description.as_deref()
            && !desc.is_empty()
        {
            by_desc.entry(desc).or_default().push(&page.url);
        }
    }

    let dup_title_groups: Vec<&Vec<&str>> =
        by_title.values().filter(|urls| urls.len() > 1).collect();
    let dup_desc_groups: Vec<&Vec<&str>> = by_desc.values().filter(|urls| urls.len() > 1).collect();
    let dup_titles = dup_title_groups.len();
    let dup_descs = dup_desc_groups.len();

    if dup_titles == 0 && dup_descs == 0 {
        checks.push(CheckStatus::passed(
            RULE_DUPLICATE_METADATA,
            EvidenceLevel::Source,
        ));
    } else {
        let mut sample_urls: Vec<&str> = dup_title_groups
            .iter()
            .chain(dup_desc_groups.iter())
            .flat_map(|urls| urls.iter().copied())
            .collect();
        sample_urls.sort_unstable();
        sample_urls.dedup();
        let sample_preview: Vec<&str> = sample_urls.into_iter().take(6).collect();
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DUPLICATE_METADATA),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Duplicate titles or meta descriptions across pages".to_owned(),
            summary: format!(
                "{dup_titles} duplicate `<title>` group(s) and {dup_descs} duplicate meta description group(s) across indexable pages (affected: {}).",
                sample_preview.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "dup_titles={dup_titles};dup_descriptions={dup_descs};urls={}",
                    sample_preview.join(",")
                ),
            )],
            remediation: Some(
                "Give every indexable page a unique `<title>` and `<meta name=\"description\">`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_DUPLICATE_METADATA,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_entity_graph(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let any_entities = graph.pages.values().any(|p| !p.entities.is_empty());
    if !any_entities {
        for rule in [RULE_ENTITY_CONFLICTS, RULE_DANGLING_ENTITIES] {
            checks.push(CheckStatus::skipped(
                (*rule).to_owned(),
                EvidenceLevel::Source,
                "no JSON-LD entities in graph".to_owned(),
            ));
        }
        return;
    }

    let (defined_ids, conflicts) = collect_entity_conflicts(graph);

    if conflicts.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_ENTITY_CONFLICTS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ENTITY_CONFLICTS),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Conflicting Schema.org entity definitions ({})",
                conflicts.len()
            ),
            summary: format!(
                "Shared `@id` entity/entities have conflicting `@type` or `name` across pages: {}.",
                conflicts
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("entity_conflicts={}", conflicts.len()),
            )],
            remediation: Some(
                "Keep `@type` and canonical `name` consistent wherever a shared `@id` is emitted."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_ENTITY_CONFLICTS,
            EvidenceLevel::Source,
        ));
    }

    check_dangling_entities(graph, &defined_ids, findings, checks);
}

pub(super) fn collect_entity_conflicts(graph: &ApplicationGraph) -> (HashSet<&str>, Vec<String>) {
    let mut by_id: BTreeMap<&str, Vec<(Option<&str>, &SchemaEntitySummary)>> = BTreeMap::new();
    let mut ids_by_named_type: BTreeMap<(&[String], &str), HashSet<&str>> = BTreeMap::new();
    let mut defined_ids: HashSet<&str> = HashSet::new();

    for page in graph.pages.values() {
        let primary_lang = page
            .lang
            .as_deref()
            .and_then(|l| l.split(['-', '_']).next())
            .map(str::trim);
        for entity in &page.entities {
            if let Some(id) = entity.id.as_deref() {
                defined_ids.insert(id);
                by_id.entry(id).or_default().push((primary_lang, entity));
                if let Some(name) = entity.name.as_deref()
                    && !name.is_empty()
                {
                    ids_by_named_type
                        .entry((entity.entity_types.as_slice(), name))
                        .or_default()
                        .insert(id);
                }
            }
        }
    }

    let mut conflicts = Vec::new();
    for (id, entries) in &by_id {
        if entries.len() < 2 {
            continue;
        }
        let first_types = &entries[0].1.entity_types;
        let type_conflict = entries
            .iter()
            .skip(1)
            .any(|(_, e)| &e.entity_types != first_types);
        let first_lang = entries[0].0;
        let first_name = &entries[0].1.name;
        let same_lang_name_conflict = entries.iter().skip(1).any(|(lang, e)| {
            *lang == first_lang && first_name.is_some() && e.name.is_some() && &e.name != first_name
        });
        if type_conflict || same_lang_name_conflict {
            conflicts.push((*id).to_owned());
        }
    }
    for ((_, name), ids) in &ids_by_named_type {
        if ids.len() >= 2 {
            conflicts.push(format!("split-identity `{name}` across {} @ids", ids.len()));
        }
    }
    (defined_ids, conflicts)
}

pub(super) fn check_dangling_entities(
    graph: &ApplicationGraph,
    defined_ids: &HashSet<&str>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let same_host = graph
        .pages
        .keys()
        .next()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));

    let mut dangling = Vec::new();
    for page in graph.pages.values() {
        for entity in &page.entities {
            for ref_id in &entity.referenced_ids {
                let is_internal_id = ref_id.starts_with('#')
                    || same_host.as_deref().is_some_and(|h| {
                        url::Url::parse(ref_id)
                            .ok()
                            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                            .is_some_and(|rh| rh == h)
                    });
                if is_internal_id && !defined_ids.contains(ref_id.as_str()) {
                    dangling.push(ref_id.clone());
                }
            }
        }
    }

    if dangling.is_empty() {
        if graph.coverage_complete {
            checks.push(CheckStatus::passed(
                RULE_DANGLING_ENTITIES,
                EvidenceLevel::Source,
            ));
        } else {
            checks.push(CheckStatus::skipped(
                RULE_DANGLING_ENTITIES,
                EvidenceLevel::Source,
                "incomplete crawl coverage; entity resolution cannot be verified".to_owned(),
            ));
        }
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DANGLING_ENTITIES),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: if graph.coverage_complete {
                Confidence::High
            } else {
                Confidence::Low
            },
            title: format!("Dangling internal entity references ({})", dangling.len()),
            summary: format!(
                "{} internal `@id` reference(s) did not resolve to any crawled entity definition: {}.",
                dangling.len(),
                dangling.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("dangling_entities={}", dangling.len()),
            )],
            remediation: Some(
                "Ensure referenced `@id` entities are defined in the site's JSON-LD `@graph`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_DANGLING_ENTITIES,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_sitemap_non_indexable(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let bad: Vec<String> = graph
        .pages
        .values()
        .filter(|p| p.in_sitemap && (!p.indexable || p.status_code.is_some_and(|s| s >= 300)))
        .map(|p| p.url.clone())
        .collect();

    if bad.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_SITEMAP_NON_INDEXABLE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SITEMAP_NON_INDEXABLE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Non-indexable or non-200 URLs in sitemap.xml ({})",
                bad.len()
            ),
            summary: format!(
                "{} sitemap URL(s) are marked `noindex` or return non-200 status: {}.",
                bad.len(),
                bad.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("sitemap_non_indexable={}", bad.len()),
            )],
            remediation: Some(
                "Include only canonical, HTTP 200, indexable URLs in `sitemap.xml`.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_SITEMAP_NON_INDEXABLE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_local_business_per_page(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let indexable: Vec<_> = graph.pages.values().filter(|p| p.indexable).collect();
    if indexable.len() < 4 {
        checks.push(CheckStatus::skipped(
            RULE_LOCAL_BUSINESS_PER_PAGE,
            EvidenceLevel::Source,
            "fewer than 4 indexable pages in graph".to_owned(),
        ));
        return;
    }
    let with_lb = indexable
        .iter()
        .filter(|p| {
            p.entities
                .iter()
                .any(|e| e.entity_types.iter().any(|t| t == "LocalBusiness"))
        })
        .count();
    if with_lb == 0 {
        checks.push(CheckStatus::skipped(
            RULE_LOCAL_BUSINESS_PER_PAGE,
            EvidenceLevel::Source,
            "no LocalBusiness JSON-LD entity observed".to_owned(),
        ));
        return;
    }
    // Flag when repeated across >= 80% of indexable pages.
    if with_lb.saturating_mul(5) >= indexable.len().saturating_mul(4) {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LOCAL_BUSINESS_PER_PAGE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Medium,
            title: format!(
                "LocalBusiness schema repeated on {with_lb}/{} indexable pages",
                indexable.len()
            ),
            summary: format!(
                "{with_lb} of {} indexable pages declare `LocalBusiness` JSON-LD instead of defining it once on the homepage or contact page and referencing it via `@id`.",
                indexable.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("local_business_pages={with_lb};indexable={}", indexable.len()),
            )],
            remediation: Some(
                "Publish full `LocalBusiness` details once on the homepage or contact page and link other pages via `@id`.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_LOCAL_BUSINESS_PER_PAGE,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_LOCAL_BUSINESS_PER_PAGE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_entity_identity_graph(
    graph: &ApplicationGraph,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    type EntityIdentityStats<'a> = (usize, std::collections::BTreeSet<Option<&'a str>>);
    const IDENTITY_TYPES: &[&str] = &["Organization", "LocalBusiness", "Person", "WebSite"];
    let mut by_key: BTreeMap<(String, String), EntityIdentityStats<'_>> = BTreeMap::new();
    let mut saw_identity = false;
    for page in graph.pages.values().filter(|p| p.indexable) {
        for entity in &page.entities {
            let Some(kind) = entity
                .entity_types
                .iter()
                .find(|t| IDENTITY_TYPES.contains(&t.as_str()))
            else {
                continue;
            };
            let Some(name) = entity
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            saw_identity = true;
            let entry = by_key
                .entry((kind.clone(), name.to_ascii_lowercase()))
                .or_default();
            entry.0 += 1;
            entry.1.insert(
                entity
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            );
        }
    }
    if !saw_identity {
        checks.push(CheckStatus::skipped(
            RULE_ENTITY_IDENTITY,
            EvidenceLevel::Source,
            "no named Organization, LocalBusiness, Person or WebSite entities observed".to_owned(),
        ));
        return;
    }
    let issues: Vec<String> = by_key
        .into_iter()
        .filter_map(|((kind, name), (count, ids))| {
            if count < 2 {
                return None;
            }
            if ids.len() == 1 && ids.contains(&None) {
                Some(format!("{kind} `{name}` repeated {count}x without `@id`"))
            } else if ids.len() > 1 {
                Some(format!(
                    "{kind} `{name}` uses {} distinct `@id` values across {count} occurrences",
                    ids.len()
                ))
            } else {
                None
            }
        })
        .collect();
    if issues.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_ENTITY_IDENTITY,
            EvidenceLevel::Source,
        ));
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_ENTITY_IDENTITY),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!("Inconsistent entity identity across pages ({})", issues.len()),
        summary: issues.iter().take(4).cloned().collect::<Vec<_>>().join("; "),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("entity_identity_issues={}", issues.len()),
        )],
        remediation: Some(
            "Assign one stable canonical `@id` URI to recurring `Organization`, `LocalBusiness`, `Person` and `WebSite` entities and reference it consistently across pages.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_ENTITY_IDENTITY,
        EvidenceLevel::Source,
    ));
}
