//! `SuchZwerg` — search visibility, metadata, and indexability checks.
//!
//! Consumes shared [`DocumentObservations`] and HTTP headers; heading hierarchy
//! and structural semantics belong to `StrukturZwerg`.

use crate::analysis::document::DocumentObservations;
use crate::analysis::header_value;
use crate::analysis::schema;
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

const RULE_TITLE: &str = "such.meta.title";
const RULE_TITLE_LENGTH: &str = "such.meta.title_length";
const RULE_DESCRIPTION: &str = "such.meta.description";
const RULE_CANONICAL: &str = "such.meta.canonical";
const RULE_ROBOTS: &str = "such.indexability.robots";
const RULE_H1: &str = "such.meta.h1";
const RULE_HREFLANG: &str = "such.i18n.hreflang";
const RULE_JSON_LD: &str = "such.schema.json_ld";
const RULE_SOCIAL: &str = "such.social.metadata";
const RULE_URL_HYGIENE: &str = "such.url.hygiene";
const RULE_CANONICAL_ABSOLUTE: &str = "such.meta.canonical_absolute";
const RULE_FEED_AUTODISCOVERY: &str = "such.feeds.autodiscovery";
const RULE_HREFLANG_SELF_REF: &str = "such.i18n.missing_self_reference";
const RULE_SOCIAL_IMAGE: &str = "such.social.missing_preview_image";
const RULE_MULTIPLE_TITLES: &str = "such.meta.multiple_titles";
const RULE_MULTIPLE_CANONICALS: &str = "such.canonical.multiple_declarations";
const RULE_AX_RENDERING_DEP: &str = "such.ax.rendering_dependency";
const RULE_NOINDEX_CANONICAL_CONFLICT: &str = "such.indexability.noindex_canonical_conflict";
const RULE_EMPTY_JSON_LD_ENTITIES: &str = "such.schema.empty_json_ld_entities";
const RULE_VIDEO_OBJECT_SCHEMA: &str = "such.schema.video_object";
const RULE_ROBOTS_HEADER_CONFLICT: &str = "such.indexability.robots_header_conflict";
const RULE_OG_URL_MISMATCH: &str = "such.social.og_url_mismatch";
const RULE_CANONICAL_HEADER_MISMATCH: &str = "such.canonical.header_mismatch";

/// All rule identifiers owned by `SuchZwerg`.
pub const ALL_RULES: &[&str] = &[
    RULE_TITLE,
    RULE_TITLE_LENGTH,
    RULE_DESCRIPTION,
    RULE_CANONICAL,
    RULE_ROBOTS,
    RULE_H1,
    RULE_HREFLANG,
    RULE_JSON_LD,
    RULE_SOCIAL,
    RULE_URL_HYGIENE,
    RULE_CANONICAL_ABSOLUTE,
    RULE_FEED_AUTODISCOVERY,
    RULE_HREFLANG_SELF_REF,
    RULE_SOCIAL_IMAGE,
    RULE_MULTIPLE_TITLES,
    RULE_MULTIPLE_CANONICALS,
    RULE_AX_RENDERING_DEP,
    schema::RULE_SCHEMA_TYPE_REQUIREMENTS,
    schema::RULE_SCHEMA_SAME_AS,
    schema::RULE_SCHEMA_ENTITY_REFS,
    RULE_NOINDEX_CANONICAL_CONFLICT,
    RULE_EMPTY_JSON_LD_ENTITIES,
    RULE_ROBOTS_HEADER_CONFLICT,
    RULE_OG_URL_MISMATCH,
    RULE_CANONICAL_HEADER_MISMATCH,
    RULE_VIDEO_OBJECT_SCHEMA,
];

/// Evaluates search metadata and indexability signals over `http` and `obs`.
///
/// On HTTP error responses (`status_code >= 400`), indexability metadata rules
/// that assume an indexable document (`such.meta.title`, `such.meta.title_length`,
/// `such.meta.description`, `such.meta.canonical`, `such.meta.canonical_absolute`,
/// `such.social.metadata`, and `such.social.missing_preview_image`) are recorded as `Skipped`
/// rather than `Failed` or `Passed`. User-facing `<title>` and `lang` checks stay active in
/// `ZugänglichkeitsZwerg` (`a11y.doc.title_presence`, `a11y.doc.lang`).
#[must_use]
pub fn analyse(http: &HttpEvidence, obs: &DocumentObservations) -> AnalyserResult {
    let mut findings = Vec::new();
    let mut checks = Vec::new();

    if http.status_code >= 400 {
        skip_non_indexable_metadata(http.status_code, &mut checks);
    } else {
        check_title(obs, &mut findings, &mut checks);
        check_description(obs, &mut findings, &mut checks);
        check_canonical(obs, &mut findings, &mut checks);
        check_canonical_absolute(obs, &mut findings, &mut checks);
        check_social_meta(obs, &mut findings, &mut checks);
        check_social_preview_image(obs, &mut findings, &mut checks);
    }
    check_robots(http, obs, &mut findings, &mut checks);
    check_h1(obs, &mut findings, &mut checks);
    check_hreflang(obs, &mut findings, &mut checks);
    check_json_ld(obs, &mut findings, &mut checks);
    schema::analyse_into(obs, &mut findings, &mut checks);
    check_url_hygiene(http, &mut findings, &mut checks);
    check_feed_autodiscovery(obs, &mut findings, &mut checks);
    check_hreflang_self_reference(http, obs, &mut findings, &mut checks);
    check_multiple_titles_and_canonicals(obs, &mut findings, &mut checks);
    check_ax_rendering_dependency(http, obs, &mut findings, &mut checks);
    check_noindex_canonical_conflict_and_schema(http, obs, &mut findings, &mut checks);
    check_robots_header_conflict(http, obs, &mut findings, &mut checks);
    check_og_url_mismatch(obs, &mut findings, &mut checks);
    check_canonical_header_mismatch(http, obs, &mut findings, &mut checks);
    check_video_object_schema(obs, &mut findings, &mut checks);

    AnalyserResult {
        dwarf_id: DwarfId::Such,
        findings,
        checks,
    }
}

fn skip_non_indexable_metadata(status_code: u16, checks: &mut Vec<CheckStatus>) {
    checks.push(CheckStatus::skipped(
        RULE_TITLE,
        EvidenceLevel::Source,
        format!(
            "HTTP error response ({status_code}) is non-indexable; user-facing <title> presence is checked by a11y.doc.title_presence"
        ),
    ));
    let reason = format!("HTTP error response ({status_code}) is non-indexable");
    for rule_id in [
        RULE_TITLE_LENGTH,
        RULE_DESCRIPTION,
        RULE_CANONICAL,
        RULE_CANONICAL_ABSOLUTE,
        RULE_SOCIAL,
        RULE_SOCIAL_IMAGE,
    ] {
        checks.push(CheckStatus::skipped(
            rule_id,
            EvidenceLevel::Source,
            reason.clone(),
        ));
    }
}

fn check_title(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(title) = obs.title.as_deref() else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TITLE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Missing or empty <title> element".to_owned(),
            summary: "Document does not contain a non-empty `<title>` tag.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "title=absent_or_empty",
            )],
            remediation: Some("Add a unique, descriptive `<title>` (10–60 characters).".to_owned()),
        });
        checks.push(CheckStatus::failed(RULE_TITLE, EvidenceLevel::Source));
        checks.push(CheckStatus::skipped(
            RULE_TITLE_LENGTH,
            EvidenceLevel::Source,
            "no non-empty <title> element present".to_owned(),
        ));
        return;
    };

    checks.push(CheckStatus::passed(RULE_TITLE, EvidenceLevel::Source));
    let len = title.chars().count();
    if (10..=60).contains(&len) {
        checks.push(CheckStatus::passed(
            RULE_TITLE_LENGTH,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TITLE_LENGTH),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Medium,
            title: format!("Suboptimal <title> length ({len} chars)"),
            summary: format!("Title `{title}` is outside the typical 10–60 character range."),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("title_chars={len}"),
            )],
            remediation: Some(
                "Keep `<title>` concise and descriptive (10–60 characters).".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_TITLE_LENGTH,
            EvidenceLevel::Source,
        ));
    }
}

fn check_description(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.meta_description.is_some() {
        checks.push(CheckStatus::passed(RULE_DESCRIPTION, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DESCRIPTION),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Missing or empty meta description".to_owned(),
            summary: "Document does not include a non-empty `<meta name=\"description\">`."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "meta.description=absent_or_empty",
            )],
            remediation: Some("Add a concise `<meta name=\"description\">` summary.".to_owned()),
        });
        checks.push(CheckStatus::failed(RULE_DESCRIPTION, EvidenceLevel::Source));
    }
}

fn check_canonical(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.canonical_url.is_some() {
        checks.push(CheckStatus::passed(RULE_CANONICAL, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CANONICAL),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Missing canonical link tag".to_owned(),
            summary: "Document does not specify `<link rel=\"canonical\" href=\"...\">`."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "link.canonical=absent",
            )],
            remediation: Some(
                "Add a canonical link element pointing to the preferred URL.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_CANONICAL, EvidenceLevel::Source));
    }
}

fn check_robots(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let meta_noindex = obs
        .meta_robots
        .as_deref()
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
    let header_noindex = header_value(http, "x-robots-tag")
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));

    if meta_noindex || header_noindex {
        let source = if header_noindex {
            EvidenceSource::HttpHeaders
        } else {
            EvidenceSource::HttpBody
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ROBOTS),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Page marked noindex".to_owned(),
            summary:
                "Robots directive (`meta[name=\"robots\"]` or `X-Robots-Tag`) includes `noindex`."
                    .to_owned(),
            evidence_refs: vec![EvidenceRef::new(source, "robots=noindex")],
            remediation: Some(
                "Verify `noindex` is intentional if this URL should appear in search results."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_ROBOTS, EvidenceLevel::Source));
    } else {
        checks.push(CheckStatus::passed(RULE_ROBOTS, EvidenceLevel::Source));
    }
}

fn check_h1(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let h1_count = obs
        .headings
        .iter()
        .filter(|h| h.level == 1 && !h.text.is_empty())
        .count();
    match h1_count {
        1 => checks.push(CheckStatus::passed(RULE_H1, EvidenceLevel::Source)),
        0 => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_H1),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Missing primary <h1> heading".to_owned(),
                summary: "Document does not contain a non-empty `<h1>` heading.".to_owned(),
                evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpBody, "h1_count=0")],
                remediation: Some(
                    "Add a single descriptive `<h1>` heading matching the page topic.".to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(RULE_H1, EvidenceLevel::Source));
        }
        n => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_H1),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Heuristic,
                severity: Severity::Low,
                confidence: Confidence::Medium,
                title: format!("Multiple <h1> headings ({n})"),
                summary: format!("Document contains {n} non-empty `<h1>` headings."),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!("h1_count={n}"),
                )],
                remediation: Some("Prefer a single primary `<h1>` heading per page.".to_owned()),
            });
            checks.push(CheckStatus::failed(RULE_H1, EvidenceLevel::Source));
        }
    }
}

fn check_hreflang(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.hreflangs.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_HREFLANG,
            EvidenceLevel::Source,
            "no hreflang alternate links declared".to_owned(),
        ));
        return;
    }

    let mut seen = std::collections::HashSet::new();
    let mut duplicates = Vec::new();
    let mut non_absolute = Vec::new();

    for item in &obs.hreflangs {
        let lang = item.lang.to_ascii_lowercase();
        if !seen.insert(lang.clone()) {
            duplicates.push(lang);
        }
        if !item.href.starts_with("http://") && !item.href.starts_with("https://") {
            non_absolute.push(item.href.clone());
        }
    }

    let mut issues = Vec::new();
    if !duplicates.is_empty() {
        issues.push(format!("duplicate hreflang(s): {}", duplicates.join(", ")));
    }
    if !non_absolute.is_empty() {
        issues.push(format!(
            "{} non-absolute hreflang URL(s)",
            non_absolute.len()
        ));
    }

    if issues.is_empty() {
        checks.push(CheckStatus::passed(RULE_HREFLANG, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HREFLANG),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Invalid or incomplete hreflang configuration".to_owned(),
            summary: issues.join("; "),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("hreflang_count={}", obs.hreflangs.len()),
            )],
            remediation: Some(
                "Ensure unique `hreflang` codes, absolute URLs, and an `x-default` fallback."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_HREFLANG, EvidenceLevel::Source));
    }
}

fn check_json_ld(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.json_ld_blocks.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_JSON_LD,
            EvidenceLevel::Source,
            "no JSON-LD structured data blocks present".to_owned(),
        ));
        return;
    }

    let mut invalid_blocks = 0usize;
    let mut missing_schema_keys = 0usize;

    for raw in &obs.json_ld_blocks {
        match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(val) => {
                let has_schema_keys = |v: &serde_json::Value| -> bool {
                    v.as_object().is_some_and(|map| {
                        map.contains_key("@context")
                            && (map.contains_key("@type") || map.contains_key("@graph"))
                    })
                };
                let valid_shape = match &val {
                    serde_json::Value::Object(_) => has_schema_keys(&val),
                    serde_json::Value::Array(items) => {
                        !items.is_empty() && items.iter().all(has_schema_keys)
                    }
                    _ => false,
                };
                if !valid_shape {
                    missing_schema_keys += 1;
                }
            }
            Err(_) => invalid_blocks += 1,
        }
    }

    if invalid_blocks == 0 && missing_schema_keys == 0 {
        checks.push(CheckStatus::passed(RULE_JSON_LD, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_JSON_LD),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Invalid or incomplete JSON-LD structured data".to_owned(),
            summary: format!(
                "{invalid_blocks} malformed JSON-LD block(s), {missing_schema_keys} missing `@context`/`@type`."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("json_ld_blocks={}", obs.json_ld_blocks.len()),
            )],
            remediation: Some(
                "Validate `<script type=\"application/ld+json\">` syntax and include `@context` and `@type`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_JSON_LD, EvidenceLevel::Source));
    }
}

fn check_social_meta(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let social = &obs.social_meta;
    let present_og = [
        social.og_title.is_some(),
        social.og_description.is_some(),
        social.og_image.is_some(),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    if present_og == 3 {
        checks.push(CheckStatus::passed(RULE_SOCIAL, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SOCIAL),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: if present_og == 0 {
                "Missing Open Graph social metadata".to_owned()
            } else {
                format!("Incomplete Open Graph metadata ({present_og}/3 core tags)")
            },
            summary: "Core Open Graph tags (`og:title`, `og:description`, `og:image`) are missing or incomplete."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("og_core_tags={present_og}/3"),
            )],
            remediation: Some(
                "Add `og:title`, `og:description`, and `og:image` meta properties for consistent link previews."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_SOCIAL, EvidenceLevel::Source));
    }
}

fn check_url_hygiene(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Ok(parsed) = url::Url::parse(&http.final_url) else {
        checks.push(CheckStatus::skipped(
            RULE_URL_HYGIENE,
            EvidenceLevel::Source,
            "final URL could not be parsed".to_owned(),
        ));
        return;
    };
    let path = parsed.path();
    let lower_full = http.final_url.to_ascii_lowercase();
    let mut issues = Vec::new();
    if path.chars().any(|c| c.is_ascii_uppercase()) {
        issues.push("uppercase path characters");
    }
    if path.contains('_') {
        issues.push("underscores in path");
    }
    if path.contains("//") || path.contains("%20") || path.contains(' ') {
        issues.push("spaces or double slashes in path");
    }
    if [
        "jsessionid=",
        "phpsessid=",
        "aspsessionid",
        "sessionid=",
        ";jsessionid",
    ]
    .iter()
    .any(|marker| lower_full.contains(marker))
    {
        issues.push("session identifier in URL");
    }
    if http.final_url.len() > 115 {
        issues.push("URL exceeds 115 characters");
    }
    if issues.is_empty() {
        checks.push(CheckStatus::passed(RULE_URL_HYGIENE, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_URL_HYGIENE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Non-canonical or unhygienic URL formatting".to_owned(),
            summary: format!("URL `{}` exhibits: {}.", http.final_url, issues.join(", ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("path={path}"),
            )],
            remediation: Some(
                "Prefer short, lowercase, hyphen-separated URLs without session identifiers."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_URL_HYGIENE, EvidenceLevel::Source));
    }
}

fn check_canonical_absolute(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(canonical) = obs.canonical_url.as_deref() else {
        checks.push(CheckStatus::skipped(
            RULE_CANONICAL_ABSOLUTE,
            EvidenceLevel::Source,
            "no canonical link declared".to_owned(),
        ));
        return;
    };

    if canonical.starts_with("https://") || canonical.starts_with("http://") {
        checks.push(CheckStatus::passed(
            RULE_CANONICAL_ABSOLUTE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CANONICAL_ABSOLUTE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Relative canonical URL".to_owned(),
            summary: format!(
                "Canonical link `{canonical}` is relative; search engines require an absolute `https://` URL."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("canonical={canonical}"),
            )],
            remediation: Some("Use a fully-qualified absolute URL in `<link rel=\"canonical\">`.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_CANONICAL_ABSOLUTE,
            EvidenceLevel::Source,
        ));
    }
}

fn check_feed_autodiscovery(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.feed_links_count > 0 {
        checks.push(CheckStatus::passed(
            RULE_FEED_AUTODISCOVERY,
            EvidenceLevel::Source,
        ));
    } else if obs.visible_word_count < 150 {
        checks.push(CheckStatus::skipped(
            RULE_FEED_AUTODISCOVERY,
            EvidenceLevel::Source,
            "page has fewer than 150 visible words".to_owned(),
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FEED_AUTODISCOVERY),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Low,
            title: "No RSS/Atom/JSON feed autodiscovery link".to_owned(),
            summary: "Substantive page does not advertise a syndication feed via `<link rel=\"alternate\" type=\"application/rss+xml\">`."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "feed_links_count=0",
            )],
            remediation: Some(
                "Expose an RSS, Atom, or JSON Feed autodiscovery link in `<head>` for editorial sections."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_FEED_AUTODISCOVERY,
            EvidenceLevel::Source,
        ));
    }
}

fn check_hreflang_self_reference(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.hreflangs.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_HREFLANG_SELF_REF,
            EvidenceLevel::Source,
            "no hreflang declarations present".to_owned(),
        ));
        return;
    }

    let expected = obs.canonical_url.as_deref().unwrap_or(&http.final_url);
    let expected_norm = expected.trim_end_matches('/');
    let has_self = obs
        .hreflangs
        .iter()
        .any(|h| h.href.trim_end_matches('/') == expected_norm);

    if has_self {
        checks.push(CheckStatus::passed(
            RULE_HREFLANG_SELF_REF,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HREFLANG_SELF_REF),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Hreflang cluster omits self-referencing alternate link".to_owned(),
            summary: format!(
                "Page declares {} hreflang link(s) without a self-referencing entry for `{expected}`.",
                obs.hreflangs.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("hreflang_count={};self_ref=false", obs.hreflangs.len()),
            )],
            remediation: Some(
                "Include a self-referencing `<link rel=\"alternate\" hreflang=\"...\">` pointing to the page's canonical URL."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_HREFLANG_SELF_REF,
            EvidenceLevel::Source,
        ));
    }
}

fn check_social_preview_image(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_og = obs.social_meta.og_title.is_some() || obs.social_meta.og_description.is_some();
    if !has_og {
        checks.push(CheckStatus::skipped(
            RULE_SOCIAL_IMAGE,
            EvidenceLevel::Source,
            "no Open Graph metadata declared".to_owned(),
        ));
        return;
    }

    let valid_img = obs
        .social_meta
        .og_image
        .as_deref()
        .is_some_and(|img| img.starts_with("https://") || img.starts_with("http://"));

    if valid_img {
        checks.push(CheckStatus::passed(
            RULE_SOCIAL_IMAGE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SOCIAL_IMAGE),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Open Graph metadata missing absolute og:image".to_owned(),
            summary: "Document declares Open Graph tags without an absolute `https://`/`http://` `og:image` preview URL.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "og_image_valid=false",
            )],
            remediation: Some("Provide an absolute `og:image` URL (1200x630 recommended).".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_SOCIAL_IMAGE,
            EvidenceLevel::Source,
        ));
    }
}

fn check_multiple_titles_and_canonicals(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.title_count > 1 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_MULTIPLE_TITLES),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Multiple <title> elements ({})", obs.title_count),
            summary: format!(
                "Document declares {} <title> elements; crawlers expect a single `<title>`.",
                obs.title_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("title_count={}", obs.title_count),
            )],
            remediation: Some("Emit only one `<title>` element in `<head>`.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_MULTIPLE_TITLES,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_MULTIPLE_TITLES,
            EvidenceLevel::Source,
        ));
    }

    if obs.canonical_count > 1 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_MULTIPLE_CANONICALS),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Multiple <link rel=\"canonical\"> declarations ({})", obs.canonical_count),
            summary: format!(
                "Document declares {} canonical links, which causes search engines to ignore canonicalisation.",
                obs.canonical_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("canonical_count={}", obs.canonical_count),
            )],
            remediation: Some("Emit a single `<link rel=\"canonical\">` in `<head>`.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_MULTIPLE_CANONICALS,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_MULTIPLE_CANONICALS,
            EvidenceLevel::Source,
        ));
    }
}

fn check_ax_rendering_dependency(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let executable_scripts = obs.scripts.iter().filter(|s| s.is_executable_js()).count();
    if http.body_bytes > 512 && obs.visible_word_count < 20 && executable_scripts >= 2 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AX_RENDERING_DEP),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: "Primary content appears dependent on client-side JS rendering".to_owned(),
            summary: format!(
                "Source HTML ({} bytes, {} executable JS script(s)) contains only {} visible word(s), limiting non-JS crawler/agent extraction.",
                http.body_bytes, executable_scripts, obs.visible_word_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "visible_words={};executable_scripts={}",
                    obs.visible_word_count, executable_scripts
                ),
            )],
            remediation: Some(
                "Provide server-side rendered (SSR) or pre-rendered HTML for primary content."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_AX_RENDERING_DEP,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_AX_RENDERING_DEP,
            EvidenceLevel::Source,
        ));
    }
}

fn check_noindex_canonical_conflict_and_schema(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let meta_noindex = obs
        .meta_robots
        .as_deref()
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
    let header_noindex = header_value(http, "x-robots-tag")
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
    let is_noindex = meta_noindex || header_noindex;

    if let Some(canon) = obs.canonical_url.as_deref()
        && is_noindex
    {
        let diff_target = canon != http.final_url;
        if diff_target {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_NOINDEX_CANONICAL_CONFLICT),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Conflicting noindex directive and external canonical".to_owned(),
                summary: format!(
                    "Page declares `noindex` while canonical points to `{canon}` instead of `{}`.",
                    http.final_url
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!("noindex=true;canonical={canon}"),
                )],
                remediation: Some(
                    "Remove `noindex` when consolidating via `rel=\"canonical\"`, or drop the cross-URL canonical."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(
                RULE_NOINDEX_CANONICAL_CONFLICT,
                EvidenceLevel::Source,
            ));
        } else {
            checks.push(CheckStatus::passed(
                RULE_NOINDEX_CANONICAL_CONFLICT,
                EvidenceLevel::Source,
            ));
        }
    } else {
        checks.push(CheckStatus::skipped(
            RULE_NOINDEX_CANONICAL_CONFLICT,
            EvidenceLevel::Source,
            "page does not combine noindex with canonical".to_owned(),
        ));
    }

    if obs.json_ld_blocks.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_EMPTY_JSON_LD_ENTITIES,
            EvidenceLevel::Source,
            "no JSON-LD blocks present".to_owned(),
        ));
    } else {
        let extracted = crate::analysis::schema::extract_entities(&obs.json_ld_blocks);
        let has_typed_entity = extracted
            .entities
            .iter()
            .any(|e| !e.entity_types.is_empty());
        if has_typed_entity {
            checks.push(CheckStatus::passed(
                RULE_EMPTY_JSON_LD_ENTITIES,
                EvidenceLevel::Source,
            ));
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_EMPTY_JSON_LD_ENTITIES),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: "JSON-LD blocks yield no typed Schema.org entities".to_owned(),
                summary: format!(
                    "Found {} JSON-LD block(s), but none declared a valid `@type` entity.",
                    obs.json_ld_blocks.len()
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!(
                        "json_ld_blocks={};typed_entities=0",
                        obs.json_ld_blocks.len()
                    ),
                )],
                remediation: Some(
                    "Include valid Schema.org `@context` and `@type` fields in JSON-LD blocks."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(
                RULE_EMPTY_JSON_LD_ENTITIES,
                EvidenceLevel::Source,
            ));
        }
    }
}

fn check_robots_header_conflict(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let x_robots = header_value(http, "x-robots-tag").map(str::to_ascii_lowercase);
    let meta_robots = obs.meta_robots.as_deref().map(str::to_ascii_lowercase);

    let (Some(hdr), Some(meta)) = (x_robots, meta_robots) else {
        checks.push(CheckStatus::passed(
            RULE_ROBOTS_HEADER_CONFLICT,
            EvidenceLevel::Source,
        ));
        return;
    };

    let hdr_noindex = hdr.contains("noindex");
    let meta_noindex = meta.contains("noindex");
    let hdr_nofollow = hdr.contains("nofollow");
    let meta_nofollow = meta.contains("nofollow");

    if hdr_noindex != meta_noindex || hdr_nofollow != meta_nofollow {
        checks.push(CheckStatus::failed(
            RULE_ROBOTS_HEADER_CONFLICT,
            EvidenceLevel::Source,
        ));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ROBOTS_HEADER_CONFLICT),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Conflicting HTTP `X-Robots-Tag` and HTML `<meta name=\"robots\">` directives"
                .to_owned(),
            summary: format!(
                "HTTP `X-Robots-Tag` (`{hdr}`) and HTML `<meta name=\"robots\">` (`{meta}`) disagree on `noindex`/`nofollow`."
            ),
            evidence_refs: vec![
                EvidenceRef::new(EvidenceSource::HttpHeaders, format!("x-robots-tag={hdr}")),
                EvidenceRef::new(EvidenceSource::HttpBody, format!("meta_robots={meta}")),
            ],
            remediation: Some(
                "Align `X-Robots-Tag` and `<meta name=\"robots\">` so search engines receive unambiguous indexability directives."
                    .to_owned(),
            ),
        });
    } else {
        checks.push(CheckStatus::passed(
            RULE_ROBOTS_HEADER_CONFLICT,
            EvidenceLevel::Source,
        ));
    }
}

fn check_og_url_mismatch(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (Some(og_url), Some(canonical)) = (
        obs.social_meta.og_url.as_deref(),
        obs.canonical_url.as_deref(),
    ) else {
        checks.push(CheckStatus::passed(
            RULE_OG_URL_MISMATCH,
            EvidenceLevel::Source,
        ));
        return;
    };

    let norm = |u: &str| u.trim().trim_end_matches('/').to_ascii_lowercase();
    if norm(og_url) == norm(canonical) {
        checks.push(CheckStatus::passed(
            RULE_OG_URL_MISMATCH,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::failed(
            RULE_OG_URL_MISMATCH,
            EvidenceLevel::Source,
        ));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_OG_URL_MISMATCH),
            category: FindingCategory::Seo,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "`og:url` does not match `<link rel=\"canonical\">`".to_owned(),
            summary: format!(
                "Open Graph `og:url` (`{og_url}`) differs from canonical URL (`{canonical}`), which can split social share metadata across URLs."
            ),
            evidence_refs: vec![
                EvidenceRef::new(EvidenceSource::HttpBody, format!("og:url={og_url}")),
                EvidenceRef::new(EvidenceSource::HttpBody, format!("canonical={canonical}")),
            ],
            remediation: Some(
                "Set `<meta property=\"og:url\">` to the exact canonical URL of the page."
                    .to_owned(),
            ),
        });
    }
}

fn check_canonical_header_mismatch(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_CANONICAL_HEADER_MISMATCH);
    let header_canonical = extract_link_header_canonical(http);
    let (Some(hdr_url), Some(html_url)) = (header_canonical, obs.canonical_url.as_deref()) else {
        checks.push(CheckStatus::skipped(
            rule_id,
            EvidenceLevel::Source,
            "requires both HTTP Link rel=canonical header and HTML canonical link".to_owned(),
        ));
        return;
    };

    if hdr_url.trim().eq_ignore_ascii_case(html_url.trim()) {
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
            title: "HTTP `Link` canonical header conflicts with HTML `<link rel=\"canonical\">`"
                .to_owned(),
            summary: format!(
                "HTTP `Link` header canonical (`{hdr_url}`) differs from HTML `<link rel=\"canonical\">` (`{html_url}`)."
            ),
            evidence_refs: vec![
                EvidenceRef::new(EvidenceSource::HttpHeaders, format!("link_canonical={hdr_url}")),
                EvidenceRef::new(EvidenceSource::HttpBody, format!("html_canonical={html_url}")),
            ],
            remediation: Some(
                "Align the HTTP `Link: <...>; rel=\"canonical\"` header and the HTML `<link rel=\"canonical\">` tag to the same URL."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
    }
}

fn extract_link_header_canonical(http: &HttpEvidence) -> Option<String> {
    for val in http.header_values("link") {
        for part in val.split(',') {
            let lower = part.to_ascii_lowercase();
            if lower.contains("rel=\"canonical\"") || lower.contains("rel=canonical") {
                let start = part.find('<')?;
                let end = part[start + 1..].find('>')?;
                let url = part[start + 1..start + 1 + end].trim();
                if !url.is_empty() {
                    return Some(url.to_owned());
                }
            }
        }
    }
    None
}

fn check_video_object_schema(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.content_video_count == 0 {
        checks.push(CheckStatus::skipped(
            RULE_VIDEO_OBJECT_SCHEMA,
            EvidenceLevel::Source,
            "no non-background <video> elements observed".to_owned(),
        ));
        return;
    }
    let has_video_object = obs
        .json_ld_blocks
        .iter()
        .any(|block| block.contains("VideoObject"));
    if has_video_object {
        checks.push(CheckStatus::passed(
            RULE_VIDEO_OBJECT_SCHEMA,
            EvidenceLevel::Source,
        ));
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_VIDEO_OBJECT_SCHEMA),
        category: FindingCategory::Seo,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        title: format!(
            "Content video(s) missing VideoObject JSON-LD ({})",
            obs.content_video_count
        ),
        summary: format!(
            "Page embeds {} non-background `<video>` element(s) without a matching `VideoObject` structured-data declaration.",
            obs.content_video_count
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("content_video_count={}", obs.content_video_count),
        )],
        remediation: Some(
            "Add `VideoObject` JSON-LD metadata (name, description, thumbnailUrl, uploadDate) for key content videos.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_VIDEO_OBJECT_SCHEMA,
        EvidenceLevel::Source,
    ));
}

#[cfg(test)]
mod tests;
