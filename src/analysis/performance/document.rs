//! Document checks: scripts, stylesheets, DOM size, preconnect and lazy loading.

use crate::analysis::document::DocumentObservations;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::{
    RULE_DOM_NESTING_DEPTH, RULE_DOM_SIZE, RULE_DUPLICATE_SCRIPTS, RULE_EXCESSIVE_STYLESHEETS,
    RULE_FONT_DISPLAY_SWAP, RULE_INLINE_SCRIPT_WEIGHT, RULE_LAZY_LOADING, RULE_LCP_FETCHPRIORITY,
    RULE_PRECONNECT, RULE_RENDER_BLOCKING_CSS, RULE_RENDER_BLOCKING_SCRIPTS,
    RULE_THIRD_PARTY_SCRIPTS,
};

pub(super) fn check_render_blocking_scripts(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let blocking = obs
        .scripts
        .iter()
        .filter(|s| {
            s.src.is_some()
                && !s.is_async
                && !s.is_defer
                && s.script_type.as_deref() != Some("module")
        })
        .count();

    if blocking == 0 {
        checks.push(CheckStatus::passed(
            RULE_RENDER_BLOCKING_SCRIPTS,
            EvidenceLevel::Source,
        ));
    } else {
        let severity = if blocking >= 3 {
            Severity::Low
        } else {
            Severity::Info
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_RENDER_BLOCKING_SCRIPTS),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity,
            confidence: Confidence::High,
            title: format!("Synchronous external scripts ({blocking})"),
            summary: format!(
                "Found {blocking} external `<script>` tag(s) without `async`, `defer`, or `type=\"module\"`."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("blocking_scripts={blocking}"),
            )],
            remediation: Some(
                "Add `defer` or `async` to non-critical external scripts to avoid blocking HTML parsing."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_RENDER_BLOCKING_SCRIPTS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_third_party_scripts(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let page_host = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));

    let third_party = obs
        .scripts
        .iter()
        .filter(|s| {
            s.src.as_deref().is_some_and(|raw| {
                url::Url::parse(raw)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                    .is_some_and(|h| page_host.as_deref() != Some(h.as_str()))
            })
        })
        .count();

    if third_party <= 4 {
        checks.push(CheckStatus::passed(
            RULE_THIRD_PARTY_SCRIPTS,
            EvidenceLevel::Source,
        ));
    } else {
        let severity = if third_party > 8 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_THIRD_PARTY_SCRIPTS),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity,
            confidence: Confidence::High,
            title: format!("High third-party script count ({third_party})"),
            summary: format!(
                "Document embeds {third_party} external third-party scripts across different origins."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("third_party_scripts={third_party}"),
            )],
            remediation: Some(
                "Audit and consolidate third-party scripts to reduce main-thread work and network contention."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_THIRD_PARTY_SCRIPTS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_dom_nesting_depth(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_DOM_NESTING_DEPTH);
    if obs.max_dom_depth <= 30 {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    }

    let severity = if obs.max_dom_depth > 45 {
        Severity::Medium
    } else {
        Severity::Low
    };
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!("Excessive DOM nesting depth ({} levels)", obs.max_dom_depth),
        summary: format!(
            "Document DOM tree reaches {} nesting levels (threshold: 30), increasing style/layout recalculation cost.",
            obs.max_dom_depth
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("max_dom_depth={}", obs.max_dom_depth),
        )],
        remediation: Some(
            "Flatten unnecessary wrapper elements to keep DOM nesting depth at or below 30 levels."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

pub(super) fn check_dom_size(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.total_elements > 1_500 {
        let severity = if obs.total_elements > 3_000 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DOM_SIZE),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity,
            confidence: Confidence::High,
            title: format!("Large DOM size ({} elements)", obs.total_elements),
            summary: format!(
                "Source HTML contains {} DOM elements (> 1,500 threshold), increasing style and layout cost.",
                obs.total_elements
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("total_elements={}", obs.total_elements),
            )],
            remediation: Some(
                "Simplify deeply nested wrapper markup and virtualise large lists.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_DOM_SIZE, EvidenceLevel::Source));
    } else {
        checks.push(CheckStatus::passed(RULE_DOM_SIZE, EvidenceLevel::Source));
    }
}

pub(super) fn check_inline_script_weight(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let inline_bytes: usize = obs.scripts.iter().map(|s| s.inline_bytes).sum();
    if inline_bytes > 50 * 1024 {
        let severity = if inline_bytes > 150 * 1024 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_INLINE_SCRIPT_WEIGHT),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity,
            confidence: Confidence::High,
            title: format!("Heavy inline script/hydration payload ({} KiB)", inline_bytes / 1024),
            summary: format!(
                "Inline `<script>` blocks total {inline_bytes} bytes (> 50 KiB), bloating initial HTML transfer and parse time."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("inline_script_bytes={inline_bytes}"),
            )],
            remediation: Some(
                "Trim embedded hydration/state JSON and externalise cacheable scripts.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_INLINE_SCRIPT_WEIGHT,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_INLINE_SCRIPT_WEIGHT,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_duplicate_scripts(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut seen = std::collections::HashSet::new();
    let mut duplicates = Vec::new();
    for src in obs.scripts.iter().filter_map(|s| s.src.as_deref()) {
        if !seen.insert(src) {
            duplicates.push(src);
        }
    }

    if duplicates.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_DUPLICATE_SCRIPTS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DUPLICATE_SCRIPTS),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Duplicate external script references ({})",
                duplicates.len()
            ),
            summary: format!(
                "Same external `<script src>` appears multiple times: {}.",
                duplicates
                    .iter()
                    .take(3)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("duplicate_scripts={}", duplicates.len()),
            )],
            remediation: Some("Deduplicate repeated `<script>` inclusions.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_DUPLICATE_SCRIPTS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_render_blocking_css(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let blocking_css = obs
        .stylesheets
        .iter()
        .filter(|c| {
            c.media
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case("all") || m.eq_ignore_ascii_case("screen"))
        })
        .count();

    if blocking_css > 3 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_RENDER_BLOCKING_CSS),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Multiple render-blocking stylesheets ({blocking_css})"),
            summary: format!(
                "Found {blocking_css} blocking `<link rel=\"stylesheet\">` requests (> 3)."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("blocking_stylesheets={blocking_css}"),
            )],
            remediation: Some(
                "Inline critical CSS and bundle or defer non-critical stylesheets.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_RENDER_BLOCKING_CSS,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_RENDER_BLOCKING_CSS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_preconnect(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let page_origin = url::Url::parse(&http.final_url).ok().map(|u| u.origin());
    let third_party_origins: std::collections::HashSet<String> = obs
        .scripts
        .iter()
        .filter_map(|s| s.src.as_deref())
        .chain(obs.stylesheets.iter().map(|c| c.href.as_str()))
        .filter_map(|raw| {
            let parsed = url::Url::parse(raw).ok()?;
            if page_origin.as_ref().is_some_and(|o| parsed.origin() != *o) {
                Some(parsed.origin().ascii_serialization())
            } else {
                None
            }
        })
        .collect();

    if third_party_origins.len() < 3 {
        checks.push(CheckStatus::skipped(
            RULE_PRECONNECT,
            EvidenceLevel::Source,
            "fewer than 3 third-party asset origins".to_owned(),
        ));
        return;
    }

    if obs.preconnect_count > 0 {
        checks.push(CheckStatus::passed(RULE_PRECONNECT, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PRECONNECT),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "Missing preconnect hints for third-party origins".to_owned(),
            summary: format!(
                "Page loads assets from {} third-party origins without `<link rel=\"preconnect\">` or `dns-prefetch`.",
                third_party_origins.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("third_party_origins={}", third_party_origins.len()),
            )],
            remediation: Some(
                "Add `<link rel=\"preconnect\" href=\"...\">` for critical third-party asset origins."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_PRECONNECT, EvidenceLevel::Source));
    }
}

pub(super) fn check_lazy_loading(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.images.len() < 5 {
        checks.push(CheckStatus::skipped(
            RULE_LAZY_LOADING,
            EvidenceLevel::Source,
            "fewer than 5 <img> elements on page".to_owned(),
        ));
        return;
    }

    let lazy_count = obs
        .images
        .iter()
        .filter(|img| {
            img.loading
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case("lazy"))
        })
        .count();

    if lazy_count > 0 {
        checks.push(CheckStatus::passed(
            RULE_LAZY_LOADING,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LAZY_LOADING),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: format!(
                "No lazy-loaded images among {} <img> elements",
                obs.images.len()
            ),
            summary: "None of the page's images declare `loading=\"lazy\"` for offscreen deferral."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("images={};lazy=0", obs.images.len()),
            )],
            remediation: Some(
                "Add `loading=\"lazy\"` to below-the-fold images (keep the hero/LCP image eager)."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_LAZY_LOADING,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_excessive_stylesheets(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let count = obs.stylesheets.len();
    if count > 5 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_EXCESSIVE_STYLESHEETS),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Excessive external stylesheets ({count})"),
            summary: format!(
                "Document links {count} external stylesheets (> 5), increasing render-blocking roundtrips."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("stylesheet_count={count}"),
            )],
            remediation: Some(
                "Bundle critical CSS and defer non-critical stylesheets.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_EXCESSIVE_STYLESHEETS,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_EXCESSIVE_STYLESHEETS,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_font_display_swap(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let google_fonts: Vec<&str> = obs
        .stylesheets
        .iter()
        .map(|s| s.href.as_str())
        .filter(|href| href.contains("fonts.googleapis.com/css"))
        .collect();
    if google_fonts.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_FONT_DISPLAY_SWAP,
            EvidenceLevel::Source,
            "no Google Fonts stylesheet detected".to_owned(),
        ));
        return;
    }

    let missing_display = google_fonts
        .iter()
        .filter(|href| !href.contains("display="))
        .count();
    if missing_display > 0 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FONT_DISPLAY_SWAP),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Google Fonts stylesheet missing display=swap ({missing_display})"),
            summary: format!(
                "{missing_display} Google Fonts stylesheet(s) omit `display=swap` (or fallback/optional), risking invisible text (FOIT)."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("google_fonts_missing_display={missing_display}"),
            )],
            remediation: Some("Append `&display=swap` to Google Fonts CSS URLs.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_FONT_DISPLAY_SWAP,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_FONT_DISPLAY_SWAP,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_lcp_fetchpriority(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    use crate::analysis::document::HeroImageHint;
    match obs.hero_image_hint {
        HeroImageHint::Absent => {
            checks.push(CheckStatus::skipped(
                RULE_LCP_FETCHPRIORITY,
                EvidenceLevel::Source,
                "no non-icon eager <img> hero candidate found in source HTML".to_owned(),
            ));
        }
        HeroImageHint::Prioritised => {
            checks.push(CheckStatus::passed(
                RULE_LCP_FETCHPRIORITY,
                EvidenceLevel::Source,
            ));
        }
        HeroImageHint::Unprioritised => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_LCP_FETCHPRIORITY),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Heuristic,
                severity: Severity::Info,
                confidence: Confidence::Medium,
                title: "First eager image candidate lacks fetchpriority=\"high\" or preload"
                    .to_owned(),
                summary: "The first eager non-icon `<img>` in source HTML declares neither `fetchpriority=\"high\"` nor a `<link rel=\"preload\" as=\"image\">` hint.".to_owned(),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    "hero_image_hint=unprioritised".to_owned(),
                )],
                remediation: Some(
                    "Add `fetchpriority=\"high\"` to the actual LCP/hero `<img>` (or preload it in `<head>`) after confirming it is above the fold.".to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(
                RULE_LCP_FETCHPRIORITY,
                EvidenceLevel::Source,
            ));
        }
    }
}
