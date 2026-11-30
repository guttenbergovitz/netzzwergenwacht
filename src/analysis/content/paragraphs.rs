//! Paragraph-level content checks: mixed language, untranslated fragments, duplicates, empty sections and boilerplate.

use crate::analysis::document::DocumentObservations;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};

use super::{
    RULE_BOILERPLATE_RATIO, RULE_DUPLICATE_PARAGRAPHS, RULE_EMPTY_SECTIONS, RULE_MIXED_PARAGRAPHS,
    RULE_TRUNCATED_TEXT, RULE_UNTRANSLATED_FRAGMENT, detect_dominant_language,
};

/// Advanced content intelligence scanner covering language mixing, duplicate paragraphs,
/// truncation detection, and empty sections.
pub(super) fn check_content_intelligence(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let content = &obs.content;
    if content.paragraphs_truncated {
        for rule in [
            RULE_MIXED_PARAGRAPHS,
            RULE_UNTRANSLATED_FRAGMENT,
            RULE_DUPLICATE_PARAGRAPHS,
        ] {
            skip_content_check(checks, rule, "source paragraph retention limit reached");
        }
    } else {
        let paragraphs: Vec<_> = content
            .paragraphs
            .iter()
            .filter(|paragraph| paragraph.text.split_whitespace().count() >= 10)
            .collect();
        let document_language = obs.html_lang.as_deref().map(primary_language);
        let mixing_sample: Vec<_> = paragraphs
            .iter()
            .filter(|paragraph| {
                !paragraph.has_nested_language
                    && paragraph.language().map(primary_language) == document_language
            })
            .copied()
            .collect();
        check_mixed_paragraphs(&mixing_sample, findings, checks);
        check_untranslated_fragments(&paragraphs, findings, checks);
        check_duplicate_paragraphs_impl(&paragraphs, findings, checks);
    }
    skip_content_check(
        checks,
        RULE_TRUNCATED_TEXT,
        "visible clipping requires rendered geometry",
    );
    check_empty_sections(obs, findings, checks);
    check_boilerplate(obs, findings, checks);
}

pub(super) fn check_mixed_paragraphs(
    paragraphs: &[&super::super::segmentation::ParagraphObservation],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if paragraphs.len() < 2 {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_MIXED_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
            reason: "fewer than 2 substantial paragraphs".to_owned(),
        });
        return;
    }

    let detected: Vec<_> = paragraphs
        .iter()
        .filter_map(|paragraph| {
            detect_dominant_language(&paragraph.text).map(|language| (paragraph.element, language))
        })
        .collect();
    let unique_langs: std::collections::BTreeSet<_> =
        detected.iter().map(|(_, language)| *language).collect();

    if unique_langs.len() >= 2 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_MIXED_PARAGRAPHS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Medium,
            title: format!("Mixed language paragraphs detected ({} languages)", unique_langs.len()),
            summary: format!(
                "Page content contains paragraphs in multiple languages: {}.",
                unique_langs.iter().copied().collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: detected.iter().map(|(element, language)| EvidenceRef::new(EvidenceSource::HttpBody, format!("body-element={};detected={language}", element.0))).collect(),
            remediation: Some(
                "Ensure consistent language per page or use lang attributes on mixed-language sections.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_MIXED_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
        });
    } else if detected.len() < paragraphs.len() {
        skip_content_check(
            checks,
            RULE_MIXED_PARAGRAPHS,
            "reliable language detection is incomplete",
        );
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_MIXED_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn primary_language(language: &str) -> String {
    language
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub(super) fn check_untranslated_fragments(
    paragraphs: &[&super::super::segmentation::ParagraphObservation],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let comparisons: Vec<_> = paragraphs
        .iter()
        .filter_map(|paragraph| {
            if paragraph.has_nested_language {
                return None;
            }
            let declared = primary_language(paragraph.language()?);
            let detected = detect_dominant_language(&paragraph.text)?;
            (!declared.is_empty()).then_some((paragraph.element, declared, detected))
        })
        .collect();
    if comparisons.is_empty() {
        skip_content_check(
            checks,
            RULE_UNTRANSLATED_FRAGMENT,
            "no paragraphs with a declaration and reliable language detection",
        );
        return;
    }
    let mismatches: Vec<_> = comparisons
        .iter()
        .filter(|(_, declared, detected)| declared != detected)
        .collect();

    if mismatches.is_empty() && comparisons.len() < paragraphs.len() {
        skip_content_check(
            checks,
            RULE_UNTRANSLATED_FRAGMENT,
            "reliable language comparison is incomplete",
        );
    } else if mismatches.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_UNTRANSLATED_FRAGMENT),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        let unique: std::collections::BTreeSet<_> =
            mismatches.iter().map(|(_, _, detected)| detected).collect();
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_UNTRANSLATED_FRAGMENT),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Untranslated fragments detected ({} mismatches)", mismatches.len()),
            summary: format!(
                "Detected language differs from the effective declaration in {} paragraph(s). Detected codes: {}.",
                mismatches.len(),
                unique.iter().map(|&&l| l).collect::<Vec<_>>().join(", ")
            ),
            evidence_refs: mismatches.iter().map(|(element, _, detected)| EvidenceRef::new(EvidenceSource::HttpBody, format!("body-element={};detected={detected}", element.0))).collect(),
            remediation: Some(
                "Translate untranslated fragments or wrap them with appropriate lang attributes.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_UNTRANSLATED_FRAGMENT),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_duplicate_paragraphs_impl(
    paragraphs: &[&super::super::segmentation::ParagraphObservation],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if paragraphs.len() < 2 {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_DUPLICATE_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
            reason: "fewer than 2 substantial paragraphs".to_owned(),
        });
        return;
    }

    let mut seen = std::collections::BTreeMap::<_, Vec<_>>::new();
    for &p in paragraphs {
        seen.entry(p.text.to_lowercase())
            .or_default()
            .push(p.element);
    }

    let duplicates: Vec<_> = seen
        .values()
        .filter(|elements| elements.len() >= 2)
        .collect();

    if duplicates.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_DUPLICATE_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        let total_dupes: usize = duplicates.iter().map(|elements| elements.len()).sum();
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DUPLICATE_PARAGRAPHS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Duplicate paragraphs detected ({} unique)",
                duplicates.len()
            ),
            summary: format!(
                "{} paragraph(s) appear multiple times. Total duplicates: {total_dupes}.",
                duplicates.len()
            ),
            evidence_refs: duplicates
                .iter()
                .flat_map(|elements| elements.iter())
                .map(|element| {
                    EvidenceRef::new(
                        EvidenceSource::HttpBody,
                        format!("body-element={}", element.0),
                    )
                })
                .collect(),
            remediation: Some(
                "Review and consolidate duplicate content or use component-based architecture."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_DUPLICATE_PARAGRAPHS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn skip_content_check(checks: &mut Vec<CheckStatus>, rule: &str, reason: &str) {
    checks.push(CheckStatus::Skipped {
        rule_id: RuleId::new(rule.to_owned()),
        evidence_level: EvidenceLevel::Source,
        reason: reason.to_owned(),
    });
}

pub(super) fn check_empty_sections(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.content.regions_observed == 0 {
        skip_content_check(checks, RULE_EMPTY_SECTIONS, "no eligible source regions");
        return;
    }
    if obs.content.empty_regions.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_EMPTY_SECTIONS),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_EMPTY_SECTIONS),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Low,
        title: "Empty regions in source HTML".to_owned(),
        summary: "The referenced regions contain neither child elements nor substantive source text. Check whether the application populates them at runtime.".to_owned(),
        evidence_refs: obs.content.empty_regions.iter().map(|element| EvidenceRef::new(
            EvidenceSource::HttpBody, format!("body-element={}", element.0),
        )).collect(),
        remediation: Some("Inspect the rendered regions and remove unused landmarks.".to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(RULE_EMPTY_SECTIONS),
        evidence_level: EvidenceLevel::Source,
    });
}

pub(super) fn check_boilerplate(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(words) = obs.content.main_words else {
        skip_content_check(
            checks,
            RULE_BOILERPLATE_RATIO,
            "requires a unique main landmark and eligible source text",
        );
        return;
    };
    if words.outside_main <= words.total / 2 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_BOILERPLATE_RATIO),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_BOILERPLATE_RATIO),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Low,
        title: "Most eligible source words are outside the main landmark".to_owned(),
        summary: format!("{} of {} words are outside the unique main landmark. Review the placement of substantive content.", words.outside_main, words.total),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody, format!("outside_main_words={};total_words={}", words.outside_main, words.total),
        )],
        remediation: Some("Check whether the main landmark encloses the primary content.".to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(RULE_BOILERPLATE_RATIO),
        evidence_level: EvidenceLevel::Source,
    });
}
