//! `InhaltsZwerg` — Phase 1 content quality and freshness checks.
//!
//! Consumes shared [`DocumentObservations`] and HTTP headers without
//! duplicating HTML parsing.

mod paragraphs;

use crate::analysis::document::DocumentObservations;
use crate::analysis::header_value;
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use self::paragraphs::check_content_intelligence;

const RULE_THIN_CONTENT: &str = "inh.content.thin_content";

const RULE_FRESHNESS_HEADERS: &str = "inh.content.freshness_headers";

const RULE_PLACEHOLDER: &str = "inh.content.placeholder_text";

const RULE_TITLE_H1_MATCH: &str = "inh.content.title_h1_duplication";

const RULE_LEGAL_LINKS: &str = "inh.trust.legal_links";

const RULE_MOJIBAKE: &str = "inh.content.mojibake";

const RULE_UNRENDERED_MARKUP: &str = "inh.content.unrendered_markup";

const RULE_STALE_COPYRIGHT: &str = "inh.content.stale_copyright";

const RULE_READABILITY: &str = "inh.content.readability";

const RULE_AUTHOR_OR_DATE: &str = "inh.trust.author_or_date";

const RULE_TEXT_TO_HTML_RATIO: &str = "inh.content.text_to_html_ratio";

const RULE_AX_SIGNALS: &str = "inh.ax.machine_readable_signals";

const RULE_UNRESOLVED_I18N_KEY: &str = "inh.integrity.unresolved_translation_key";

const RULE_PLACEHOLDER_CONTACT: &str = "inh.integrity.placeholder_contact";

const RULE_ALL_CAPS_HEADINGS: &str = "inh.content.all_caps_headings";

const RULE_DOUBLE_ESCAPED_ENTITIES: &str = "inh.integrity.double_escaped_entities";

const RULE_LANGUAGE_MISMATCH: &str = "inh.i18n.language_mismatch";

const RULE_EXCESSIVE_LINK_DENSITY: &str = "inh.content.excessive_link_density";

const RULE_REPEATED_HEADINGS: &str = "inh.content.repeated_headings";

const RULE_MIXED_PARAGRAPHS: &str = "inh.language.mixed_paragraphs";

const RULE_UNTRANSLATED_FRAGMENT: &str = "inh.language.untranslated_fragment";

const RULE_BOILERPLATE_RATIO: &str = "inh.content.boilerplate_ratio";

const RULE_DUPLICATE_PARAGRAPHS: &str = "inh.content.duplicate_paragraphs";

const RULE_EMPTY_SECTIONS: &str = "inh.content.empty_sections";

const RULE_TRUNCATED_TEXT: &str = "inh.content.truncated_text";

const RULE_UNLINKED_PHONE_NUMBERS: &str = "inh.content.unlinked_phone_numbers";

const RULE_AX_TOKEN_WEIGHT: &str = "inh.ax.token_weight";
const RULE_KEYWORD_STUFFING: &str = "inh.content.keyword_stuffing";
const RULE_TYPOGRAPHY: &str = "inh.content.typography";

/// All rule identifiers owned by `InhaltsZwerg`.
pub const ALL_RULES: &[&str] = &[
    RULE_THIN_CONTENT,
    RULE_FRESHNESS_HEADERS,
    RULE_PLACEHOLDER,
    RULE_TITLE_H1_MATCH,
    RULE_LEGAL_LINKS,
    RULE_MOJIBAKE,
    RULE_UNRENDERED_MARKUP,
    RULE_STALE_COPYRIGHT,
    RULE_READABILITY,
    RULE_AUTHOR_OR_DATE,
    RULE_TEXT_TO_HTML_RATIO,
    RULE_AX_SIGNALS,
    RULE_UNRESOLVED_I18N_KEY,
    RULE_PLACEHOLDER_CONTACT,
    RULE_ALL_CAPS_HEADINGS,
    RULE_DOUBLE_ESCAPED_ENTITIES,
    RULE_LANGUAGE_MISMATCH,
    RULE_EXCESSIVE_LINK_DENSITY,
    RULE_REPEATED_HEADINGS,
    RULE_MIXED_PARAGRAPHS,
    RULE_UNTRANSLATED_FRAGMENT,
    RULE_BOILERPLATE_RATIO,
    RULE_DUPLICATE_PARAGRAPHS,
    RULE_EMPTY_SECTIONS,
    RULE_TRUNCATED_TEXT,
    RULE_UNLINKED_PHONE_NUMBERS,
    RULE_AX_TOKEN_WEIGHT,
    RULE_KEYWORD_STUFFING,
    RULE_TYPOGRAPHY,
];

/// Evaluates visible word count, freshness headers, and content quality signals over `http` and `obs`.
#[must_use]
pub fn analyse(http: &HttpEvidence, obs: &DocumentObservations) -> AnalyserResult {
    let mut findings = Vec::new();
    let mut checks = Vec::new();

    check_thin_content(obs, &mut findings, &mut checks);
    check_freshness_headers(http, &mut findings, &mut checks);
    check_placeholder_text(obs, &mut findings, &mut checks);
    check_title_h1_duplication(obs, &mut findings, &mut checks);
    check_legal_links(obs, &mut findings, &mut checks);
    check_mojibake(obs, &mut findings, &mut checks);
    check_unrendered_markup(obs, &mut findings, &mut checks);
    check_stale_copyright(obs, &mut findings, &mut checks);
    check_readability(obs, &mut findings, &mut checks);
    check_author_or_date(obs, &mut findings, &mut checks);
    check_text_to_html_ratio(http, obs, &mut findings, &mut checks);
    check_ax_signals(obs, &mut findings, &mut checks);
    check_unresolved_translation_keys(obs, &mut findings, &mut checks);
    check_placeholder_contact(obs, &mut findings, &mut checks);
    check_all_caps_headings(obs, &mut findings, &mut checks);
    check_double_escaped_entities(obs, &mut findings, &mut checks);
    check_language_mismatch(obs, &mut findings, &mut checks);
    check_link_density_and_repeated_headings(obs, &mut findings, &mut checks);
    check_content_intelligence(obs, &mut findings, &mut checks);
    check_unlinked_phone_numbers(obs, &mut findings, &mut checks);
    check_ax_token_weight(http, obs, &mut findings, &mut checks);
    check_keyword_stuffing(obs, &mut findings, &mut checks);
    check_typography(obs, &mut findings, &mut checks);

    AnalyserResult {
        dwarf_id: DwarfId::Inhalts,
        findings,
        checks,
    }
}

fn check_ax_token_weight(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_AX_TOKEN_WEIGHT);
    let approx_tokens = http.body_bytes / 4;
    let text_bytes = obs.main_content_text.len();
    let low_signal_density =
        http.body_bytes > 64 * 1024 && text_bytes.saturating_mul(20) < http.body_bytes;
    let bloated_raw_html = http.body_bytes > 256 * 1024;

    if !bloated_raw_html && !low_signal_density {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: format!("High LLM token weight for raw HTML (~{approx_tokens} tokens)"),
        summary: format!(
            "Raw HTML payload is {} bytes (~{approx_tokens} estimated tokens) with {text_bytes} bytes of extracted main text.",
            http.body_bytes
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("body_bytes={};approx_tokens={approx_tokens};text_bytes={text_bytes}", http.body_bytes),
        )],
        remediation: Some(
            "Reduce inline scripts/styles/SVG bloat or serve a clean Markdown/`llms.txt` representation for AI agents."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

fn check_unlinked_phone_numbers(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_UNLINKED_PHONE_NUMBERS);
    let has_tel_link = obs
        .link_hrefs
        .iter()
        .any(|h| h.to_ascii_lowercase().starts_with("tel:"));
    if has_tel_link {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    }

    let phone = find_international_phone_candidate(&obs.main_content_text);
    let Some(sample) = phone else {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    };

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        title: "Plain-text phone number without clickable `tel:` link".to_owned(),
        summary: format!(
            "Observed formatted phone number (`{sample}`) in page text without any `<a href=\"tel:...\">` link."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("phone_candidate={sample}"),
        )],
        remediation: Some(
            "Wrap phone numbers in `<a href=\"tel:...\">` links for mobile usability.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

fn find_international_phone_candidate(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'+' {
            continue;
        }
        let rest = &text[idx..];
        let mut digits = 0usize;
        let mut end = 0usize;
        for (off, ch) in rest.char_indices() {
            if off == 0 {
                end = 1;
                continue;
            }
            if ch.is_ascii_digit() {
                digits += 1;
                end = off + ch.len_utf8();
            } else if matches!(ch, ' ' | '-' | '(' | ')' | '.') && digits > 0 && off < 22 {
                end = off + ch.len_utf8();
            } else {
                break;
            }
        }
        if (9..=15).contains(&digits) {
            return Some(rest[..end].trim().to_owned());
        }
    }
    None
}

fn check_thin_content(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 30 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_THIN_CONTENT),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Very thin visible content ({} words)", obs.visible_word_count),
            summary: format!(
                "Extracted only {} visible words ({} chars) from source HTML body.",
                obs.visible_word_count, obs.visible_char_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("visible_word_count={}", obs.visible_word_count),
            )],
            remediation: Some(
                "Ensure substantive content is rendered in HTML or verify if content is client-side rendered."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_THIN_CONTENT,
            EvidenceLevel::Source,
        ));
    } else if obs.visible_word_count < 100 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_THIN_CONTENT),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Low,
            title: format!("Limited visible content ({} words)", obs.visible_word_count),
            summary: format!(
                "Extracted {} visible words from source HTML body (< 100 words).",
                obs.visible_word_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("visible_word_count={}", obs.visible_word_count),
            )],
            remediation: Some(
                "Consider expanding page copy if this is an informational page.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_THIN_CONTENT,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_THIN_CONTENT,
            EvidenceLevel::Source,
        ));
    }
}

fn check_freshness_headers(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if header_value(http, "last-modified").is_some_and(|v| !v.trim().is_empty()) {
        checks.push(CheckStatus::passed(
            RULE_FRESHNESS_HEADERS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FRESHNESS_HEADERS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "No Last-Modified header observed".to_owned(),
            summary: "HTTP response did not include a `Last-Modified` freshness timestamp."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "last-modified=absent",
            )],
            remediation: Some(
                "Expose `Last-Modified` where content modification timestamps are meaningful."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_FRESHNESS_HEADERS,
            EvidenceLevel::Source,
        ));
    }
}

fn check_placeholder_text(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let lower = obs.visible_text_sample.to_ascii_lowercase();
    let markers = [
        "lorem ipsum",
        "dolor sit amet",
        "coming soon",
        "under construction",
    ];
    let matched: Vec<&str> = markers
        .iter()
        .copied()
        .filter(|m| lower.contains(m))
        .collect();

    if matched.is_empty() {
        checks.push(CheckStatus::passed(RULE_PLACEHOLDER, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PLACEHOLDER),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Placeholder text detected in visible content".to_owned(),
            summary: format!("Matched placeholder phrase(s): {}", matched.join(", ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("placeholder_matches={}", matched.join(",")),
            )],
            remediation: Some(
                "Replace placeholder copy with final production content before release.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_PLACEHOLDER, EvidenceLevel::Source));
    }
}

fn check_title_h1_duplication(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(title) = obs.title.as_deref() else {
        checks.push(CheckStatus::skipped(
            RULE_TITLE_H1_MATCH,
            EvidenceLevel::Source,
            "title missing".to_owned(),
        ));
        return;
    };
    let Some(h1) = obs.headings.iter().find(|h| h.level == 1) else {
        checks.push(CheckStatus::skipped(
            RULE_TITLE_H1_MATCH,
            EvidenceLevel::Source,
            "h1 missing".to_owned(),
        ));
        return;
    };

    if title.eq_ignore_ascii_case(h1.text.trim()) {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TITLE_H1_MATCH),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Page <title> and <h1> are identical".to_owned(),
            summary: format!(
                "`<title>` and primary `<h1>` both read `{}`.",
                h1.text.trim()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "title_equals_h1=true",
            )],
            remediation: Some(
                "Differentiate `<title>` (search snippet) from `<h1>` (on-page headline) where helpful."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_TITLE_H1_MATCH,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_TITLE_H1_MATCH,
            EvidenceLevel::Source,
        ));
    }
}

fn check_legal_links(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 100 {
        checks.push(CheckStatus::skipped(
            RULE_LEGAL_LINKS,
            EvidenceLevel::Source,
            "page has < 100 visible words".to_owned(),
        ));
        return;
    }

    let has_legal_or_contact = obs.links.iter().any(|l| {
        let combined = format!(
            "{} {}",
            l.href.to_ascii_lowercase(),
            l.text.to_ascii_lowercase()
        );
        [
            "privacy",
            "datenschutz",
            "impressum",
            "imprint",
            "terms",
            "legal",
            "contact",
            "kontakt",
        ]
        .iter()
        .any(|kw| combined.contains(kw))
    });

    if has_legal_or_contact {
        checks.push(CheckStatus::passed(RULE_LEGAL_LINKS, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LEGAL_LINKS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Low,
            title: "No legal, privacy, or contact links detected".to_owned(),
            summary:
                "No links matching privacy, imprint/legal, terms, or contact were found on this page."
                    .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("links_checked={}", obs.links.len()),
            )],
            remediation: Some(
                "Expose clear footer links to privacy policy, legal notice/imprint, and contact."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_LEGAL_LINKS, EvidenceLevel::Source));
    }
}

fn check_mojibake(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let sample = &obs.visible_text_sample;
    let markers = ["Ã¤", "Ã¶", "Ã¼", "ÃŸ", "Ã©", "â€™", "â€œ", "\u{FFFD}"];
    let matched: Vec<&str> = markers
        .iter()
        .copied()
        .filter(|m| sample.contains(m))
        .collect();

    if matched.is_empty() {
        checks.push(CheckStatus::passed(RULE_MOJIBAKE, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_MOJIBAKE),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Character encoding corruption (mojibake) detected".to_owned(),
            summary: format!(
                "Visible text contains likely UTF-8/Latin-1 decoding artefacts ({} pattern(s)).",
                matched.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("mojibake_patterns={}", matched.len()),
            )],
            remediation: Some(
                "Ensure UTF-8 encoding across database, templates, and HTTP `Content-Type` headers."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_MOJIBAKE, EvidenceLevel::Source));
    }
}

fn check_unrendered_markup(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let sample = &obs.visible_text_sample;
    let markers = ["{{", "}}", "<%", "%>", "[object Object]"];
    let matched: Vec<&str> = markers
        .iter()
        .copied()
        .filter(|m| sample.contains(m))
        .collect();

    if matched.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_UNRENDERED_MARKUP,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_UNRENDERED_MARKUP),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Unrendered template syntax or JS leakage in visible text".to_owned(),
            summary: format!("Detected raw template/runtime tokens: {}.", matched.join(", ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("unrendered_tokens={}", matched.len()),
            )],
            remediation: Some(
                "Verify server/client template rendering and strip unresolved interpolation tokens."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_UNRENDERED_MARKUP,
            EvidenceLevel::Source,
        ));
    }
}

fn check_stale_copyright(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let sample = &obs.visible_text_sample;
    let lower = sample.to_ascii_lowercase();
    let mut years = Vec::new();
    for marker in ["©", "copyright"] {
        for (idx, _) in lower.match_indices(marker) {
            let start = sample.floor_char_boundary(idx);
            let end = sample.floor_char_boundary(start.saturating_add(32));
            let tail = &sample[start..end];
            for tok in tail.split(|c: char| !c.is_ascii_digit()) {
                if tok.len() == 4
                    && let Ok(yr) = tok.parse::<u16>()
                    && (1995..=2030).contains(&yr)
                {
                    years.push(yr);
                }
            }
        }
    }

    let Some(&max_year) = years.iter().max() else {
        checks.push(CheckStatus::skipped(
            RULE_STALE_COPYRIGHT,
            EvidenceLevel::Source,
            "no copyright year detected in visible sample".to_owned(),
        ));
        return;
    };

    if max_year < 2024 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_STALE_COPYRIGHT),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: format!("Potentially stale copyright year ({max_year})"),
            summary: format!("Latest detected copyright year in page sample is {max_year}."),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("copyright_year={max_year}"),
            )],
            remediation: Some(
                "Update footer copyright notice if the site is actively maintained.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_STALE_COPYRIGHT,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_STALE_COPYRIGHT,
            EvidenceLevel::Source,
        ));
    }
}

fn check_readability(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 120 {
        checks.push(CheckStatus::skipped(
            RULE_READABILITY,
            EvidenceLevel::Source,
            "fewer than 120 visible words for readability assessment".to_owned(),
        ));
        return;
    }

    let sample_words = obs.visible_text_sample.split_whitespace().count();
    let sentence_endings = obs
        .visible_text_sample
        .chars()
        .filter(|&c| matches!(c, '.' | '!' | '?'))
        .count()
        .max(1);
    let avg_words_per_sentence = sample_words / sentence_endings;

    if avg_words_per_sentence > 32 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_READABILITY),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Low,
            title: format!("Dense sentence structure (~{avg_words_per_sentence} words/sentence)"),
            summary: format!(
                "Sampled visible copy averages ~{avg_words_per_sentence} words per sentence (> 32)."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("avg_words_per_sentence={avg_words_per_sentence}"),
            )],
            remediation: Some(
                "Break long paragraphs into shorter sentences and scannable headings/lists."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_READABILITY, EvidenceLevel::Source));
    } else {
        checks.push(CheckStatus::passed(RULE_READABILITY, EvidenceLevel::Source));
    }
}

fn check_author_or_date(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 150 {
        checks.push(CheckStatus::skipped(
            RULE_AUTHOR_OR_DATE,
            EvidenceLevel::Source,
            "page has fewer than 150 visible words".to_owned(),
        ));
        return;
    }

    if obs.author_or_date_signal.is_some() {
        checks.push(CheckStatus::passed(
            RULE_AUTHOR_OR_DATE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AUTHOR_OR_DATE),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "Substantive content lacks author or publication date metadata".to_owned(),
            summary: format!(
                "Page has {} visible words without `<meta name=\"author\">`, `<time datetime>`, or Schema.org author/datePublished.",
                obs.visible_word_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("visible_word_count={};author_or_date=none", obs.visible_word_count),
            )],
            remediation: Some(
                "Add author attribution and publication/updated `<time datetime>` or JSON-LD `datePublished`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_AUTHOR_OR_DATE,
            EvidenceLevel::Source,
        ));
    }
}

fn check_text_to_html_ratio(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if http.body_bytes < 2048 {
        checks.push(CheckStatus::skipped(
            RULE_TEXT_TO_HTML_RATIO,
            EvidenceLevel::Source,
            "HTML payload smaller than 2048 bytes".to_owned(),
        ));
        return;
    }

    let ratio_pct = (obs.visible_char_count * 100) / http.body_bytes.max(1);
    if ratio_pct < 5 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TEXT_TO_HTML_RATIO),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Medium,
            title: format!("Low visible text-to-HTML ratio ({ratio_pct}%)"),
            summary: format!(
                "Only {} visible chars out of {} HTML bytes ({ratio_pct}% < 5%).",
                obs.visible_char_count, http.body_bytes
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "visible_chars={};body_bytes={}",
                    obs.visible_char_count, http.body_bytes
                ),
            )],
            remediation: Some(
                "Reduce inline script/markup bloat or render substantive text server-side."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_TEXT_TO_HTML_RATIO,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_TEXT_TO_HTML_RATIO,
            EvidenceLevel::Source,
        ));
    }
}

fn check_ax_signals(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 150 {
        checks.push(CheckStatus::skipped(
            RULE_AX_SIGNALS,
            EvidenceLevel::Source,
            "page has fewer than 150 visible words".to_owned(),
        ));
        return;
    }

    let has_landmarks = obs.landmarks.main_count > 0 && !obs.headings.is_empty();
    let has_structured = obs.json_ld_count > 0;
    if has_landmarks && has_structured {
        checks.push(CheckStatus::passed(RULE_AX_SIGNALS, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AX_SIGNALS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "Incomplete Agent Experience (AX) machine-readable signals".to_owned(),
            summary: format!(
                "Substantive page lacks complete machine-readable structure (main_count={}, headings={}, json_ld={}).",
                obs.landmarks.main_count,
                obs.headings.len(),
                obs.json_ld_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "main={};headings={};json_ld={}",
                    obs.landmarks.main_count,
                    obs.headings.len(),
                    obs.json_ld_count
                ),
            )],
            remediation: Some(
                "Wrap primary content in `<main>` with clear headings and Schema.org JSON-LD."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_AX_SIGNALS, EvidenceLevel::Source));
    }
}

fn check_unresolved_translation_keys(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const PREFIXES: &[&str] = &["i18n.", "common.", "nav.", "errors.", "buttons.", "labels."];
    let matched: Vec<&str> = obs
        .visible_text_sample
        .split_whitespace()
        .filter(|tok| {
            let clean =
                tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_');
            PREFIXES.iter().any(|p| clean.starts_with(p)) && clean.matches('.').count() >= 2
        })
        .take(5)
        .collect();

    if matched.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_UNRESOLVED_I18N_KEY,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_UNRESOLVED_I18N_KEY),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Unresolved translation keys in visible text ({})",
                matched.len()
            ),
            summary: format!(
                "Detected raw localisation key tokens in rendered text: {}.",
                matched.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("unresolved_i18n_keys={}", matched.join(",")),
            )],
            remediation: Some("Verify i18n message bundle loading and fallback keys.".to_owned()),
        });
        checks.push(CheckStatus::failed(
            RULE_UNRESOLVED_I18N_KEY,
            EvidenceLevel::Source,
        ));
    }
}

fn check_placeholder_contact(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const PLACEHOLDERS: &[&str] = &[
        "example@example.com",
        "test@example.com",
        "info@example.com",
        "info@example.org",
        "test@test.com",
        "123-456-7890",
        "555-0100",
    ];
    let text_lower = obs.visible_text_sample.to_ascii_lowercase();
    let in_text = PLACEHOLDERS.iter().any(|p| text_lower.contains(p));
    let in_links = obs.links.iter().any(|l| {
        let href = l.href.to_ascii_lowercase();
        (href.starts_with("mailto:") || href.starts_with("tel:"))
            && PLACEHOLDERS.iter().any(|p| href.contains(p))
    });

    if !in_text && !in_links {
        checks.push(CheckStatus::passed(
            RULE_PLACEHOLDER_CONTACT,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PLACEHOLDER_CONTACT),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Placeholder contact details published".to_owned(),
            summary: "Page contains placeholder email or telephone numbers (for example `example.com` or `555-0100`).".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "placeholder_contact=true",
            )],
            remediation: Some(
                "Replace template contact placeholders with real organisation details.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_PLACEHOLDER_CONTACT,
            EvidenceLevel::Source,
        ));
    }
}

fn check_all_caps_headings(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.headings.is_empty() {
        checks.push(CheckStatus::skipped(
            RULE_ALL_CAPS_HEADINGS,
            EvidenceLevel::Source,
            "no headings present".to_owned(),
        ));
        return;
    }

    let shouty: Vec<&str> = obs
        .headings
        .iter()
        .filter(|h| {
            let alpha: Vec<char> = h.text.chars().filter(|c| c.is_alphabetic()).collect();
            alpha.len() >= 8 && alpha.iter().all(|c| c.is_uppercase())
        })
        .map(|h| h.text.as_str())
        .collect();

    if shouty.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_ALL_CAPS_HEADINGS,
            EvidenceLevel::Source,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_ALL_CAPS_HEADINGS),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: format!("All-uppercase headings detected ({})", shouty.len()),
        summary: format!(
            "{} heading(s) use all-uppercase text in source HTML (for example `{}`), reducing scannability.",
            shouty.len(),
            shouty[0]
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("all_caps_headings={}", shouty.len()),
        )],
        remediation: Some(
            "Write headings in natural sentence or title case and apply CSS `text-transform: uppercase` if needed."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_ALL_CAPS_HEADINGS,
        EvidenceLevel::Source,
    ));
}

fn check_double_escaped_entities(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let artefacts = ["&amp;", "&lt;", "&gt;", "&nbsp;", "&quot;"];
    let matched = artefacts
        .into_iter()
        .find(|pat| obs.visible_text_sample.contains(pat));

    let Some(pat) = matched else {
        checks.push(CheckStatus::passed(
            RULE_DOUBLE_ESCAPED_ENTITIES,
            EvidenceLevel::Source,
        ));
        return;
    };

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_DOUBLE_ESCAPED_ENTITIES),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: "Double-escaped HTML entities in visible text".to_owned(),
        summary: format!(
            "Visible text contains literal entity sequence `{pat}` after HTML decoding, indicating double-escaping."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("double_escaped_entity={pat}"),
        )],
        remediation: Some(
            "Decode or normalise upstream content once before HTML template escaping.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_DOUBLE_ESCAPED_ENTITIES,
        EvidenceLevel::Source,
    ));
}

fn check_language_mismatch(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(declared_raw) = obs
        .html_lang
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        checks.push(CheckStatus::skipped(
            RULE_LANGUAGE_MISMATCH,
            EvidenceLevel::Source,
            "declared <html lang> unavailable".to_owned(),
        ));
        return;
    };
    let declared = declared_raw
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let Some(detected) = detect_dominant_language(&obs.visible_text_sample) else {
        checks.push(CheckStatus::skipped(
            RULE_LANGUAGE_MISMATCH,
            EvidenceLevel::Source,
            "insufficient text sample for deterministic language detection".to_owned(),
        ));
        return;
    };

    if declared == detected {
        checks.push(CheckStatus::passed(
            RULE_LANGUAGE_MISMATCH,
            EvidenceLevel::Source,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_LANGUAGE_MISMATCH),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        title: format!("Declared language `{declared_raw}` mismatches detected `{detected}` text"),
        summary: format!(
            "`<html lang=\"{declared_raw}\">` disagrees with dominant stopword profile `{detected}` in visible text."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("html_lang={declared_raw};detected_lang={detected}"),
        )],
        remediation: Some(format!(
            "Update `<html lang>` to `{detected}` or ensure page copy matches `{declared_raw}`."
        )),
    });
    checks.push(CheckStatus::failed(
        RULE_LANGUAGE_MISMATCH,
        EvidenceLevel::Source,
    ));
}

/// Detect dominant language using whatlang. Returns ISO 639-1 code if confident.
fn detect_dominant_language(text: &str) -> Option<&'static str> {
    if text.len() < 50 {
        return None;
    }
    let info = whatlang::detect(text)?;
    if !info.is_reliable() {
        return None;
    }
    Some(match info.lang() {
        whatlang::Lang::Eng => "en",
        whatlang::Lang::Deu => "de",
        whatlang::Lang::Pol => "pl",
        whatlang::Lang::Fra => "fr",
        whatlang::Lang::Spa => "es",
        whatlang::Lang::Nld => "nl",
        whatlang::Lang::Ita => "it",
        whatlang::Lang::Por => "pt",
        whatlang::Lang::Rus => "ru",
        whatlang::Lang::Jpn => "ja",
        whatlang::Lang::Kor => "ko",
        whatlang::Lang::Cmn => "zh",
        whatlang::Lang::Ara => "ar",
        whatlang::Lang::Hin => "hi",
        whatlang::Lang::Swe => "sv",
        whatlang::Lang::Dan => "da",
        whatlang::Lang::Fin => "fi",
        whatlang::Lang::Ces => "cs",
        whatlang::Lang::Ukr => "uk",
        _ => return None,
    })
}

fn check_link_density_and_repeated_headings(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.visible_word_count < 30 {
        checks.push(CheckStatus::skipped(
            RULE_EXCESSIVE_LINK_DENSITY,
            EvidenceLevel::Source,
            "visible word count below 30 words".to_owned(),
        ));
    } else {
        let link_words: usize = obs
            .links
            .iter()
            .map(|l| l.text.split_whitespace().count())
            .sum();
        if link_words.saturating_mul(100) / obs.visible_word_count > 60 {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_EXCESSIVE_LINK_DENSITY),
                category: FindingCategory::Content,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Heuristic,
                severity: Severity::Low,
                confidence: Confidence::Medium,
                title: "High link-text density over editorial content".to_owned(),
                summary: format!(
                    "Anchor text accounts for {link_words} of {} visible words (> 60%).",
                    obs.visible_word_count
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!(
                        "link_words={link_words};visible_words={}",
                        obs.visible_word_count
                    ),
                )],
                remediation: Some(
                    "Balance navigation/link lists with substantive descriptive copy.".to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(
                RULE_EXCESSIVE_LINK_DENSITY,
                EvidenceLevel::Source,
            ));
        } else {
            checks.push(CheckStatus::passed(
                RULE_EXCESSIVE_LINK_DENSITY,
                EvidenceLevel::Source,
            ));
        }
    }

    let mut counts = std::collections::BTreeMap::new();
    for h in &obs.headings {
        let norm = h.text.trim().to_ascii_lowercase();
        if norm.len() >= 6 {
            *counts.entry(norm).or_insert(0usize) += 1;
        }
    }
    let mut repeated: Vec<(String, usize)> = counts.into_iter().filter(|(_, c)| *c >= 3).collect();
    // Order deterministically: highest repetition count first, then heading text ascending.
    repeated.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if repeated.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_REPEATED_HEADINGS,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_REPEATED_HEADINGS),
            category: FindingCategory::Content,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Repeated identical headings ({})", repeated.len()),
            summary: format!(
                "Heading `{}` appears {} times on the same page.",
                repeated[0].0, repeated[0].1
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("repeated_heading_groups={}", repeated.len()),
            )],
            remediation: Some(
                "Give repeated cards/sections distinct headings so users and screen readers can differentiate them."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_REPEATED_HEADINGS,
            EvidenceLevel::Source,
        ));
    }
}

fn is_content_stopword(word: &str) -> bool {
    matches!(
        word,
        // English
        "that" | "this" | "with" | "from" | "your" | "have" | "more" | "will" | "about"
            | "they" | "them" | "their" | "there" | "what" | "when" | "where" | "which"
            | "while" | "would" | "could" | "should" | "been" | "were" | "into" | "than"
            | "also" | "only" | "over" | "some" | "such" | "very" | "just" | "then"
            | "each" | "other" | "most" | "after" | "before" | "here" | "both"
            // German
            | "aber" | "auch" | "dass" | "deine" | "diese" | "durch" | "eine" | "einem"
            | "einen" | "einer" | "eines" | "haben" | "hier" | "ihre" | "kann" | "mehr"
            | "nach" | "nicht" | "noch" | "oder" | "sein" | "sich" | "sind" | "über"
            | "unter" | "wenn" | "wird" | "werden" | "wurde"
            // Polish
            | "oraz" | "jest" | "jako" | "przez" | "który" | "która" | "które" | "można"
            | "więc" | "tylko" | "bardzo" | "wszystkie" | "będzie" | "sobie" | "tutaj"
            // Spanish / French
            | "para" | "como" | "pero" | "sobre" | "entre" | "todo" | "todos" | "esta"
            | "este" | "mais" | "pour" | "dans" | "avec" | "nous" | "vous" | "sont"
            | "plus" | "tout" | "cette"
    )
}

fn check_keyword_stuffing(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let text = if obs.main_content_text.trim().is_empty() {
        obs.visible_text_sample.as_str()
    } else {
        obs.main_content_text.as_str()
    };
    let mut total_words = 0usize;
    let mut freq: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for raw in text.split(|c: char| !c.is_alphanumeric()) {
        if raw.is_empty() {
            continue;
        }
        total_words += 1;
        if raw.chars().count() < 4 || raw.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let lower = raw.to_lowercase();
        if !is_content_stopword(&lower) {
            *freq.entry(lower).or_insert(0) += 1;
        }
    }
    if total_words < 100 {
        checks.push(CheckStatus::skipped(
            RULE_KEYWORD_STUFFING,
            EvidenceLevel::Source,
            "fewer than 100 primary-content words".to_owned(),
        ));
        return;
    }
    let stuffed = freq.into_iter().find(|(_, count)| {
        *count >= 8 && count.saturating_mul(100) > total_words.saturating_mul(5)
    });
    let Some((term, count)) = stuffed else {
        checks.push(CheckStatus::passed(
            RULE_KEYWORD_STUFFING,
            EvidenceLevel::Source,
        ));
        return;
    };
    let pct_tenths = count.saturating_mul(1000) / total_words;
    let pct_whole = pct_tenths / 10;
    let pct_frac = pct_tenths % 10;
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_KEYWORD_STUFFING),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: format!("Potential keyword stuffing (`{term}` at {pct_whole}.{pct_frac}%)"),
        summary: format!(
            "Term `{term}` appears {count} times across {total_words} body words ({pct_whole}.{pct_frac}% > 5.0% threshold), which may read unnaturally."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("term={term};count={count};total_words={total_words};pct={pct_whole}.{pct_frac}"),
        )],
        remediation: Some(
            "Use natural phrasing and synonyms instead of repeating a single term excessively in body copy.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_KEYWORD_STUFFING,
        EvidenceLevel::Source,
    ));
}

fn check_typography(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let text = if obs.main_content_text.trim().is_empty() {
        obs.visible_text_sample.as_str()
    } else {
        obs.main_content_text.as_str()
    };
    if text.split_whitespace().count() < 20 {
        checks.push(CheckStatus::skipped(
            RULE_TYPOGRAPHY,
            EvidenceLevel::Source,
            "fewer than 20 words available for typographic hygiene check".to_owned(),
        ));
        return;
    }

    let is_french = obs
        .html_lang
        .as_deref()
        .is_some_and(|l| l.trim().to_ascii_lowercase().starts_with("fr"));

    let mut issues: Vec<&'static str> = Vec::new();
    let has_double_space = text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.contains("  ")
    });
    if has_double_space {
        issues.push("double_spaces");
    }
    if text.contains(" -- ") {
        issues.push("double_hyphen_dash");
    }
    let has_straight_quotes = text.contains('"');
    let has_curly_quotes = text.contains('\u{201c}') || text.contains('\u{201d}');
    if has_straight_quotes && has_curly_quotes {
        issues.push("mixed_quote_styles");
    }
    let has_space_before_punct = if is_french {
        text.contains(" ,") || text.contains(" .")
    } else {
        text.contains(" ,")
            || text.contains(" .")
            || text.contains(" ;")
            || text.contains(" :")
            || text.contains(" ?")
            || text.contains(" !")
    };
    if has_space_before_punct {
        issues.push("space_before_punctuation");
    }

    if issues.is_empty() {
        checks.push(CheckStatus::passed(RULE_TYPOGRAPHY, EvidenceLevel::Source));
        return;
    }
    let detail = issues.join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_TYPOGRAPHY),
        category: FindingCategory::Content,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        title: format!("Typographic hygiene issues in body copy ({})", issues.len()),
        summary: format!("Detected typographic inconsistencies in visible copy: {detail}."),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("typography_issues={detail}"),
        )],
        remediation: Some(
            "Normalise spacing, dashes, quotation marks, and punctuation spacing across body copy."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(RULE_TYPOGRAPHY, EvidenceLevel::Source));
}

#[cfg(test)]
mod tests;
