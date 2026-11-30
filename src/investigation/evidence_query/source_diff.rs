//! Source-versus-rendered comparison.

use crate::domain::{
    CollectorOutcome, EvidenceRef, EvidenceSnapshot, EvidenceSource, FunctionalComponentKind,
    InteractionSafetyClass, RenderedBlockKind, RenderedCssVisibility,
};
use serde::{Deserialize, Serialize};

use super::EvidenceQueryStatus;
use super::browser::SourceVsRenderedClassification;
use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;

/// Filter predicates for [`compare_source_and_rendered`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceRenderedDiffFilter {
    /// Match only a specific content role.
    pub role: Option<ContentRole>,
    /// Match only roles where client-only or SSR-only drift occurred.
    pub only_mismatches: bool,
}

/// Role-level structural comparison between raw HTML source blocks and rendered DOM blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceVsRenderedRoleEntry {
    /// Content role category (`main_candidate`, `navigation`, `boilerplate`, `heading`, `general`).
    pub role: ContentRole,
    /// Number of blocks in raw HTML source assigned to this role.
    pub source_blocks: usize,
    /// Word count in raw HTML source assigned to this role.
    pub source_words: usize,
    /// Total rendered DOM blocks mapped to this role.
    pub rendered_blocks: usize,
    /// Visible rendered DOM blocks mapped to this role.
    pub rendered_visible_blocks: usize,
    /// Hidden (`display:none` / `visibility:hidden`) rendered DOM blocks mapped to this role.
    pub rendered_hidden_blocks: usize,
    /// Word count across visible rendered DOM blocks mapped to this role.
    pub rendered_visible_words: usize,
    /// Signed word count delta (`rendered_visible_words as i64 - source_words as i64`).
    pub word_delta: i64,
    /// Whether this role is present in rendered DOM but absent in source HTML.
    pub client_only: bool,
    /// Whether this role is present in source HTML but absent in visible rendered DOM.
    pub ssr_only: bool,
}

/// Offline structural comparison between Level 1 HTTP HTML and Level 2 rendered DOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceVsRenderedQueryPage {
    /// Combined availability status of HTTP source and browser rendered content.
    pub status: EvidenceQueryStatus,
    /// Overall rendering parity classification.
    pub classification: Option<SourceVsRenderedClassification>,
    /// Number of role entries matching the filter.
    pub total_matching: usize,
    /// Total source blocks across all roles.
    pub source_total_blocks: usize,
    /// Total source words across all roles.
    pub source_total_words: usize,
    /// Total rendered blocks across all roles.
    pub rendered_total_blocks: usize,
    /// Total visible rendered blocks across all roles.
    pub rendered_visible_blocks: usize,
    /// Total visible rendered words across all roles.
    pub rendered_total_words: usize,
    /// Alias for `rendered_total_words`.
    pub rendered_visible_words: usize,
    /// Signed word delta in thousandths relative to `max(source_total_words, 1)`.
    pub word_delta_milli: i64,
    /// Roles present only in the client-rendered DOM.
    pub client_only_roles: Vec<ContentRole>,
    /// Roles present in raw HTML source but absent from visible rendered DOM.
    pub ssr_only_roles: Vec<ContentRole>,
    /// Per-role structural comparison entries.
    pub roles: Vec<SourceVsRenderedRoleEntry>,
}

/// Semantic content role category used when comparing source HTML against rendered DOM.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContentRole {
    /// Primary main content landmark (`<main>` or `[role="main"]`).
    MainCandidate,
    /// Heading content (`<h1>`..`<h6>`).
    Heading,
    /// General paragraph, article, or section content.
    General,
    /// Navigation landmark (`<nav>` or `[role="navigation"]`).
    Navigation,
    /// Boilerplate landmark (`<header>`, `<footer>`, `<aside>`).
    Boilerplate,
}

pub(super) fn map_rendered_kind_to_role(kind: RenderedBlockKind) -> ContentRole {
    match kind {
        RenderedBlockKind::Main => ContentRole::MainCandidate,
        RenderedBlockKind::Navigation => ContentRole::Navigation,
        RenderedBlockKind::Header | RenderedBlockKind::Footer | RenderedBlockKind::Aside => {
            ContentRole::Boilerplate
        }
        RenderedBlockKind::Paragraph | RenderedBlockKind::Section | RenderedBlockKind::Article => {
            ContentRole::General
        }
    }
}

pub(super) struct SourceRoleBlockSummary {
    role: ContentRole,
    word_count: usize,
}

pub(super) fn extract_source_role_blocks(
    snapshot: &EvidenceSnapshot,
) -> Option<Vec<SourceRoleBlockSummary>> {
    let http = crate::analysis::require_complete_html(snapshot).ok()?;
    let document = scraper::Html::parse_document(&http.body_text);
    let mut blocks = Vec::new();
    let role_selectors: &[(&str, ContentRole)] = &[
        ("main, [role='main']", ContentRole::MainCandidate),
        ("h1, h2, h3, h4, h5, h6", ContentRole::Heading),
        ("p, article, section", ContentRole::General),
        ("nav, [role='navigation']", ContentRole::Navigation),
        ("header, footer, aside", ContentRole::Boilerplate),
    ];
    for &(sel_str, role) in role_selectors {
        if let Ok(selector) = scraper::Selector::parse(sel_str) {
            for elem in document.select(&selector).take(128) {
                let word_count = elem.text().flat_map(str::split_whitespace).count();
                if word_count > 0 {
                    blocks.push(SourceRoleBlockSummary { role, word_count });
                }
            }
        }
    }
    Some(blocks)
}

/// Compares raw HTML source segmentation against rendered DOM segmentation offline.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn compare_source_and_rendered(
    snapshot: &EvidenceSnapshot,
    filter: &SourceRenderedDiffFilter,
    _offset: usize,
) -> SourceVsRenderedQueryPage {
    let Some(source_blocks_vec) = extract_source_role_blocks(snapshot) else {
        let status = match &snapshot.http {
            CollectorOutcome::Failed { error } => EvidenceQueryStatus::Failed {
                error: error.clone(),
            },
            CollectorOutcome::Skipped { reason } => EvidenceQueryStatus::Skipped {
                reason: reason.clone(),
            },
            _ => EvidenceQueryStatus::Unavailable {
                reason: "source HTML segmentation unavailable".to_owned(),
            },
        };
        return SourceVsRenderedQueryPage {
            status,
            classification: None,
            total_matching: 0,
            source_total_blocks: 0,
            source_total_words: 0,
            rendered_total_blocks: 0,
            rendered_visible_blocks: 0,
            rendered_total_words: 0,
            rendered_visible_words: 0,
            word_delta_milli: 0,
            client_only_roles: Vec::new(),
            ssr_only_roles: Vec::new(),
            roles: Vec::new(),
        };
    };

    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return SourceVsRenderedQueryPage {
                status,
                classification: None,
                total_matching: 0,
                source_total_blocks: source_blocks_vec.len(),
                source_total_words: source_blocks_vec.iter().map(|b| b.word_count).sum(),
                rendered_total_blocks: 0,
                rendered_visible_blocks: 0,
                rendered_total_words: 0,
                rendered_visible_words: 0,
                word_delta_milli: 0,
                client_only_roles: Vec::new(),
                ssr_only_roles: Vec::new(),
                roles: Vec::new(),
            };
        }
    };

    let Some(rendered_seg) = browser.rendered_content.as_ref() else {
        return SourceVsRenderedQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "rendered DOM content segmentation was not captured".to_owned(),
            },
            classification: None,
            total_matching: 0,
            source_total_blocks: source_blocks_vec.len(),
            source_total_words: source_blocks_vec.iter().map(|b| b.word_count).sum(),
            rendered_total_blocks: 0,
            rendered_visible_blocks: 0,
            rendered_total_words: 0,
            rendered_visible_words: 0,
            word_delta_milli: 0,
            client_only_roles: Vec::new(),
            ssr_only_roles: Vec::new(),
            roles: Vec::new(),
        };
    };

    let all_roles = [
        ContentRole::MainCandidate,
        ContentRole::Heading,
        ContentRole::General,
        ContentRole::Navigation,
        ContentRole::Boilerplate,
    ];

    let mut roles = Vec::with_capacity(all_roles.len());
    let mut client_only_roles = Vec::new();
    let mut ssr_only_roles = Vec::new();
    let mut source_total_words = 0_usize;
    let mut rendered_visible_blocks_total = 0_usize;
    let mut rendered_visible_words_total = 0_usize;

    for role in all_roles {
        let src_iter = source_blocks_vec.iter().filter(|b| b.role == role);
        let source_blocks = src_iter.clone().count();
        let source_words: usize = src_iter.map(|b| b.word_count).sum();
        source_total_words = source_total_words.saturating_add(source_words);

        let dom_iter = rendered_seg
            .blocks
            .iter()
            .filter(|b| map_rendered_kind_to_role(b.kind) == role);
        let rendered_blocks = dom_iter.clone().count();
        let rendered_visible_blocks = dom_iter
            .clone()
            .filter(|b| b.visibility == RenderedCssVisibility::Visible)
            .count();
        let rendered_hidden_blocks = rendered_blocks.saturating_sub(rendered_visible_blocks);
        let rendered_visible_words: usize = dom_iter
            .filter(|b| b.visibility == RenderedCssVisibility::Visible)
            .map(|b| b.visible_text.split_whitespace().count())
            .sum();

        rendered_visible_blocks_total =
            rendered_visible_blocks_total.saturating_add(rendered_visible_blocks);
        rendered_visible_words_total =
            rendered_visible_words_total.saturating_add(rendered_visible_words);

        let word_delta = i64::try_from(rendered_visible_words).unwrap_or(i64::MAX)
            - i64::try_from(source_words).unwrap_or(i64::MAX);
        let client_only = source_blocks == 0 && rendered_visible_blocks > 0;
        let ssr_only = source_blocks > 0 && rendered_visible_blocks == 0;
        if client_only {
            client_only_roles.push(role);
        }
        if ssr_only {
            ssr_only_roles.push(role);
        }

        if let Some(expected_role) = filter.role
            && role != expected_role
        {
            continue;
        }
        if filter.only_mismatches && !client_only && !ssr_only && word_delta == 0 {
            continue;
        }

        roles.push(SourceVsRenderedRoleEntry {
            role,
            source_blocks,
            source_words,
            rendered_blocks,
            rendered_visible_blocks,
            rendered_hidden_blocks,
            rendered_visible_words,
            word_delta,
            client_only,
            ssr_only,
        });
    }

    let classification = if source_total_words == 0 && rendered_visible_words_total == 0 {
        SourceVsRenderedClassification::EmptyOrNonTextual
    } else if source_total_words < 20 && rendered_visible_words_total >= 50 {
        SourceVsRenderedClassification::ClientRenderedShell
    } else if rendered_visible_words_total > source_total_words.saturating_mul(3) / 2 {
        SourceVsRenderedClassification::HybridClientAugmented
    } else if rendered_visible_words_total.saturating_mul(2) < source_total_words {
        SourceVsRenderedClassification::RenderedContentReducedOrHidden
    } else {
        SourceVsRenderedClassification::ServerRenderedParity
    };

    let denom = i64::try_from(source_total_words.max(1)).unwrap_or(1);
    let diff = i64::try_from(rendered_visible_words_total).unwrap_or(0)
        - i64::try_from(source_total_words).unwrap_or(0);
    let word_delta_milli = diff.saturating_mul(1000) / denom;
    let total_matching = roles.len();

    SourceVsRenderedQueryPage {
        status,
        classification: Some(classification),
        total_matching,
        source_total_blocks: source_blocks_vec.len(),
        source_total_words,
        rendered_total_blocks: rendered_seg.blocks.len(),
        rendered_visible_blocks: rendered_visible_blocks_total,
        rendered_total_words: rendered_visible_words_total,
        rendered_visible_words: rendered_visible_words_total,
        word_delta_milli,
        client_only_roles,
        ssr_only_roles,
        roles,
    }
}

/// Offline structural comparison alias without filter arguments.
#[must_use]
pub fn query_source_vs_rendered(snapshot: &EvidenceSnapshot) -> SourceVsRenderedQueryPage {
    compare_source_and_rendered(snapshot, &SourceRenderedDiffFilter::default(), 0)
}

pub(crate) fn source_vs_rendered_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "source vs rendered comparison unavailable".to_owned();
    };
    let page = query_source_vs_rendered(snapshot);
    serialize_prompt_context(&page, "source vs rendered comparison unavailable")
}

pub(crate) fn cited_source_vs_rendered_refs(
    snapshot: &EvidenceSnapshot,
    roles: &[String],
) -> Vec<EvidenceRef> {
    let page = query_source_vs_rendered(snapshot);
    page.roles
        .iter()
        .filter(|entry| {
            let role_str = format!("{:?}", entry.role).to_ascii_lowercase();
            let snake = match entry.role {
                ContentRole::MainCandidate => "main_candidate",
                ContentRole::Navigation => "navigation",
                ContentRole::Boilerplate => "boilerplate",
                ContentRole::Heading => "heading",
                ContentRole::General => "general",
            };
            roles
                .iter()
                .any(|r| r.eq_ignore_ascii_case(snake) || r.eq_ignore_ascii_case(&role_str))
        })
        .map(|entry| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "source-vs-rendered:role={:?}:src_words={}:dom_words={}",
                    entry.role, entry.source_words, entry.rendered_visible_words
                ),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-B: Functional Intelligence (Interactive Inventory, App State, Trace)
// ============================================================================

/// Filter predicates for [`super::query_interactive_elements`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InteractiveElementFilter {
    /// Match only elements of a specific functional UI kind.
    pub functional_kind: Option<FunctionalComponentKind>,
    /// Match only elements of a specific safety classification.
    pub safety_class: Option<InteractionSafetyClass>,
    /// Match only visible elements when `Some(true)`.
    pub visible: Option<bool>,
    /// Match only elements lacking an accessible name (`!name_present`).
    pub only_unnamed: bool,
}
