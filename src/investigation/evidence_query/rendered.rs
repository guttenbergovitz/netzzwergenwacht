//! Rendered content blocks.

use crate::domain::{
    CollectorOutcome, EvidenceRef, EvidenceSnapshot, EvidenceSource, RenderedBlockIdentity,
    RenderedBlockKind, RenderedContentLimits, RenderedCssVisibility, RenderedTextFingerprint,
};
use serde::Serialize;

use super::{EvidenceQueryStatus, PAGE_SIZE, RenderedBlockFilter};

/// Sanitised summary of a single [`crate::domain::RenderedContentBlock`] omitting raw `visible_text`.
///
/// Exposes structural identity, computed visibility, word/character counts,
/// truncation status, and the versioned SHA-256 `text_fingerprint` without
/// injecting untrusted document prose into agent prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedBlockSummary<'a> {
    /// One-based capture-scoped node visit position.
    pub node: u32,
    /// Semantic region or paragraph kind.
    pub kind: RenderedBlockKind,
    /// Computed CSS visibility of the block element.
    pub visibility: RenderedCssVisibility,
    /// Whitespace-delimited word count derived from `visible_text`.
    pub visible_word_count: usize,
    /// Unicode scalar count derived from `visible_text`.
    pub visible_char_count: usize,
    /// Whether `visible_text` exceeded the per-block retention bound.
    pub text_truncated: bool,
    /// Structural path and HTML ID uniqueness metadata, when captured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<&'a RenderedBlockIdentity>,
    /// Versioned SHA-256 digest over normalised visible text, when captured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_fingerprint: Option<&'a RenderedTextFingerprint>,
}

/// One bounded page of rendered content blocks from a captured [`EvidenceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedContentQueryPage<'a> {
    /// Availability and completeness status of rendered content segmentation.
    pub status: EvidenceQueryStatus,
    /// Viewport width in CSS pixels when segmentation is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewport_width: Option<u32>,
    /// Viewport height in CSS pixels when segmentation is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewport_height: Option<u32>,
    /// SHA-256 digest of the final browser URL when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_key: Option<&'a str>,
    /// Whether the main-document light-DOM ID census visited all elements.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_census_complete: Option<bool>,
    /// Structural traversal limits reached during collection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<RenderedContentLimits>,
    /// Total number of blocks matching the supplied filter across the segmentation.
    pub total_matching: usize,
    /// Bounded page of matching block summaries (at most [`PAGE_SIZE`]).
    pub blocks: Vec<RenderedBlockSummary<'a>>,
    /// Offset of the next matching page, if additional blocks remain.
    pub next_offset: Option<usize>,
}

/// Queries up to [`PAGE_SIZE`] rendered content blocks from `snapshot` without starting a browser.
#[must_use]
pub fn query_rendered_content<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &RenderedBlockFilter,
    offset: usize,
) -> RenderedContentQueryPage<'a> {
    let (data, mut warnings) = match &snapshot.browser {
        CollectorOutcome::Captured { data } => (data, Vec::new()),
        CollectorOutcome::Partial { data, warnings } => (data, warnings.clone()),
        CollectorOutcome::Failed { error } => {
            return empty_rendered_page(EvidenceQueryStatus::Failed {
                error: error.clone(),
            });
        }
        CollectorOutcome::Unavailable { reason } => {
            return empty_rendered_page(EvidenceQueryStatus::Unavailable {
                reason: reason.clone(),
            });
        }
        CollectorOutcome::Skipped { reason } => {
            return empty_rendered_page(EvidenceQueryStatus::Skipped {
                reason: reason.clone(),
            });
        }
    };

    let Some(segmentation) = data.rendered_content.as_ref() else {
        return empty_rendered_page(EvidenceQueryStatus::Unavailable {
            reason: "rendered_content segmentation not present in browser evidence".to_owned(),
        });
    };

    if segmentation.limits.nodes {
        warnings.push("rendered content node traversal limit reached".to_owned());
    }
    if segmentation.limits.depth {
        warnings.push("rendered content subtree depth limit reached".to_owned());
    }
    if segmentation.limits.blocks {
        warnings.push("rendered content block retention limit reached".to_owned());
    }
    if segmentation.id_census_complete == Some(false) {
        warnings.push("rendered content HTML ID census was incomplete".to_owned());
    }
    if segmentation.blocks.iter().any(|b| b.text_truncated) {
        warnings.push("one or more rendered blocks had visible_text truncated".to_owned());
    }

    let matching: Vec<RenderedBlockSummary<'a>> = segmentation
        .blocks
        .iter()
        .filter(|block| filter.matches(block))
        .map(RenderedBlockSummary::from_block)
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);
    let status = if warnings.is_empty() {
        EvidenceQueryStatus::Captured
    } else {
        EvidenceQueryStatus::Partial { warnings }
    };

    RenderedContentQueryPage {
        status,
        viewport_width: Some(segmentation.viewport_width),
        viewport_height: Some(segmentation.viewport_height),
        page_key: segmentation.page_key.as_deref(),
        id_census_complete: segmentation.id_census_complete,
        limits: Some(segmentation.limits.clone()),
        total_matching,
        blocks: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
    }
}

pub(super) const fn empty_rendered_page(
    status: EvidenceQueryStatus,
) -> RenderedContentQueryPage<'static> {
    RenderedContentQueryPage {
        status,
        viewport_width: None,
        viewport_height: None,
        page_key: None,
        id_census_complete: None,
        limits: None,
        total_matching: 0,
        blocks: Vec::new(),
        next_offset: None,
    }
}

/// Serialises page 0 of [`query_rendered_content`] for bounded prompt inclusion.
///
/// Escapes `<` as `\u003c` so untrusted attribute/path tokens cannot close XML
/// evidence delimiters. Never includes raw `visible_text`.
#[must_use]
pub fn rendered_content_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "rendered content unavailable".to_owned();
    };
    let page = query_rendered_content(snapshot, &RenderedBlockFilter::default(), 0);
    if page.blocks.is_empty()
        && matches!(
            page.status,
            EvidenceQueryStatus::Skipped { .. }
                | EvidenceQueryStatus::Failed { .. }
                | EvidenceQueryStatus::Unavailable { .. }
        )
    {
        return "rendered content unavailable".to_owned();
    }
    serde_json::to_string(&page).map_or_else(
        |_| "rendered content unavailable".to_owned(),
        |json| json.replace('<', r"\u003c"),
    )
}

/// Maps cited rendered block `node` identifiers on page 0 into [`EvidenceRef`]s.
///
/// Only blocks present on the supplied page 0 (`offset = 0`) are accepted so
/// LLM evaluations cannot fabricate citations to uninspected node numbers.
#[must_use]
pub fn cited_rendered_block_refs(snapshot: &EvidenceSnapshot, nodes: &[u32]) -> Vec<EvidenceRef> {
    let page = query_rendered_content(snapshot, &RenderedBlockFilter::default(), 0);
    page.blocks
        .into_iter()
        .filter(|block| nodes.contains(&block.node))
        .map(|block| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "rendered-block-node={}:kind={}:visibility={}",
                    block.node,
                    block_kind_label(block.kind),
                    visibility_label(block.visibility)
                ),
            )
        })
        .collect()
}

pub(super) const fn block_kind_label(kind: RenderedBlockKind) -> &'static str {
    match kind {
        RenderedBlockKind::Paragraph => "paragraph",
        RenderedBlockKind::Main => "main",
        RenderedBlockKind::Navigation => "navigation",
        RenderedBlockKind::Header => "header",
        RenderedBlockKind::Footer => "footer",
        RenderedBlockKind::Aside => "aside",
        RenderedBlockKind::Section => "section",
        RenderedBlockKind::Article => "article",
    }
}

pub(super) const fn visibility_label(visibility: RenderedCssVisibility) -> &'static str {
    match visibility {
        RenderedCssVisibility::Visible => "visible",
        RenderedCssVisibility::Hidden => "hidden",
    }
}

/// Filter predicates for [`super::query_network_resources`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkResourceFilter<'a> {
    /// Case-insensitive CDP/initiator resource type filter (e.g. `"script"`, `"image"`).
    pub resource_type: Option<&'a str>,
    /// Minimum observed load duration in milliseconds.
    ///
    /// Resources whose duration was not observed are excluded rather than
    /// treated as zero milliseconds.
    pub min_duration_ms: Option<u64>,
    /// Minimum observed transfer size in bytes.
    ///
    /// Resources whose transfer size was not observed are excluded rather than
    /// treated as zero bytes.
    pub min_transfer_bytes: Option<u64>,
    /// When `true`, only include resources with HTTP status codes `>= 400`.
    pub status_error_only: bool,
}
