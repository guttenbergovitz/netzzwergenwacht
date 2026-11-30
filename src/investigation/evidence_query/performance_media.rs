//! Performance attribution, media and fonts.

use crate::domain::{
    EvidenceRef, EvidenceSnapshot, EvidenceSource, FontAssetObs, IndexabilityAuthorityEvidence,
    MediaAssetObs, MediaFormatClass,
};
use serde::Serialize;

use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;
use super::storage_origins::PerformanceAttributionQueryPage;
use super::{EvidenceQueryStatus, PAGE_SIZE};

/// Queries LCP candidate element, CLS shift regions, and render-blocking chain from [`EvidenceSnapshot`].
#[must_use]
pub fn query_performance_attribution(
    snapshot: &EvidenceSnapshot,
) -> PerformanceAttributionQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return PerformanceAttributionQueryPage {
                status,
                attribution: None,
            };
        }
    };
    let Some(attribution) = browser.performance_attribution.as_ref() else {
        return PerformanceAttributionQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "performance attribution evidence was not captured".to_owned(),
            },
            attribution: None,
        };
    };
    PerformanceAttributionQueryPage {
        status,
        attribution: Some(attribution),
    }
}

pub(crate) fn performance_attribution_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "performance attribution unavailable".to_owned();
    };
    let page = query_performance_attribution(snapshot);
    serialize_prompt_context(&page, "performance attribution unavailable")
}

pub(crate) fn cited_performance_attribution_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_performance_attribution(snapshot);
    let Some(attr) = page.attribution else {
        return Vec::new();
    };
    let lcp_tag = attr
        .lcp_candidate
        .as_ref()
        .map_or("none", |lcp| lcp.tag.as_str());
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "performance-attribution:lcp_tag={}:cls_shifts={}:blocking_scripts={}",
            lcp_tag,
            attr.cls_shift_regions.len(),
            attr.render_blocking_chain.blocking_head_scripts
        ),
    )]
}

/// Filter predicates for [`query_media_and_fonts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaFontFilter {
    /// Match only media assets of a specific format class.
    pub format_class: Option<MediaFormatClass>,
    /// Match only media assets lacking intrinsic width/height sizing (`!has_intrinsic_sizing`).
    pub only_missing_intrinsic_sizing: bool,
    /// Match only above-the-fold media assets.
    pub only_above_the_fold: bool,
}

/// Paginated offline view over [`crate::domain::BrowserEvidence::media_and_fonts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaAndFontsQueryPage<'a> {
    /// Availability status of the media and font collector.
    pub status: EvidenceQueryStatus,
    /// Total media assets matching the filter.
    pub total_matching_media: usize,
    /// Current page of matching media assets (capped at [`PAGE_SIZE`]).
    pub media_assets: Vec<&'a MediaAssetObs>,
    /// Total webfont faces in the inventory.
    pub total_matching_fonts: usize,
    /// Current page of webfont faces (capped at [`PAGE_SIZE`]).
    pub font_assets: Vec<&'a FontAssetObs>,
    /// Total font transfer bytes observed.
    pub total_font_transfer_bytes: u64,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
}

/// Queries media assets and webfont diagnostics from [`EvidenceSnapshot`].
#[must_use]
pub fn query_media_and_fonts<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &MediaFontFilter,
    offset: usize,
) -> MediaAndFontsQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return MediaAndFontsQueryPage {
                status,
                total_matching_media: 0,
                media_assets: Vec::new(),
                total_matching_fonts: 0,
                font_assets: Vec::new(),
                total_font_transfer_bytes: 0,
                next_offset: None,
            };
        }
    };
    let Some(inv) = browser.media_and_fonts.as_ref() else {
        return MediaAndFontsQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "media and font inventory was not captured".to_owned(),
            },
            total_matching_media: 0,
            media_assets: Vec::new(),
            total_matching_fonts: 0,
            font_assets: Vec::new(),
            total_font_transfer_bytes: 0,
            next_offset: None,
        };
    };

    let matching_media: Vec<&'a MediaAssetObs> = inv
        .media_assets
        .iter()
        .filter(|m| {
            filter.format_class.is_none_or(|fc| m.format_class == fc)
                && (!filter.only_missing_intrinsic_sizing || !m.has_intrinsic_sizing)
                && (!filter.only_above_the_fold || m.above_the_fold)
        })
        .collect();
    let all_fonts: Vec<&'a FontAssetObs> = inv.font_assets.iter().collect();
    let total_matching_media = matching_media.len();
    let total_matching_fonts = all_fonts.len();
    let m_start = offset.min(total_matching_media);
    let m_end = m_start.saturating_add(PAGE_SIZE).min(total_matching_media);
    let f_start = offset.min(total_matching_fonts);
    let f_end = f_start.saturating_add(PAGE_SIZE).min(total_matching_fonts);
    let next_offset = (m_end < total_matching_media || f_end < total_matching_fonts)
        .then_some(offset.saturating_add(PAGE_SIZE));

    MediaAndFontsQueryPage {
        status,
        total_matching_media,
        media_assets: matching_media[m_start..m_end].to_vec(),
        total_matching_fonts,
        font_assets: all_fonts[f_start..f_end].to_vec(),
        total_font_transfer_bytes: inv.total_font_transfer_bytes,
        next_offset,
    }
}

pub(crate) fn media_and_fonts_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "media and fonts unavailable".to_owned();
    };
    let page = query_media_and_fonts(snapshot, &MediaFontFilter::default(), 0);
    serialize_prompt_context(&page, "media and fonts unavailable")
}

pub(crate) fn cited_media_or_font_refs(
    snapshot: &EvidenceSnapshot,
    media_nodes: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_media_and_fonts(snapshot, &MediaFontFilter::default(), 0);
    page.media_assets
        .iter()
        .filter(|m| media_nodes.contains(&m.node))
        .map(|m| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("media-asset={}:format={:?}", m.node, m.format_class),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-F: Search, Indexability Authority & Structured Data
// ============================================================================

/// Offline view over [`crate::domain::BrowserEvidence::indexability_authority`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexabilityAuthorityQueryPage<'a> {
    /// Availability status of the indexability authority collector.
    pub status: EvidenceQueryStatus,
    /// Captured indexability, canonical, and `hreflang` authority evidence, if available.
    pub authority: Option<&'a IndexabilityAuthorityEvidence>,
}
