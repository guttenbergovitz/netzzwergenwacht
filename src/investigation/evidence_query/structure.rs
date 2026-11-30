//! Indexability, structured data, responsive layout and link graph.

use crate::domain::{
    EvidenceRef, EvidenceSnapshot, EvidenceSource, LinkClusterSummary, LinkPlacementRegion,
    RenderedFormEndpointObs, RenderedLinkObs, ResponsiveAnomalyKind, ResponsiveAnomalyObs,
    SocialPreviewCardCompleteness, StructuredDataSyntax, StructuredEntitySummary,
    VisualArtefactEvidence,
};
use serde::Serialize;

use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;
use super::performance_media::IndexabilityAuthorityQueryPage;
use super::{EvidenceQueryStatus, PAGE_SIZE};

/// Queries indexability, canonical, and `hreflang` authority from [`EvidenceSnapshot`].
#[must_use]
pub fn query_indexability_authority(
    snapshot: &EvidenceSnapshot,
) -> IndexabilityAuthorityQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return IndexabilityAuthorityQueryPage {
                status,
                authority: None,
            };
        }
    };
    let Some(authority) = browser.indexability_authority.as_ref() else {
        return IndexabilityAuthorityQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "indexability authority evidence was not captured".to_owned(),
            },
            authority: None,
        };
    };
    IndexabilityAuthorityQueryPage {
        status,
        authority: Some(authority),
    }
}

/// Alias for [`query_indexability_authority`].
#[must_use]
pub fn query_indexability_and_authority(
    snapshot: &EvidenceSnapshot,
) -> IndexabilityAuthorityQueryPage<'_> {
    query_indexability_authority(snapshot)
}

pub(crate) fn indexability_authority_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "indexability authority unavailable".to_owned();
    };
    let page = query_indexability_authority(snapshot);
    serialize_prompt_context(&page, "indexability authority unavailable")
}

pub(crate) fn cited_indexability_authority_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_indexability_authority(snapshot);
    let Some(auth) = page.authority else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "indexability-authority:indexable={}:conflicts={}",
            auth.effectively_indexable,
            auth.conflicts.len()
        ),
    )]
}

/// Filter predicates for [`query_structured_data`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructuredDataFilter<'a> {
    /// Match only entities of a specific syntax (`JsonLd`, `Microdata`, `Rdfa`).
    pub syntax: Option<StructuredDataSyntax>,
    /// Case-insensitive substring match against `@type` (`schema_type`).
    pub schema_type_contains: Option<&'a str>,
    /// Match only entities missing required rich-result properties (`!valid`).
    pub only_invalid: bool,
}

/// Type alias for structured data filter.
pub type StructuredEntityFilter<'a> = StructuredDataFilter<'a>;

/// Paginated offline view over [`crate::domain::BrowserEvidence::structured_data`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructuredEntitiesQueryPage<'a> {
    /// Availability status of the structured data collector.
    pub status: EvidenceQueryStatus,
    /// Total JSON-LD `<script>` blocks discovered.
    pub json_ld_block_count: u32,
    /// Count of malformed JSON-LD blocks that failed JSON parsing.
    pub malformed_json_ld_count: u32,
    /// Social preview card completeness (`og:*` and `twitter:*`).
    pub social_card: Option<&'a SocialPreviewCardCompleteness>,
    /// Validation issue codes observed across structured data blocks.
    pub issues: &'a [String],
    /// Total structured entities matching the filter.
    pub total_matching_entities: usize,
    /// Alias for `total_matching_entities`.
    pub total_matching: usize,
    /// Current page of matching structured entities (capped at [`PAGE_SIZE`]).
    pub entities: Vec<&'a StructuredEntitySummary>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
}

/// Queries structured data entities and social preview card completeness from [`EvidenceSnapshot`].
#[must_use]
pub fn query_structured_data<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &StructuredDataFilter<'_>,
    offset: usize,
) -> StructuredEntitiesQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return StructuredEntitiesQueryPage {
                status,
                json_ld_block_count: 0,
                malformed_json_ld_count: 0,
                social_card: None,
                issues: &[],
                total_matching_entities: 0,
                total_matching: 0,
                entities: Vec::new(),
                next_offset: None,
            };
        }
    };
    let Some(sd) = browser.structured_data.as_ref() else {
        return StructuredEntitiesQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "structured data inventory was not captured".to_owned(),
            },
            json_ld_block_count: 0,
            malformed_json_ld_count: 0,
            social_card: None,
            issues: &[],
            total_matching_entities: 0,
            total_matching: 0,
            entities: Vec::new(),
            next_offset: None,
        };
    };

    let matching: Vec<&'a StructuredEntitySummary> = sd
        .entities
        .iter()
        .filter(|e| {
            filter.syntax.is_none_or(|s| e.syntax == s)
                && filter.schema_type_contains.is_none_or(|needle| {
                    e.schema_type
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                })
                && (!filter.only_invalid || !e.valid)
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    StructuredEntitiesQueryPage {
        status,
        json_ld_block_count: sd.json_ld_block_count,
        malformed_json_ld_count: sd.malformed_json_ld_count,
        social_card: Some(&sd.social_card),
        issues: &sd.issues,
        total_matching_entities: total_matching,
        total_matching,
        entities: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
    }
}

/// Alias for [`query_structured_data`].
#[must_use]
pub fn query_structured_entities<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &StructuredDataFilter<'_>,
    offset: usize,
) -> StructuredEntitiesQueryPage<'a> {
    query_structured_data(snapshot, filter, offset)
}

pub(crate) fn structured_entities_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "structured entities unavailable".to_owned();
    };
    let page = query_structured_data(snapshot, &StructuredDataFilter::default(), 0);
    serialize_prompt_context(&page, "structured entities unavailable")
}

pub(crate) fn cited_structured_entity_refs(
    snapshot: &EvidenceSnapshot,
    indices: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_structured_data(snapshot, &StructuredDataFilter::default(), 0);
    page.entities
        .iter()
        .filter(|e| indices.contains(&e.entity_index))
        .map(|e| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "structured-entity={}:type={}",
                    e.entity_index, e.schema_type
                ),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-G: Cross-Context & Graph (Responsive Layout & Link/Form Graph)
// ============================================================================

/// Filter predicates for [`query_responsive_comparison`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponsiveAnomalyFilter {
    /// Match only responsive anomalies of a specific kind.
    pub kind: Option<ResponsiveAnomalyKind>,
}

/// Type alias for responsive layout filter.
pub type ResponsiveLayoutFilter = ResponsiveAnomalyFilter;

/// Paginated offline view over [`crate::domain::BrowserEvidence::responsive_comparison`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResponsiveLayoutQueryPage<'a> {
    /// Availability status of the responsive comparison collector.
    pub status: EvidenceQueryStatus,
    /// Mobile viewport width (`375`).
    pub mobile_viewport_width: u32,
    /// Mobile scroll width.
    pub mobile_scroll_width: u32,
    /// Desktop viewport width (`1280`).
    pub desktop_viewport_width: u32,
    /// Desktop scroll width.
    pub desktop_scroll_width: u32,
    /// Count of undersized (`< 24x24px`) touch targets on mobile, when measured.
    pub mobile_undersized_touch_targets: Option<u32>,
    /// Total responsive anomalies matching the filter.
    pub total_matching_anomalies: usize,
    /// Alias for `total_matching_anomalies`.
    pub total_matching: usize,
    /// Current page of matching responsive anomalies (capped at [`PAGE_SIZE`]).
    pub anomalies: Vec<&'a ResponsiveAnomalyObs>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
}

/// Queries cross-viewport (`375x667` vs `1280x800`) responsive anomalies from [`EvidenceSnapshot`].
#[must_use]
pub fn query_responsive_comparison<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &ResponsiveAnomalyFilter,
    offset: usize,
) -> ResponsiveLayoutQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return ResponsiveLayoutQueryPage {
                status,
                mobile_viewport_width: 0,
                mobile_scroll_width: 0,
                desktop_viewport_width: 0,
                desktop_scroll_width: 0,
                mobile_undersized_touch_targets: None,
                total_matching_anomalies: 0,
                total_matching: 0,
                anomalies: Vec::new(),
                next_offset: None,
            };
        }
    };
    let Some(resp) = browser.responsive_comparison.as_ref() else {
        return ResponsiveLayoutQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "responsive cross-viewport comparison was not captured".to_owned(),
            },
            mobile_viewport_width: 0,
            mobile_scroll_width: 0,
            desktop_viewport_width: 0,
            desktop_scroll_width: 0,
            mobile_undersized_touch_targets: None,
            total_matching_anomalies: 0,
            total_matching: 0,
            anomalies: Vec::new(),
            next_offset: None,
        };
    };

    let matching: Vec<&'a ResponsiveAnomalyObs> = resp
        .anomalies
        .iter()
        .filter(|a| filter.kind.is_none_or(|k| a.kind == k))
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    ResponsiveLayoutQueryPage {
        status,
        mobile_viewport_width: resp.mobile_viewport_width,
        mobile_scroll_width: resp.mobile_scroll_width,
        desktop_viewport_width: resp.desktop_viewport_width,
        desktop_scroll_width: resp.desktop_scroll_width,
        mobile_undersized_touch_targets: resp.mobile_undersized_touch_targets,
        total_matching_anomalies: total_matching,
        total_matching,
        anomalies: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
    }
}

/// Alias for [`query_responsive_comparison`].
#[must_use]
pub fn query_responsive_layout<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &ResponsiveAnomalyFilter,
    offset: usize,
) -> ResponsiveLayoutQueryPage<'a> {
    query_responsive_comparison(snapshot, filter, offset)
}

pub(crate) fn responsive_layout_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "responsive layout comparison unavailable".to_owned();
    };
    let page = query_responsive_comparison(snapshot, &ResponsiveAnomalyFilter::default(), 0);
    serialize_prompt_context(&page, "responsive layout comparison unavailable")
}

pub(crate) fn cited_responsive_anomaly_refs(
    snapshot: &EvidenceSnapshot,
    indices: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_responsive_comparison(snapshot, &ResponsiveAnomalyFilter::default(), 0);
    page.anomalies
        .iter()
        .filter(|a| indices.contains(&a.anomaly_index))
        .map(|a| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("responsive-anomaly={}:kind={:?}", a.anomaly_index, a.kind),
            )
        })
        .collect()
}

/// Filter predicates for [`query_link_graph`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkGraphFilter {
    /// Match only links in a specific structural placement region.
    pub placement_region: Option<LinkPlacementRegion>,
    /// Match only external (`!same_origin`) links.
    pub only_external: bool,
    /// Match only links with empty accessible anchor text (`anchor_word_count == 0`).
    pub only_empty_anchor: bool,
}

/// Paginated offline view over [`crate::domain::BrowserEvidence::link_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkGraphQueryPage<'a> {
    /// Availability status of the link graph collector.
    pub status: EvidenceQueryStatus,
    /// Aggregated link distribution across landmarks.
    pub cluster_summary: Option<&'a LinkClusterSummary>,
    /// Total links matching the filter.
    pub total_matching: usize,
    /// Alias for `total_matching`.
    pub total_matching_links: usize,
    /// Current page of matching links (capped at [`PAGE_SIZE`]).
    pub links: Vec<&'a RenderedLinkObs>,
    /// Rendered `<form>` submission endpoints.
    pub forms: &'a [RenderedFormEndpointObs],
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
}

/// Queries the rendered internal/external link graph and form endpoints from [`EvidenceSnapshot`].
#[must_use]
pub fn query_link_graph<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &LinkGraphFilter,
    offset: usize,
) -> LinkGraphQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return LinkGraphQueryPage {
                status,
                cluster_summary: None,
                total_matching: 0,
                total_matching_links: 0,
                links: Vec::new(),
                forms: &[],
                next_offset: None,
            };
        }
    };
    let Some(lg) = browser.link_graph.as_ref() else {
        return LinkGraphQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "link graph inventory was not captured".to_owned(),
            },
            cluster_summary: None,
            total_matching: 0,
            total_matching_links: 0,
            links: Vec::new(),
            forms: &[],
            next_offset: None,
        };
    };

    let matching: Vec<&'a RenderedLinkObs> = lg
        .links
        .iter()
        .filter(|l| {
            filter
                .placement_region
                .is_none_or(|r| l.placement_region == r)
                && (!filter.only_external || !l.same_origin)
                && (!filter.only_empty_anchor || l.anchor_word_count == 0)
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    LinkGraphQueryPage {
        status,
        cluster_summary: Some(&lg.cluster_summary),
        total_matching,
        total_matching_links: total_matching,
        links: matching[start..end].to_vec(),
        forms: &lg.forms,
        next_offset: (end < total_matching).then_some(end),
    }
}

/// Alias for [`query_link_graph`].
#[must_use]
pub fn query_link_graph_and_forms<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &LinkGraphFilter,
    offset: usize,
) -> LinkGraphQueryPage<'a> {
    query_link_graph(snapshot, filter, offset)
}

pub(crate) fn link_graph_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "link graph unavailable".to_owned();
    };
    let page = query_link_graph(snapshot, &LinkGraphFilter::default(), 0);
    serialize_prompt_context(&page, "link graph unavailable")
}

pub(crate) fn cited_link_or_form_refs(
    snapshot: &EvidenceSnapshot,
    indices: &[u32],
) -> Vec<EvidenceRef> {
    let page = query_link_graph(snapshot, &LinkGraphFilter::default(), 0);
    page.links
        .iter()
        .filter(|l| indices.contains(&l.link_index))
        .map(|l| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "link-graph={}:region={:?}:same_origin={}",
                    l.link_index, l.placement_region, l.same_origin
                ),
            )
        })
        .collect()
}

// ============================================================================
// Wave IV-H: Visual Screenshot Digest, Service Worker & Extended TLS/CAA
// ============================================================================

/// Offline view over [`crate::domain::BrowserEvidence::visual_artefacts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VisualArtefactsQueryPage<'a> {
    /// Availability status of the visual artefact collector.
    pub status: EvidenceQueryStatus,
    /// Captured viewport screenshot SHA-256 digest and landmark boxes, if available.
    #[serde(rename = "artifacts")]
    pub artefacts: Option<&'a VisualArtefactEvidence>,
}
