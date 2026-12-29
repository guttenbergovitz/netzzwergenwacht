//! Deterministic offline query engine over a captured [`crate::domain::EvidenceSnapshot`].
//!
//! Provides bounded, paginated, zero-acquisition views over Level 2 browser
//! evidence (rendered content blocks, subresource network timings, and runtime
//! errors) so `KommandantZwerg` and specialist dwarfs can inspect already
//! captured evidence without launching additional browser sessions or exposing
//! raw untrusted page text in prompts.

mod browser;
mod interaction;
mod performance_media;
mod platform;
mod rendered;
mod source_diff;
mod storage_origins;
mod structure;

use crate::domain::{
    ConsoleErrorEvent, RenderedBlockKind, RenderedContentBlock, RenderedCssVisibility,
    ResourceTimingObs,
};
use serde::Serialize;

pub use self::browser::NetworkResourcesQueryPage;
pub use self::browser::RuntimeErrorFilter;
pub use self::browser::RuntimeErrorsQueryPage;
pub use self::browser::SourceVsRenderedClassification;
pub use self::browser::query_browser_evidence_from_snapshot;
pub use self::browser::query_network_resources;
pub use self::browser::query_runtime_errors;
pub use self::browser::summarise_browser_outcome;
pub use self::interaction::AccessibilityNodeFilter;
pub use self::interaction::AccessibilityNodesQueryPage;
pub use self::interaction::ApplicationStateQueryPage;
pub use self::interaction::ElementGeometryFilter;
pub use self::interaction::ElementGeometryQueryPage;
pub use self::interaction::InteractionStepFilter;
pub use self::interaction::InteractionTraceFilter;
pub use self::interaction::InteractionTraceQueryPage;
pub use self::interaction::InteractiveElementsQueryPage;
pub use self::interaction::StorageCookieFilter;
pub(super) use self::interaction::accessibility_nodes_context;
pub(super) use self::interaction::application_state_context;
pub(super) use self::interaction::cited_accessibility_node_refs;
pub(super) use self::interaction::cited_application_state_refs;
pub(super) use self::interaction::cited_element_geometry_refs;
pub(super) use self::interaction::cited_interaction_step_refs;
pub(super) use self::interaction::cited_interactive_element_refs;
pub(super) use self::interaction::element_geometry_context;
pub(super) use self::interaction::interaction_trace_context;
pub(super) use self::interaction::interactive_elements_context;
pub use self::interaction::query_accessibility_nodes;
pub use self::interaction::query_application_state;
pub use self::interaction::query_element_geometry;
pub use self::interaction::query_interaction_trace;
pub use self::interaction::query_interactive_elements;
pub use self::performance_media::IndexabilityAuthorityQueryPage;
pub use self::performance_media::MediaAndFontsQueryPage;
pub use self::performance_media::MediaFontFilter;
pub(super) use self::performance_media::cited_media_or_font_refs;
pub(super) use self::performance_media::cited_performance_attribution_refs;
pub(super) use self::performance_media::media_and_fonts_context;
pub(super) use self::performance_media::performance_attribution_context;
pub use self::performance_media::query_media_and_fonts;
pub use self::performance_media::query_performance_attribution;
pub use self::platform::ServiceWorkerQueryPage;
pub use self::platform::TlsAndCaaQueryPage;
pub(super) use self::platform::cited_service_worker_refs;
pub(super) use self::platform::cited_tls_and_caa_refs;
pub(super) use self::platform::cited_visual_artefact_refs;
pub use self::platform::query_service_worker_lifecycle;
pub use self::platform::query_service_workers;
pub use self::platform::query_tls_and_caa;
pub use self::platform::query_visual_artefacts;
pub(super) use self::platform::service_worker_context;
pub(super) use self::platform::tls_and_caa_context;
pub(super) use self::platform::visual_artefacts_context;
pub use self::rendered::NetworkResourceFilter;
pub use self::rendered::RenderedBlockSummary;
pub use self::rendered::RenderedContentQueryPage;
pub use self::rendered::cited_rendered_block_refs;
pub use self::rendered::query_rendered_content;
pub use self::rendered::rendered_content_context;
pub use self::source_diff::ContentRole;
pub use self::source_diff::InteractiveElementFilter;
pub use self::source_diff::SourceRenderedDiffFilter;
pub use self::source_diff::SourceVsRenderedQueryPage;
pub use self::source_diff::SourceVsRenderedRoleEntry;
pub(super) use self::source_diff::cited_source_vs_rendered_refs;
pub use self::source_diff::compare_source_and_rendered;
pub use self::source_diff::query_source_vs_rendered;
pub(super) use self::source_diff::source_vs_rendered_context;
pub use self::storage_origins::CookieStorageFilter;
pub use self::storage_origins::CookiesAndStorageQueryPage;
pub use self::storage_origins::PerformanceAttributionQueryPage;
pub use self::storage_origins::SecurityChallengeQueryPage;
pub use self::storage_origins::SecurityPostureQueryPage;
pub use self::storage_origins::ThirdPartyOriginFilter;
pub use self::storage_origins::ThirdPartyOriginsQueryPage;
pub(super) use self::storage_origins::cited_cookie_or_storage_refs;
pub(super) use self::storage_origins::cited_security_challenge_refs;
pub(super) use self::storage_origins::cited_security_posture_refs;
pub(super) use self::storage_origins::cited_third_party_origin_refs;
pub(super) use self::storage_origins::cookies_and_storage_context;
pub use self::storage_origins::query_cookies_and_storage;
pub use self::storage_origins::query_security_challenge;
pub use self::storage_origins::query_security_challenges;
pub use self::storage_origins::query_security_posture;
pub use self::storage_origins::query_storage_and_cookies;
pub use self::storage_origins::query_third_party_origins;
pub(super) use self::storage_origins::security_challenges_context;
pub(super) use self::storage_origins::security_posture_context;
pub(super) use self::storage_origins::third_party_origins_context;
pub use self::structure::LinkGraphFilter;
pub use self::structure::LinkGraphQueryPage;
pub use self::structure::ResponsiveAnomalyFilter;
pub use self::structure::ResponsiveLayoutFilter;
pub use self::structure::ResponsiveLayoutQueryPage;
pub use self::structure::StructuredDataFilter;
pub use self::structure::StructuredEntitiesQueryPage;
pub use self::structure::StructuredEntityFilter;
pub use self::structure::VisualArtefactsQueryPage;
pub(super) use self::structure::cited_indexability_authority_refs;
pub(super) use self::structure::cited_link_or_form_refs;
pub(super) use self::structure::cited_responsive_anomaly_refs;
pub(super) use self::structure::cited_structured_entity_refs;
pub(super) use self::structure::indexability_authority_context;
pub(super) use self::structure::link_graph_context;
pub use self::structure::query_indexability_and_authority;
pub use self::structure::query_indexability_authority;
pub use self::structure::query_link_graph;
pub use self::structure::query_link_graph_and_forms;
pub use self::structure::query_responsive_comparison;
pub use self::structure::query_responsive_layout;
pub use self::structure::query_structured_data;
pub use self::structure::query_structured_entities;
pub(super) use self::structure::responsive_layout_context;
pub(super) use self::structure::structured_entities_context;

/// Maximum number of items returned in a single offline evidence query page.
pub const PAGE_SIZE: usize = 16;

/// Default skip reason emitted by [`CollectorOutcome::default`].
const DEFAULT_NOT_COLLECTED_REASON: &str = "not collected";

/// Explicit availability and completeness state of an offline snapshot query.
///
/// Preserves the distinction between uncollected, skipped, failed, partial,
/// and unavailable sub-artefacts so callers never confuse missing collection
/// with zero observed items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EvidenceQueryStatus {
    /// Collector and sub-artefact completed within configured bounds.
    Captured,
    /// Collector or sub-artefact reached a sampling, traversal, or retention limit.
    Partial {
        /// Explicit completeness warnings or reached limit descriptions.
        warnings: Vec<String>,
    },
    /// Enclosing collector ran and failed.
    Failed {
        /// Collector error description.
        error: String,
    },
    /// Enclosing collector was skipped (including `"not collected"`).
    Skipped {
        /// Reason the collector was skipped.
        reason: String,
    },
    /// Enclosing collector or required capability was unavailable, or a sub-artefact was not recorded.
    Unavailable {
        /// Explanation of why the sub-artefact is absent.
        reason: String,
    },
}

/// Filter predicates for [`query_rendered_content`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderedBlockFilter {
    /// Restrict results to a specific semantic block kind.
    pub kind: Option<RenderedBlockKind>,
    /// Restrict results to a specific computed CSS visibility state.
    pub visibility: Option<RenderedCssVisibility>,
    /// Restrict results to blocks with a verified unique HTML `id` digest.
    pub require_unique_id: bool,
}

impl RenderedBlockFilter {
    fn matches(&self, block: &RenderedContentBlock) -> bool {
        if let Some(expected_kind) = self.kind
            && block.kind != expected_kind
        {
            return false;
        }
        if let Some(expected_vis) = self.visibility
            && block.visibility != expected_vis
        {
            return false;
        }
        if self.require_unique_id {
            let has_unique_id = block
                .identity
                .as_ref()
                .is_some_and(|id| matches!(id.id, crate::domain::RenderedBlockId::Unique { .. }));
            if !has_unique_id {
                return false;
            }
        }
        true
    }
}

impl<'a> RenderedBlockSummary<'a> {
    fn from_block(block: &'a RenderedContentBlock) -> Self {
        Self {
            node: block.node,
            kind: block.kind,
            visibility: block.visibility,
            visible_word_count: block.visible_text.split_whitespace().count(),
            visible_char_count: block.visible_text.chars().count(),
            text_truncated: block.text_truncated,
            identity: block.identity.as_ref(),
            text_fingerprint: block.text_fingerprint.as_ref(),
        }
    }
}

impl NetworkResourceFilter<'_> {
    fn matches(&self, resource: &ResourceTimingObs) -> bool {
        if let Some(expected_type) = self.resource_type
            && !resource.resource_type.eq_ignore_ascii_case(expected_type)
        {
            return false;
        }
        if let Some(min_dur) = self.min_duration_ms
            && resource
                .duration_ms
                .is_none_or(|duration| duration < min_dur)
        {
            return false;
        }
        if let Some(min_bytes) = self.min_transfer_bytes
            && resource
                .transfer_size
                .is_none_or(|transfer| transfer < min_bytes)
        {
            return false;
        }
        !(self.status_error_only && resource.status_code.is_none_or(|code| code < 400))
    }
}

impl RuntimeErrorFilter<'_> {
    fn matches(&self, event: &ConsoleErrorEvent) -> bool {
        let Some(expected) = self.error_kind else {
            return true;
        };
        let actual = event.error_kind.as_deref().unwrap_or(&event.level);
        actual.eq_ignore_ascii_case(expected)
    }
}

#[cfg(test)]
mod tests;
