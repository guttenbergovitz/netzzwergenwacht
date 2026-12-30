//! Performance attribution, media asset, and webfont domain contracts (Wave IV-E).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::domain::browser_observations::MeasurementProvenance;
use crate::domain::functional_intelligence::ElementBoundingBox;
use crate::domain::rendered_content::RenderedElementIdentity;

/// How an LCP candidate element was identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LcpCandidateSource {
    /// Candidate chosen by DOM geometry heuristics, not by a measured
    /// `largest-contentful-paint` entry.
    #[default]
    DomGeometryHeuristic,
    /// Candidate resolved from a measured `largest-contentful-paint` entry.
    PerformanceEntry,
}

/// Largest Contentful Paint (LCP) candidate element attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LcpCandidateObs {
    /// Stable cross-capture element identity of the LCP element, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<RenderedElementIdentity>,
    /// Lowercase tag name of the LCP element (`img`, `h1`, `div`, `video`, etc.).
    pub tag: String,
    /// How this candidate was identified.
    #[serde(default)]
    pub candidate_source: LcpCandidateSource,
    /// Effective paint or render timestamp in milliseconds from navigation start.
    ///
    /// Only populated when the candidate came from a measured
    /// `largest-contentful-paint` entry. A geometry heuristic never inherits
    /// measured timing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render_time_ms: Option<u64>,
    /// Reported LCP candidate area (`width * height`) in CSS square pixels.
    pub size_px_sq: u64,
    /// Bounding box of the LCP candidate in CSS pixels.
    #[serde(default)]
    pub bbox: ElementBoundingBox,
    /// Origin of the backing image/video resource when the LCP candidate is media-backed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_origin: Option<String>,
    /// Secret-safe pathname of the backing media resource, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_path: Option<String>,
    /// Whether the LCP candidate was above the fold at initial paint.
    pub above_the_fold: bool,
}

/// Cumulative Layout Shift (CLS) shift region attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClsShiftRegionObs {
    /// Zero-based index of the layout shift entry.
    pub shift_index: u32,
    /// Layout shift score in thousandths (`1` = `0.001`).
    pub score_milli: u32,
    /// Timestamp of the shift in milliseconds from navigation start.
    pub start_time_ms: u64,
    /// Zero-based CLS session window this shift belongs to, when grouped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_index: Option<u32>,
    /// Stable element identity of the primary shifted node, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_node_identity: Option<RenderedElementIdentity>,
    /// Lowercase tag name of the primary shifted node, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_node_tag: Option<String>,
}

/// Render-blocking critical path summary in `<head>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RenderBlockingChainSummary {
    /// Number of confirmed render-blocking `<script src>` elements in `<head>`
    /// (classic scripts without `async`, `defer`, or `type="module"`).
    pub blocking_head_scripts: u32,
    /// Number of confirmed render-blocking `<link rel="stylesheet">` elements in `<head>`
    /// whose `media` attribute matches the current rendering context.
    pub blocking_head_stylesheets: u32,
    /// Number of `<script>` elements deferred by `defer`, `async`, or `type="module"`.
    pub deferred_or_async_script_count: u32,
    /// Number of `<link rel="stylesheet">` elements whose `media` query did not match.
    pub non_matching_media_stylesheet_count: u32,
    /// Number of `<link rel="preload">` hints declared.
    pub preload_hint_count: u32,
    /// Number of `<link rel="preconnect">` hints declared.
    pub preconnect_hint_count: u32,
    /// Transfer bytes of confirmed render-blocking resources, when every one was observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_blocking_transfer_bytes: Option<u64>,
    /// Transfer bytes of parser-blocking resources outside `<head>`, when every one was observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub potential_blocking_transfer_bytes: Option<u64>,
    /// Resources whose blocking status could not be established from HTML attributes or resource entries.
    pub unknown_blocking_resource_count: u32,
}

/// Retained CLS session window boundary and aggregate score (ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClsSessionWindowObs {
    /// Zero-based CLS session window index.
    pub window_index: u32,
    /// Timestamp of the first qualifying shift in the window (ms from navigation start).
    pub start_time_ms: u64,
    /// Timestamp of the last qualifying shift in the window (ms from navigation start).
    pub end_time_ms: u64,
    /// Cumulative score of qualifying shifts in this window in thousandths (`1` = `0.001`).
    pub score_milli: u32,
    /// Number of qualifying shifts assigned to this window.
    pub shift_count: u32,
}

/// Consolidated performance attribution evidence (LCP, CLS regions, blocking chain).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PerformanceAttributionEvidence {
    /// Final Largest Contentful Paint candidate element attribution, if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_candidate: Option<LcpCandidateObs>,
    /// Total Cumulative Layout Shift score in thousandths (`0.100` = `100`), when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cls_milli: Option<u32>,
    /// Bounded list of layout shift regions (capped at 16).
    pub cls_shift_regions: Vec<ClsShiftRegionObs>,
    /// Whether more than 16 qualifying layout shifts occurred and `cls_shift_regions` was truncated.
    #[serde(default)]
    pub cls_shifts_truncated: bool,
    /// Bounded list of CLS session window boundaries (capped at 16).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cls_windows: Vec<ClsSessionWindowObs>,
    /// Whether more than 16 CLS session windows occurred and `cls_windows` was truncated.
    #[serde(default)]
    pub cls_windows_truncated: bool,
    /// Render-blocking head critical path summary.
    pub render_blocking_chain: RenderBlockingChainSummary,
    /// Laboratory measurement provenance (viewport, throttling profile, origin, capture time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<MeasurementProvenance>,
}

/// Image or media format classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MediaFormatClass {
    /// Next-gen AVIF format (`image/avif`).
    Avif,
    /// Modern WebP format (`image/webp`).
    Webp,
    /// Vector SVG format (`image/svg+xml`).
    Svg,
    /// Legacy JPEG format (`image/jpeg`).
    Jpeg,
    /// Legacy PNG format (`image/png`).
    Png,
    /// Animated or static GIF format (`image/gif`).
    Gif,
    /// Video container (`video/*`).
    Video,
    /// Data URI or inline blob.
    InlineData,
    /// Unrecognised or unspecified media format.
    Unknown,
}

/// Loading strategy applied to an image or media element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MediaLoadingStrategy {
    /// `loading="lazy"`.
    Lazy,
    /// `loading="eager"`.
    Eager,
    /// Attribute omitted (browser default eager behaviour).
    Default,
}

/// Single rendered media or image asset diagnostic observation.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent observed facts in a serialised JSON contract; not a state machine"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MediaAssetObs {
    /// Zero-based media asset index (`0..128`).
    pub node: u32,
    /// Stable cross-capture element identity.
    pub identity: RenderedElementIdentity,
    /// Lowercase tag name (`img`, `picture`, `video`, `svg`).
    pub tag: String,
    /// Secret-safe resource origin (`scheme://host[:port]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_origin: Option<String>,
    /// Secret-safe resource pathname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_path: Option<String>,
    /// Detected media format class.
    pub format_class: MediaFormatClass,
    /// Rendered CSS width in pixels.
    pub rendered_width: u32,
    /// Rendered CSS height in pixels.
    pub rendered_height: u32,
    /// Intrinsic (`naturalWidth`) width in pixels.
    pub natural_width: u32,
    /// Intrinsic (`naturalHeight`) height in pixels.
    pub natural_height: u32,
    /// Ratio of intrinsic pixel area to rendered pixel area in thousandths (`1000` = `1.0x`).
    #[serde(default)]
    pub oversize_ratio_milli: u32,
    /// Whether explicit `width` and `height` attributes (or CSS `aspect-ratio`) prevent layout shift.
    pub has_intrinsic_sizing: bool,
    /// Whether responsive `srcset` or `<picture>` source candidates are present.
    pub has_responsive_sources: bool,
    /// Effective `loading` attribute strategy.
    pub loading: MediaLoadingStrategy,
    /// Effective `fetchpriority` attribute (`high`, `low`, `auto`), if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_priority: Option<String>,
    /// Whether the media element intersects the initial above-the-fold viewport.
    pub above_the_fold: bool,
    /// Whether a non-empty `alt` attribute is present (or `alt=""` decorative).
    pub has_alt_attribute: bool,
    /// Whether the image is marked decorative (`alt=""` or `role="presentation"`).
    pub is_decorative: bool,
}

/// CSS `@font-face` `font-display` descriptor value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FontDisplayPolicy {
    /// `font-display: swap`.
    Swap,
    /// `font-display: optional`.
    Optional,
    /// `font-display: fallback`.
    Fallback,
    /// `font-display: block`.
    Block,
    /// `font-display: auto` or omitted.
    Auto,
}

/// Single webfont face observation from `document.fonts` and resource timings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FontAssetObs {
    /// Zero-based font index (`0..64`).
    pub index: u32,
    /// Font family name (`FontFace.family`, sanitized).
    pub font_family: String,
    /// Font style (`normal`, `italic`, etc.).
    pub font_style: String,
    /// Font weight (`400`, `700`, `normal`, `bold`, etc.).
    pub font_weight: String,
    /// Loading status from `FontFace.status` (`loaded`, `unloaded`, `loading`, `error`).
    pub status: String,
    /// Effective `font-display` policy.
    pub font_display: FontDisplayPolicy,
    /// Whether a matching `<link rel="preload" as="font">` hint exists in `<head>`.
    pub preloaded: bool,
}

/// Complete media and font diagnostic inventory for a rendered page.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MediaAndFontInventory {
    /// Bounded list of rendered media elements (capped at 128).
    pub media_assets: Vec<MediaAssetObs>,
    /// Whether additional media assets were truncated.
    pub media_truncated: bool,
    /// Bounded list of webfont faces (capped at 64).
    pub font_assets: Vec<FontAssetObs>,
    /// Whether additional font faces were truncated.
    pub fonts_truncated: bool,
    /// Total font transfer bytes observed across network resources.
    pub total_font_transfer_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_performance_attribution_json_deserialises_with_defaults() {
        let json = r#"{
            "lcp_candidate": {
                "tag": "h1",
                "size_px_sq": 12000,
                "above_the_fold": true
            },
            "total_cls_milli": 42,
            "cls_shift_regions": []
        }"#;
        let attr: PerformanceAttributionEvidence =
            serde_json::from_str(json).expect("legacy JSON must deserialise");
        assert!(!attr.cls_shifts_truncated);
        assert_eq!(attr.cls_windows, Vec::<ClsSessionWindowObs>::new());
        assert!(!attr.cls_windows_truncated);
        assert!(attr.provenance.is_none());
        let lcp = attr.lcp_candidate.expect("lcp present");
        assert_eq!(
            lcp.candidate_source,
            LcpCandidateSource::DomGeometryHeuristic
        );
        assert!(lcp.render_time_ms.is_none());
    }

    #[test]
    fn performance_attribution_roundtrips_windows_truncation_and_provenance() {
        let attr = PerformanceAttributionEvidence {
            lcp_candidate: Some(LcpCandidateObs {
                identity: None,
                tag: "img".to_owned(),
                candidate_source: LcpCandidateSource::PerformanceEntry,
                render_time_ms: Some(420),
                size_px_sq: 180_000,
                bbox: ElementBoundingBox::default(),
                resource_origin: Some("https://cdn.example.com".to_owned()),
                resource_path: Some("/hero.webp".to_owned()),
                above_the_fold: true,
            }),
            total_cls_milli: Some(150),
            cls_shift_regions: Vec::new(),
            cls_shifts_truncated: true,
            cls_windows: vec![ClsSessionWindowObs {
                window_index: 0,
                start_time_ms: 100,
                end_time_ms: 900,
                score_milli: 150,
                shift_count: 17,
            }],
            cls_windows_truncated: false,
            render_blocking_chain: RenderBlockingChainSummary::default(),
            provenance: Some(MeasurementProvenance {
                viewport: Some("mobile (390x844), desktop (1280x720)".to_owned()),
                throttling_profile: Some("unthrottled".to_owned()),
                origin: Some("lab".to_owned()),
                captured_at: Some("2026-12-30T10:00:00Z".to_owned()),
            }),
        };
        let encoded = serde_json::to_string(&attr).expect("serialise");
        let decoded: PerformanceAttributionEvidence =
            serde_json::from_str(&encoded).expect("deserialise");
        assert_eq!(decoded, attr);
    }
}
