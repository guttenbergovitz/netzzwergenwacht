//! Level 2 observations: browser runtime, accessibility, Lighthouse and axe evidence.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    AccessibilityNodeInventory, ApplicationStateSnapshot, BrowserTimeline,
    CookieAndStorageInventory, IndexabilityAuthorityEvidence, InteractiveElementInventory,
    LinkGraphInventory, Measurement, MediaAndFontInventory, PerformanceAttributionEvidence,
    RenderedContentSegmentation, RenderedSeoSignals, ResponsiveComparisonEvidence,
    SecurityChallengeEvidence, SecurityPostureSummary, ServiceWorkerLifecycleEvidence,
    StructuredDataInventory, ThirdPartyInventory, TimelineCacheSource, TimelinePhaseTimings,
    TlsAndCaaDiagnostics, UserJourneyTrace, VisualArtefactEvidence, VisualGeometryInventory,
};

/// JavaScript console error or runtime exception observed during Level 2 browser execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleErrorEvent {
    /// Console severity level (for example `"error"`, `"exception"`).
    pub level: String,
    /// Console message text or sanitised exception description.
    pub text: String,
    /// Classified error kind (`"uncaught_exception"`, `"unhandled_rejection"`, `"csp_violation"`, `"console_error"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    /// Source script or document URL where the error originated, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// 1-based line number in `source_url`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u32>,
}

/// Subresource request failure observed during Level 2 browser execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FailedNetworkRequest {
    /// Requested subresource URL.
    pub url: String,
    /// Failure description or error text.
    pub error_text: String,
    /// Optional HTTP status code if a response was received.
    pub status_code: Option<u16>,
}

/// Broken image observed in the rendered DOM (`naturalWidth == 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrokenImageObs {
    /// Image `src` attribute or resolved URL.
    pub src: String,
    /// Rendered `naturalWidth` (0 indicates broken/unloaded image).
    pub natural_width: u64,
}

/// Layout and visual integrity observations for a single browser viewport.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ViewportLayoutObs {
    /// Logical viewport label (for example `"mobile"`, `"desktop"`).
    pub viewport_name: String,
    /// Viewport width in CSS pixels.
    pub width: u32,
    /// Viewport height in CSS pixels.
    pub height: u32,
    /// Whether `document.documentElement.scrollWidth > window.innerWidth`.
    pub has_horizontal_overflow: bool,
    /// Images that failed to decode or load in this viewport.
    pub broken_images: Vec<BrokenImageObs>,
    /// Count of sampled visible text nodes with computed `font-size < 12px`.
    #[serde(default)]
    pub small_text_nodes: usize,
    /// Count of visible interactive elements smaller than `44x44` CSS px.
    #[serde(default)]
    pub small_tap_targets: usize,
    /// Count of visible interactive controls positioned outside the horizontal viewport.
    #[serde(default)]
    pub offscreen_controls: usize,
    /// Percentage (`0..=100`) of viewport height covered by top fixed/sticky bars.
    #[serde(default)]
    pub fixed_header_height_pct: u8,
    /// Optional path to a captured screenshot artefact.
    pub screenshot_path: Option<String>,
}

/// Network resource timing and HTTP header observation from Level 2 browser execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResourceTimingObs {
    /// Requested resource URL.
    pub url: String,
    /// Initiator or CDP resource type (for example `"script"`, `"stylesheet"`, `"image"`, `"font"`).
    pub resource_type: String,
    /// CDP request identifier for waterfall correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Initiator category (`"parser"`, `"script"`, `"preload"`, `"other"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_type: Option<String>,
    /// Initiator script or document URL, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_url: Option<String>,
    /// Request start offset in milliseconds relative to navigation start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ms: Option<u64>,
    /// Observed HTTP status code from response headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Initial browser fetch priority (for example `"VeryHigh"`, `"High"`, `"Low"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    /// Observed MIME type from response headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Encoded transfer size in bytes when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_size: Option<u64>,
    /// Resource load duration in milliseconds when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Negotiated protocol (for example `"h2"`, `"h3"`, `"http/1.1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Observed `Cache-Control` response header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
    /// Observed `Content-Encoding` response header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// Secret-safe pathname without query string or fragment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_path: Option<String>,
    /// Where the response was served from (network, disk cache, service worker, prefetch, 304).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_source: Option<TimelineCacheSource>,
    /// Phase timings (`dns_ms`, `connect_ms`, `tls_ms`, `send_ms`, `ttfb_ms`) when reported by CDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<TimelinePhaseTimings>,
}

/// Rendered image geometry and loading state captured in the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RenderedImageObs {
    /// Resolved `currentSrc` or `src` attribute.
    pub src: String,
    /// Intrinsic image width in pixels.
    pub natural_width: u64,
    /// Intrinsic image height in pixels.
    pub natural_height: u64,
    /// Rendered CSS layout box width in pixels.
    pub rendered_width: u64,
    /// Rendered CSS layout box height in pixels.
    pub rendered_height: u64,
    /// Whether the image intersects the initial desktop viewport.
    pub in_initial_viewport: bool,
    /// Explicit `loading` attribute (`"lazy"` / `"eager"`), if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loading: Option<String>,
}

/// Summary of the Level 2 browser Accessibility Tree (`Accessibility.getFullAXTree`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AccessibilityTreeSummary {
    /// Total accessibility nodes inspected (up to collector sampling limit).
    pub total_nodes: usize,
    /// Number of nodes marked `ignored` in the accessibility tree.
    pub ignored_nodes: usize,
    /// Interactive nodes (button, link, textbox, etc.) with an empty accessible name.
    pub interactive_without_name: usize,
    /// Focusable nodes inside an ignored (`aria-hidden` / `display:none`) subtree.
    pub hidden_focusable_count: usize,
    /// Whether the accessibility tree exceeded the collector sampling cap.
    pub truncated: bool,
}

/// Level 2 navigation timing, LCP, CLS, INP, and Long Task telemetry from the browser runtime.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent observed facts in a serialised JSON contract; not a state machine"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PerformanceRuntimeObs {
    /// DNS lookup duration in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u64>,
    /// TCP connection establishment duration in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
    /// TLS negotiation duration in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<u64>,
    /// Time to first byte in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u64>,
    /// Response download duration in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_ms: Option<u64>,
    /// `domInteractive` timestamp in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dom_interactive_ms: Option<u64>,
    /// `domContentLoadedEventEnd` timestamp in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dom_content_loaded_ms: Option<u64>,
    /// `loadEventEnd` timestamp in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_event_ms: Option<u64>,
    /// Largest Contentful Paint start time in milliseconds from `PerformanceObserver`.
    ///
    /// Absent when no `largest-contentful-paint` entry was observed. Never
    /// substituted with First Contentful Paint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_ms: Option<u64>,
    /// LCP render time reported by the `largest-contentful-paint` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_render_ms: Option<u64>,
    /// LCP load time reported by the `largest-contentful-paint` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_load_ms: Option<u64>,
    /// Rendered area of the LCP entry in square pixels, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_size_px_sq: Option<u64>,
    /// Tag/selector summary of the LCP element, if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_element: Option<String>,
    /// Resource URL of the LCP element, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lcp_url: Option<String>,
    /// Cumulative Layout Shift expressed in integer thousandths (for example `150` = `0.150`).
    ///
    /// Holds the largest observed session-window score, not a session total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cls_thousandths: Option<u64>,
    /// Number of layout shift entries without recent input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_shift_count: Option<usize>,
    /// Number of CLS session windows observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cls_window_count: Option<u32>,
    /// Whether the `largest-contentful-paint` observer was installed successfully.
    #[serde(default)]
    pub lcp_observer_installed: bool,
    /// Whether the `layout-shift` observer was installed successfully.
    #[serde(default)]
    pub cls_observer_installed: bool,
    /// Whether the `longtask` observer was installed successfully.
    #[serde(default)]
    pub long_task_observer_installed: bool,
    /// Number of main-thread long tasks (`> 50ms`), when the observer was installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_task_count: Option<usize>,
    /// Total duration of observed long tasks in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_task_total_ms: Option<u64>,
    /// Maximum single long task duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_long_task_ms: Option<u64>,
    /// Whether the `event` (Event Timing) observer was installed successfully.
    #[serde(default)]
    pub event_timing_observer_installed: bool,
    /// Interaction to Next Paint (INP) in milliseconds: the largest observed
    /// interaction latency within the capture window, when at least one
    /// interaction occurred and the Event Timing observer was installed.
    ///
    /// `None` when no interaction occurred or when the observer was not
    /// installed — never coerced to `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inp_ms: Option<u64>,
    /// Number of distinct interactions observed during the capture window,
    /// when the Event Timing observer was installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction_count: Option<usize>,
    /// Event type of the worst observed interaction (for example `"click"` or
    /// `"keydown"`), if an interaction occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inp_event_type: Option<String>,
    /// Tag/selector summary of the worst interaction target, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inp_target: Option<String>,
    /// Whether the `long-animation-frame` observer was installed successfully.
    #[serde(default)]
    pub loaf_observer_installed: bool,
    /// Number of observed Long Animation Frames (`> 50ms`), when observer was installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaf_count: Option<usize>,
    /// Sum of `blockingDuration` across observed Long Animation Frames in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaf_total_blocking_ms: Option<u64>,
    /// Maximum single Long Animation Frame duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_loaf_ms: Option<u64>,
    /// JS heap bytes used at capture end (`performance.memory.usedJSHeapSize`), when exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_heap_used_bytes: Option<u64>,
    /// Change in DOM element count between `DOMContentLoaded` and capture end, when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_node_delta: Option<i64>,
}

/// Level 2 client-side storage and cookie count summary (counts only, never values).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PrivacyStorageSummary {
    /// Number of keys in `window.localStorage` observed on load.
    pub local_storage_keys: usize,
    /// Number of keys in `window.sessionStorage` observed on load.
    pub session_storage_keys: usize,
    /// Number of cookies visible to `document.cookie`.
    pub document_cookie_count: usize,
}

/// Level 2 browser runtime and visual layout evidence.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BrowserEvidence {
    /// Time-ordered evidence from the existing CDP session, when collected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<BrowserTimeline>,
    /// Bounded paragraph and region evidence from the rendered main document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_content: Option<RenderedContentSegmentation>,
    /// Final URL after client-side navigation.
    pub final_url: String,
    /// Browser version string if recorded.
    pub browser_version: Option<String>,
    /// Console error events emitted during navigation.
    pub console_errors: Vec<ConsoleErrorEvent>,
    /// Failed subresource network requests.
    pub failed_requests: Vec<FailedNetworkRequest>,
    /// Per-viewport layout and broken-asset observations.
    pub viewports: Vec<ViewportLayoutObs>,
    /// Captured subresource network timings, transfer sizes, and response headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceTimingObs>,
    /// Whether `resources` was truncated due to collector sampling limits.
    #[serde(default)]
    pub resources_truncated: bool,
    /// Rendered image geometry and viewport intersection observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rendered_images: Vec<RenderedImageObs>,
    /// Whether `rendered_images` was truncated due to collector sampling limits.
    #[serde(default)]
    pub rendered_images_truncated: bool,
    /// Total element count in the rendered DOM (`document.querySelectorAll('*').length`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_dom_elements: Option<usize>,
    /// Hydration mismatch errors/warnings captured from the browser console.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hydration_errors: Vec<String>,
    /// Visible word count extracted from rendered `document.body.innerText`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_word_count: Option<usize>,
    /// Count of visible `[aria-busy="true"]` or `[role="progressbar"]` elements after render.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_busy_indicators: Option<usize>,
    /// Explicit client-side crash/error-boundary marker observed in rendered text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_error_marker: Option<String>,
    /// Visible primary interactive controls (`<main>`, `<form>`) covered by another element at their centre.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occluded_primary_controls: Option<Vec<String>>,
    /// Whether `html`/`body` forces `overflow: hidden` on a scrollable page with no open modal dialog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scroll_locked: Option<bool>,
    /// Visible navigation/CTA `<a>` links with dead `href` (`""`, `"#"`, `"#!"`, or `javascript:`) and no `role="button"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_cta_links: Option<Vec<String>>,
    /// Visible `<main>`/`<form>` text or control elements failing WCAG 2.1 AA contrast ratios (`4.5:1` normal, `3:1` large).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low_contrast_elements: Option<Vec<String>>,
    /// Level 2 Accessibility Tree summary (`Accessibility.getFullAXTree`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ax_tree: Option<AccessibilityTreeSummary>,
    /// Level 2 Navigation Timing, LCP, CLS, and Long Task telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance: Option<PerformanceRuntimeObs>,
    /// Level 2 client-side storage and cookie counts (without values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_summary: Option<PrivacyStorageSummary>,
    /// Level 2 CDP JavaScript and CSS code coverage summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageSummary>,
    /// Level 3 behavioural keyboard navigation, focus indicator, and dialog probe observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavioural_a11y: Option<BehaviouralA11yObs>,
    /// Level 2 CDP JavaScript CPU sampling profile summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_profile: Option<CpuProfileSummary>,
    /// Level 2 observed cookie/consent banner presence and accept/reject symmetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_banner: Option<ConsentBannerObs>,
    /// Rendered `<title>`, primary `<h1>`, `<link rel="canonical">`, and `<meta name="robots">`
    /// captured from the live browser DOM for source-vs-rendered parity checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_signals: Option<Box<RenderedSeoSignals>>,
    /// Measurement provenance (viewport, throttling profile, lab/field origin, timestamp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<MeasurementProvenance>,
    /// Wave IV-B: Interactive element inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_inventory: Option<InteractiveElementInventory>,
    /// Wave IV-B: Structured application state snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_state: Option<ApplicationStateSnapshot>,
    /// Wave IV-B: Bounded read-only interaction trace and candidate scenarios.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_journey_trace: Option<UserJourneyTrace>,
    /// Wave IV-C: Visual geometry, overflow, stacking, and centre-point occlusion inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visual_geometry: Option<VisualGeometryInventory>,
    /// Wave IV-C: Per-node Accessibility (`AX`) tree inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ax_node_inventory: Option<AccessibilityNodeInventory>,
    /// Wave IV-D: Sanitized runtime cookie and Web Storage key inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_and_storage: Option<CookieAndStorageInventory>,
    /// Wave IV-D: Third-party origin and capability posture inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_inventory: Option<ThirdPartyInventory>,
    /// Wave IV-D: Consolidated HTTP/DOM security posture summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_posture: Option<SecurityPostureSummary>,
    /// Wave IV-D: Anti-bot challenge, WAF interstitial, and CAPTCHA wall detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_challenge: Option<SecurityChallengeEvidence>,
    /// Wave IV-E: LCP candidate element, CLS shift regions, and render-blocking chain attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance_attribution: Option<PerformanceAttributionEvidence>,
    /// Wave IV-E: Media asset and webfont diagnostic inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_and_fonts: Option<MediaAndFontInventory>,
    /// Wave IV-F: Indexability, canonical, and `hreflang` authority evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexability_authority: Option<IndexabilityAuthorityEvidence>,
    /// Wave IV-F: Structured data (`JSON-LD` / Microdata / `RDFa`) and social card inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_data: Option<StructuredDataInventory>,
    /// Wave IV-G: Cross-viewport (`375x667` vs `1280x800`) responsive anomaly evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsive_comparison: Option<ResponsiveComparisonEvidence>,
    /// Wave IV-G: Rendered internal/external link graph and form endpoint inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_graph: Option<LinkGraphInventory>,
    /// Wave IV-H: Viewport screenshot SHA-256 digest and visual landmark coverage.
    #[serde(
        default,
        rename = "visual_artifacts",
        skip_serializing_if = "Option::is_none"
    )]
    pub visual_artefacts: Option<VisualArtefactEvidence>,
    /// Wave IV-H: Service Worker registration, Cache Storage, and manifest lifecycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_worker: Option<ServiceWorkerLifecycleEvidence>,
    /// Wave IV-H: Combined browser security state, leaf certificate CT/SAN, and DNS CAA diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_and_caa: Option<TlsAndCaaDiagnostics>,
}

/// Per-script JavaScript CPU self-time sample from CDP `Profiler.stop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CpuScriptSample {
    /// Script URL (or `"inline"`).
    pub url: String,
    /// Estimated self CPU time in milliseconds (`hit_count * interval_us / 1000`).
    pub self_ms: u64,
    /// Raw V8 CPU profiler sample hit count.
    pub hit_count: u64,
}

/// Level 2 CDP JavaScript CPU sampling profile summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CpuProfileSummary {
    /// Total sampled JS execution time in milliseconds across non-idle script nodes.
    pub script_eval_ms: u64,
    /// Total sampled profile duration in milliseconds.
    pub total_sampled_ms: u64,
    /// Top scripts ranked by self CPU execution time (up to 10).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_cpu_scripts: Vec<CpuScriptSample>,
}

/// Level 2 observed cookie/consent banner presence and button symmetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ConsentBannerObs {
    /// Whether a visible cookie/consent banner container was detected.
    pub banner_detected: bool,
    /// Whether an accept/allow action button was observed inside the banner.
    pub has_accept_action: bool,
    /// Whether a reject/decline/essential-only action button was observed inside the banner.
    pub has_reject_action: bool,
    /// Whether the consent banner ceased to be visible after clicking reject (`None` if not probed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_dismissed_after_reject: Option<bool>,
    /// Number of `document.cookie` entries observed after clicking reject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookies_after_reject: Option<usize>,
    /// Number of `localStorage` keys observed after clicking reject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_storage_after_reject: Option<usize>,
}

/// Level 3 behavioural keyboard navigation, focus visibility, and dialog observations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BehaviouralA11yObs {
    /// Distinct non-body elements reached during bounded `Tab` traversal.
    pub tab_stops_observed: usize,
    /// Approximate count of visible tabbable controls (`a[href]`, `button`, `input`, etc.).
    pub tabbable_candidates: usize,
    /// Whether `Tab` traversal detected a keyboard focus trap outside an open modal.
    pub focus_trap_detected: bool,
    /// Focused elements matching `:focus-visible` with no observable outline, box-shadow, or visible border.
    pub missing_focus_indicator_count: usize,
    /// Count of open modal containers (`dialog[open]`, `[aria-modal="true"]`).
    pub open_dialogs_count: usize,
    /// Whether pressing `Escape` dismissed an open dialog (`None` if no open dialog was present).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialog_escape_closed: Option<bool>,
    /// Ordered sequence of element keys visited during `Tab` traversal (up to 25 steps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_sequence: Vec<String>,
    /// Whether all 25 `Tab` key presses were executed without early termination.
    #[serde(default)]
    pub tab_budget_exhausted: bool,
    /// Whether `Tab` focus escaped outside an open modal container.
    #[serde(default)]
    pub modal_focus_escaped: bool,
    /// Count of focused controls obscured at sampled points by another element (e.g. sticky header).
    #[serde(default)]
    pub obscured_focus_count: usize,
    /// Whether focus was lost to `<body>`/`<html>` after dismissing an open modal with `Escape`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus_lost_after_dialog_close: Option<bool>,
    /// Whether an existing skip-to-content link moved focus/scroll to its target (`None` if absent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_link_effective: Option<bool>,
    /// Count of visible `[role="button"]` / `[role="link"]` elements without keyboard focusability (`tabindex >= 0`).
    #[serde(default)]
    pub unfocusable_aria_controls_count: usize,
    /// Whether pressing `Escape` dismissed an open modal dialog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escape_dismissed_modal: Option<bool>,
    /// Whether keyboard focus was restored to an interactive trigger after modal dismissal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_restored_after_modal: Option<bool>,
    /// Count of ARIA live regions (`[aria-live]`, `[role="alert"]`, `[role="status"]`) in the DOM.
    #[serde(default)]
    pub live_region_count: usize,
    /// Count of controls marked `[aria-invalid="true"]` in the DOM.
    #[serde(default)]
    pub aria_invalid_count: usize,
}

/// Per-resource CDP code coverage breakdown (uncompressed source offsets during initial load).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ResourceCoverageEntry {
    /// Script or stylesheet URL (or `"inline"` when unnamed).
    pub url: String,
    /// Total sampled source bytes/characters.
    pub total_bytes: u64,
    /// Executed or matched source bytes/characters during initial load.
    pub used_bytes: u64,
}

/// Level 2 CDP JavaScript and CSS rule/byte coverage summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CoverageSummary {
    /// Total sampled JavaScript source bytes/characters across loaded scripts.
    pub js_total_bytes: u64,
    /// Executed JavaScript source bytes/characters during initial page load (disjoint intervals).
    pub js_used_bytes: u64,
    /// Total sampled CSS rule bytes across loaded stylesheets.
    pub css_total_bytes: u64,
    /// Matched CSS rule bytes during initial page load.
    pub css_used_bytes: u64,
    /// Number of scripts included in JS coverage sampling.
    pub js_scripts_sampled: usize,
    /// Number of CSS rule ranges sampled.
    pub css_rules_sampled: usize,
    /// Top scripts by unused source bytes (up to 5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_unused_scripts: Vec<ResourceCoverageEntry>,
    /// Top stylesheets by unused rule bytes (up to 5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_unused_stylesheets: Vec<ResourceCoverageEntry>,
}

/// Execution provenance attached to Level 2 browser/lab measurements.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MeasurementProvenance {
    /// Emulated or observed viewport (for example `"mobile"` or `"mobile (390x844), desktop (1280x720)"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewport: Option<String>,
    /// Network/CPU throttling profile (for example `"unthrottled"` or `"simulate"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throttling_profile: Option<String>,
    /// Measurement origin (`"lab"` or `"field"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Capture timestamp (ISO-8601 when emitted by CDP/Lighthouse).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
}

/// Level 2 Core Web Vitals and performance metrics from Lighthouse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LighthouseMetrics {
    /// Recorded Lighthouse version.
    pub lighthouse_version: String,
    /// Largest Contentful Paint in milliseconds.
    pub lcp_ms: Measurement<u64>,
    /// Cumulative Layout Shift in thousandths (for example `120` = `0.120`).
    pub cls_milli: Measurement<u64>,
    /// First Contentful Paint in milliseconds.
    pub fcp_ms: Measurement<u64>,
    /// Total Blocking Time in milliseconds.
    pub tbt_ms: Measurement<u64>,
    /// Optional Lighthouse performance category score (`0..=100`).
    pub performance_score: Option<u8>,
    /// Measurement provenance (viewport, throttling profile, lab/field origin, timestamp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<MeasurementProvenance>,
}

/// Single accessibility violation reported by `axe-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AxeViolation {
    /// Stable axe rule ID (for example `"color-contrast"`).
    pub id: String,
    /// Impact level (`"critical"`, `"serious"`, `"moderate"`, `"minor"`).
    pub impact: Option<String>,
    /// Short rule description.
    pub description: String,
    /// Reference documentation URL.
    pub help_url: String,
    /// Number of affected DOM nodes.
    pub nodes_count: usize,
    /// Bounded sample of affected CSS target selectors (capped at 16).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_selectors: Vec<String>,
}

/// Level 2 rendered-DOM accessibility evidence from `axe-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AxeEvidence {
    /// Recorded `axe-core` version.
    pub axe_version: String,
    /// Reported rule violations.
    pub violations: Vec<AxeViolation>,
    /// Number of passed rules.
    pub passes_count: usize,
    /// Number of rules requiring manual review.
    pub incomplete_count: usize,
}
