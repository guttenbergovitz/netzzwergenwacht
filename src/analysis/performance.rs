//! `LeistungsZwerg` — Phase 1 HTTP-level performance observations.
//!
//! Measures HTTP exchange duration, payload size, compression, cache headers,
//! and redirect overhead without conflating network timings with browser
//! rendering or Core Web Vitals.

use crate::analysis::document::DocumentObservations;
use crate::analysis::{header_value, require_http, skip_all};
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef,
    EvidenceSnapshot, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind,
    HttpEvidence, LighthouseMetrics, Measurement, RuleId, Severity,
};

const RULE_EXCHANGE_DURATION: &str = "perf.http.exchange_duration";
const RULE_PAYLOAD_SIZE: &str = "perf.http.payload_size";
const RULE_COMPRESSION: &str = "perf.http.compression";
const RULE_CACHE_HEADERS: &str = "perf.http.cache_headers";
const RULE_CORE_WEB_VITALS: &str = "perf.browser.core_web_vitals";
const RULE_RENDER_BLOCKING_SCRIPTS: &str = "perf.dom.render_blocking_scripts";
const RULE_THIRD_PARTY_SCRIPTS: &str = "perf.dom.third_party_scripts";
const RULE_DOM_SIZE: &str = "perf.dom.size";
const RULE_DOM_NESTING_DEPTH: &str = "perf.dom.nesting_depth";
const RULE_INLINE_SCRIPT_WEIGHT: &str = "perf.dom.inline_script_weight";
const RULE_DUPLICATE_SCRIPTS: &str = "perf.dom.duplicate_scripts";
const RULE_RENDER_BLOCKING_CSS: &str = "perf.dom.render_blocking_stylesheets";
const RULE_PRECONNECT: &str = "perf.assets.preconnect";
const RULE_LAZY_LOADING: &str = "perf.assets.lazy_loading";
const RULE_RUNTIME_TRANSFER_WEIGHT: &str = "perf.runtime.total_transfer_weight";
const RULE_RUNTIME_UNCOMPRESSED: &str = "perf.runtime.uncompressed_text_assets";
const RULE_RUNTIME_UNCACHED: &str = "perf.runtime.uncached_static_assets";
const RULE_RENDERED_DOM_SIZE: &str = "perf.runtime.rendered_dom_size";
const RULE_EXCESSIVE_STYLESHEETS: &str = "perf.dom.excessive_stylesheets";
const RULE_FONT_DISPLAY_SWAP: &str = "perf.assets.font_display_swap";
const RULE_RUNTIME_THIRD_PARTY_REQUESTS: &str = "perf.runtime.third_party_requests";
const RULE_LCP_SLOW_TTFB: &str = "perf.lcp.slow_ttfb";
const RULE_JS_LONG_TASKS: &str = "perf.js.long_tasks";
const RULE_WATERFALL_REDIRECTS: &str = "perf.waterfall.redirect_overhead";
const RULE_CACHE_ZERO_MAX_AGE: &str = "perf.cache.zero_max_age";
const RULE_RUNTIME_CLS: &str = "perf.cls.layout_shift_observed";
const RULE_RUNTIME_LCP: &str = "perf.lcp.slow_element_render";
const RULE_RUNTIME_INP: &str = "perf.inp.slow_interaction";
const RULE_RUNTIME_LOAF: &str = "perf.runtime.long_animation_frames";
const RULE_RUNTIME_HEAP_AND_DOM: &str = "perf.runtime.heap_and_dom_growth";
const RULE_FONT_LEGACY_FORMAT: &str = "perf.font.legacy_format";
const RULE_EXCESSIVE_WEBFONTS: &str = "perf.font.excessive_webfonts";
const RULE_UNBOUNDED_IMAGE_WEIGHT: &str = "perf.images.unbounded_image_weight";
const RULE_HASHED_ASSET_SHORT_TTL: &str = "perf.cache.hashed_asset_short_ttl";
const RULE_JS_UNUSED_COVERAGE: &str = "perf.js.unused_code_ratio";
const RULE_CSS_UNUSED_COVERAGE: &str = "perf.css.unused_code_ratio";
const RULE_JS_CPU_BUDGET: &str = "perf.js.cpu_execution_budget";
const RULE_JS_CPU_HOTSPOT: &str = "perf.js.single_script_cpu_hotspot";

const ALL_SOURCE_RULES: &[&str] = &[
    RULE_EXCHANGE_DURATION,
    RULE_PAYLOAD_SIZE,
    RULE_COMPRESSION,
    RULE_CACHE_HEADERS,
    RULE_RENDER_BLOCKING_SCRIPTS,
    RULE_THIRD_PARTY_SCRIPTS,
    RULE_DOM_SIZE,
    RULE_DOM_NESTING_DEPTH,
    RULE_INLINE_SCRIPT_WEIGHT,
    RULE_DUPLICATE_SCRIPTS,
    RULE_RENDER_BLOCKING_CSS,
    RULE_PRECONNECT,
    RULE_LAZY_LOADING,
    RULE_EXCESSIVE_STYLESHEETS,
    RULE_FONT_DISPLAY_SWAP,
];

/// Configurable thresholds for Phase 1 HTTP performance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerformanceThresholds {
    /// Medium-severity threshold for HTTP exchange duration in milliseconds.
    pub warn_exchange_ms: u64,
    /// High-severity threshold for HTTP exchange duration in milliseconds.
    pub high_exchange_ms: u64,
    /// Medium-severity threshold for response payload size in bytes.
    pub warn_payload_bytes: usize,
    /// High-severity threshold for response payload size in bytes.
    pub high_payload_bytes: usize,
}

impl Default for PerformanceThresholds {
    fn default() -> Self {
        Self {
            warn_exchange_ms: 1_500,
            high_exchange_ms: 3_000,
            warn_payload_bytes: 2 * 1024 * 1024,
            high_payload_bytes: 5 * 1024 * 1024,
        }
    }
}

/// Evaluates Phase 1 HTTP performance observations using default thresholds.
#[must_use]
pub fn analyse(snapshot: &EvidenceSnapshot) -> AnalyserResult {
    analyse_with_document(snapshot, None)
}

/// Evaluates HTTP performance and optional source-DOM script delivery rules.
#[must_use]
pub fn analyse_with_document(
    snapshot: &EvidenceSnapshot,
    obs: Option<&DocumentObservations>,
) -> AnalyserResult {
    analyse_with_thresholds_and_document(snapshot, PerformanceThresholds::default(), obs)
}

/// Evaluates Phase 1 HTTP performance observations using `thresholds`.
#[must_use]
pub fn analyse_with_thresholds(
    snapshot: &EvidenceSnapshot,
    thresholds: PerformanceThresholds,
) -> AnalyserResult {
    analyse_with_thresholds_and_document(snapshot, thresholds, None)
}

fn analyse_with_thresholds_and_document(
    snapshot: &EvidenceSnapshot,
    thresholds: PerformanceThresholds,
    obs: Option<&DocumentObservations>,
) -> AnalyserResult {
    let http = match require_http(snapshot) {
        Ok(http) => http,
        Err(reason) => {
            let reason = reason.to_string();
            let mut res = skip_all(
                DwarfId::Leistungs,
                ALL_SOURCE_RULES,
                EvidenceLevel::Source,
                &reason,
            );
            res.checks.push(cwv_unavailable_check());
            return res;
        }
    };

    let mut findings = Vec::new();
    let mut checks = Vec::new();

    check_exchange_duration(http, thresholds, &mut findings, &mut checks);
    check_payload_size(http, thresholds, &mut findings, &mut checks);
    check_compression(http, &mut findings, &mut checks);
    check_cache_headers(http, &mut findings, &mut checks);
    if let Some(doc) = obs {
        check_render_blocking_scripts(doc, &mut findings, &mut checks);
        check_third_party_scripts(http, doc, &mut findings, &mut checks);
        check_dom_size(doc, &mut findings, &mut checks);
        check_dom_nesting_depth(doc, &mut findings, &mut checks);
        check_inline_script_weight(doc, &mut findings, &mut checks);
        check_duplicate_scripts(doc, &mut findings, &mut checks);
        check_render_blocking_css(doc, &mut findings, &mut checks);
        check_preconnect(http, doc, &mut findings, &mut checks);
        check_lazy_loading(doc, &mut findings, &mut checks);
        check_excessive_stylesheets(doc, &mut findings, &mut checks);
        check_font_display_swap(doc, &mut findings, &mut checks);
    }
    check_core_web_vitals(&snapshot.lighthouse, &mut findings, &mut checks);
    check_runtime_resources(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_third_party(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_perf_metrics(&snapshot.browser, &mut findings, &mut checks);
    check_waterfall_and_cache_semantics(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_cls_lcp_and_fonts(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_asset_budgets(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_code_coverage(&snapshot.browser, &mut findings, &mut checks);
    check_runtime_cpu_profile(&snapshot.browser, &mut findings, &mut checks);

    AnalyserResult {
        dwarf_id: DwarfId::Leistungs,
        findings,
        checks,
    }
}

fn cwv_unavailable_check() -> CheckStatus {
    CheckStatus::Unavailable {
        rule_id: RuleId(RULE_CORE_WEB_VITALS.to_owned()),
        evidence_level: EvidenceLevel::Rendered,
        reason: "Core Web Vitals require Level 2 browser/Lighthouse evidence".to_owned(),
    }
}

fn check_core_web_vitals(
    lighthouse: &CollectorOutcome<LighthouseMetrics>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let metrics = match lighthouse {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Skipped { .. } | CollectorOutcome::Failed { .. } => {
            checks.push(cwv_unavailable_check());
            return;
        }
    };

    let mut refs = Vec::new();
    let mut worst_severity: Option<Severity> = None;

    if let Measurement::Measured { value: lcp_ms, .. } = metrics.lcp_ms
        && lcp_ms > 2_500
    {
        let sev = if lcp_ms > 4_000 {
            Severity::High
        } else {
            Severity::Medium
        };
        worst_severity = Some(worst_severity.map_or(sev, |cur| cur.max(sev)));
        refs.push(EvidenceRef::new(
            EvidenceSource::LighthouseReport,
            format!("LCP = {lcp_ms} ms (threshold 2500 ms)"),
        ));
    }

    if let Measurement::Measured {
        value: cls_milli, ..
    } = metrics.cls_milli
        && cls_milli > 100
    {
        let sev = if cls_milli > 250 {
            Severity::High
        } else {
            Severity::Medium
        };
        worst_severity = Some(worst_severity.map_or(sev, |cur| cur.max(sev)));
        refs.push(EvidenceRef::new(
            EvidenceSource::LighthouseReport,
            format!(
                "CLS = {}.{:03} (threshold 0.100)",
                cls_milli / 1_000,
                cls_milli % 1_000
            ),
        ));
    }

    if let Some(severity) = worst_severity {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_CORE_WEB_VITALS.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity,
            confidence: Confidence::High,
            title: "Core Web Vitals exceed recommended thresholds".to_owned(),
            summary: format!(
                "Lighthouse ({}) reported Core Web Vitals outside the good threshold.",
                metrics.lighthouse_version
            ),
            evidence_refs: refs,
            remediation: Some(
                "Optimise largest contentful element delivery, reserve layout dimensions, and reduce main-thread blocking."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_CORE_WEB_VITALS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_CORE_WEB_VITALS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn check_exchange_duration(
    http: &HttpEvidence,
    thresholds: PerformanceThresholds,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Measurement::Measured { value: ms, .. } = http.elapsed_ms else {
        checks.push(CheckStatus::Unavailable {
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            evidence_level: EvidenceLevel::Source,
            reason: "HTTP exchange timing was not measured".to_owned(),
        });
        return;
    };

    if ms >= thresholds.high_exchange_ms {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Slow HTTP exchange ({ms} ms)"),
            summary: format!(
                "HTTP exchange (including {} redirect hops) took {ms} ms, exceeding {} ms.",
                http.redirect_chain.len(),
                thresholds.high_exchange_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpTiming,
                format!("elapsed_ms={ms}"),
            )],
            remediation: Some(
                "Investigate server TTFB, network latency, and redirect overhead.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else if ms >= thresholds.warn_exchange_ms {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Elevated HTTP exchange duration ({ms} ms)"),
            summary: format!(
                "HTTP exchange took {ms} ms, exceeding {} ms.",
                thresholds.warn_exchange_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpTiming,
                format!("elapsed_ms={ms}"),
            )],
            remediation: Some("Reduce server response time or unnecessary redirects.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_EXCHANGE_DURATION.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_payload_size(
    http: &HttpEvidence,
    thresholds: PerformanceThresholds,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if http.body_bytes >= thresholds.high_payload_bytes || http.body_truncated {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_PAYLOAD_SIZE.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Large response payload ({} bytes)", http.body_bytes),
            summary: format!(
                "Response payload reached {} bytes (truncated={}).",
                http.body_bytes, http.body_truncated
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("body_bytes={}", http.body_bytes),
            )],
            remediation: Some(
                "Reduce document size, inline assets, or enable compression.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_PAYLOAD_SIZE.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else if http.body_bytes >= thresholds.warn_payload_bytes {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_PAYLOAD_SIZE.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Moderately large response payload ({} bytes)",
                http.body_bytes
            ),
            summary: format!(
                "Response payload is {} bytes, exceeding {} bytes.",
                http.body_bytes, thresholds.warn_payload_bytes
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("body_bytes={}", http.body_bytes),
            )],
            remediation: Some("Trim unnecessary markup and inline scripts.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_PAYLOAD_SIZE.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_PAYLOAD_SIZE.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_compression(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let is_compressible = header_value(http, "content-type").is_some_and(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.contains("text/") || lower.contains("json") || lower.contains("javascript")
    });

    if !is_compressible || http.body_bytes < 1024 {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(RULE_COMPRESSION.to_owned()),
            evidence_level: EvidenceLevel::Source,
            reason: "Compression check applies to text/script payloads >= 1024 bytes".to_owned(),
        });
        return;
    }

    let has_encoding = header_value(http, "content-encoding").is_some_and(|enc| {
        let lower = enc.to_ascii_lowercase();
        lower.contains("br")
            || lower.contains("gzip")
            || lower.contains("zstd")
            || lower.contains("deflate")
    });

    if has_encoding {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_COMPRESSION.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_COMPRESSION.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "No Content-Encoding compression observed".to_owned(),
            summary: format!(
                "Textual payload of {} bytes did not advertise gzip, br, or zstd encoding.",
                http.body_bytes
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "content-encoding=absent",
            )],
            remediation: Some(
                "Enable Brotli (`br`) or gzip compression on the origin/CDN.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_COMPRESSION.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_cache_headers(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_cache = header_value(http, "cache-control").is_some()
        || header_value(http, "etag").is_some()
        || header_value(http, "last-modified").is_some();

    if has_cache {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_CACHE_HEADERS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_CACHE_HEADERS.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "No explicit cache validation headers observed".to_owned(),
            summary: "Response omitted `Cache-Control`, `ETag`, and `Last-Modified`.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "cache-control/etag/last-modified=absent",
            )],
            remediation: Some(
                "Configure explicit `Cache-Control` or revalidation headers (`ETag`).".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_CACHE_HEADERS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_render_blocking_scripts(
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
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_RENDER_BLOCKING_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        let severity = if blocking >= 3 {
            Severity::Low
        } else {
            Severity::Info
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_RENDER_BLOCKING_SCRIPTS.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_RENDER_BLOCKING_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_third_party_scripts(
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
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_THIRD_PARTY_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        let severity = if third_party > 8 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_THIRD_PARTY_SCRIPTS.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_THIRD_PARTY_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_dom_nesting_depth(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId(RULE_DOM_NESTING_DEPTH.to_owned());
    if obs.max_dom_depth <= 30 {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Source,
        });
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
    checks.push(CheckStatus::Failed {
        rule_id,
        evidence_level: EvidenceLevel::Source,
    });
}

fn check_dom_size(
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
            rule_id: RuleId(RULE_DOM_SIZE.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_DOM_SIZE.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_DOM_SIZE.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_inline_script_weight(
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
            rule_id: RuleId(RULE_INLINE_SCRIPT_WEIGHT.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_INLINE_SCRIPT_WEIGHT.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_INLINE_SCRIPT_WEIGHT.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_duplicate_scripts(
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
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_DUPLICATE_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_DUPLICATE_SCRIPTS.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_DUPLICATE_SCRIPTS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_render_blocking_css(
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
            rule_id: RuleId(RULE_RENDER_BLOCKING_CSS.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_RENDER_BLOCKING_CSS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_RENDER_BLOCKING_CSS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_preconnect(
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
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(RULE_PRECONNECT.to_owned()),
            evidence_level: EvidenceLevel::Source,
            reason: "fewer than 3 third-party asset origins".to_owned(),
        });
        return;
    }

    if obs.preconnect_count > 0 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_PRECONNECT.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_PRECONNECT.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_PRECONNECT.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_lazy_loading(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.images.len() < 5 {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(RULE_LAZY_LOADING.to_owned()),
            evidence_level: EvidenceLevel::Source,
            reason: "fewer than 5 <img> elements on page".to_owned(),
        });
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
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_LAZY_LOADING.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_LAZY_LOADING.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_LAZY_LOADING.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_runtime_resources(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };

    if !data.resources.is_empty() {
        let total_bytes: u64 = data.resources.iter().filter_map(|r| r.transfer_size).sum();
        if total_bytes > 2 * 1024 * 1024 {
            let severity = if total_bytes > 5 * 1024 * 1024 {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_RUNTIME_TRANSFER_WEIGHT.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity,
                confidence: Confidence::High,
                title: format!(
                    "Heavy total page transfer weight ({} KiB)",
                    total_bytes / 1024
                ),
                summary: format!(
                    "Browser transferred {total_bytes} bytes across {} network resources.",
                    data.resources.len()
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!("total_transfer_bytes={total_bytes}"),
                )],
                remediation: Some(
                    "Reduce JS/image/font transfer sizes and eliminate unused third-party payloads."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_RUNTIME_TRANSFER_WEIGHT.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_RUNTIME_TRANSFER_WEIGHT.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }

        check_runtime_uncompressed(data, findings, checks);
        check_runtime_cache_policy(data, findings, checks);
    }

    check_rendered_dom_size(data, findings, checks);
}

fn check_runtime_uncompressed(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    {
        let uncompressed: Vec<&str> = data
            .resources
            .iter()
            .filter(|r| {
                r.transfer_size.is_some_and(|s| s > 1024)
                    && matches!(
                        r.resource_type.as_str(),
                        "script" | "stylesheet" | "document" | "xhr" | "fetch"
                    )
                    && r.content_encoding
                        .as_deref()
                        .is_none_or(|e| e.trim().is_empty())
            })
            .map(|r| r.url.as_str())
            .collect();
        if uncompressed.is_empty() {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_RUNTIME_UNCOMPRESSED.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_RUNTIME_UNCOMPRESSED.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: format!(
                    "Uncompressed text/code subresources ({})",
                    uncompressed.len()
                ),
                summary: format!(
                    "{} script/CSS/document response(s) (> 1 KiB) lacked `Content-Encoding`.",
                    uncompressed.len()
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!("uncompressed_resources={}", uncompressed.len()),
                )],
                remediation: Some(
                    "Enable Brotli (`br`) or gzip compression for all text/script/CSS assets."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_RUNTIME_UNCOMPRESSED.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

fn check_runtime_cache_policy(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    {
        let uncached: Vec<&str> = data
            .resources
            .iter()
            .filter(|r| {
                matches!(
                    r.resource_type.as_str(),
                    "script" | "stylesheet" | "image" | "font"
                ) && r.cache_control.as_deref().is_none_or(|cc| {
                    let lower = cc.to_ascii_lowercase();
                    !lower.contains("max-age=") && !lower.contains("immutable")
                })
            })
            .map(|r| r.url.as_str())
            .collect();
        if uncached.is_empty() {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_RUNTIME_UNCACHED.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_RUNTIME_UNCACHED.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: format!("Static assets missing cache policy ({})", uncached.len()),
                summary: format!(
                    "{} script/CSS/image/font resource(s) lacked `Cache-Control: max-age` or `immutable`.",
                    uncached.len()
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!("uncached_static_resources={}", uncached.len()),
                )],
                remediation: Some(
                    "Serve fingerprinted static assets with long-lived `Cache-Control: public, max-age=31536000, immutable`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_RUNTIME_UNCACHED.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

fn check_rendered_dom_size(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if let Some(dom_count) = data.rendered_dom_elements {
        if dom_count > 1_500 {
            let severity = if dom_count > 3_000 {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_RENDERED_DOM_SIZE.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity,
                confidence: Confidence::High,
                title: format!("Large rendered DOM ({dom_count} elements)"),
                summary: format!(
                    "Rendered browser DOM contains {dom_count} elements (> 1,500 threshold)."
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!("rendered_dom_elements={dom_count}"),
                )],
                remediation: Some(
                    "Reduce client-side rendered DOM depth and virtualise offscreen lists."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_RENDERED_DOM_SIZE.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_RENDERED_DOM_SIZE.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

fn check_excessive_stylesheets(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let count = obs.stylesheets.len();
    if count > 5 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_EXCESSIVE_STYLESHEETS.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_EXCESSIVE_STYLESHEETS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_EXCESSIVE_STYLESHEETS.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_font_display_swap(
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
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(RULE_FONT_DISPLAY_SWAP.to_owned()),
            evidence_level: EvidenceLevel::Source,
            reason: "no Google Fonts stylesheet detected".to_owned(),
        });
        return;
    }

    let missing_display = google_fonts
        .iter()
        .filter(|href| !href.contains("display="))
        .count();
    if missing_display > 0 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_FONT_DISPLAY_SWAP.to_owned()),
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
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_FONT_DISPLAY_SWAP.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_FONT_DISPLAY_SWAP.to_owned()),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

fn check_runtime_third_party(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };
    let Ok(page_url) = url::Url::parse(&data.final_url) else {
        return;
    };
    let Some(page_host) = page_url.host_str() else {
        return;
    };

    let mut third_party_hosts = std::collections::BTreeSet::new();
    let mut third_party_reqs = 0usize;
    for req in &data.resources {
        if let Ok(req_url) = url::Url::parse(&req.url)
            && let Some(host) = req_url.host_str()
            && !host.eq_ignore_ascii_case(page_host)
        {
            third_party_reqs += 1;
            third_party_hosts.insert(host.to_ascii_lowercase());
        }
    }

    if third_party_reqs >= 25 || third_party_hosts.len() >= 10 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_RUNTIME_THIRD_PARTY_REQUESTS.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Heavy third-party network fan-out ({third_party_reqs} requests across {} hosts)",
                third_party_hosts.len()
            ),
            summary: format!(
                "Page load triggered {third_party_reqs} third-party subresource requests across {} external host(s).",
                third_party_hosts.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "third_party_requests={third_party_reqs};third_party_hosts={}",
                    third_party_hosts.len()
                ),
            )],
            remediation: Some(
                "Audit and self-host or defer non-essential third-party scripts and pixels."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_RUNTIME_THIRD_PARTY_REQUESTS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_RUNTIME_THIRD_PARTY_REQUESTS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn check_runtime_perf_metrics(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let perf = match browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            data.performance.as_ref()
        }
        CollectorOutcome::Skipped { .. } | CollectorOutcome::Failed { .. } => None,
    };
    let Some(perf) = perf else {
        return;
    };

    if let Some(ttfb) = perf.ttfb_ms {
        if ttfb > 800 {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_LCP_SLOW_TTFB.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity: if ttfb > 1_800 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                confidence: Confidence::High,
                title: format!("Slow navigation TTFB ({ttfb} ms)"),
                summary: format!(
                    "Browser navigation timing recorded TTFB of {ttfb} ms (> 800 ms threshold)."
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!("ttfb_ms={ttfb}"),
                )],
                remediation: Some(
                    "Optimise server response latency, edge caching, and database queries."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_LCP_SLOW_TTFB.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_LCP_SLOW_TTFB.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }

    if let (Some(long_task_count), Some(long_task_total_ms), Some(max_long_task_ms)) = (
        perf.long_task_count,
        perf.long_task_total_ms,
        perf.max_long_task_ms,
    ) {
        if max_long_task_ms > 200 || long_task_total_ms > 300 {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId(RULE_JS_LONG_TASKS.to_owned()),
                category: FindingCategory::Performance,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: format!(
                    "Main-thread JS long tasks ({long_task_count} tasks, max {max_long_task_ms} ms)"
                ),
                summary: format!(
                    "Observed {long_task_count} long task(s) totalling {long_task_total_ms} ms on the main thread (max {max_long_task_ms} ms)."
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!(
                        "long_tasks={long_task_count};total_ms={long_task_total_ms};max_ms={max_long_task_ms}"
                    ),
                )],
                remediation: Some(
                    "Break up long-running JavaScript tasks, code-split bundles, and yield to the main thread."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId(RULE_JS_LONG_TASKS.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId(RULE_JS_LONG_TASKS.to_owned()),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

fn check_waterfall_and_cache_semantics(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };

    let redirected: Vec<&str> = data
        .resources
        .iter()
        .filter(|r| {
            r.status_code
                .is_some_and(|s| matches!(s, 301 | 302 | 303 | 307 | 308))
        })
        .map(|r| r.url.as_str())
        .collect();
    if redirected.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_WATERFALL_REDIRECTS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_WATERFALL_REDIRECTS.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Subresource redirects in waterfall ({})", redirected.len()),
            summary: format!(
                "{} subresource request(s) returned 3xx redirects, adding round-trip latency.",
                redirected.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("redirected_subresources={}", redirected.len()),
            )],
            remediation: Some(
                "Update subresource URLs to point directly to their final canonical destination."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_WATERFALL_REDIRECTS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    let zero_max_age: Vec<&str> = data
        .resources
        .iter()
        .filter(|r| {
            matches!(
                r.resource_type.as_str(),
                "script" | "stylesheet" | "image" | "font"
            )
        })
        .filter(|r| {
            r.cache_control.as_deref().is_some_and(|cc| {
                cc.split(',')
                    .map(|d| d.trim().to_ascii_lowercase())
                    .any(|d| d == "max-age=0" || d == "no-store" || d == "no-cache")
            })
        })
        .map(|r| r.url.as_str())
        .collect();
    if zero_max_age.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_CACHE_ZERO_MAX_AGE.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_CACHE_ZERO_MAX_AGE.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Static subresources with zero-cache directives ({})",
                zero_max_age.len()
            ),
            summary: format!(
                "{} static subresource(s) explicitly specify `max-age=0`, `no-cache`, or `no-store`.",
                zero_max_age.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("zero_max_age_static_resources={}", zero_max_age.len()),
            )],
            remediation: Some(
                "Serve static assets with positive `max-age` caching rather than `max-age=0`/`no-store`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_CACHE_ZERO_MAX_AGE.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn check_runtime_cls_lcp_and_fonts(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };

    if let Some(perf) = &data.performance {
        if let Some(cls_milli) = perf.cls_thousandths {
            if cls_milli > 100 {
                findings.push(Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId(RULE_RUNTIME_CLS.to_owned()),
                    category: FindingCategory::Performance,
                    evidence_level: EvidenceLevel::Rendered,
                    kind: FindingKind::Deterministic,
                    severity: if cls_milli > 250 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    confidence: Confidence::High,
                    title: format!("Browser CLS exceeds 0.10 ({cls_milli} thousandths)"),
                    summary: format!(
                        "PerformanceObserver measured CLS = 0.{cls_milli:03} in the largest session window ({} layout shift(s) observed).",
                        perf.layout_shift_count
                            .map_or_else(|| "unobserved".to_owned(), |count| count.to_string())
                    ),
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceSource::BrowserRuntime,
                        format!(
                            "cls_thousandths={cls_milli};shifts={}",
                            perf.layout_shift_count
                                .map_or_else(|| "unobserved".to_owned(), |count| count.to_string())
                        ),
                    )],
                    remediation: Some(
                        "Reserve explicit dimensions on images, embeds, and dynamic containers."
                            .to_owned(),
                    ),
                });
                checks.push(CheckStatus::Failed {
                    rule_id: RuleId(RULE_RUNTIME_CLS.to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                });
            } else {
                checks.push(CheckStatus::Passed {
                    rule_id: RuleId(RULE_RUNTIME_CLS.to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                });
            }
        }

        if let Some(lcp_ms) = perf.lcp_ms {
            if lcp_ms > 2_500 {
                findings.push(Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId(RULE_RUNTIME_LCP.to_owned()),
                    category: FindingCategory::Performance,
                    evidence_level: EvidenceLevel::Rendered,
                    kind: FindingKind::Deterministic,
                    severity: if lcp_ms > 4_000 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    confidence: Confidence::High,
                    title: format!("Slow browser LCP ({lcp_ms} ms)"),
                    summary: format!(
                        "PerformanceObserver measured LCP of {lcp_ms} ms (element={}).",
                        perf.lcp_element.as_deref().unwrap_or("unknown")
                    ),
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceSource::BrowserRuntime,
                        format!("lcp_ms={lcp_ms}"),
                    )],
                    remediation: Some(
                        "Prioritise the LCP resource (`fetchpriority=\"high\"`), reduce TTFB, and remove render-blocking dependencies."
                            .to_owned(),
                    ),
                });
                checks.push(CheckStatus::Failed {
                    rule_id: RuleId(RULE_RUNTIME_LCP.to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                });
            } else {
                checks.push(CheckStatus::Passed {
                    rule_id: RuleId(RULE_RUNTIME_LCP.to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                });
            }
        }
    }

    check_runtime_inp(data, findings, checks);
    check_runtime_loaf(data, findings, checks);
    check_runtime_heap_and_dom(data, findings, checks);
    check_runtime_legacy_fonts(data, findings, checks);
}

/// Evaluates Event Timing / INP observations under ADR 0034 honesty rules.
///
/// INP is undefined without an installed Event Timing observer and at least
/// one observed interaction; absence of interaction is recorded as `Skipped`,
/// never as `0` or a passing check.
fn check_runtime_inp(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId(RULE_RUNTIME_INP.to_owned());
    if !perf.event_timing_observer_installed {
        checks.push(CheckStatus::Unavailable {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
            reason: "Event Timing observer was not installed or is unsupported".to_owned(),
        });
        return;
    }
    let interactions = perf.interaction_count.unwrap_or(0);
    let Some(inp_ms) = perf.inp_ms.filter(|_| interactions > 0) else {
        checks.push(CheckStatus::Skipped {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
            reason:
                "no user interaction observed during the capture window (INP is undefined without interaction)"
                    .to_owned(),
        });
        return;
    };

    if inp_ms > 200 {
        let detail = match (perf.inp_event_type.as_deref(), perf.inp_target.as_deref()) {
            (Some(ev), Some(target)) => format!("{ev} on {target}"),
            (Some(ev), None) => ev.to_owned(),
            (None, Some(target)) => target.to_owned(),
            (None, None) => "observed interaction".to_owned(),
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: rule_id.clone(),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: if inp_ms > 500 {
                Severity::High
            } else {
                Severity::Medium
            },
            confidence: Confidence::High,
            title: format!("Slow browser INP ({inp_ms} ms)"),
            summary: format!(
                "Event Timing observed a worst interaction latency (INP) of {inp_ms} ms across {interactions} laboratory interaction(s) ({detail})."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("inp_ms={inp_ms};interactions={interactions}"),
            )],
            remediation: Some(
                "Break up long main-thread tasks, defer non-critical event handler work, and yield to the browser between input handling and rendering."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

/// Evaluates `long-animation-frame` observations gated by observer installation.
fn check_runtime_loaf(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId(RULE_RUNTIME_LOAF.to_owned());
    if !perf.loaf_observer_installed {
        checks.push(CheckStatus::Unavailable {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
            reason: "Long Animation Frames observer was not installed or is unsupported".to_owned(),
        });
        return;
    }
    // An installed observer that reported nothing is not evidence of a smooth page:
    // absent figures must not be read as zero milliseconds of blocking.
    if perf.loaf_count.is_none()
        && perf.loaf_total_blocking_ms.is_none()
        && perf.max_loaf_ms.is_none()
    {
        checks.push(CheckStatus::Unavailable {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
            reason: "Long Animation Frames observer installed but reported no measurements"
                .to_owned(),
        });
        return;
    }
    let count = perf.loaf_count.unwrap_or(0);
    let blocking_ms = perf.loaf_total_blocking_ms.unwrap_or(0);
    let max_ms = perf.max_loaf_ms.unwrap_or(0);
    if blocking_ms > 200 || max_ms > 150 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: rule_id.clone(),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: if max_ms > 300 {
                Severity::High
            } else {
                Severity::Medium
            },
            confidence: Confidence::High,
            title: format!("Long Animation Frames observed (max {max_ms} ms)"),
            summary: format!(
                "Observed {count} Long Animation Frame(s) with {blocking_ms} ms total blocking duration and {max_ms} ms peak frame duration."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("loaf_count={count};blocking_ms={blocking_ms};max_ms={max_ms}"),
            )],
            remediation: Some(
                "Split long-running scripts and style/layout recalculations so animation frames complete within 50 ms."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

/// Evaluates JS heap size and DOM node growth between `DOMContentLoaded` and capture end.
fn check_runtime_heap_and_dom(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId(RULE_RUNTIME_HEAP_AND_DOM.to_owned());
    if perf.js_heap_used_bytes.is_none() && perf.dom_node_delta.is_none() {
        checks.push(CheckStatus::Unavailable {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
            reason: "JS heap and DOM growth telemetry unavailable".to_owned(),
        });
        return;
    }
    let heap_bytes = perf.js_heap_used_bytes.unwrap_or(0);
    let dom_delta = perf.dom_node_delta.unwrap_or(0);
    if heap_bytes > 100 * 1024 * 1024 || dom_delta > 1_500 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: rule_id.clone(),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: "Elevated runtime JS heap or post-DCL DOM growth".to_owned(),
            summary: format!(
                "Observed JS heap {} bytes and DOM node delta {dom_delta:+} after DOMContentLoaded.",
                perf.js_heap_used_bytes
                    .map_or("unobserved".to_owned(), |b| b.to_string())
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("js_heap_used_bytes={heap_bytes};dom_node_delta={dom_delta}"),
            )],
            remediation: Some(
                "Virtualise large client-rendered lists and release detached DOM/closure references."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn check_runtime_legacy_fonts(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let legacy_fonts: Vec<&str> = data
        .resources
        .iter()
        .filter(|r| r.resource_type == "font")
        .map(|r| r.url.as_str())
        .filter(|u| {
            let path = u.split('?').next().unwrap_or(u).to_ascii_lowercase();
            std::path::Path::new(&path)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| matches!(ext, "ttf" | "otf" | "eot" | "woff"))
        })
        .collect();
    if legacy_fonts.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_FONT_LEGACY_FORMAT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_FONT_LEGACY_FORMAT.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Legacy font format(s) loaded ({})", legacy_fonts.len()),
            summary: format!(
                "{} webfont(s) delivered in non-WOFF2 format (.ttf/.otf/.eot/.woff).",
                legacy_fonts.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("legacy_fonts={}", legacy_fonts.len()),
            )],
            remediation: Some("Serve modern WOFF2 fonts with Brotli compression.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_FONT_LEGACY_FORMAT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn check_runtime_asset_budgets(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };

    check_webfont_budget(data, findings, checks);
    check_image_weight_budget(data, findings, checks);
    check_hashed_asset_ttl(data, findings, checks);
}

fn check_webfont_budget(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let font_count = data
        .resources
        .iter()
        .filter(|r| {
            r.resource_type == "font"
                || [".woff2", ".woff", ".ttf", ".otf"]
                    .iter()
                    .any(|ext| r.url.to_ascii_lowercase().contains(ext))
        })
        .count();
    if font_count <= 6 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_EXCESSIVE_WEBFONTS.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId(RULE_EXCESSIVE_WEBFONTS.to_owned()),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!("Excessive webfont requests ({font_count} files)"),
        summary: format!(
            "Browser loaded {font_count} webfont resources (threshold: 6), increasing font-swap delay and transfer overhead."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!("webfont_count={font_count}"),
        )],
        remediation: Some(
            "Subset fonts, consolidate weights/styles, and preload only critical above-the-fold faces."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId(RULE_EXCESSIVE_WEBFONTS.to_owned()),
        evidence_level: EvidenceLevel::Rendered,
    });
}

fn check_image_weight_budget(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let image_resources: Vec<&crate::domain::ResourceTimingObs> = data
        .resources
        .iter()
        .filter(|r| r.resource_type == "image")
        .collect();
    let measured_sizes: Vec<u64> = image_resources
        .iter()
        .filter_map(|r| r.transfer_size)
        .collect();
    if !image_resources.is_empty() && measured_sizes.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(RULE_UNBOUNDED_IMAGE_WEIGHT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
            reason: "image transfer sizes unavailable".to_owned(),
        });
        return;
    }

    let total_img_bytes: u64 = measured_sizes.into_iter().sum();
    if total_img_bytes <= 1_572_864 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_UNBOUNDED_IMAGE_WEIGHT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId(RULE_UNBOUNDED_IMAGE_WEIGHT.to_owned()),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!(
            "Heavy total image transfer weight ({} KiB)",
            total_img_bytes / 1024
        ),
        summary: format!(
            "Runtime image resources transferred {total_img_bytes} bytes (> 1.5 MiB budget)."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!("image_transfer_bytes={total_img_bytes}"),
        )],
        remediation: Some(
            "Serve responsive `srcset` sizes in AVIF/WebP and lazy-load below-the-fold images."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId(RULE_UNBOUNDED_IMAGE_WEIGHT.to_owned()),
        evidence_level: EvidenceLevel::Rendered,
    });
}

fn check_hashed_asset_ttl(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let short_ttl_hashed: Vec<&str> = data
        .resources
        .iter()
        .filter(|r| is_versioned_static_url(&r.url))
        .filter(|r| {
            r.cache_control.as_deref().is_some_and(|cc| {
                let low = cc.to_ascii_lowercase();
                low.contains("no-store")
                    || low.contains("no-cache")
                    || extract_max_age(&low).is_some_and(|age| age < 86_400)
            })
        })
        .map(|r| r.url.as_str())
        .collect();
    if short_ttl_hashed.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_HASHED_ASSET_SHORT_TTL.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId(RULE_HASHED_ASSET_SHORT_TTL.to_owned()),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: format!(
            "Versioned static assets with short cache TTL ({})",
            short_ttl_hashed.len()
        ),
        summary: format!(
            "{} fingerprinted/versioned asset(s) use short or no-cache directives (for example `{}`).",
            short_ttl_hashed.len(),
            short_ttl_hashed[0]
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!("short_ttl_hashed_assets={}", short_ttl_hashed.len()),
        )],
        remediation: Some(
            "Configure `Cache-Control: public, max-age=31536000, immutable` on fingerprinted assets."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId(RULE_HASHED_ASSET_SHORT_TTL.to_owned()),
        evidence_level: EvidenceLevel::Rendered,
    });
}

fn check_runtime_code_coverage(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };
    let Some(cov) = data.coverage.as_ref() else {
        for rule in [RULE_JS_UNUSED_COVERAGE, RULE_CSS_UNUSED_COVERAGE] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "CDP JS/CSS coverage telemetry unavailable".to_owned(),
            });
        }
        return;
    };

    evaluate_unused_coverage(
        RULE_JS_UNUSED_COVERAGE,
        "JavaScript",
        cov.js_total_bytes,
        cov.js_used_bytes,
        &cov.top_unused_scripts,
        32_768,
        60,
        Severity::Medium,
        "Code-split route bundles, tree-shake unused exports, and defer non-critical scripts.",
        findings,
        checks,
    );
    evaluate_unused_coverage(
        RULE_CSS_UNUSED_COVERAGE,
        "CSS",
        cov.css_total_bytes,
        cov.css_used_bytes,
        &cov.top_unused_stylesheets,
        16_384,
        75,
        Severity::Low,
        "Purge unused CSS rules per route and inline critical above-the-fold styles.",
        findings,
        checks,
    );
}

/// Computes exact disjoint executed byte/character count from nested CDP coverage ranges `(start, end, count)`.
#[must_use]
pub fn disjoint_used_bytes(ranges: &[(u64, u64, u64)]) -> u64 {
    let mut sorted: Vec<(u64, u64, u64)> =
        ranges.iter().copied().filter(|(s, e, _)| e > s).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0))));

    let mut stack: Vec<(u64, u64, u64)> = Vec::new();
    let mut pos = 0_u64;
    let mut used = 0_u64;

    for (start, end, count) in sorted {
        while let Some(&(_, top_end, top_count)) = stack.last() {
            if top_end > start {
                break;
            }
            stack.pop();
            if top_end > pos {
                if top_count > 0 {
                    used += top_end - pos;
                }
                pos = top_end;
            }
        }
        if let Some(&(_, _, top_count)) = stack.last()
            && start > pos
        {
            if top_count > 0 {
                used += start - pos;
            }
            pos = start;
        } else if start > pos {
            pos = start;
        }
        stack.push((start, end, count));
    }

    while let Some((_, top_end, top_count)) = stack.pop() {
        if top_end > pos {
            if top_count > 0 {
                used += top_end - pos;
            }
            pos = top_end;
        }
    }
    used
}

#[allow(clippy::too_many_arguments)]
fn evaluate_unused_coverage(
    rule_id: &str,
    label: &str,
    total_bytes: u64,
    used_bytes: u64,
    top_resources: &[crate::domain::ResourceCoverageEntry],
    min_bytes: u64,
    threshold_pct: u64,
    severity: Severity,
    remediation: &str,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if total_bytes < min_bytes {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId(rule_id.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
            reason: format!(
                "sampled {label} source volume below {} KiB threshold",
                min_bytes / 1024
            ),
        });
        return;
    }
    let unused = total_bytes.saturating_sub(used_bytes);
    let unused_pct = unused.saturating_mul(100) / total_bytes;
    if unused_pct < threshold_pct {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(rule_id.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }
    let tag = label.to_ascii_lowercase();
    let top_detail = top_resources.first().map_or_default(|r| {
        format!(
            " Top contributor: `{}` ({} / {} source bytes unused).",
            r.url,
            r.total_bytes.saturating_sub(r.used_bytes),
            r.total_bytes
        )
    });
    let mut evidence_refs = vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!("{tag}_used={used_bytes};{tag}_total={total_bytes}"),
    )];
    for entry in top_resources.iter().take(3) {
        evidence_refs.push(EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!(
                "{tag}_resource={};unused={};total={}",
                entry.url,
                entry.total_bytes.saturating_sub(entry.used_bytes),
                entry.total_bytes
            ),
        ));
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId(rule_id.to_owned()),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!("High unused {label} ratio during initial load ({unused_pct}%)"),
        summary: format!(
            "CDP coverage observed {unused} of {total_bytes} uncompressed {label} source bytes unused during initial load ({unused_pct}%).{top_detail}"
        ),
        evidence_refs,
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId(rule_id.to_owned()),
        evidence_level: EvidenceLevel::Rendered,
    });
}

fn check_runtime_cpu_profile(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };
    let Some(cpu) = data.cpu_profile.as_ref() else {
        for rule in [RULE_JS_CPU_BUDGET, RULE_JS_CPU_HOTSPOT] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "CDP CPU profile telemetry unavailable".to_owned(),
            });
        }
        return;
    };

    if cpu.script_eval_ms > 1_500 {
        let top_note = cpu
            .top_cpu_scripts
            .first()
            .map_or_default(|s| format!(" Top script: `{}` ({} ms).", s.url, s.self_ms));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_JS_CPU_BUDGET.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("High JavaScript CPU execution time ({} ms)", cpu.script_eval_ms),
            summary: format!(
                "CDP CPU sampler attributed {} ms to script execution during initial load (> 1,500 ms budget).{top_note}",
                cpu.script_eval_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("script_eval_ms={};total_sampled_ms={}", cpu.script_eval_ms, cpu.total_sampled_ms),
            )],
            remediation: Some(
                "Reduce main-thread script execution by code-splitting, deferring non-critical JS, and offloading heavy work."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_JS_CPU_BUDGET.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_JS_CPU_BUDGET.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    let hotspots: Vec<&crate::domain::CpuScriptSample> = cpu
        .top_cpu_scripts
        .iter()
        .filter(|s| s.self_ms >= 500)
        .collect();
    if hotspots.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId(RULE_JS_CPU_HOTSPOT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        let top = hotspots[0];
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId(RULE_JS_CPU_HOTSPOT.to_owned()),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Single-script CPU hotspot `{}` ({} ms)", top.url, top.self_ms),
            summary: format!(
                "{} script(s) consumed >= 500 ms of self CPU time during load (worst: `{}` at {} ms).",
                hotspots.len(),
                top.url,
                top.self_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("hotspot_script={};self_ms={}", top.url, top.self_ms),
            )],
            remediation: Some(
                "Profile and optimise hot functions or split heavy third-party/application bundles."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId(RULE_JS_CPU_HOTSPOT.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

fn is_versioned_static_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    let is_static = [".js", ".css", ".woff2"]
        .iter()
        .any(|ext| low.contains(ext));
    is_static && (low.contains("?v=") || low.contains("?ver=") || low.contains(".chunk."))
}

fn extract_max_age(cc_lower: &str) -> Option<u64> {
    cc_lower.split(',').find_map(|part| {
        let trimmed = part.trim();
        trimmed
            .strip_prefix("max-age=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AuditTarget, CollectorOutcome, HttpHeader, MeasurementUnit, TargetPolicy};

    #[test]
    fn flags_slow_http_exchange_and_reports_cwv_unavailable() {
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "cache-control".to_owned(),
                        value: "max-age=60".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 3_500,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 256,
                    body_truncated: false,
                    body_text: String::new(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };

        let result = analyse(&snap);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_EXCHANGE_DURATION && f.severity == Severity::High)
        );
        assert!(result.checks.iter().any(|c| {
            matches!(c, CheckStatus::Unavailable { rule_id, .. } if rule_id.0 == RULE_CORE_WEB_VITALS)
        }));
    }

    #[test]
    fn flags_slow_lcp_and_high_cls_from_lighthouse() {
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "cache-control".to_owned(),
                        value: "max-age=60".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 150,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 256,
                    body_truncated: false,
                    body_text: String::new(),
                },
            },
            tls: CollectorOutcome::default(),
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::Captured {
                data: LighthouseMetrics {
                    lighthouse_version: "12.0.0".to_owned(),
                    lcp_ms: Measurement::Measured {
                        value: 4_200,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    cls_milli: Measurement::Measured {
                        value: 180,
                        unit: MeasurementUnit::Count,
                    },
                    fcp_ms: Measurement::Measured {
                        value: 1_100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    tbt_ms: Measurement::Measured {
                        value: 120,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    performance_score: Some(62),
                    provenance: None,
                },
            },
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };

        let result = analyse(&snap);
        let cwv_finding = result
            .findings
            .iter()
            .find(|f| f.rule_id.0 == RULE_CORE_WEB_VITALS)
            .unwrap();
        assert_eq!(cwv_finding.severity, Severity::High);
        assert_eq!(cwv_finding.evidence_refs.len(), 2);
    }

    #[test]
    fn flags_render_blocking_and_excessive_third_party_scripts() {
        let html = r#"<html><head>
            <script src="https://cdn1.example.org/a.js"></script>
            <script src="https://cdn2.example.org/b.js"></script>
            <script src="https://cdn3.example.org/c.js"></script>
            <script src="https://cdn4.example.org/d.js" defer></script>
            <script src="https://cdn5.example.org/e.js" async></script>
        </head><body></body></html>"#;
        let obs = DocumentObservations::from_html(html);
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 50,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: html.len(),
                    body_truncated: false,
                    body_text: html.to_owned(),
                },
            },
            tls: CollectorOutcome::default(),
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let result = analyse_with_document(&snap, Some(&obs));
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_RENDER_BLOCKING_SCRIPTS)
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_THIRD_PARTY_SCRIPTS)
        );
    }

    #[test]
    fn flags_duplicate_scripts_blocking_css_preconnect_and_lazy_loading() {
        let html = r#"<html><head>
            <script src="https://cdn1.example.org/a.js" defer></script>
            <script src="https://cdn1.example.org/a.js" defer></script>
            <script src="https://cdn2.example.org/b.js" defer></script>
            <script src="https://cdn3.example.org/c.js" defer></script>
            <link rel="stylesheet" href="/1.css">
            <link rel="stylesheet" href="/2.css">
            <link rel="stylesheet" href="/3.css">
            <link rel="stylesheet" href="/4.css">
        </head><body>
            <img src="/1.png"><img src="/2.png"><img src="/3.png"><img src="/4.png"><img src="/5.png">
        </body></html>"#;
        let obs = DocumentObservations::from_html(html);
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 50,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: html.len(),
                    body_truncated: false,
                    body_text: html.to_owned(),
                },
            },
            tls: CollectorOutcome::default(),
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let result = analyse_with_document(&snap, Some(&obs));
        let ids: Vec<&str> = result
            .findings
            .iter()
            .map(|f| f.rule_id.0.as_str())
            .collect();
        assert!(ids.contains(&RULE_DUPLICATE_SCRIPTS));
        assert!(ids.contains(&RULE_RENDER_BLOCKING_CSS));
        assert!(ids.contains(&RULE_PRECONNECT));
        assert!(ids.contains(&RULE_LAZY_LOADING));
    }

    #[test]
    fn flags_runtime_transfer_compression_cache_and_rendered_dom() {
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 50,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 256,
                    body_truncated: false,
                    body_text: String::new(),
                },
            },
            tls: CollectorOutcome::default(),
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    resources: vec![crate::domain::ResourceTimingObs {
                        url: "https://example.com/app.js".to_owned(),
                        resource_type: "script".to_owned(),
                        mime_type: Some("application/javascript".to_owned()),
                        transfer_size: Some(3 * 1024 * 1024),
                        duration_ms: Some(120),
                        protocol: Some("h2".to_owned()),
                        cache_control: None,
                        content_encoding: None,
                        ..crate::domain::ResourceTimingObs::default()
                    }],
                    rendered_dom_elements: Some(2_200),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let result = analyse(&snap);
        let ids: Vec<&str> = result
            .findings
            .iter()
            .map(|f| f.rule_id.0.as_str())
            .collect();
        assert!(ids.contains(&RULE_RUNTIME_TRANSFER_WEIGHT));
        assert!(ids.contains(&RULE_RUNTIME_UNCOMPRESSED));
        assert!(ids.contains(&RULE_RUNTIME_UNCACHED));
        assert!(ids.contains(&RULE_RENDERED_DOM_SIZE));
    }

    #[test]
    fn flags_excessive_stylesheets_font_display_and_runtime_third_party() {
        let html = r#"<html><head>
            <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
            <link rel="stylesheet" href="/1.css"><link rel="stylesheet" href="/2.css">
            <link rel="stylesheet" href="/3.css"><link rel="stylesheet" href="/4.css">
            <link rel="stylesheet" href="/5.css">
        </head><body></body></html>"#;
        let obs = DocumentObservations::from_html(html);
        let third_party_reqs: Vec<crate::domain::ResourceTimingObs> = (0..10)
            .map(|i| crate::domain::ResourceTimingObs {
                url: format!("https://cdn{i}.thirdparty.test/script.js"),
                resource_type: "script".to_owned(),
                mime_type: None,
                transfer_size: Some(1024),
                duration_ms: None,
                protocol: None,
                cache_control: Some("max-age=3600".to_owned()),
                content_encoding: Some("br".to_owned()),
                ..crate::domain::ResourceTimingObs::default()
            })
            .collect();
        let snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: html.to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    resources: third_party_reqs,
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse_with_document(&snap, Some(&obs));
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_EXCESSIVE_STYLESHEETS));
        assert!(ids.contains(&RULE_FONT_DISPLAY_SWAP));
        assert!(ids.contains(&RULE_RUNTIME_THIRD_PARTY_REQUESTS));
    }

    #[test]
    fn flags_slow_ttfb_long_tasks_waterfall_redirects_and_zero_max_age() {
        let snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    resources: vec![crate::domain::ResourceTimingObs {
                        url: "https://example.com/old-bundle.js".to_owned(),
                        resource_type: "script".to_owned(),
                        status_code: Some(302),
                        cache_control: Some("public, max-age=0".to_owned()),
                        ..crate::domain::ResourceTimingObs::default()
                    }],
                    performance: Some(crate::domain::PerformanceRuntimeObs {
                        ttfb_ms: Some(1_150),
                        long_task_count: Some(2),
                        long_task_total_ms: Some(420),
                        max_long_task_ms: Some(260),
                        ..crate::domain::PerformanceRuntimeObs::default()
                    }),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse(&snap);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_LCP_SLOW_TTFB));
        assert!(ids.contains(&RULE_JS_LONG_TASKS));
        assert!(ids.contains(&RULE_WATERFALL_REDIRECTS));
        assert!(ids.contains(&RULE_CACHE_ZERO_MAX_AGE));
    }

    #[test]
    fn flags_runtime_cls_lcp_and_legacy_fonts() {
        let snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    resources: vec![crate::domain::ResourceTimingObs {
                        url: "https://example.com/fonts/body.ttf".to_owned(),
                        resource_type: "font".to_owned(),
                        ..crate::domain::ResourceTimingObs::default()
                    }],
                    performance: Some(crate::domain::PerformanceRuntimeObs {
                        lcp_ms: Some(3_100),
                        lcp_element: Some("img#hero".to_owned()),
                        cls_thousandths: Some(180),
                        layout_shift_count: Some(2),
                        ..crate::domain::PerformanceRuntimeObs::default()
                    }),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse(&snap);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_RUNTIME_CLS));
        assert!(ids.contains(&RULE_RUNTIME_LCP));
        assert!(ids.contains(&RULE_FONT_LEGACY_FORMAT));
    }

    #[test]
    fn flags_excessive_webfonts_image_weight_and_short_ttl_versioned_assets() {
        let mut resources: Vec<crate::domain::ResourceTimingObs> = (0..7)
            .map(|i| crate::domain::ResourceTimingObs {
                url: format!("https://example.com/fonts/f{i}.woff2"),
                resource_type: "font".to_owned(),
                transfer_size: Some(25_000),
                ..crate::domain::ResourceTimingObs::default()
            })
            .collect();
        resources.push(crate::domain::ResourceTimingObs {
            url: "https://example.com/hero.png".to_owned(),
            resource_type: "image".to_owned(),
            transfer_size: Some(2_000_000),
            ..crate::domain::ResourceTimingObs::default()
        });
        resources.push(crate::domain::ResourceTimingObs {
            url: "https://example.com/app.chunk.js?v=123".to_owned(),
            resource_type: "script".to_owned(),
            cache_control: Some("public, max-age=60".to_owned()),
            ..crate::domain::ResourceTimingObs::default()
        });

        let snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    resources,
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse(&snap);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_EXCESSIVE_WEBFONTS));
        assert!(ids.contains(&RULE_UNBOUNDED_IMAGE_WEIGHT));
        assert!(ids.contains(&RULE_HASHED_ASSET_SHORT_TTL));
    }

    #[test]
    fn flags_unused_js_and_css_cdp_coverage() {
        let mut snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    coverage: Some(crate::domain::CoverageSummary {
                        js_total_bytes: 200_000,
                        js_used_bytes: 40_000,
                        css_total_bytes: 80_000,
                        css_used_bytes: 10_000,
                        js_scripts_sampled: 4,
                        css_rules_sampled: 300,
                        top_unused_scripts: vec![crate::domain::ResourceCoverageEntry {
                            url: "https://example.com/vendor.js".to_owned(),
                            total_bytes: 150_000,
                            used_bytes: 20_000,
                        }],
                        top_unused_stylesheets: vec![crate::domain::ResourceCoverageEntry {
                            url: "https://example.com/app.css".to_owned(),
                            total_bytes: 80_000,
                            used_bytes: 10_000,
                        }],
                    }),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse(&snap);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_JS_UNUSED_COVERAGE));
        assert!(ids.contains(&RULE_CSS_UNUSED_COVERAGE));
        if let CollectorOutcome::Captured { data } = &mut snap.browser {
            data.resources.push(crate::domain::ResourceTimingObs {
                url: "https://example.com/img.png".to_owned(),
                resource_type: "image".to_owned(),
                transfer_size: None,
                ..crate::domain::ResourceTimingObs::default()
            });
        }
        let res2 = analyse(&snap);
        assert!(res2.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Skipped { rule_id, .. } if rule_id.0 == RULE_UNBOUNDED_IMAGE_WEIGHT
        )));
    }

    #[test]
    fn disjoint_used_bytes_handles_nested_executed_and_unexecuted_ranges() {
        // Outer [0, 1000) count=1, inner [200, 500) count=0 (hole), inner [600, 700) count=5 (no double-count)
        let used = disjoint_used_bytes(&[(0, 1000, 1), (200, 500, 0), (600, 700, 5)]);
        assert_eq!(used, 700);
    }

    #[test]
    fn flags_js_cpu_execution_budget_and_hotspot() {
        let snap = EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "br".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 512,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    cpu_profile: Some(crate::domain::CpuProfileSummary {
                        script_eval_ms: 1_800,
                        total_sampled_ms: 2_100,
                        top_cpu_scripts: vec![crate::domain::CpuScriptSample {
                            url: "https://example.com/heavy.js".to_owned(),
                            self_ms: 920,
                            hit_count: 920,
                        }],
                    }),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let res = analyse(&snap);
        let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(ids.contains(&RULE_JS_CPU_BUDGET));
        assert!(ids.contains(&RULE_JS_CPU_HOTSPOT));
    }

    fn runtime_snapshot(performance: crate::domain::PerformanceRuntimeObs) -> EvidenceSnapshot {
        EvidenceSnapshot {
            target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-encoding".to_owned(),
                        value: "identity".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 100,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 64,
                    body_truncated: false,
                    body_text: "<html></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Captured {
                data: crate::domain::BrowserEvidence {
                    final_url: "https://example.com/".to_owned(),
                    performance: Some(performance),
                    ..crate::domain::BrowserEvidence::default()
                },
            },
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        }
    }

    fn checked_rule_ids(checks: &[crate::domain::CheckStatus]) -> Vec<&str> {
        checks
            .iter()
            .map(|check| match check {
                crate::domain::CheckStatus::Passed { rule_id, .. }
                | crate::domain::CheckStatus::Failed { rule_id, .. }
                | crate::domain::CheckStatus::Skipped { rule_id, .. }
                | crate::domain::CheckStatus::Unavailable { rule_id, .. } => rule_id.0.as_str(),
            })
            .collect()
    }

    #[test]
    fn absent_performance_observers_are_not_reported_as_zero_or_passing() {
        let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs::default());
        let res = analyse(&snap);

        let finding_ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(!finding_ids.contains(&RULE_RUNTIME_CLS));
        assert!(!finding_ids.contains(&RULE_JS_LONG_TASKS));

        let checked = checked_rule_ids(&res.checks);
        assert!(!checked.contains(&RULE_RUNTIME_CLS));
        assert!(!checked.contains(&RULE_JS_LONG_TASKS));
    }

    #[test]
    fn observed_zero_cls_passes_without_a_finding() {
        let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            cls_thousandths: Some(0),
            cls_window_count: Some(1),
            layout_shift_count: Some(0),
            cls_observer_installed: true,
            long_task_count: Some(0),
            long_task_total_ms: Some(0),
            max_long_task_ms: Some(0),
            long_task_observer_installed: true,
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let res = analyse(&snap);

        let finding_ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.0.as_str()).collect();
        assert!(!finding_ids.contains(&RULE_RUNTIME_CLS));
        assert!(!finding_ids.contains(&RULE_JS_LONG_TASKS));
        assert!(checked_rule_ids(&res.checks).contains(&RULE_RUNTIME_CLS));
    }

    #[test]
    fn inp_is_unavailable_when_event_timing_observer_not_installed() {
        let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            event_timing_observer_installed: false,
            inp_ms: Some(120),
            interaction_count: Some(1),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let res = analyse(&snap);
        assert!(
            res.checks.iter().any(|c| matches!(
                c,
                CheckStatus::Unavailable { rule_id, .. } if rule_id.0 == RULE_RUNTIME_INP
            )),
            "expected Unavailable for uninstalled Event Timing observer, got {:?}",
            res.checks
        );
        assert!(!res.findings.iter().any(|f| f.rule_id.0 == RULE_RUNTIME_INP));
    }

    #[test]
    fn inp_is_skipped_when_no_interaction_observed() {
        let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            event_timing_observer_installed: true,
            inp_ms: None,
            interaction_count: Some(0),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let res = analyse(&snap);
        assert!(
            res.checks.iter().any(|c| matches!(
                c,
                CheckStatus::Skipped { rule_id, reason, .. }
                    if rule_id.0 == RULE_RUNTIME_INP && reason.contains("no user interaction")
            )),
            "expected Skipped without interaction, got {:?}",
            res.checks
        );
        assert!(!res.findings.iter().any(|f| f.rule_id.0 == RULE_RUNTIME_INP));
    }

    #[test]
    fn inp_passes_when_within_200ms_and_emits_findings_above_thresholds() {
        let fast = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            event_timing_observer_installed: true,
            inp_ms: Some(140),
            interaction_count: Some(2),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let fast_res = analyse(&fast);
        assert!(fast_res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Passed { rule_id, .. } if rule_id.0 == RULE_RUNTIME_INP
        )));
        assert!(
            !fast_res
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_RUNTIME_INP)
        );

        let medium = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            event_timing_observer_installed: true,
            inp_ms: Some(320),
            interaction_count: Some(3),
            inp_event_type: Some("click".to_owned()),
            inp_target: Some("button#submit".to_owned()),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let medium_res = analyse(&medium);
        let med_finding = medium_res
            .findings
            .iter()
            .find(|f| f.rule_id.0 == RULE_RUNTIME_INP)
            .expect("expected medium INP finding");
        assert_eq!(med_finding.severity, Severity::Medium);
        assert!(med_finding.summary.contains("320 ms"));
        assert!(med_finding.summary.contains("click on button#submit"));

        let slow = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            event_timing_observer_installed: true,
            inp_ms: Some(640),
            interaction_count: Some(1),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let slow_res = analyse(&slow);
        let slow_finding = slow_res
            .findings
            .iter()
            .find(|f| f.rule_id.0 == RULE_RUNTIME_INP)
            .expect("expected high INP finding");
        assert_eq!(slow_finding.severity, Severity::High);
    }

    #[test]
    fn loaf_and_heap_dom_growth_respect_observer_gating_and_thresholds() {
        let unobs = runtime_snapshot(crate::domain::PerformanceRuntimeObs::default());
        let unobs_res = analyse(&unobs);
        assert!(unobs_res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Unavailable { rule_id, .. } if rule_id.0 == RULE_RUNTIME_LOAF
        )));
        assert!(unobs_res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Unavailable { rule_id, .. } if rule_id.0 == RULE_RUNTIME_HEAP_AND_DOM
        )));

        let heavy = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            loaf_observer_installed: true,
            loaf_count: Some(3),
            loaf_total_blocking_ms: Some(320),
            max_loaf_ms: Some(350),
            js_heap_used_bytes: Some(120 * 1024 * 1024),
            dom_node_delta: Some(2_000),
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let heavy_res = analyse(&heavy);
        assert!(
            heavy_res
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_RUNTIME_LOAF && f.severity == Severity::High)
        );
        assert!(
            heavy_res
                .findings
                .iter()
                .any(|f| f.rule_id.0 == RULE_RUNTIME_HEAP_AND_DOM)
        );
    }

    #[test]
    fn loaf_without_any_measurement_is_unavailable_not_passed() {
        let installed_but_silent = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
            loaf_observer_installed: true,
            ..crate::domain::PerformanceRuntimeObs::default()
        });
        let res = analyse(&installed_but_silent);
        assert!(res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Unavailable { rule_id, .. } if rule_id.0 == RULE_RUNTIME_LOAF
        )));
        assert!(!res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Passed { rule_id, .. } if rule_id.0 == RULE_RUNTIME_LOAF
        )));
    }
}
