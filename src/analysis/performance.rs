//! `LeistungsZwerg` — Phase 1 HTTP-level performance observations.
//!
//! Measures HTTP exchange duration, payload size, compression, cache headers,
//! and redirect overhead without conflating network timings with browser
//! rendering or Core Web Vitals.

mod coverage;
mod document;
mod runtime;
mod transfer;

use crate::analysis::document::DocumentObservations;
use crate::analysis::{require_http, skip_all};
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef,
    EvidenceSnapshot, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind,
    LighthouseMetrics, Measurement, RuleId, Severity,
};

pub use self::coverage::disjoint_used_bytes;
use self::coverage::{check_runtime_code_coverage, check_runtime_cpu_profile};
use self::document::{
    check_dom_nesting_depth, check_dom_size, check_duplicate_scripts, check_excessive_stylesheets,
    check_font_display_swap, check_inline_script_weight, check_lazy_loading,
    check_lcp_fetchpriority, check_preconnect, check_render_blocking_css,
    check_render_blocking_scripts, check_third_party_scripts,
};
use self::runtime::{
    check_runtime_asset_budgets, check_runtime_cls_lcp_and_fonts, check_runtime_perf_metrics,
    check_runtime_resources, check_runtime_third_party, check_waterfall_and_cache_semantics,
};
use self::transfer::{
    check_cache_headers, check_compression, check_exchange_duration, check_payload_size,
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

const RULE_LCP_FETCHPRIORITY: &str = "perf.images.lcp_fetchpriority";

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
    RULE_LCP_FETCHPRIORITY,
];

/// All Level 2 browser-runtime rules owned by `LeistungsZwerg`.
pub const ALL_RUNTIME_RULES: &[&str] = &[
    RULE_RUNTIME_TRANSFER_WEIGHT,
    RULE_RUNTIME_UNCOMPRESSED,
    RULE_RUNTIME_UNCACHED,
    RULE_RENDERED_DOM_SIZE,
    RULE_RUNTIME_THIRD_PARTY_REQUESTS,
    RULE_LCP_SLOW_TTFB,
    RULE_JS_LONG_TASKS,
    RULE_WATERFALL_REDIRECTS,
    RULE_CACHE_ZERO_MAX_AGE,
    RULE_RUNTIME_CLS,
    RULE_RUNTIME_LCP,
    RULE_RUNTIME_INP,
    RULE_RUNTIME_LOAF,
    RULE_RUNTIME_HEAP_AND_DOM,
    RULE_FONT_LEGACY_FORMAT,
    RULE_EXCESSIVE_WEBFONTS,
    RULE_UNBOUNDED_IMAGE_WEIGHT,
    RULE_HASHED_ASSET_SHORT_TTL,
    RULE_JS_UNUSED_COVERAGE,
    RULE_CSS_UNUSED_COVERAGE,
    RULE_JS_CPU_BUDGET,
    RULE_JS_CPU_HOTSPOT,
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
            ensure_runtime_checks(
                &mut res.checks,
                &snapshot.browser,
                "HTTP document unavailable; runtime performance checks not established",
            );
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
        check_lcp_fetchpriority(doc, &mut findings, &mut checks);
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
    ensure_runtime_checks(
        &mut checks,
        &snapshot.browser,
        "required browser runtime telemetry was not captured",
    );

    AnalyserResult {
        dwarf_id: DwarfId::Leistungs,
        findings,
        checks,
    }
}

fn ensure_runtime_checks(
    checks: &mut Vec<CheckStatus>,
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    fallback_reason: &str,
) {
    let emitted: std::collections::BTreeSet<&str> = checks
        .iter()
        .map(|check| {
            let (CheckStatus::Passed { rule_id, .. }
            | CheckStatus::Failed { rule_id, .. }
            | CheckStatus::Skipped { rule_id, .. }
            | CheckStatus::Unavailable { rule_id, .. }) = check;
            rule_id.as_str()
        })
        .collect();
    let missing: Vec<&str> = ALL_RUNTIME_RULES
        .iter()
        .copied()
        .filter(|rule| !emitted.contains(rule))
        .collect();
    for rule in missing {
        let status = match browser {
            CollectorOutcome::Skipped { reason } => {
                CheckStatus::skipped(rule, EvidenceLevel::Rendered, reason.clone())
            }
            CollectorOutcome::Unavailable { reason } => {
                CheckStatus::unavailable(rule, EvidenceLevel::Rendered, reason.clone())
            }
            CollectorOutcome::Failed { error } => {
                CheckStatus::unavailable(rule, EvidenceLevel::Rendered, error.clone())
            }
            CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. } => {
                CheckStatus::unavailable(rule, EvidenceLevel::Rendered, fallback_reason.to_owned())
            }
        };
        checks.push(status);
    }
}

fn cwv_unavailable_check() -> CheckStatus {
    CheckStatus::unavailable(
        RULE_CORE_WEB_VITALS,
        EvidenceLevel::Rendered,
        "Core Web Vitals require Level 2 browser/Lighthouse evidence".to_owned(),
    )
}

fn check_core_web_vitals(
    lighthouse: &CollectorOutcome<LighthouseMetrics>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (metrics, partial_capture) = match lighthouse {
        CollectorOutcome::Captured { data } => (data, false),
        CollectorOutcome::Partial { data, .. } => (data, true),
        CollectorOutcome::Skipped { .. }
        | CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. } => {
            checks.push(cwv_unavailable_check());
            return;
        }
    };

    let lcp_measured = matches!(metrics.lcp_ms, Measurement::Measured { .. });
    let cls_measured = matches!(metrics.cls_milli, Measurement::Measured { .. });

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
            rule_id: RuleId::new(RULE_CORE_WEB_VITALS),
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
        checks.push(CheckStatus::failed(
            RULE_CORE_WEB_VITALS,
            EvidenceLevel::Rendered,
        ));
    } else if partial_capture || !lcp_measured || !cls_measured {
        let missing = match (lcp_measured, cls_measured, partial_capture) {
            (false, false, _) => "LCP and CLS were not measured",
            (false, true, _) => "LCP was not measured",
            (true, false, _) => "CLS was not measured",
            (true, true, true) => "Lighthouse capture was partial",
            (true, true, false) => "Core Web Vitals incomplete",
        };
        checks.push(CheckStatus::unavailable(
            RULE_CORE_WEB_VITALS,
            EvidenceLevel::Rendered,
            format!("Core Web Vitals cannot pass without complete measurements: {missing}"),
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_CORE_WEB_VITALS,
            EvidenceLevel::Rendered,
        ));
    }
}

#[cfg(test)]
mod tests;
