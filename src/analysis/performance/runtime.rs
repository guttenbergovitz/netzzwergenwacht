//! Browser runtime checks: resources, metrics, waterfall, vitals, long frames, heap and fonts.

use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, RuleId, Severity,
};

use super::transfer::check_hashed_asset_ttl;
use super::transfer::check_image_weight_budget;
use super::transfer::check_webfont_budget;
use super::{
    RULE_CACHE_ZERO_MAX_AGE, RULE_FONT_LEGACY_FORMAT, RULE_JS_LONG_TASKS, RULE_LCP_SLOW_TTFB,
    RULE_RENDERED_DOM_SIZE, RULE_RUNTIME_CLS, RULE_RUNTIME_HEAP_AND_DOM, RULE_RUNTIME_INP,
    RULE_RUNTIME_LCP, RULE_RUNTIME_LOAF, RULE_RUNTIME_THIRD_PARTY_REQUESTS,
    RULE_RUNTIME_TRANSFER_WEIGHT, RULE_RUNTIME_UNCACHED, RULE_RUNTIME_UNCOMPRESSED,
    RULE_WATERFALL_REDIRECTS,
};

pub(super) fn check_runtime_resources(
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
                rule_id: RuleId::new(RULE_RUNTIME_TRANSFER_WEIGHT),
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
                rule_id: RuleId::new(RULE_RUNTIME_TRANSFER_WEIGHT),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_RUNTIME_TRANSFER_WEIGHT),
                evidence_level: EvidenceLevel::Rendered,
            });
        }

        check_runtime_uncompressed(data, findings, checks);
        check_runtime_cache_policy(data, findings, checks);
    }

    check_rendered_dom_size(data, findings, checks);
}

pub(super) fn check_runtime_uncompressed(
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
                rule_id: RuleId::new(RULE_RUNTIME_UNCOMPRESSED),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_RUNTIME_UNCOMPRESSED),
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
                rule_id: RuleId::new(RULE_RUNTIME_UNCOMPRESSED),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

pub(super) fn check_runtime_cache_policy(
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
                rule_id: RuleId::new(RULE_RUNTIME_UNCACHED),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_RUNTIME_UNCACHED),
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
                rule_id: RuleId::new(RULE_RUNTIME_UNCACHED),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

pub(super) fn check_rendered_dom_size(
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
                rule_id: RuleId::new(RULE_RENDERED_DOM_SIZE),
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
                rule_id: RuleId::new(RULE_RENDERED_DOM_SIZE),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_RENDERED_DOM_SIZE),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

pub(super) fn check_runtime_third_party(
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
            rule_id: RuleId::new(RULE_RUNTIME_THIRD_PARTY_REQUESTS),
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
            rule_id: RuleId::new(RULE_RUNTIME_THIRD_PARTY_REQUESTS),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_RUNTIME_THIRD_PARTY_REQUESTS),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

pub(super) fn check_runtime_perf_metrics(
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
                rule_id: RuleId::new(RULE_LCP_SLOW_TTFB),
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
                rule_id: RuleId::new(RULE_LCP_SLOW_TTFB),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_LCP_SLOW_TTFB),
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
                rule_id: RuleId::new(RULE_JS_LONG_TASKS),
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
                rule_id: RuleId::new(RULE_JS_LONG_TASKS),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_JS_LONG_TASKS),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    }
}

pub(super) fn check_waterfall_and_cache_semantics(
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
            rule_id: RuleId::new(RULE_WATERFALL_REDIRECTS),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_WATERFALL_REDIRECTS),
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
            rule_id: RuleId::new(RULE_WATERFALL_REDIRECTS),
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
            rule_id: RuleId::new(RULE_CACHE_ZERO_MAX_AGE),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CACHE_ZERO_MAX_AGE),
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
            rule_id: RuleId::new(RULE_CACHE_ZERO_MAX_AGE),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

pub(super) fn check_runtime_cls_lcp_and_fonts(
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
                    rule_id: RuleId::new(RULE_RUNTIME_CLS),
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
                    rule_id: RuleId::new(RULE_RUNTIME_CLS),
                    evidence_level: EvidenceLevel::Rendered,
                });
            } else {
                checks.push(CheckStatus::Passed {
                    rule_id: RuleId::new(RULE_RUNTIME_CLS),
                    evidence_level: EvidenceLevel::Rendered,
                });
            }
        }

        if let Some(lcp_ms) = perf.lcp_ms {
            if lcp_ms > 2_500 {
                findings.push(Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId::new(RULE_RUNTIME_LCP),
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
                    rule_id: RuleId::new(RULE_RUNTIME_LCP),
                    evidence_level: EvidenceLevel::Rendered,
                });
            } else {
                checks.push(CheckStatus::Passed {
                    rule_id: RuleId::new(RULE_RUNTIME_LCP),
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
pub(super) fn check_runtime_inp(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId::new(RULE_RUNTIME_INP);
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
pub(super) fn check_runtime_loaf(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId::new(RULE_RUNTIME_LOAF);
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
pub(super) fn check_runtime_heap_and_dom(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(perf) = &data.performance else {
        return;
    };
    let rule_id = RuleId::new(RULE_RUNTIME_HEAP_AND_DOM);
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

pub(super) fn check_runtime_legacy_fonts(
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
            rule_id: RuleId::new(RULE_FONT_LEGACY_FORMAT),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FONT_LEGACY_FORMAT),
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
            rule_id: RuleId::new(RULE_FONT_LEGACY_FORMAT),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}

pub(super) fn check_runtime_asset_budgets(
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
