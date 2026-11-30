//! Transfer checks: exchange time, payload, compression, cache headers and asset budgets.

use crate::analysis::header_value;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, Measurement, RuleId, Severity,
};

use super::{
    PerformanceThresholds, RULE_CACHE_HEADERS, RULE_COMPRESSION, RULE_EXCESSIVE_WEBFONTS,
    RULE_EXCHANGE_DURATION, RULE_HASHED_ASSET_SHORT_TTL, RULE_PAYLOAD_SIZE,
    RULE_UNBOUNDED_IMAGE_WEIGHT,
};

pub(super) fn check_exchange_duration(
    http: &HttpEvidence,
    thresholds: PerformanceThresholds,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Measurement::Measured { value: ms, .. } = http.elapsed_ms else {
        checks.push(CheckStatus::Unavailable {
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
            evidence_level: EvidenceLevel::Source,
            reason: "HTTP exchange timing was not measured".to_owned(),
        });
        return;
    };

    if ms >= thresholds.high_exchange_ms {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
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
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
            evidence_level: EvidenceLevel::Source,
        });
    } else if ms >= thresholds.warn_exchange_ms {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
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
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_EXCHANGE_DURATION),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_payload_size(
    http: &HttpEvidence,
    thresholds: PerformanceThresholds,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if http.body_bytes >= thresholds.high_payload_bytes || http.body_truncated {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PAYLOAD_SIZE),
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
            rule_id: RuleId::new(RULE_PAYLOAD_SIZE),
            evidence_level: EvidenceLevel::Source,
        });
    } else if http.body_bytes >= thresholds.warn_payload_bytes {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PAYLOAD_SIZE),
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
            rule_id: RuleId::new(RULE_PAYLOAD_SIZE),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_PAYLOAD_SIZE),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_compression(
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
            rule_id: RuleId::new(RULE_COMPRESSION),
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
            rule_id: RuleId::new(RULE_COMPRESSION),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COMPRESSION),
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
            rule_id: RuleId::new(RULE_COMPRESSION),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_cache_headers(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_cache = header_value(http, "cache-control").is_some()
        || header_value(http, "etag").is_some()
        || header_value(http, "last-modified").is_some();

    if has_cache {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CACHE_HEADERS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CACHE_HEADERS),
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
            rule_id: RuleId::new(RULE_CACHE_HEADERS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_webfont_budget(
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
            rule_id: RuleId::new(RULE_EXCESSIVE_WEBFONTS),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_EXCESSIVE_WEBFONTS),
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
        rule_id: RuleId::new(RULE_EXCESSIVE_WEBFONTS),
        evidence_level: EvidenceLevel::Rendered,
    });
}

pub(super) fn check_image_weight_budget(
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
            rule_id: RuleId::new(RULE_UNBOUNDED_IMAGE_WEIGHT),
            evidence_level: EvidenceLevel::Rendered,
            reason: "image transfer sizes unavailable".to_owned(),
        });
        return;
    }

    let total_img_bytes: u64 = measured_sizes.into_iter().sum();
    if total_img_bytes <= 1_572_864 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_UNBOUNDED_IMAGE_WEIGHT),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_UNBOUNDED_IMAGE_WEIGHT),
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
        rule_id: RuleId::new(RULE_UNBOUNDED_IMAGE_WEIGHT),
        evidence_level: EvidenceLevel::Rendered,
    });
}

pub(super) fn check_hashed_asset_ttl(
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
            rule_id: RuleId::new(RULE_HASHED_ASSET_SHORT_TTL),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_HASHED_ASSET_SHORT_TTL),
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
        rule_id: RuleId::new(RULE_HASHED_ASSET_SHORT_TTL),
        evidence_level: EvidenceLevel::Rendered,
    });
}

pub(super) fn is_versioned_static_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    let is_static = [".js", ".css", ".woff2"]
        .iter()
        .any(|ext| low.contains(ext));
    is_static && (low.contains("?v=") || low.contains("?ver=") || low.contains(".chunk."))
}

pub(super) fn extract_max_age(cc_lower: &str) -> Option<u64> {
    cc_lower.split(',').find_map(|part| {
        let trimmed = part.trim();
        trimmed
            .strip_prefix("max-age=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}
