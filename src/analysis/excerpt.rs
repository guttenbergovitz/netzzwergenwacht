//! Deterministic `cargo`-style source excerpt extraction for [`EvidenceRef`].
//!
//! Extracts bounded, single-line source excerpts with 1-based line/column
//! coordinates and caret underline spans from an [`EvidenceSnapshot`] so TUI
//! and report views can pinpoint the exact header, HTML element, TLS field,
//! Lighthouse metric, runtime event, or selector behind a finding.

use crate::domain::{
    AnalyserResult, CollectorOutcome, EvidenceExcerpt, EvidenceRef, EvidenceSnapshot,
    EvidenceSource, HttpEvidence, Measurement,
};

const MAX_EXCERPT_CHARS: usize = 120;
const MAX_LABEL_CHARS: usize = 72;
const MAX_HELP_CHARS: usize = 120;

const KNOWN_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy-report-only",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "x-dns-prefetch-control",
    "x-robots-tag",
    "x-powered-by",
    "x-aspnet-version",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "cache-control",
    "content-encoding",
    "content-type",
    "set-cookie",
    "expect-ct",
    "alt-svc",
    "last-modified",
    "expires",
    "pragma",
    "server",
    "location",
    "etag",
    "vary",
    "age",
    "via",
    "link",
];

/// Enriches [`EvidenceRef`] entries across `analysers` with bounded source excerpts
/// derived from `snapshot`.
///
/// Existing excerpts on a reference are preserved untouched.
pub fn enrich_evidence_excerpts(snapshot: &EvidenceSnapshot, analysers: &mut [AnalyserResult]) {
    let http = match &snapshot.http {
        CollectorOutcome::Captured { data: h } | CollectorOutcome::Partial { data: h, .. } => {
            Some(h)
        }
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    };
    let location = http
        .map(|h| h.final_url.as_str())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| snapshot.target.as_str());

    for analyser in analysers {
        for finding in &mut analyser.findings {
            let label = truncate_chars(&finding.title, MAX_LABEL_CHARS);
            let help = finding
                .remediation
                .as_deref()
                .map(|r| truncate_chars(r, MAX_HELP_CHARS));
            let rule_id = finding.rule_id.to_string();

            for ev in &mut finding.evidence_refs {
                if ev.excerpt.is_some() {
                    continue;
                }
                ev.excerpt = build_excerpt_for_ref(
                    snapshot,
                    http,
                    location,
                    &rule_id,
                    &label,
                    help.as_deref(),
                    ev,
                );
            }
        }
    }
}

fn build_excerpt_for_ref(
    snapshot: &EvidenceSnapshot,
    http: Option<&HttpEvidence>,
    location: &str,
    rule_id: &str,
    label: &str,
    help: Option<&str>,
    ev: &EvidenceRef,
) -> Option<EvidenceExcerpt> {
    match ev.source {
        EvidenceSource::HttpHeaders => {
            http.and_then(|h| excerpt_from_headers(h, location, rule_id, &ev.detail, label, help))
        }
        EvidenceSource::HttpBody => http.and_then(|h| {
            if h.body_text.is_empty() {
                None
            } else {
                excerpt_from_html(&h.body_text, location, rule_id, &ev.detail, label, help)
            }
        }),
        EvidenceSource::HttpStatus | EvidenceSource::HttpFinalUrl => http.map(|h| {
            let status_str = h.status_code.to_string();
            let safe_url = crate::domain::redacted_url(&h.final_url);
            let snippet =
                truncate_chars(&format!("HTTP {status_str} {safe_url}"), MAX_EXCERPT_CHARS);
            EvidenceExcerpt {
                location: crate::domain::redacted_url(location),
                line: None,
                column: None,
                snippet,
                highlight_start: Some(5),
                highlight_len: Some(status_str.chars().count()),
                label: Some(label.to_owned()),
                help: help.map(str::to_owned),
            }
        }),
        EvidenceSource::HttpRedirectChain => http.and_then(|h| {
            let hop = h.redirect_chain.first()?;
            let status_str = hop.status_code.to_string();
            let from = crate::domain::redacted_url(&hop.from_url);
            let to = crate::domain::redacted_url(&hop.to_url);
            let snippet = truncate_chars(
                &format!("HTTP {status_str} {from} -> {to}"),
                MAX_EXCERPT_CHARS,
            );
            Some(EvidenceExcerpt {
                location: crate::domain::redacted_url(location),
                line: None,
                column: None,
                snippet,
                highlight_start: Some(5),
                highlight_len: Some(status_str.chars().count()),
                label: Some(label.to_owned()),
                help: help.map(str::to_owned),
            })
        }),
        EvidenceSource::HttpTiming => {
            http.map(|h| excerpt_from_timing(h, location, &ev.detail, label, help))
        }
        EvidenceSource::TlsCertificate => Some(excerpt_from_tls(
            snapshot, location, rule_id, &ev.detail, label, help,
        )),
        EvidenceSource::BrowserRuntime => {
            excerpt_from_prefixed("Browser runtime: ", location, &ev.detail, label, help)
        }
        EvidenceSource::LighthouseReport => Some(excerpt_from_lighthouse(
            snapshot, location, rule_id, &ev.detail, label, help,
        )),
        EvidenceSource::AxeReport => excerpt_from_axe(snapshot, location, &ev.detail, label, help),
        EvidenceSource::VisualLayout => {
            excerpt_from_prefixed("Visual layout: ", location, &ev.detail, label, help)
        }
        // A probe records no body, so there is no source to quote.
        EvidenceSource::ProbeExchange => None,
    }
}

fn excerpt_from_headers(
    http: &HttpEvidence,
    location: &str,
    rule_id: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> Option<EvidenceExcerpt> {
    if let Some(header_name) = detect_header_name(rule_id, detail) {
        if let Some(value) = http.first_header_value(header_name) {
            let prefix = format!("{header_name}: ");
            let display_value = if header_name.eq_ignore_ascii_case("set-cookie") {
                crate::domain::redact_set_cookie_value(value)
            } else {
                value.to_owned()
            };
            let raw_line = format!("{prefix}{display_value}");
            let snippet = truncate_chars(&raw_line, MAX_EXCERPT_CHARS);
            let prefix_chars = prefix.chars().count();
            let snippet_chars = snippet.chars().count();
            let highlight_start = prefix_chars.min(snippet_chars);
            let highlight_len = snippet_chars.saturating_sub(highlight_start).max(1);
            return Some(EvidenceExcerpt {
                location: crate::domain::redacted_url(location),
                line: None,
                column: None,
                snippet,
                highlight_start: Some(highlight_start),
                highlight_len: Some(highlight_len),
                label: Some(label.to_owned()),
                help: help.map(str::to_owned),
            });
        }

        let missing_phrase = format!("missing `{header_name}`");
        let raw_line = format!(
            "HTTP {} (response headers: {missing_phrase})",
            http.status_code
        );
        let snippet = truncate_chars(&raw_line, MAX_EXCERPT_CHARS);
        let start = snippet
            .find(header_name)
            .map(|b| snippet[..b].chars().count());
        let len = start.map(|_| header_name.chars().count());
        return Some(EvidenceExcerpt {
            location: crate::domain::redacted_url(location),
            line: None,
            column: None,
            snippet,
            highlight_start: start,
            highlight_len: len,
            label: Some(label.to_owned()),
            help: help.map(str::to_owned),
        });
    }

    let trimmed = detail.trim();
    if trimmed.is_empty() {
        return None;
    }
    let prefix = format!("HTTP {} headers: ", http.status_code);
    let snippet = truncate_chars(&format!("{prefix}{trimmed}"), MAX_EXCERPT_CHARS);
    let start = prefix.chars().count().min(snippet.chars().count());
    let len = snippet.chars().count().saturating_sub(start).max(1);
    Some(EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(start),
        highlight_len: Some(len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    })
}

fn detect_header_name(rule_id: &str, detail: &str) -> Option<&'static str> {
    let detail_lower = detail.to_ascii_lowercase();
    let rule_lower = rule_id.to_ascii_lowercase();

    for &hdr in KNOWN_HEADERS {
        if detail_lower.contains(hdr) {
            return Some(hdr);
        }
    }

    if rule_lower.contains("hsts") {
        return Some("strict-transport-security");
    }
    if rule_lower.contains("csp") {
        return Some("content-security-policy");
    }
    if rule_lower.contains("frame") || rule_lower.contains("clickjacking") {
        return Some("x-frame-options");
    }
    if rule_lower.contains("nosniff") || rule_lower.contains("content_type_options") {
        return Some("x-content-type-options");
    }
    if rule_lower.contains("referrer") {
        return Some("referrer-policy");
    }
    if rule_lower.contains("permissions") {
        return Some("permissions-policy");
    }
    if rule_lower.contains("cookie") {
        return Some("set-cookie");
    }
    if rule_lower.contains("compression") || rule_lower.contains("encoding") {
        return Some("content-encoding");
    }
    if rule_lower.contains("cache") {
        return Some("cache-control");
    }
    if rule_lower.contains("cors") {
        return Some("access-control-allow-origin");
    }

    None
}

fn excerpt_from_timing(
    http: &HttpEvidence,
    location: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> EvidenceExcerpt {
    let timing_text = match http.elapsed_ms {
        Measurement::Measured { value, .. } => format!("{value} ms"),
        Measurement::Unavailable { .. } => "unavailable".to_owned(),
        Measurement::Failed { .. } => "failed".to_owned(),
        Measurement::Skipped { .. } => "skipped".to_owned(),
    };
    let extra = if detail.trim().is_empty() {
        String::new()
    } else {
        format!(" | {}", detail.trim())
    };
    let raw = format!("HTTP {} timing: {timing_text}{extra}", http.status_code);
    let snippet = truncate_chars(&raw, MAX_EXCERPT_CHARS);
    let start = snippet
        .find(&timing_text)
        .map_or(0, |b| snippet[..b].chars().count());
    let len = timing_text
        .chars()
        .count()
        .min(snippet.chars().count().saturating_sub(start))
        .max(1);
    EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(start),
        highlight_len: Some(len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    }
}

fn excerpt_from_tls(
    snapshot: &EvidenceSnapshot,
    location: &str,
    rule_id: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> EvidenceExcerpt {
    let raw = match &snapshot.tls {
        CollectorOutcome::Captured { data: tls } | CollectorOutcome::Partial { data: tls, .. } => {
            if rule_id.to_ascii_lowercase().contains("caa") {
                format!(
                    "TLS CAA: outcome={:?} records={}",
                    tls.caa_lookup_outcome,
                    tls.caa_records.len()
                )
            } else {
                format!(
                    "TLS subject={} | expires_in={}d | self_signed={}",
                    tls.subject, tls.days_until_expiry, tls.self_signed
                )
            }
        }
        CollectorOutcome::Failed { error } => format!("TLS failed: {error}"),
        CollectorOutcome::Unavailable { reason } => format!("TLS unavailable: {reason}"),
        CollectorOutcome::Skipped { reason } => {
            let text = if detail.trim().is_empty() {
                reason.as_str()
            } else {
                detail.trim()
            };
            format!("TLS: {text}")
        }
    };
    let snippet = truncate_chars(&raw, MAX_EXCERPT_CHARS);
    let highlight_start = snippet.find(' ').map_or(0, |b| b + 1);
    let highlight_len = snippet
        .chars()
        .count()
        .saturating_sub(highlight_start)
        .max(1);
    EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(highlight_start),
        highlight_len: Some(highlight_len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    }
}

fn excerpt_from_lighthouse(
    snapshot: &EvidenceSnapshot,
    location: &str,
    rule_id: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> EvidenceExcerpt {
    let raw = match &snapshot.lighthouse {
        CollectorOutcome::Captured { data: lh } | CollectorOutcome::Partial { data: lh, .. } => {
            let perf = lh
                .performance_score
                .map_or_else(|| "n/a".to_owned(), |s| format!("{s}/100"));
            format!(
                "Lighthouse: perf={perf} LCP={} CLS={} TBT={}",
                format_ms_measurement(&lh.lcp_ms),
                format_cls_measurement(&lh.cls_milli),
                format_ms_measurement(&lh.tbt_ms),
            )
        }
        CollectorOutcome::Failed { error } => format!("Lighthouse failed: {error}"),
        CollectorOutcome::Unavailable { reason } => format!("Lighthouse unavailable: {reason}"),
        CollectorOutcome::Skipped { reason } => {
            let text = if detail.trim().is_empty() {
                reason.as_str()
            } else {
                detail.trim()
            };
            format!("Lighthouse: {text}")
        }
    };
    let snippet = truncate_chars(&raw, MAX_EXCERPT_CHARS);
    let rule_lower = rule_id.to_ascii_lowercase();
    let metric_token = if rule_lower.contains("lcp") {
        "LCP="
    } else if rule_lower.contains("cls") {
        "CLS="
    } else if rule_lower.contains("tbt") {
        "TBT="
    } else {
        "perf="
    };
    let highlight_start = snippet.find(metric_token).map_or_else(
        || snippet.find(' ').map_or(0, |b| b + 1),
        |b| snippet[..b].chars().count(),
    );
    let highlight_len = snippet
        .chars()
        .skip(highlight_start)
        .take_while(|c| !c.is_whitespace())
        .count()
        .max(1);
    EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(highlight_start),
        highlight_len: Some(highlight_len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    }
}

fn format_ms_measurement(m: &Measurement<u64>) -> String {
    match m {
        Measurement::Measured { value, .. } => format!("{value}ms"),
        Measurement::Unavailable { .. } => "unavail".to_owned(),
        Measurement::Failed { .. } => "failed".to_owned(),
        Measurement::Skipped { .. } => "skipped".to_owned(),
    }
}

fn format_cls_measurement(m: &Measurement<u64>) -> String {
    match m {
        Measurement::Measured { value, .. } => format!("{}.{:03}", value / 1000, value % 1000),
        Measurement::Unavailable { .. } => "unavail".to_owned(),
        Measurement::Failed { .. } => "failed".to_owned(),
        Measurement::Skipped { .. } => "skipped".to_owned(),
    }
}

fn excerpt_from_prefixed(
    prefix: &str,
    location: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> Option<EvidenceExcerpt> {
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        return None;
    }
    let snippet = truncate_chars(&format!("{prefix}{trimmed}"), MAX_EXCERPT_CHARS);
    let prefix_chars = prefix.chars().count().min(snippet.chars().count());
    let highlight_len = snippet.chars().count().saturating_sub(prefix_chars).max(1);
    Some(EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(prefix_chars),
        highlight_len: Some(highlight_len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    })
}

fn excerpt_from_html(
    body: &str,
    location: &str,
    rule_id: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> Option<EvidenceExcerpt> {
    let needle_hit = find_html_target_span(body, rule_id, detail);
    build_line_excerpt(
        body,
        needle_hit.start_byte,
        needle_hit.end_byte,
        location,
        label,
        help,
    )
}

struct ByteSpan {
    start_byte: usize,
    end_byte: usize,
}

fn find_html_target_span(body: &str, rule_id: &str, detail: &str) -> ByteSpan {
    let rule_lower = rule_id.to_ascii_lowercase();
    let detail_lower = detail.to_ascii_lowercase();

    if (rule_lower.contains("alt") || (rule_lower.contains("img") && detail_lower.contains("alt")))
        && let Some(span) = find_img_without_alt(body)
    {
        return span;
    }

    if let Some(span) = find_detail_literal_span(body, detail) {
        return span;
    }

    let candidate_needles: &[&str] =
        if rule_lower.contains("title") || detail_lower.contains("<title") {
            &["<title", "<head"]
        } else if rule_lower.contains("description") || detail_lower.contains("description") {
            &["name=\"description\"", "name='description'", "<head"]
        } else if rule_lower.contains("canonical") || detail_lower.contains("canonical") {
            &["rel=\"canonical\"", "rel='canonical'", "<head"]
        } else if rule_lower.contains("robots") {
            &["name=\"robots\"", "name='robots'", "<head"]
        } else if rule_lower.contains("viewport") {
            &["name=\"viewport\"", "name='viewport'", "<head"]
        } else if rule_lower.contains("charset") {
            &["charset=", "<head"]
        } else if rule_lower.contains("lang") {
            &["<html"]
        } else if rule_lower.contains("h1") || detail_lower.contains("<h1") {
            &["<h1", "<body"]
        } else if rule_lower.contains("heading") {
            &["<h1", "<h2", "<h3", "<body"]
        } else if rule_lower.contains("script")
            || rule_lower.contains("defer")
            || rule_lower.contains("async")
            || rule_lower.contains("render_block")
        {
            &["<script", "<head"]
        } else if rule_lower.contains("style") {
            &["<style", "style=", "<link"]
        } else if rule_lower.contains("stylesheet")
            || rule_lower.contains("preload")
            || rule_lower.contains("preconnect")
            || rule_lower.contains("favicon")
            || rule_lower.contains("icon")
            || rule_lower.contains("hreflang")
        {
            &["<link", "<head"]
        } else if rule_lower.contains("form")
            || rule_lower.contains("input")
            || rule_lower.contains("label")
            || rule_lower.contains("autocomplete")
        {
            &["<input", "<form", "<label"]
        } else if rule_lower.contains("button") {
            &["<button", "<a "]
        } else if rule_lower.contains("table") {
            &["<table"]
        } else if rule_lower.contains("iframe") {
            &["<iframe"]
        } else if rule_lower.contains("video")
            || rule_lower.contains("audio")
            || rule_lower.contains("caption")
        {
            &["<video", "<audio"]
        } else if rule_lower.contains("svg") {
            &["<svg"]
        } else if rule_lower.contains("tabindex") {
            &["tabindex="]
        } else if rule_lower.contains("aria") {
            &["aria-"]
        } else if rule_lower.contains("role") {
            &["role="]
        } else if rule_lower.contains("duplicate_id") {
            &["id="]
        } else if rule_lower.contains("og") || rule_lower.contains("open_graph") {
            &["property=\"og:", "property='og:", "<head"]
        } else if rule_lower.contains("twitter") {
            &["name=\"twitter:", "name='twitter:", "<head"]
        } else if rule_lower.contains("schema") || rule_lower.contains("json_ld") {
            &["application/ld+json", "<head"]
        } else if rule_lower.contains("microdata") {
            &["itemscope", "<body"]
        } else if rule_lower.contains("mixed_content") {
            &["http://"]
        } else if rule_lower.contains("copyright") || rule_lower.contains("footer") {
            &["<footer", "&copy;", "©"]
        } else if rule_lower.contains("img") || detail_lower.contains("<img") {
            &["<img"]
        } else if rule_lower.contains("link") || detail_lower.contains("<a") {
            &["<a "]
        } else {
            &["<html", "<!doctype"]
        };

    for &needle in candidate_needles {
        if let Some(span) = find_tag_or_needle_span(body, needle) {
            return span;
        }
    }

    ByteSpan {
        start_byte: 0,
        end_byte: body.find('\n').unwrap_or(body.len()).min(MAX_EXCERPT_CHARS),
    }
}

fn find_detail_literal_span(body: &str, detail: &str) -> Option<ByteSpan> {
    if let Some(tag_start) = detail.find('<')
        && let Some(tag_len) = detail[tag_start..].find([' ', '>', ';'])
    {
        let tag = &detail[tag_start..tag_start + tag_len];
        if tag.len() >= 2
            && let Some(span) = find_tag_or_needle_span(body, tag)
        {
            return Some(span);
        }
    }
    if let Some(url_start) = detail.find("http://").or_else(|| detail.find("https://")) {
        let url_end = detail[url_start..]
            .find([' ', ';', ',', ')'])
            .map_or(detail.len(), |i| url_start + i);
        let url = &detail[url_start..url_end];
        if url.len() >= 10
            && let Some(span) = find_tag_or_needle_span(body, url)
        {
            return Some(span);
        }
    }
    if detail.contains("body-element=") {
        for tag in ["<p", "<h1", "<h2", "<section", "<article", "<main"] {
            if let Some(span) = find_tag_or_needle_span(body, tag) {
                return Some(span);
            }
        }
    }
    None
}

fn find_img_without_alt(body: &str) -> Option<ByteSpan> {
    let lower = body.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(rel_pos) = lower[offset..].find("<img") {
        let start = offset + rel_pos;
        let close_rel = lower[start..].find('>')?;
        let end = start + close_rel + 1;
        let tag_lower = &lower[start..end];
        if !tag_lower.contains("alt=") {
            return Some(ByteSpan {
                start_byte: start,
                end_byte: end,
            });
        }
        offset = end;
    }
    None
}

fn find_tag_or_needle_span(body: &str, needle: &str) -> Option<ByteSpan> {
    let lower = body.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let start = lower.find(&needle_lower)?;
    let line_start = lower[..start].rfind('\n').map_or(0, |i| i + 1);
    let tag_start = if needle.starts_with('<') {
        start
    } else {
        lower[line_start..start].rfind('<').unwrap_or(start)
    };
    let end = lower[tag_start..]
        .find('>')
        .map_or(start + needle_lower.len(), |i| tag_start + i + 1);
    Some(ByteSpan {
        start_byte: tag_start,
        end_byte: end.min(body.len()),
    })
}

fn build_line_excerpt(
    body: &str,
    start_byte: usize,
    end_byte: usize,
    location: &str,
    label: &str,
    help: Option<&str>,
) -> Option<EvidenceExcerpt> {
    if start_byte >= body.len() {
        return None;
    }

    let line_start_byte = body[..start_byte].rfind('\n').map_or(0, |i| i + 1);
    let line_end_byte = body[start_byte..]
        .find('\n')
        .map_or(body.len(), |i| start_byte + i);

    let line_number = body[..line_start_byte]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1;
    let raw_line = body[line_start_byte..line_end_byte].trim_end_matches('\r');
    let trimmed_leading = raw_line.trim_start();
    let leading_ws_bytes = raw_line.len().saturating_sub(trimmed_leading.len());

    let rel_start_byte = start_byte
        .saturating_sub(line_start_byte)
        .saturating_sub(leading_ws_bytes);
    let rel_end_byte = end_byte
        .min(line_end_byte)
        .saturating_sub(line_start_byte)
        .saturating_sub(leading_ws_bytes)
        .max(rel_start_byte + 1);

    let col_in_trimmed = byte_offset_to_char_offset(trimmed_leading, rel_start_byte);
    let span_chars = byte_offset_to_char_offset(trimmed_leading, rel_end_byte)
        .saturating_sub(col_in_trimmed)
        .max(1);
    let column =
        byte_offset_to_char_offset(raw_line, start_byte.saturating_sub(line_start_byte)) + 1;

    let (snippet, highlight_start, highlight_len) = window_around_highlight(
        trimmed_leading,
        col_in_trimmed,
        span_chars,
        MAX_EXCERPT_CHARS,
    );

    Some(EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: Some(line_number),
        column: Some(column),
        snippet,
        highlight_start: Some(highlight_start),
        highlight_len: Some(highlight_len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    })
}

fn excerpt_from_axe(
    snapshot: &EvidenceSnapshot,
    location: &str,
    detail: &str,
    label: &str,
    help: Option<&str>,
) -> Option<EvidenceExcerpt> {
    let selector = match &snapshot.axe {
        CollectorOutcome::Captured { data: axe } | CollectorOutcome::Partial { data: axe, .. } => {
            axe.violations
                .iter()
                .find(|v| detail.contains(&v.id) || detail.contains(&v.description))
                .and_then(|v| v.target_selectors.first())
                .map(String::as_str)
        }
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    };

    let target = selector.unwrap_or(detail).trim();
    if target.is_empty() {
        return None;
    }

    let snippet = truncate_chars(&format!("DOM selector: {target}"), MAX_EXCERPT_CHARS);
    let prefix_chars = "DOM selector: ".chars().count();
    let highlight_len = snippet.chars().count().saturating_sub(prefix_chars).max(1);
    Some(EvidenceExcerpt {
        location: crate::domain::redacted_url(location),
        line: None,
        column: None,
        snippet,
        highlight_start: Some(prefix_chars),
        highlight_len: Some(highlight_len),
        label: Some(label.to_owned()),
        help: help.map(str::to_owned),
    })
}

fn window_around_highlight(
    text: &str,
    highlight_char: usize,
    highlight_len: usize,
    max_chars: usize,
) -> (String, usize, usize) {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return (
            text.to_owned(),
            highlight_char,
            highlight_len
                .min(total_chars.saturating_sub(highlight_char))
                .max(1),
        );
    }

    let context_before = max_chars / 3;
    let start_char = highlight_char.saturating_sub(context_before);
    let end_char = (start_char + max_chars).min(total_chars);
    let prefix_ellipsis = if start_char > 0 { "... " } else { "" };
    let suffix_ellipsis = if end_char < total_chars { " ..." } else { "" };

    let slice: String = text
        .chars()
        .skip(start_char)
        .take(end_char.saturating_sub(start_char))
        .collect();
    let snippet = format!("{prefix_ellipsis}{slice}{suffix_ellipsis}");
    let adjusted_start = highlight_char
        .saturating_sub(start_char)
        .saturating_add(prefix_ellipsis.chars().count());
    let max_hl = slice
        .chars()
        .count()
        .saturating_sub(highlight_char.saturating_sub(start_char))
        .max(1);
    (snippet, adjusted_start, highlight_len.min(max_hl).max(1))
}

fn byte_offset_to_char_offset(s: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(s.len());
    let mut chars = 0usize;
    for (idx, _) in s.char_indices() {
        if idx >= clamped {
            break;
        }
        chars += 1;
    }
    chars
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let count = clean.chars().count();
    if count <= max_chars {
        clean
    } else {
        let head: String = clean.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

#[cfg(test)]
mod tests;
