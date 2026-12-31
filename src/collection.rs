//! Bounded HTTP collection engine.
//!
//! Only the collection engine performs network I/O. It produces an immutable
//! [`EvidenceSnapshot`] governed by [`ExecutionBudget`] and [`TargetPolicy`].

mod crawl_cache;
mod decoding;
mod probes;
mod sniff;
mod tls;

use crate::domain::{
    AuditTarget, CaaLookupOutcome, CollectorOutcome, EvidenceSnapshot, ExecutionBudget,
    HttpEvidence, HttpHeader, Measurement, MeasurementUnit, RedirectHop, TargetPolicy,
    TargetScheme, TlsEvidence, is_forbidden_ip,
};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::lookup_host;
use url::Url;

pub use self::crawl_cache::CrawlHttpCache;
pub use self::crawl_cache::classify_http_refusal;
pub use self::crawl_cache::collect_batch;
pub use self::crawl_cache::parse_retry_after_secs;
use self::decoding::{
    decode_body_encoding, extract_charset_param, is_non_textual_content_type,
    sniff_html_meta_charset,
};
use self::probes::ClientSource;
pub use self::probes::DEFAULT_WELL_KNOWN_PROBE_PATHS;
pub use self::probes::OriginProbes;
pub use self::probes::ProbeCollector;
pub use self::probes::WellKnownPathProbe;
pub use self::probes::WellKnownProbeObservation;
pub use self::probes::check_archive_indexing;
pub use self::sniff::sniff_image_dimensions;
use self::sniff::{fold_fnv1a, header_text};
pub use self::tls::ConditionalCheckOutcome;
pub use self::tls::hydrate_browser_tls_and_caa;
pub use self::tls::{
    ServerHelloObservation, parse_server_hello, parse_server_hello_observation,
    probe_rustls_handshake,
};
use self::tls::{build_client_hello, enrich_tls_evidence, lookup_dns_caa_records};

pub mod external_links;
pub(crate) mod identified;

const USER_AGENT: &str = concat!("NetzZwergenWacht/", env!("CARGO_PKG_VERSION"));

/// Performs a single bounded HTTP `GET` collection pass for `target`.
///
/// Enforces [`ExecutionBudget`] end-to-end deadlines, per-request timeouts,
/// redirect caps, streaming payload size limits, and [`TargetPolicy`]
/// SSRF/DNS-pinning defences on every hop.
pub async fn collect_http(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> EvidenceSnapshot {
    collect_http_with_caa_endpoint(target, budget, policy, None).await
}

/// Performs the same bounded HTTP collection as [`collect_http`], additionally
/// querying DNS CAA records through `caa_doh_endpoint` when one is configured.
///
/// The endpoint must be supplied explicitly by the caller; with `None` the hostname is
/// never sent to an external resolver, which keeps default operation local-first.
pub async fn collect_http_with_caa_endpoint(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    caa_doh_endpoint: Option<&str>,
) -> EvidenceSnapshot {
    collect_http_with_source(
        target,
        budget,
        policy,
        caa_doh_endpoint,
        ClientSource::Fresh,
    )
    .await
}

/// Performs the same bounded collection as [`collect_http`] while reusing a pooled HTTP client
/// from `cache` for hosts that were already resolved and validated during this crawl.
///
/// Unlike [`collect_http_with_caa_endpoint`], this entry point never queries DNS CAA: additional
/// external dependencies stay an explicit per-page decision rather than an implicit crawl default.
pub async fn collect_http_cached(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    cache: &CrawlHttpCache,
) -> EvidenceSnapshot {
    collect_http_with_source(target, budget, policy, None, ClientSource::Cached(cache)).await
}

/// What a bounded subresource acquisition actually observed.
///
/// The body is streamed, counted and discarded: `byte_len` reports the bytes read before the read
/// stopped, and `truncated` states whether the byte cap was reached, so a truncated read is never
/// presented as the complete size of the resource.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent observed facts of one response, not a state machine"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceFetch {
    /// Response status code, when a response was received.
    pub status_code: Option<u16>,
    /// Declared `Content-Type`.
    pub content_type: Option<String>,
    /// Declared `Content-Encoding`.
    pub content_encoding: Option<String>,
    /// Bytes read from the body before the read stopped.
    pub byte_len: Option<u64>,
    /// Declared `Cache-Control`.
    pub cache_control: Option<String>,
    /// Whether the response carried an `ETag`.
    pub etag_present: bool,
    /// Whether the response carried `Last-Modified`.
    pub last_modified_present: bool,
    /// Whether the byte cap stopped the read, making `byte_len` a lower bound.
    pub truncated: bool,
    /// Transport or validation failure, if any.
    pub error: Option<String>,
    /// Bounded, decoded UTF-8 sample for text JS/CSS content inspection: the first 64 KiB on the
    /// wire, decompressed according to `Content-Encoding`. `None` when the body could not be
    /// decoded, so compressed bytes are never inspected as text.
    pub body_sample: Option<String>,
    /// Whether `body_sample` holds the whole body. Properties of a whole file (an unclosed block,
    /// a trailing source map comment) can only be judged from a complete sample.
    pub body_sample_complete: bool,
    /// 64-bit FNV-1a hash of the streamed bytes for duplicate asset detection.
    pub content_hash: Option<u64>,
    /// Binary magic-byte sniffed MIME type when recognised (for example `image/webp`, `font/woff2`).
    pub sniffed_mime: Option<String>,
    /// Intrinsic `(width, height)` in pixels parsed from PNG, GIF, WebP, or JPEG headers.
    pub image_dimensions: Option<(u32, u32)>,
}

/// Decodes a resource sample according to its `Content-Encoding`.
///
/// Returns the text and whether it is the whole body. An encoded sample that cannot be decoded
/// yields no text at all, because inspecting compressed bytes as CSS or JavaScript produces
/// invented findings (random braces) and misses real ones (imports).
fn decode_resource_sample(
    wire: &[u8],
    headers: &reqwest::header::HeaderMap,
    url: &str,
    wire_complete: bool,
) -> (Option<String>, bool) {
    const DECODED_SAMPLE_CAP: usize = 512 * 1024;
    let as_header = |name: reqwest::header::HeaderName| {
        header_text(headers, name.clone()).map(|value| HttpHeader {
            name: name.as_str().to_owned(),
            value,
        })
    };
    let pairs: Vec<HttpHeader> = [
        as_header(reqwest::header::CONTENT_ENCODING),
        as_header(reqwest::header::CONTENT_TYPE),
    ]
    .into_iter()
    .flatten()
    .collect();
    let encoded = pairs.iter().any(|h| {
        h.name == "content-encoding"
            && ["gzip", "br", "zstd", "deflate"]
                .iter()
                .any(|e| h.value.to_ascii_lowercase().contains(e))
    });
    let (decoded, decode_truncated) = decode_body_encoding(wire, &pairs, url, DECODED_SAMPLE_CAP);
    if encoded && decoded == wire {
        // Decoding failed and the wire bytes came back unchanged.
        return (None, false);
    }
    (
        Some(String::from_utf8_lossy(&decoded).into_owned()),
        wire_complete && !decode_truncated,
    )
}

/// Acquires one subresource without retaining its body.
///
/// Runs under the caller's [`ExecutionBudget`] and [`TargetPolicy`]: the target is resolved and
/// validated by the shared client cache, redirects are not followed (a redirect status is itself an
/// observation), and the read stops at `max_bytes`.
pub async fn fetch_resource(
    target: &AuditTarget,
    policy: TargetPolicy,
    cache: &CrawlHttpCache,
    http_timeout: std::time::Duration,
    max_bytes: usize,
) -> ResourceFetch {
    const RESOURCE_SAMPLE_CAP: usize = 64 * 1024;
    let cap = u64::try_from(max_bytes.max(1)).unwrap_or(u64::MAX);
    let (client, _, _) = match cache.client_for(target, http_timeout, policy).await {
        Ok(resolved) => resolved,
        Err(error) => {
            return ResourceFetch {
                error: Some(error.to_string()),
                ..ResourceFetch::default()
            };
        }
    };

    let response = match send_get(&client, target.as_str()).await {
        Ok(response) => response,
        Err(error) => {
            return ResourceFetch {
                error: Some(format!("resource request failed: {error}")),
                ..ResourceFetch::default()
            };
        }
    };

    let status_code = response.status().as_u16();
    let headers = response.headers().clone();
    let content_type = header_text(&headers, reqwest::header::CONTENT_TYPE);
    let sample_text = content_type.as_deref().is_some_and(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.starts_with("text/")
            || lower.contains("javascript")
            || lower.contains("ecmascript")
            || lower.contains("css")
    });
    let mut sample_buf = Vec::with_capacity(if sample_text { 8192 } else { 0 });
    let mut read = response;
    let mut observed: u64 = 0;
    let mut truncated = false;
    let mut fnv_hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut magic_buf = [0u8; 2048];
    let mut magic_len = 0usize;
    loop {
        match read.chunk().await {
            Ok(Some(chunk)) => {
                fnv_hash = fold_fnv1a(fnv_hash, &chunk);
                if magic_len < magic_buf.len() {
                    let take = (magic_buf.len() - magic_len).min(chunk.len());
                    magic_buf[magic_len..magic_len + take].copy_from_slice(&chunk[..take]);
                    magic_len += take;
                }
                if sample_text && sample_buf.len() < RESOURCE_SAMPLE_CAP {
                    let take = (RESOURCE_SAMPLE_CAP - sample_buf.len()).min(chunk.len());
                    sample_buf.extend_from_slice(&chunk[..take]);
                }
                observed = observed.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if observed >= cap {
                    truncated = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                return ResourceFetch {
                    status_code: Some(status_code),
                    content_type,
                    content_encoding: header_text(&headers, reqwest::header::CONTENT_ENCODING),
                    byte_len: Some(observed),
                    truncated: false,
                    error: Some(format!("resource body read failed: {error}")),
                    ..ResourceFetch::default()
                };
            }
        }
    }

    let wire_sample_complete =
        !truncated && u64::try_from(sample_buf.len()).unwrap_or(u64::MAX) >= observed;
    let (body_sample, body_sample_complete) = if sample_text && !sample_buf.is_empty() {
        decode_resource_sample(&sample_buf, &headers, target.as_str(), wire_sample_complete)
    } else {
        (None, false)
    };
    let sniffed_mime = sniff_binary_mime(&magic_buf[..magic_len]).map(str::to_owned);
    let image_dimensions = sniff_image_dimensions(&magic_buf[..magic_len]);
    let content_hash = (observed > 0).then_some(fnv_hash);

    ResourceFetch {
        status_code: Some(status_code),
        content_type,
        content_encoding: header_text(&headers, reqwest::header::CONTENT_ENCODING),
        byte_len: Some(observed),
        cache_control: header_text(&headers, reqwest::header::CACHE_CONTROL),
        etag_present: headers.contains_key(reqwest::header::ETAG),
        last_modified_present: headers.contains_key(reqwest::header::LAST_MODIFIED),
        truncated,
        error: None,
        body_sample,
        body_sample_complete,
        content_hash,
        sniffed_mime,
        image_dimensions,
    }
}

/// Sniffs common image and webfont formats from leading magic bytes.
#[must_use]
pub fn sniff_binary_mime(head: &[u8]) -> Option<&'static str> {
    if head.len() >= 3 && head[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if head.len() >= 8 && head[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if head.len() >= 6 && (head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a")) {
        return Some("image/gif");
    }
    if head.len() >= 12 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if head.len() >= 12
        && &head[4..8] == b"ftyp"
        && (&head[8..12] == b"avif" || &head[8..12] == b"avis")
    {
        return Some("image/avif");
    }
    if head.starts_with(b"wOF2") {
        return Some("font/woff2");
    }
    if head.starts_with(b"wOFF") {
        return Some("font/woff");
    }
    if head.starts_with(b"OTTO") {
        return Some("font/otf");
    }
    if head.len() >= 4 && (head[..4] == [0x00, 0x01, 0x00, 0x00] || head.starts_with(b"true")) {
        return Some("font/ttf");
    }
    let trimmed = head
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &head[i..]);
    if trimmed.starts_with(b"<svg") || trimmed.starts_with(b"<?xml") {
        return Some("image/svg+xml");
    }
    None
}

/// Probes a synthetic non-existent URL on the target origin to establish a soft-404 baseline,
/// performing a confirmation re-fetch on a second synthetic path if the first probe returns HTTP 200.
pub async fn probe_soft_404_baseline(
    origin_target: &AuditTarget,
    policy: TargetPolicy,
    budget: &ExecutionBudget,
) -> Option<crate::analysis::network::Soft404Baseline> {
    let mut probe_url = url::Url::parse(origin_target.as_str()).ok()?;
    probe_url.set_path("/__nzw-soft404-probe-9f4c2a7e1b");
    probe_url.set_query(None);
    probe_url.set_fragment(None);
    let probe_target = AuditTarget::parse(probe_url.as_str(), policy).ok()?;

    let (probe_http, _) = tokio::time::timeout(
        budget.audit_timeout,
        execute_bounded_get(&probe_target, budget, policy, ClientSource::Fresh),
    )
    .await
    .ok()?
    .ok()?;

    let probe_obs =
        crate::analysis::document::DocumentObservations::from_html(&probe_http.body_text);
    let probe_simhash = crate::analysis::graph::compute_text_simhash(&probe_obs.main_content_text);

    let (confirmation_url, confirmation_status, confirmation_simhash) = if probe_http.status_code
        == 200
    {
        let mut confirm_url = url::Url::parse(origin_target.as_str()).ok()?;
        confirm_url.set_path("/__nzw-soft404-confirm-3e8d1b5a4c");
        confirm_url.set_query(None);
        confirm_url.set_fragment(None);
        if let Ok(confirm_target) = AuditTarget::parse(confirm_url.as_str(), policy)
            && let Ok(Ok((confirm_http, _))) = tokio::time::timeout(
                budget.audit_timeout,
                execute_bounded_get(&confirm_target, budget, policy, ClientSource::Fresh),
            )
            .await
        {
            let confirm_obs =
                crate::analysis::document::DocumentObservations::from_html(&confirm_http.body_text);
            let confirm_hash =
                crate::analysis::graph::compute_text_simhash(&confirm_obs.main_content_text);
            (
                Some(confirm_url.to_string()),
                Some(confirm_http.status_code),
                confirm_hash,
            )
        } else {
            (Some(confirm_url.to_string()), None, None)
        }
    } else {
        (None, None, None)
    };

    Some(crate::analysis::network::Soft404Baseline {
        probe_url: probe_url.to_string(),
        probe_status: probe_http.status_code,
        probe_simhash,
        probe_body_bytes: probe_http.body_bytes,
        confirmation_url,
        confirmation_status,
        confirmation_simhash,
    })
}

/// Predefined `User-Agent` profiles for agent-access and cloaking comparisons.
pub use crate::domain::{UserAgentComparison, UserAgentProfile};

impl UserAgentProfile {
    /// HTTP `User-Agent` string sent for this profile.
    #[must_use]
    pub const fn header_value(self) -> &'static str {
        match self {
            Self::Default => USER_AGENT,
            Self::DesktopBrowser => {
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            }
            Self::MobileBrowser => {
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
            }
            Self::SearchCrawler => {
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
            }
            Self::AiAgent => "GPTBot/1.0 (+https://openai.com/gptbot)",
        }
    }
}

/// Evaluates whether `candidate` response exhibits access refusal or cloaking relative to `baseline`.
#[must_use]
pub fn evaluate_cloaking(
    baseline_status: u16,
    baseline_simhash: Option<u64>,
    baseline_bytes: usize,
    candidate_status: u16,
    candidate_simhash: Option<u64>,
    candidate_bytes: usize,
) -> (bool, bool) {
    let blocked_or_refused = matches!(candidate_status, 401 | 403 | 406 | 429);
    let status_diverged = baseline_status == 200 && candidate_status != 200;
    let content_diverged = if let (Some(a), Some(b)) = (baseline_simhash, candidate_simhash) {
        (a ^ b).count_ones() > 12
    } else {
        let max_b = baseline_bytes.max(candidate_bytes);
        max_b > 256 && baseline_bytes.abs_diff(candidate_bytes) * 100 > max_b * 40
    };
    (blocked_or_refused, status_diverged || content_diverged)
}

/// Collects HTTP evidence for `target` using an explicit [`UserAgentProfile`].
pub async fn collect_http_with_user_agent_profile(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    profile: UserAgentProfile,
) -> EvidenceSnapshot {
    collect_http_with_source(
        target,
        budget,
        policy,
        None,
        ClientSource::FreshWithUserAgent(profile.header_value()),
    )
    .await
}

/// Divides `remaining` evenly across `remaining_profiles` so probing never multiplies
/// the parent [`ExecutionBudget`] across profiles.
fn per_profile_budget(
    parent: &ExecutionBudget,
    remaining: std::time::Duration,
    remaining_profiles: usize,
) -> ExecutionBudget {
    let divisor = u32::try_from(remaining_profiles.max(1)).unwrap_or(u32::MAX);
    let share = remaining / divisor;
    ExecutionBudget {
        http_timeout: parent.http_timeout.min(share),
        audit_timeout: share,
        ..*parent
    }
}

/// Fetches `target` across `profiles` under one shared deadline derived from `budget`
/// and compares responses against the first profile (typically
/// [`UserAgentProfile::DesktopBrowser`]) to detect agent blocking and cloaking-like divergence.
pub async fn probe_user_agent_profiles(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    profiles: &[UserAgentProfile],
) -> Vec<UserAgentComparison> {
    if profiles.is_empty() {
        return Vec::new();
    }

    let deadline = tokio::time::Instant::now() + budget.audit_timeout;
    let mut snapshots = Vec::with_capacity(profiles.len());
    for (idx, &profile) in profiles.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            snapshots.push((profile, None));
            continue;
        }
        let sub_budget = per_profile_budget(budget, remaining, profiles.len() - idx);
        let snap = collect_http_with_user_agent_profile(target, &sub_budget, policy, profile).await;
        snapshots.push((profile, Some(snap)));
    }

    let baseline_http = snapshots.first().and_then(|(_, opt)| {
        let snap = opt.as_ref()?;
        match &snap.http {
            CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
                Some(data)
            }
            _ => None,
        }
    });
    let baseline_simhash = baseline_http.and_then(|h| {
        let obs = crate::analysis::document::DocumentObservations::from_html(&h.body_text);
        crate::analysis::graph::compute_text_simhash(&obs.main_content_text)
    });

    snapshots
        .iter()
        .enumerate()
        .map(|(idx, (profile, opt))| {
            let Some(snap) = opt.as_ref() else {
                return UserAgentComparison {
                    profile: *profile,
                    status_code: None,
                    body_bytes: 0,
                    main_simhash: None,
                    blocked_or_refused: false,
                    cloaking_suspected: false,
                };
            };
            let (CollectorOutcome::Captured { data: http }
            | CollectorOutcome::Partial { data: http, .. }) = &snap.http
            else {
                return UserAgentComparison {
                    profile: *profile,
                    status_code: None,
                    body_bytes: 0,
                    main_simhash: None,
                    blocked_or_refused: false,
                    cloaking_suspected: false,
                };
            };
            let obs = crate::analysis::document::DocumentObservations::from_html(&http.body_text);
            let simhash = crate::analysis::graph::compute_text_simhash(&obs.main_content_text);
            let (blocked, cloaking) = if idx == 0 {
                (matches!(http.status_code, 401 | 403 | 406 | 429), false)
            } else if let Some(base) = baseline_http {
                evaluate_cloaking(
                    base.status_code,
                    baseline_simhash,
                    base.body_bytes,
                    http.status_code,
                    simhash,
                    http.body_bytes,
                )
            } else {
                (matches!(http.status_code, 401 | 403 | 406 | 429), false)
            };
            UserAgentComparison {
                profile: *profile,
                status_code: Some(http.status_code),
                body_bytes: http.body_bytes,
                main_simhash: simhash,
                blocked_or_refused: blocked,
                cloaking_suspected: cloaking,
            }
        })
        .collect()
}

/// Runs [`probe_user_agent_profiles`] and translates completeness into a [`CollectorOutcome`].
///
/// Missing profiles never collapse to "zero differences": total absence reports
/// [`CollectorOutcome::Skipped`], and partial captures report [`CollectorOutcome::Partial`].
pub async fn probe_user_agent_profiles_outcome(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    profiles: &[UserAgentProfile],
) -> CollectorOutcome<Vec<UserAgentComparison>> {
    if profiles.is_empty() {
        return CollectorOutcome::Skipped {
            reason: "no user-agent comparison profiles configured".to_owned(),
        };
    }
    let results = probe_user_agent_profiles(target, budget, policy, profiles).await;
    let captured = results.iter().filter(|r| r.status_code.is_some()).count();
    let total = results.len();
    if captured == 0 {
        CollectorOutcome::Skipped {
            reason: "no user-agent profile responses were captured within the shared budget"
                .to_owned(),
        }
    } else if captured < total {
        CollectorOutcome::Partial {
            data: results,
            warnings: vec![format!(
                "{} of {total} user-agent profiles were not captured within the shared budget",
                total - captured
            )],
        }
    } else {
        CollectorOutcome::Captured { data: results }
    }
}

/// Result of checking a single opt-in external link target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExternalLinkCheck {
    /// External URL checked.
    pub url: String,
    /// Observed HTTP status code, if a response was received.
    pub status_code: Option<u16>,
    /// `true` when the external link returned 404/410/5xx or failed transport.
    pub broken: bool,
    /// Explicit collector outcome (`Captured` status, `Skipped` by policy, or `Failed`).
    pub outcome: CollectorOutcome<u16>,
}

/// Checks up to `max_links` distinct external URLs using the ADR 0040 HEAD-first
/// bounded collector (`external_links::ExternalLinkCollector`) with per-host caps.
///
/// Only runs when explicitly opted into (e.g. `--check-external`). Private/loopback targets
/// remain governed by `policy`, and `403`/`429` bot-blocks are recorded without false-flagging
/// the link as broken.
pub async fn check_external_links(
    urls: &[String],
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    max_links: usize,
) -> Vec<ExternalLinkCheck> {
    let links_budget = ExecutionBudget {
        audit_timeout: budget.audit_timeout.min(Duration::from_secs(30)),
        http_timeout: budget.http_timeout.min(Duration::from_secs(10)),
        max_redirects: budget.max_redirects.min(3),
        max_response_bytes: budget.max_response_bytes.min(8 * 1024),
        max_concurrency: budget.max_concurrency.clamp(1, 8),
    };
    let collector = external_links::ExternalLinkCollector {
        max_links,
        ..external_links::ExternalLinkCollector::default()
    };
    let outcome = collector
        .check_links_with_policy("", urls.to_vec(), &links_budget, policy)
        .await;
    match outcome {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data
            .checks
            .into_iter()
            .map(|check| {
                let broken = matches!(check.status_code, Some(404 | 410 | 500..=599))
                    || matches!(
                        check.status,
                        crate::domain::ExternalLinkStatus::Timeout
                            | crate::domain::ExternalLinkStatus::Error
                    );
                let check_outcome = match check.status {
                    crate::domain::ExternalLinkStatus::Timeout
                    | crate::domain::ExternalLinkStatus::Error => CollectorOutcome::Failed {
                        error: check
                            .detail
                            .unwrap_or_else(|| "external check failed".to_owned()),
                    },
                    _ => match check.status_code {
                        Some(code) => CollectorOutcome::Captured { data: code },
                        None => CollectorOutcome::Failed {
                            error: check
                                .detail
                                .unwrap_or_else(|| "external check returned no status".to_owned()),
                        },
                    },
                };
                ExternalLinkCheck {
                    url: check.url,
                    status_code: check.status_code,
                    broken,
                    outcome: check_outcome,
                }
            })
            .collect(),
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => Vec::new(),
    }
}

/// Evidence returned by an opt-in archive indexing check (Wayback Machine CDX API).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArchiveIndexingEvidence {
    /// Target URL queried in the archive index.
    pub queried_url: String,
    /// Number of archived snapshots reported by the CDX endpoint.
    pub snapshot_count: usize,
    /// Most recent snapshot timestamp (`YYYYMMDDHHMMSS`), if any.
    pub latest_timestamp: Option<String>,
}

async fn collect_http_with_source(
    target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    caa_doh_endpoint: Option<&str>,
    source: ClientSource<'_>,
) -> EvidenceSnapshot {
    tracing::debug!(
        target = target.as_str(),
        "starting HTTP evidence collection"
    );
    let started = Instant::now();
    let captured_at_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    if let ClientSource::Cached(cache) = source {
        cache
            .wait_if_backed_off(target.host(), budget.http_timeout)
            .await;
    }

    let outcome = tokio::time::timeout(
        budget.audit_timeout,
        execute_bounded_get(target, budget, policy, source),
    )
    .await;

    if let ClientSource::Cached(cache) = source
        && let Ok(Ok((ref evidence, _))) = outcome
    {
        let retry_after = evidence
            .headers
            .iter()
            .find(|h| h.name == "retry-after")
            .map(|h| h.value.as_str());
        let refusal =
            classify_http_refusal(evidence.status_code, &evidence.headers, &evidence.body_text);
        cache.record_response_outcome(target.host(), evidence.status_code, retry_after, refusal);
    }

    let (http, mut tls) = match outcome {
        Ok(Ok((evidence, tls))) if evidence.body_truncated => (
            CollectorOutcome::Partial {
                warnings: vec![format!(
                    "response body truncated at {} bytes budget",
                    budget.max_response_bytes
                )],
                data: evidence,
            },
            tls,
        ),
        Ok(Ok((evidence, tls))) => (CollectorOutcome::Captured { data: evidence }, tls),
        Ok(Err(failed)) => {
            tracing::warn!(target = target.as_str(), error = %failed.error, "HTTP collection failed");
            (
                CollectorOutcome::Failed {
                    error: failed.error,
                },
                failed.tls.unwrap_or_else(|| CollectorOutcome::Skipped {
                    reason: "TLS outcome unavailable because HTTP collection failed".to_owned(),
                }),
            )
        }
        Err(_) => {
            tracing::warn!(
                target = target.as_str(),
                timeout_ms = budget.audit_timeout.as_millis(),
                "HTTP collection exceeded audit_timeout"
            );
            (
                CollectorOutcome::Failed {
                    error: format!(
                        "audit collection exceeded {} ms deadline",
                        budget.audit_timeout.as_millis()
                    ),
                },
                CollectorOutcome::Skipped {
                    reason: "TLS outcome unavailable because audit collection timed out".to_owned(),
                },
            )
        }
    };

    if let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } = &mut tls {
        let remaining = budget.audit_timeout.saturating_sub(started.elapsed());
        let (records, outcome) =
            lookup_dns_caa_records(caa_doh_endpoint, target.host(), remaining).await;
        data.caa_records = records;
        data.caa_query_succeeded = matches!(
            outcome,
            CaaLookupOutcome::RecordsObserved | CaaLookupOutcome::NoRecordsObserved
        );
        data.caa_lookup_outcome = outcome;
        data.caa_doh_endpoint = caa_doh_endpoint
            .filter(|_| !matches!(outcome, CaaLookupOutcome::NotAttempted))
            .map(str::to_owned);
    }

    EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs,
        http,
        tls,
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

/// Looks up DNS CAA records for `host` through an explicitly configured DNS-over-HTTPS
/// endpoint.
///
/// Local-first operation is the default: when no endpoint is configured the lookup is
/// not attempted and the outcome is [`CaaLookupOutcome::NotAttempted`], so the
/// investigated hostname is never transmitted to a third party implicitly. The helper
/// returns the observed records together with an explicit outcome so that "no records
/// published" stays distinguishable from "the lookup failed".
/// Maps a DNS response code to a CAA lookup outcome.
///
/// A success response without `Answer` records is a valid empty observation, so
/// callers must not treat it as a failed acquisition.
const fn caa_outcome_for_dns_status(status: Option<u64>) -> CaaLookupOutcome {
    match status {
        Some(0) => CaaLookupOutcome::NoRecordsObserved,
        Some(3) => CaaLookupOutcome::NameDoesNotExist,
        Some(2) => CaaLookupOutcome::ServerFailure,
        Some(5) => CaaLookupOutcome::Refused,
        _ => CaaLookupOutcome::InvalidResponse,
    }
}

/// Performs a bounded conditional `GET` using `etag` / `last_modified` without
/// following redirects or downloading a full body on `304`.
pub async fn check_if_unchanged(
    target: &AuditTarget,
    etag: Option<&str>,
    last_modified: Option<&str>,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> ConditionalCheckOutcome {
    if etag.is_none() && last_modified.is_none() {
        return ConditionalCheckOutcome::ChangedOrUnverifiable;
    }
    let Ok(pinned_addrs) = resolve_and_validate(target, policy).await else {
        return ConditionalCheckOutcome::ChangedOrUnverifiable;
    };
    let host_for_pin = strip_ipv6_brackets(target.host());
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(budget.http_timeout)
        .user_agent(USER_AGENT)
        .resolve_to_addrs(host_for_pin, &pinned_addrs)
        .build()
    else {
        return ConditionalCheckOutcome::ChangedOrUnverifiable;
    };
    let mut req = client.get(target.as_str());
    if let Some(tag) = etag {
        req = req.header("If-None-Match", tag);
    }
    if let Some(lm) = last_modified {
        req = req.header("If-Modified-Since", lm);
    }
    let Ok(resp) = req.send().await else {
        return ConditionalCheckOutcome::ChangedOrUnverifiable;
    };
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return ConditionalCheckOutcome::Unchanged;
    }
    if resp.status().is_success()
        && let Some(expected_tag) = etag
        && resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|actual| actual == expected_tag)
    {
        return ConditionalCheckOutcome::Unchanged;
    }
    ConditionalCheckOutcome::ChangedOrUnverifiable
}

/// Bounded cache of HTTP clients shared by one crawl.
///
/// A crawl resolves each host once per distinct pinned address set and reuses the resulting
/// client, so connection pools, TLS sessions and resolved addresses are shared between pages
/// instead of rebuilt for every request. Reuse does not weaken SSRF defence: a cached client can
/// only reach the addresses that were validated when it was created, and a fresh resolution that
/// yields different addresses produces a different cache key and therefore a new client.
/// Classification of HTTP 403/429/503 refusal, rate-limit, or WAF challenge responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalKind {
    /// Explicit rate limiting (`429`, `Retry-After`, or `X-RateLimit-Remaining: 0`).
    RateLimited,
    /// Interactive or automated WAF challenge (e.g. Cloudflare Turnstile/JS challenge).
    WafChallenge,
    /// Hard bot-protection or IP/UA access block (`403` / `406` with WAF markers).
    BotBlocked,
    /// Temporary upstream overload / maintenance (`503`).
    UpstreamUnavailable,
}

/// Why a pinned HTTP request could not even be attempted or its body could not be read.
///
/// These are preconditions and transport reads, not protocol outcomes: the SSRF policy refused
/// the address, name resolution failed, or the client could not be constructed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CollectionError {
    /// The pinned HTTP client could not be constructed.
    #[error("failed to build HTTP client: {0}")]
    ClientBuild(#[source] reqwest::Error),
    /// Name resolution failed.
    #[error("DNS lookup failed for {host}: {source}")]
    DnsLookup {
        /// Host that was resolved.
        host: String,
        /// Resolver error.
        source: std::io::Error,
    },
    /// Name resolution succeeded but returned nothing.
    #[error("DNS lookup returned no addresses for {host}")]
    NoAddresses {
        /// Host that was resolved.
        host: String,
    },
    /// The resolved address is not allowed under the target policy.
    #[error("resolved IP {ip} for {host} is forbidden under PublicOnly policy")]
    ForbiddenAddress {
        /// Offending address.
        ip: std::net::IpAddr,
        /// Host that resolved to it.
        host: String,
    },
    /// The URL a relative redirect was resolved against is invalid.
    #[error("invalid base URL {base}: {source}")]
    InvalidBaseUrl {
        /// Base URL text.
        base: String,
        /// Parser error.
        source: url::ParseError,
    },
    /// A redirect `Location` could not be resolved.
    #[error("invalid redirect Location '{location}': {source}")]
    InvalidRedirectLocation {
        /// Header value.
        location: String,
        /// Parser error.
        source: url::ParseError,
    },
    /// Reading the response body failed.
    #[error("failed reading response body: {0}")]
    ReadBody(#[source] reqwest::Error),
}

impl From<CollectionError> for Box<FailedHttpAttempt> {
    fn from(error: CollectionError) -> Self {
        Self::new(FailedHttpAttempt {
            error: error.to_string(),
            tls: None,
        })
    }
}

struct FailedHttpAttempt {
    error: String,
    tls: Option<CollectorOutcome<TlsEvidence>>,
}

impl From<String> for Box<FailedHttpAttempt> {
    fn from(error: String) -> Self {
        Self::new(FailedHttpAttempt { error, tls: None })
    }
}

/// Maps a `reqwest::Version` to its canonical protocol label (`"HTTP/1.1"`, `"HTTP/2"`, etc.).
#[must_use]
pub const fn http_version_label(version: reqwest::Version) -> &'static str {
    match version {
        reqwest::Version::HTTP_09 => "HTTP/0.9",
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        reqwest::Version::HTTP_11 => "HTTP/1.1",
        reqwest::Version::HTTP_2 => "HTTP/2",
        reqwest::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/unknown",
    }
}

/// Classifies a `reqwest::Error` into a typed [`crate::domain::TransportErrorKind`].
#[must_use]
pub fn classify_reqwest_error(err: &reqwest::Error) -> crate::domain::TransportErrorKind {
    if err.is_timeout() {
        return crate::domain::TransportErrorKind::Timeout;
    }
    if err.is_redirect() {
        return crate::domain::TransportErrorKind::RedirectLimit;
    }
    crate::domain::classify_transport_error_message(&format_error_chain(err))
}

/// Whether a send failure is the signature of a pooled keep-alive connection that the origin
/// closed while it sat idle.
///
/// Only that class is safe to retry: the request never reached a live peer, so repeating an
/// idempotent GET cannot duplicate any effect. Timeouts, connect failures and TLS errors are
/// genuine evidence about the origin and must be recorded as they are.
fn is_stale_pooled_connection(err: &reqwest::Error) -> bool {
    if err.is_timeout() || err.is_connect() || err.is_redirect() || err.is_builder() {
        return false;
    }
    let chain = format_error_chain(err).to_ascii_lowercase();
    chain.contains("connection closed before message completed")
        || chain.contains("connection reset")
        || chain.contains("broken pipe")
        || chain.contains("channel closed")
}

/// Sends an idempotent GET and retries exactly once when a stale pooled connection fails it.
///
/// The second attempt cannot reuse the dead connection, so a failure there is the origin's real
/// answer and is returned unchanged.
async fn send_get(
    client: &reqwest::Client,
    url: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    send_get_with_accept(client, url, None).await
}

async fn send_get_with_accept(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&str>,
) -> Result<reqwest::Response, reqwest::Error> {
    let build = || {
        let req = client.get(url);
        if let Some(value) = accept {
            req.header(reqwest::header::ACCEPT, value)
        } else {
            req
        }
    };
    match build().send().await {
        Err(err) if is_stale_pooled_connection(&err) => build().send().await,
        other => other,
    }
}

async fn handle_http_send_error(
    current_target: &AuditTarget,
    policy: TargetPolicy,
    timeout: std::time::Duration,
    err: &reqwest::Error,
) -> Box<FailedHttpAttempt> {
    let kind = classify_reqwest_error(err);
    let error_msg = format!(
        "HTTP request failed [kind={}]: {}",
        kind.as_str(),
        format_error_chain(err)
    );
    let tls_probe = if current_target.scheme() == TargetScheme::Https {
        probe_tls_certificate_unverified(current_target, policy, timeout, &error_msg).await
    } else {
        None
    };
    Box::new(FailedHttpAttempt {
        error: error_msg,
        tls: tls_probe,
    })
}

/// Validates one redirect and records the hop, returning the next target.
///
/// The hop limit, the `Location` header and the destination policy are all checked here, so a
/// redirect can never lead the collector somewhere the original target could not go.
fn follow_redirect(
    response: &reqwest::Response,
    current_target: &AuditTarget,
    redirect_chain: &mut Vec<RedirectHop>,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> Result<AuditTarget, Box<FailedHttpAttempt>> {
    let status = response.status();
    if redirect_chain.len() >= budget.max_redirects {
        return Err(Box::<FailedHttpAttempt>::from(format!(
            "exceeded maximum redirect limit of {}",
            budget.max_redirects
        )));
    }

    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            Box::<FailedHttpAttempt>::from(format!(
                "redirect status {status} missing valid Location header"
            ))
        })?;

    let next_url = resolve_redirect_url(current_target.as_str(), location)?;
    let next_target = AuditTarget::parse(next_url.as_str(), policy)
        .map_err(|e| Box::<FailedHttpAttempt>::from(format!("redirect target rejected: {e}")))?;

    redirect_chain.push(RedirectHop {
        from_url: current_target.as_str().to_owned(),
        status_code: status.as_u16(),
        to_url: next_target.as_str().to_owned(),
    });
    Ok(next_target)
}

/// Converts response headers into evidence headers, redacting `Set-Cookie` values at capture.
fn collect_response_headers(headers: &reqwest::header::HeaderMap) -> Vec<HttpHeader> {
    headers
        .iter()
        .map(|(name, value)| {
            let header_name = name.as_str().to_ascii_lowercase();
            let raw_value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            let value = if header_name == "set-cookie" {
                crate::domain::redact_set_cookie_value(&raw_value)
            } else {
                raw_value
            };
            HttpHeader {
                name: header_name,
                value,
            }
        })
        .collect()
}

async fn execute_bounded_get(
    initial_target: &AuditTarget,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    source: ClientSource<'_>,
) -> Result<(HttpEvidence, CollectorOutcome<TlsEvidence>), Box<FailedHttpAttempt>> {
    let started = Instant::now();
    let mut current_target = initial_target.clone();
    let mut redirect_chain = Vec::new();
    let mut last_dns_elapsed_ms: Option<u64>;

    loop {
        let client = match source {
            ClientSource::Cached(cache) => {
                let (client, _, dns_elapsed_ms) = cache
                    .client_for(&current_target, budget.http_timeout, policy)
                    .await?;
                last_dns_elapsed_ms = Some(dns_elapsed_ms);
                client
            }
            ClientSource::Fresh
            | ClientSource::FreshWithUserAgent(_)
            | ClientSource::FreshWithAccept(_) => {
                let ua = match source {
                    ClientSource::FreshWithUserAgent(ua) => ua,
                    _ => USER_AGENT,
                };
                let dns_started = Instant::now();
                let pinned_addrs = resolve_and_validate(&current_target, policy).await?;
                last_dns_elapsed_ms =
                    Some(u64::try_from(dns_started.elapsed().as_millis()).unwrap_or(u64::MAX));
                let host_for_pin = strip_ipv6_brackets(current_target.host());
                build_pinned_client_with_ua(host_for_pin, &pinned_addrs, budget.http_timeout, ua)?
            }
        };

        let accept = match source {
            ClientSource::FreshWithAccept(value) => Some(value),
            _ => None,
        };
        let mut response =
            match send_get_with_accept(&client, current_target.as_str(), accept).await {
                Ok(resp) => resp,
                Err(err) => {
                    return Err(handle_http_send_error(
                        &current_target,
                        policy,
                        budget.http_timeout,
                        &err,
                    )
                    .await);
                }
            };

        let status = response.status();
        if is_redirect_status(status) {
            current_target = follow_redirect(
                &response,
                &current_target,
                &mut redirect_chain,
                budget,
                policy,
            )?;
            continue;
        }

        let headers = collect_response_headers(response.headers());

        let tls = enrich_tls_evidence(
            &current_target,
            &response,
            last_dns_elapsed_ms,
            budget.http_timeout,
        )
        .await;

        let body_cap = if is_non_textual_content_type(&headers) {
            0
        } else {
            budget.max_response_bytes
        };
        let (raw_body, body_truncated) = read_bounded_body(&mut response, body_cap).await?;
        let (body, decoded_truncated) =
            decode_body_encoding(&raw_body, &headers, current_target.as_str(), body_cap);
        let body_truncated = body_truncated || decoded_truncated;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let body_text = decode_body_text(&body, &headers);

        return Ok((
            HttpEvidence {
                final_url: current_target.as_str().to_owned(),
                status_code: status.as_u16(),
                redirect_chain,
                headers,
                elapsed_ms: Measurement::Measured {
                    value: elapsed_ms,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: body.len(),
                body_truncated,
                body_text,
            },
            tls,
        ));
    }
}

/// Builds a pinned HTTP client that advertises compression (`Accept-Encoding`) while disabling
/// `reqwest`'s automatic decompression so `Content-Encoding` and `Content-Length` headers remain
/// intact for deterministic evidence inspection.
fn build_pinned_client(
    host_for_pin: &str,
    pinned_addrs: &[std::net::SocketAddr],
    timeout: std::time::Duration,
) -> Result<reqwest::Client, CollectionError> {
    build_pinned_client_with_ua(host_for_pin, pinned_addrs, timeout, USER_AGENT)
}

fn build_pinned_client_with_ua(
    host_for_pin: &str,
    pinned_addrs: &[std::net::SocketAddr],
    timeout: std::time::Duration,
    user_agent: &str,
) -> Result<reqwest::Client, CollectionError> {
    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        reqwest::header::ACCEPT_ENCODING,
        reqwest::header::HeaderValue::from_static("gzip, br, zstd, deflate"),
    );

    reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent(user_agent)
        .default_headers(default_headers)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .resolve_to_addrs(host_for_pin, pinned_addrs)
        .build()
        .map_err(CollectionError::ClientBuild)
}

/// Decodes response bytes into UTF-8 using the charset declared in HTTP `Content-Type`,
/// HTML `<meta charset>` / `<meta http-equiv="content-type">`, or BOM, falling back to lossy UTF-8.
fn decode_body_text(body: &[u8], headers: &[HttpHeader]) -> String {
    let header_charset = headers
        .iter()
        .find(|h| h.name == "content-type")
        .and_then(|h| extract_charset_param(&h.value));
    let label = header_charset.or_else(|| sniff_html_meta_charset(body));
    if let Some(ref charset) = label
        && let Some(encoding) = encoding_rs::Encoding::for_label(charset.as_bytes())
        && encoding != encoding_rs::UTF_8
    {
        return encoding.decode_without_bom_handling(body).0.into_owned();
    }
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(body)
        && encoding != encoding_rs::UTF_8
    {
        return encoding
            .decode_without_bom_handling(&body[bom_len..])
            .0
            .into_owned();
    }
    String::from_utf8_lossy(body).into_owned()
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    let mut depth = 0usize;
    while let Some(source) = current
        && depth < 6
    {
        let text = source.to_string();
        if parts.last().is_none_or(|prev| prev != &text) {
            parts.push(text);
        }
        current = source.source();
        depth += 1;
    }
    parts.join(": ")
}

/// Performs a strictly diagnostic-only TLS handshake when verified HTTPS collection failed,
/// capturing peer certificate metadata (for example expiry) without ever reading HTTP content.
async fn probe_tls_certificate_unverified(
    target: &AuditTarget,
    policy: TargetPolicy,
    timeout: std::time::Duration,
    verification_error: &str,
) -> Option<CollectorOutcome<TlsEvidence>> {
    let pinned_addrs = resolve_and_validate(target, policy).await.ok()?;
    let host_for_pin = strip_ipv6_brackets(target.host());
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .timeout(timeout.min(std::time::Duration::from_secs(5)))
        .user_agent(USER_AGENT)
        .resolve_to_addrs(host_for_pin, &pinned_addrs)
        .build()
        .ok()?;
    let response = client.head(target.as_str()).send().await.ok()?;
    let mut tls = enrich_tls_evidence(target, &response, None, timeout).await;
    match &mut tls {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            Some(CollectorOutcome::Partial {
                data: std::mem::take(data),
                warnings: vec![format!(
                    "TLS verification failed ({verification_error}); certificate captured via diagnostic probe"
                )],
            })
        }
        _ => Some(tls),
    }
}

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESOLVED_ADDRS: usize = 32;

pub(crate) async fn resolve_and_validate(
    target: &AuditTarget,
    policy: TargetPolicy,
) -> Result<Vec<SocketAddr>, CollectionError> {
    let host = strip_ipv6_brackets(target.host());
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(DNS_LOOKUP_TIMEOUT, lookup_host((host, target.port())))
            .await
            .map_err(|_| CollectionError::DnsLookup {
                host: host.to_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "DNS lookup timed out after {} ms",
                        DNS_LOOKUP_TIMEOUT.as_millis()
                    ),
                ),
            })?
            .map_err(|source| CollectionError::DnsLookup {
                host: host.to_owned(),
                source,
            })?
            .take(MAX_RESOLVED_ADDRS)
            .collect();

    if addrs.is_empty() {
        return Err(CollectionError::NoAddresses {
            host: host.to_owned(),
        });
    }

    if policy == TargetPolicy::PublicOnly {
        for addr in &addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err(CollectionError::ForbiddenAddress {
                    ip: addr.ip(),
                    host: host.to_owned(),
                });
            }
        }
    }

    Ok(addrs)
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Performs a bounded pure-Rust TLS `ClientHello`/`ServerHello` probe against
/// an already-pinned [`SocketAddr`] to read what the server selected from its first record.
async fn probe_tls_handshake(
    addr: SocketAddr,
    sni_host: &str,
    timeout: std::time::Duration,
) -> Option<ServerHelloObservation> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let hello = build_client_hello(sni_host);
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(timeout, stream.write_all(&hello))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    while buf.len() < 2048 {
        let Ok(Ok(n)) = tokio::time::timeout(timeout, stream.read(&mut tmp)).await else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() >= 5 {
            let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            if buf.len() >= 5 + rec_len {
                break;
            }
        }
    }
    parse_server_hello_observation(&buf)
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn resolve_redirect_url(base: &str, location: &str) -> Result<Url, CollectionError> {
    let base_url = Url::parse(base).map_err(|source| CollectionError::InvalidBaseUrl {
        base: base.to_owned(),
        source,
    })?;
    base_url
        .join(location)
        .map_err(|source| CollectionError::InvalidRedirectLocation {
            location: location.to_owned(),
            source,
        })
}

async fn read_bounded_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), CollectionError> {
    let mut buf = Vec::new();
    let mut truncated = false;

    while let Some(chunk) = response.chunk().await.map_err(CollectionError::ReadBody)? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }

    Ok((buf, truncated))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod caa_tests;

#[cfg(test)]
mod stale_retry_tests;

#[cfg(test)]
mod tls_probe_tests;
