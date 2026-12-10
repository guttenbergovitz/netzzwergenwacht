//! Per-crawl HTTP client cache, host backoff and refusal classification.

use super::{CollectionError, build_pinned_client, resolve_and_validate, strip_ipv6_brackets};
use crate::domain::{AuditTarget, EvidenceSnapshot, ExecutionBudget, HttpHeader, TargetPolicy};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{RefusalKind, collect_http};

#[derive(Debug, Clone)]
pub(super) struct HostBackoffState {
    consecutive_throttles: u32,
    next_allowed_at: Option<Instant>,
    last_refusal: Option<RefusalKind>,
}

/// Parses an integer-seconds `Retry-After` header value, capped at 30 seconds.
#[must_use]
pub fn parse_retry_after_secs(raw: &str) -> Option<u64> {
    let secs = raw.trim().parse::<u64>().ok()?;
    Some(secs.min(30))
}

/// Classifies an HTTP response as rate-limited, WAF-challenged, bot-blocked, or upstream-unavailable.
#[must_use]
pub fn classify_http_refusal(
    status: u16,
    headers: &[HttpHeader],
    body_text: &str,
) -> Option<RefusalKind> {
    let has_header = |name: &str, needle: Option<&str>| -> bool {
        headers.iter().any(|h| {
            h.name == name && needle.is_none_or(|n| h.value.to_ascii_lowercase().contains(n))
        })
    };

    if status == 429 || has_header("x-ratelimit-remaining", Some("0")) {
        return Some(RefusalKind::RateLimited);
    }

    let body_lower = body_text
        .chars()
        .take(4096)
        .collect::<String>()
        .to_ascii_lowercase();
    let waf_challenge = has_header("cf-mitigated", Some("challenge"))
        || body_lower.contains("just a moment...")
        || body_lower.contains("attention required!")
        || body_lower.contains("checking your browser before accessing");
    if waf_challenge && matches!(status, 403 | 429 | 503) {
        return Some(RefusalKind::WafChallenge);
    }

    let bot_markers = has_header("x-sucuri-id", None)
        || has_header("x-datadome", None)
        || has_header("x-px-vid", None)
        || (has_header("server", Some("cloudflare")) && status == 403)
        || body_lower.contains("access denied")
        || body_lower.contains("request blocked");
    if status == 403 && bot_markers {
        return Some(RefusalKind::BotBlocked);
    }

    if status == 503 {
        return if has_header("retry-after", None) {
            Some(RefusalKind::RateLimited)
        } else {
            Some(RefusalKind::UpstreamUnavailable)
        };
    }

    None
}

/// Locks `mutex`, recovering the guard if a previous holder panicked.
///
/// Both maps guarded in [`CrawlHttpCache`] are only mutated by single, self-contained
/// operations (insert, remove, clear), so a poisoned lock never exposes a torn invariant.
/// Treating poisoning as "no data" would silently disable per-host overload protection,
/// which is a worse failure than reusing the last consistent state.
pub(super) fn lock_recovering<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Reusable per-crawl pool of pinned HTTP clients plus per-host rate-limit backoff state.
///
/// Reuses resolved and SSRF-validated clients across crawl requests without weakening
/// DNS pinning, and coordinates per-host `Retry-After` / exponential backoff across concurrent workers.
pub struct CrawlHttpCache {
    capacity: usize,
    clients: Mutex<HashMap<String, reqwest::Client>>,
    pub(super) host_backoff: Mutex<HashMap<String, HostBackoffState>>,
}

impl CrawlHttpCache {
    /// Creates a cache holding at most `capacity` clients.
    ///
    /// When the cache is full a new host evicts the whole set rather than growing without bound;
    /// eviction costs a rebuild and never affects results.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            clients: Mutex::new(HashMap::new()),
            host_backoff: Mutex::new(HashMap::new()),
        }
    }

    /// Sleeps briefly if `host` currently has an active rate-limit backoff window,
    /// bounded by `max_wait` so [`ExecutionBudget`] deadlines are respected.
    pub async fn wait_if_backed_off(&self, host: &str, max_wait: std::time::Duration) {
        let key = strip_ipv6_brackets(host).to_ascii_lowercase();
        let remaining = lock_recovering(&self.host_backoff)
            .get(&key)
            .and_then(|state| state.next_allowed_at)
            .and_then(|until| until.checked_duration_since(Instant::now()));
        if let Some(delay) = remaining
            && !delay.is_zero()
        {
            tokio::time::sleep(delay.min(max_wait)).await;
        }
    }

    /// Updates per-host backoff and refusal classification from an observed HTTP response.
    pub fn record_response_outcome(
        &self,
        host: &str,
        status: u16,
        retry_after: Option<&str>,
        refusal: Option<RefusalKind>,
    ) {
        let key = strip_ipv6_brackets(host).to_ascii_lowercase();
        let mut map = lock_recovering(&self.host_backoff);
        if (200..400).contains(&status) {
            map.remove(&key);
            return;
        }

        let entry = map.entry(key).or_insert(HostBackoffState {
            consecutive_throttles: 0,
            next_allowed_at: None,
            last_refusal: None,
        });
        entry.last_refusal = refusal;

        if matches!(
            refusal,
            Some(RefusalKind::RateLimited | RefusalKind::UpstreamUnavailable)
        ) {
            entry.consecutive_throttles = entry.consecutive_throttles.saturating_add(1);
            let delay = retry_after.and_then(parse_retry_after_secs).map_or_else(
                || {
                    let shift = entry.consecutive_throttles.saturating_sub(1).min(5);
                    std::time::Duration::from_millis(500 * (1_u64 << shift))
                        .min(std::time::Duration::from_secs(30))
                },
                std::time::Duration::from_secs,
            );
            entry.next_allowed_at = Some(Instant::now() + delay);
        } else if matches!(
            refusal,
            Some(RefusalKind::WafChallenge | RefusalKind::BotBlocked)
        ) {
            entry.next_allowed_at = Some(Instant::now() + std::time::Duration::from_secs(1));
        }
    }

    /// Returns the most recent refusal/WAF classification observed for `host`, if any.
    #[must_use]
    pub fn last_refusal_for_host(&self, host: &str) -> Option<RefusalKind> {
        let key = strip_ipv6_brackets(host).to_ascii_lowercase();
        lock_recovering(&self.host_backoff)
            .get(&key)
            .and_then(|state| state.last_refusal)
    }

    /// Number of clients currently cached.
    #[must_use]
    pub fn len(&self) -> usize {
        lock_recovering(&self.clients).len()
    }

    /// `true` when no client is cached yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) async fn client_for(
        &self,
        target: &AuditTarget,
        http_timeout: std::time::Duration,
        policy: TargetPolicy,
    ) -> Result<(reqwest::Client, Vec<std::net::SocketAddr>, u64), CollectionError> {
        let dns_started = Instant::now();
        let pinned_addrs = resolve_and_validate(target, policy).await?;
        let dns_elapsed_ms = u64::try_from(dns_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let host_for_pin = strip_ipv6_brackets(target.host());
        let key = format!(
            "{host_for_pin}|{pinned_addrs:?}|{}",
            http_timeout.as_millis()
        );

        if let Some(client) = lock_recovering(&self.clients).get(&key) {
            return Ok((client.clone(), pinned_addrs, dns_elapsed_ms));
        }

        let client = build_pinned_client(host_for_pin, &pinned_addrs, http_timeout)?;

        let mut clients = lock_recovering(&self.clients);
        if clients.len() >= self.capacity {
            clients.clear();
        }
        clients.insert(key, client.clone());
        Ok((client, pinned_addrs, dns_elapsed_ms))
    }
}

/// Collects HTTP and TLS evidence for multiple targets with concurrency bounded
/// by `budget.max_concurrency`, preserving input target order.
pub async fn collect_batch(
    targets: Vec<AuditTarget>,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> Vec<EvidenceSnapshot> {
    let limit = budget.max_concurrency.max(1);
    let semaphore = Arc::new(Semaphore::new(limit));
    let budget = *budget;
    let mut join_set = JoinSet::new();

    for (idx, target) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let snapshot = collect_http(&target, &budget, policy).await;
            (idx, snapshot)
        });
    }

    let mut ordered: Vec<(usize, EvidenceSnapshot)> = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(pair) = res {
            ordered.push(pair);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, snap)| snap).collect()
}
