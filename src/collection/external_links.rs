//! Opt-in third-party external link reachability checks (ADR 0033).
//!
//! Invoked only when the operator enables `external_link_checks` in policy.
//! External links are verified with HEAD (bounded GET fallback), classified as
//! third-party reachability evidence, and never recursed into. Every target and
//! redirect hop is validated against [`TargetPolicy`] and DNS-pinned to prevent
//! SSRF and DNS rebinding. Without the flag the CLI does not call this module
//! at all: no third-party request is made and the analysis rule renders the
//! check as skipped.

use std::collections::BTreeSet;

use reqwest::StatusCode;
use url::Url;

use crate::domain::{
    AuditTarget, CollectorOutcome, ExecutionBudget, ExternalLinkCheck, ExternalLinkStatus,
    ExternalLinksEvidence, TargetPolicy,
};

use super::{build_pinned_client, resolve_and_validate, resolve_redirect_url};

/// Maximum retained failure detail and URL strings.
const MAX_DETAIL_CHARS: usize = 200;

/// Bounded checker for external links found on the audited page.
pub struct ExternalLinkCollector {
    /// Global cap on reachability checks per audit.
    pub max_links: usize,
    /// Per-third-party-host cap, spreading the budget across parties.
    pub max_per_host: usize,
    /// Maximum redirects followed per check.
    pub max_redirects: usize,
}

impl Default for ExternalLinkCollector {
    fn default() -> Self {
        Self {
            max_links: 64,
            max_per_host: 4,
            max_redirects: 3,
        }
    }
}

impl ExternalLinkCollector {
    /// Checks external `http(s)` links from `hrefs` under [`TargetPolicy::PublicOnly`].
    pub async fn check_links<I>(
        &self,
        origin_host: &str,
        hrefs: I,
        budget: &ExecutionBudget,
    ) -> CollectorOutcome<ExternalLinksEvidence>
    where
        I: IntoIterator<Item = String>,
    {
        self.check_links_with_policy(origin_host, hrefs, budget, TargetPolicy::PublicOnly)
            .await
    }

    /// Checks external `http(s)` links from `hrefs`, bounded by `budget` and `policy`.
    ///
    /// Links are external when their host differs from `origin_host` (compared
    /// case-insensitively). Every candidate is validated with [`AuditTarget::parse`]
    /// against `policy` (refusing private/loopback/link-local literals under
    /// [`TargetPolicy::PublicOnly`]), deduplicated, fragment-stripped, per-host
    /// capped, and globally capped; unmet unique candidates are reported via
    /// `checks_truncated`, never silently dropped.
    pub async fn check_links_with_policy<I>(
        &self,
        origin_host: &str,
        hrefs: I,
        budget: &ExecutionBudget,
        policy: TargetPolicy,
    ) -> CollectorOutcome<ExternalLinksEvidence>
    where
        I: IntoIterator<Item = String>,
    {
        let mut refused_untrusted = 0usize;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut per_host: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut candidates: Vec<AuditTarget> = Vec::new();
        let mut offered = 0usize;

        for href in hrefs {
            let Ok(mut url) = Url::parse(&href) else {
                // Not an absolute URL: relative or same-document references are
                // internal by construction, simply not external.
                continue;
            };
            url.set_fragment(None);
            let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if host.eq_ignore_ascii_case(origin_host) {
                continue;
            }
            if policy == TargetPolicy::PublicOnly && is_untrusted_local_host(&host) {
                refused_untrusted += 1;
                continue;
            }
            let Ok(target) = AuditTarget::parse(url.as_str(), policy) else {
                refused_untrusted += 1;
                continue;
            };
            if !seen.insert(target.as_str().to_owned()) {
                continue;
            }
            offered += 1;
            let host_count = per_host.entry(host).or_default();
            if *host_count >= self.max_per_host || candidates.len() >= self.max_links {
                continue;
            }
            *host_count += 1;
            candidates.push(target);
        }

        let checks_truncated = offered > candidates.len();
        let concurrency = budget.max_concurrency.clamp(1, 8);
        let redirect_cap = self.max_redirects.min(budget.max_redirects);
        let deadline = tokio::time::Instant::now() + budget.audit_timeout;

        let (checks, aborted, timed_out) = run_checks(
            candidates,
            concurrency,
            budget.http_timeout,
            redirect_cap,
            policy,
            deadline,
        )
        .await;

        let mut warnings = Vec::new();
        if checks_truncated {
            warnings.push("external link checks truncated at the configured cap".to_owned());
        }
        if timed_out {
            warnings.push(format!(
                "external link checks exceeded the audit timeout of {:?}; retaining {} completed check(s)",
                budget.audit_timeout,
                checks.len()
            ));
        }
        if aborted > 0 {
            warnings.push(format!("{aborted} external link checks aborted"));
        }

        let evidence = ExternalLinksEvidence {
            origin_host: origin_host.to_ascii_lowercase(),
            offered,
            checks,
            refused_untrusted,
            checks_truncated,
        };
        if warnings.is_empty() {
            CollectorOutcome::Captured { data: evidence }
        } else {
            CollectorOutcome::Partial {
                data: evidence,
                warnings,
            }
        }
    }
}

/// Runs the bounded check set until `deadline`, retaining completed checks if
/// the audit-level deadline expires.
async fn run_checks(
    candidates: Vec<AuditTarget>,
    concurrency: usize,
    per_link_timeout: std::time::Duration,
    max_redirects: usize,
    policy: TargetPolicy,
    deadline: tokio::time::Instant,
) -> (Vec<ExternalLinkCheck>, usize, bool) {
    let mut join: tokio::task::JoinSet<ExternalLinkCheck> = tokio::task::JoinSet::new();
    let mut candidate_iter = candidates.into_iter();
    let mut checks = Vec::new();
    let mut aborted = 0usize;
    let mut timed_out = false;

    for _ in 0..concurrency.max(1) {
        launch_next(
            &mut join,
            &mut candidate_iter,
            per_link_timeout,
            max_redirects,
            policy,
        );
    }

    loop {
        match tokio::time::timeout_at(deadline, join.join_next()).await {
            Ok(Some(Ok(check))) => {
                checks.push(check);
                launch_next(
                    &mut join,
                    &mut candidate_iter,
                    per_link_timeout,
                    max_redirects,
                    policy,
                );
            }
            Ok(Some(Err(_join_error))) => {
                aborted += 1;
                launch_next(
                    &mut join,
                    &mut candidate_iter,
                    per_link_timeout,
                    max_redirects,
                    policy,
                );
            }
            Ok(None) => break,
            Err(_elapsed) => {
                timed_out = true;
                join.abort_all();
                while let Some(res) = join.join_next().await {
                    if let Ok(check) = res {
                        checks.push(check);
                    }
                }
                break;
            }
        }
    }

    (checks, aborted, timed_out)
}

/// Spawns the next check task when candidates remain.
fn launch_next(
    join: &mut tokio::task::JoinSet<ExternalLinkCheck>,
    candidate_iter: &mut impl Iterator<Item = AuditTarget>,
    per_link_timeout: std::time::Duration,
    max_redirects: usize,
    policy: TargetPolicy,
) {
    if let Some(target) = candidate_iter.next() {
        join.spawn(async move { check_one(target, per_link_timeout, max_redirects, policy).await });
    }
}

/// Performs one bounded reachability check and classifies the outcome.
async fn check_one(
    target: AuditTarget,
    per_link_timeout: std::time::Duration,
    max_redirects: usize,
    policy: TargetPolicy,
) -> ExternalLinkCheck {
    let original_url = target.as_str().to_owned();
    match tokio::time::timeout(
        per_link_timeout,
        follow_and_check(target, per_link_timeout, max_redirects, policy),
    )
    .await
    {
        Err(_elapsed) => ExternalLinkCheck {
            url: truncate(&original_url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some(format!("exceeded per-link timeout of {per_link_timeout:?}")),
        },
        Ok(outcome) => outcome,
    }
}

/// Resolves DNS with SSRF validation, pins the client, and follows redirects
/// hop-by-hop with [`TargetPolicy`] re-validation on every `Location`.
async fn follow_and_check(
    initial: AuditTarget,
    per_link_timeout: std::time::Duration,
    max_redirects: usize,
    policy: TargetPolicy,
) -> ExternalLinkCheck {
    let initial_url = initial.as_str().to_owned();
    let mut current = initial;

    for hop in 0..=max_redirects {
        let pinned_addrs = match resolve_and_validate(&current, policy).await {
            Ok(addrs) => addrs,
            Err(reason) => {
                return ExternalLinkCheck {
                    url: truncate(&initial_url),
                    status: ExternalLinkStatus::Error,
                    status_code: None,
                    detail: Some(truncate(&format!("refused untrusted target: {reason}"))),
                };
            }
        };
        let Some(host_for_pin) = Url::parse(current.as_str())
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
        else {
            return ExternalLinkCheck {
                url: truncate(&initial_url),
                status: ExternalLinkStatus::Error,
                status_code: None,
                detail: Some("missing target host".to_owned()),
            };
        };
        let client = match build_pinned_client(&host_for_pin, &pinned_addrs, per_link_timeout) {
            Ok(client) => client,
            Err(reason) => {
                return ExternalLinkCheck {
                    url: truncate(&initial_url),
                    status: ExternalLinkStatus::Error,
                    status_code: None,
                    detail: Some(truncate(&reason.to_string())),
                };
            }
        };

        let (status, location, note) = match send_head_or_get(&client, current.as_str()).await {
            Ok(outcome) => outcome,
            Err(check) => return check_with_url(check, &initial_url),
        };

        if is_redirect_status(status) {
            if hop >= max_redirects {
                return classify(
                    &initial_url,
                    status.as_u16(),
                    Some("redirect hop cap reached"),
                );
            }
            let Some(loc) = location else {
                return classify(&initial_url, status.as_u16(), None);
            };
            let next_url = match resolve_redirect_url(current.as_str(), &loc) {
                Ok(url) => url,
                Err(reason) => {
                    return ExternalLinkCheck {
                        url: truncate(&initial_url),
                        status: ExternalLinkStatus::Error,
                        status_code: Some(status.as_u16()),
                        detail: Some(truncate(&format!("invalid redirect: {reason}"))),
                    };
                }
            };
            current = match validate_redirect_hop(next_url.as_str(), policy) {
                Ok(next) => next,
                Err(reason) => {
                    return ExternalLinkCheck {
                        url: truncate(&initial_url),
                        status: ExternalLinkStatus::Error,
                        status_code: Some(status.as_u16()),
                        detail: Some(truncate(&format!(
                            "refused untrusted redirect target: {reason}"
                        ))),
                    };
                }
            };
            continue;
        }

        return classify(&initial_url, status.as_u16(), note);
    }

    ExternalLinkCheck {
        url: truncate(&initial_url),
        status: ExternalLinkStatus::Redirect,
        status_code: None,
        detail: Some("redirect hop cap reached".to_owned()),
    }
}

fn is_untrusted_local_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || matches!(
            lower.rsplit('.').next(),
            Some("localhost" | "local" | "internal")
        )
}

/// Why a redirect hop was refused before it was followed.
#[derive(Debug, thiserror::Error)]
enum RedirectHopError {
    /// The next URL did not parse.
    #[error("{0}")]
    InvalidUrl(#[from] url::ParseError),
    /// The next URL names a local or internal host while only public targets are allowed.
    #[error("redirect target uses a local/internal hostname")]
    LocalHostname,
    /// The next URL failed target validation.
    #[error("{0}")]
    Rejected(#[from] crate::domain::TargetError),
}

fn validate_redirect_hop(
    next_url: &str,
    policy: TargetPolicy,
) -> Result<AuditTarget, RedirectHopError> {
    let mut parsed = Url::parse(next_url)?;
    parsed.set_fragment(None);
    if policy == TargetPolicy::PublicOnly && parsed.host_str().is_some_and(is_untrusted_local_host)
    {
        return Err(RedirectHopError::LocalHostname);
    }
    Ok(AuditTarget::parse(parsed.as_str(), policy)?)
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn check_with_url(mut check: ExternalLinkCheck, url: &str) -> ExternalLinkCheck {
    check.url = truncate(url);
    check
}

/// Sends HEAD and falls back to a bounded GET when HEAD is not supported.
///
/// The GET fallback never retains the body: the response is dropped after the
/// status and `Location` header are read, cancelling any remaining download.
async fn send_head_or_get(
    client: &reqwest::Client,
    url: &str,
) -> Result<(StatusCode, Option<String>, Option<&'static str>), ExternalLinkCheck> {
    match client.head(url).send().await {
        Ok(response) => {
            let status = response.status();
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            drop(response);
            if matches!(status.as_u16(), 405 | 501) {
                return send_get_status_only(client, url).await;
            }
            Ok((status, location, None))
        }
        Err(error) if error.is_timeout() => Err(ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some("request timed out".to_owned()),
        }),
        Err(error) => Err(ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Error,
            status_code: None,
            detail: Some(bounded_error_detail(&error)),
        }),
    }
}

/// GET variant that reads only the status and `Location`, dropping the body unread.
async fn send_get_status_only(
    client: &reqwest::Client,
    url: &str,
) -> Result<(StatusCode, Option<String>, Option<&'static str>), ExternalLinkCheck> {
    match client.get(url).send().await {
        Ok(response) => {
            let status = response.status();
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            drop(response);
            Ok((status, location, Some("HEAD unsupported; GET status used")))
        }
        Err(error) if error.is_timeout() => Err(ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some("GET fallback timed out".to_owned()),
        }),
        Err(error) => Err(ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Error,
            status_code: None,
            detail: Some(bounded_error_detail(&error)),
        }),
    }
}

/// Classifies a final HTTP status code into a reachability status.
fn classify(url: &str, status: u16, note: Option<&str>) -> ExternalLinkCheck {
    let kind = match status {
        200..=299 => ExternalLinkStatus::Success,
        300..=399 => ExternalLinkStatus::Redirect,
        400..=499 => ExternalLinkStatus::ClientError,
        _ => ExternalLinkStatus::ServerError,
    };
    ExternalLinkCheck {
        url: truncate(url),
        status: kind,
        status_code: Some(status),
        detail: note.map(str::to_owned),
    }
}

/// Reduces a transport error to a bounded, payload-free detail string.
fn bounded_error_detail(error: &reqwest::Error) -> String {
    let kind = if error.is_connect() {
        "connection failed"
    } else if error.is_request() {
        "request error"
    } else {
        "transport error"
    };
    truncate(&format!("{kind}: {error}"))
}

/// Trims a string to the retained detail bound.
fn truncate(value: &str) -> String {
    let mut out: String = value.chars().take(MAX_DETAIL_CHARS).collect();
    if value.chars().count() > MAX_DETAIL_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn classifies_status_codes() {
        assert_eq!(
            classify("https://a.example/x", 200, None).status,
            ExternalLinkStatus::Success
        );
        assert_eq!(
            classify("https://a.example/x", 301, None).status,
            ExternalLinkStatus::Redirect
        );
        assert_eq!(
            classify("https://a.example/x", 404, None).status,
            ExternalLinkStatus::ClientError
        );
        assert_eq!(
            classify("https://a.example/x", 503, None).status,
            ExternalLinkStatus::ServerError
        );
    }

    #[test]
    fn truncates_long_urls_and_details() {
        let long = format!("https://a.example/{}", "x".repeat(500));
        let out = truncate(&long);
        assert!(out.chars().count() <= MAX_DETAIL_CHARS + 1);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn refuses_private_and_loopback_redirect_hops_under_public_only() {
        assert!(validate_redirect_hop("http://127.0.0.1/admin", TargetPolicy::PublicOnly).is_err());
        assert!(
            validate_redirect_hop(
                "http://169.254.169.254/latest/meta-data/",
                TargetPolicy::PublicOnly
            )
            .is_err()
        );
        assert!(
            validate_redirect_hop("http://localhost/secret", TargetPolicy::PublicOnly).is_err()
        );
        assert!(
            validate_redirect_hop("https://other.example/ok", TargetPolicy::PublicOnly).is_ok()
        );
    }

    #[tokio::test]
    async fn refuses_ssrf_targets_under_public_only_before_connecting() {
        let collector = ExternalLinkCollector::default();
        let budget = ExecutionBudget::default();
        let hrefs = vec![
            "http://127.0.0.1:8080/admin".to_owned(),
            "http://169.254.169.254/latest/meta-data/".to_owned(),
            "http://[::1]/internal".to_owned(),
            "http://localhost/local".to_owned(),
            "file:///etc/passwd".to_owned(),
        ];
        let outcome = collector
            .check_links_with_policy("origin.example", hrefs, &budget, TargetPolicy::PublicOnly)
            .await;
        let CollectorOutcome::Captured { data } = outcome else {
            panic!("expected Captured outcome, got {outcome:?}");
        };
        assert_eq!(data.refused_untrusted, 5);
        assert_eq!(data.offered, 0);
        assert_eq!(data.checks.len(), 0);
    }

    #[tokio::test]
    async fn retains_completed_checks_when_audit_budget_expires() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/slow" {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let collector = ExternalLinkCollector::default();
        let budget = ExecutionBudget {
            audit_timeout: std::time::Duration::from_millis(250),
            http_timeout: std::time::Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 1024,
            max_concurrency: 2,
        };
        let hrefs = vec![format!("http://{addr}/fast"), format!("http://{addr}/slow")];
        let outcome = collector
            .check_links_with_policy("origin.example", hrefs, &budget, TargetPolicy::AllowPrivate)
            .await;
        let CollectorOutcome::Partial { data, warnings } = outcome else {
            panic!("expected Partial outcome on audit timeout, got {outcome:?}");
        };
        assert_ne!(warnings.len(), 0);
        assert!(
            data.checks
                .iter()
                .any(|c| c.url.ends_with("/fast") && c.status == ExternalLinkStatus::Success),
            "expected completed /fast check to be retained, got {:?}",
            data.checks
        );
    }

    #[tokio::test]
    async fn filters_dedupes_and_caps_candidates() {
        // Candidate selection is deterministic and pure; the targets use the
        // reserved `.example` TLD, so checks fail fast as transport errors —
        // the candidate bookkeeping is what is under test.
        let collector = ExternalLinkCollector {
            max_links: 2,
            max_per_host: 1,
            max_redirects: 1,
        };
        let budget = ExecutionBudget {
            audit_timeout: std::time::Duration::from_secs(5),
            http_timeout: std::time::Duration::from_millis(200),
            max_redirects: 1,
            max_response_bytes: 1024,
            max_concurrency: 2,
        };
        let hrefs = vec![
            "https://one.example/a".to_owned(),
            "https://one.example/b".to_owned(),
            "https://two.example/c#frag".to_owned(),
            "https://two.example/c".to_owned(),
            "https://three.example/d".to_owned(),
            "ftp://four.example/e".to_owned(),
            "not-a-url".to_owned(),
            "/relative".to_owned(),
        ];
        let outcome = collector
            .check_links("origin.example", hrefs, &budget)
            .await;
        let (CollectorOutcome::Partial { data, .. } | CollectorOutcome::Captured { data }) =
            &outcome
        else {
            panic!("expected captured/partial outcome, got {outcome:?}");
        };
        // one.example/a and two.example/c pass the per-host cap of 1; the
        // duplicate (fragment-stripped) and one.example/b are deduped/capped;
        // the global cap of 2 truncates three.example/d. Only the ftp URL is
        // refused as untrusted; the relative and unparseable references are
        // internal by construction, not external.
        assert_eq!(data.refused_untrusted, 1);
        assert_eq!(data.checks.len(), 2);
        assert!(data.checks_truncated);
        assert_eq!(data.offered, 4, "offered={}", data.offered);
        assert!(
            data.checks
                .iter()
                .all(|c| c.url.contains("one.example") || c.url.contains("two.example"))
        );
    }
}
