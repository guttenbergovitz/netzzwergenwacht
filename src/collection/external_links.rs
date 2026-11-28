//! Opt-in third-party external link reachability checks (ADR 0033).
//!
//! Invoked only when the operator enables `external_link_checks` in policy.
//! External links are verified with HEAD (bounded GET fallback), classified as
//! third-party reachability evidence, and never recursed into. Without the
//! flag the CLI does not call this module at all: no third-party request is
//! made and the analysis rule renders the check as skipped.

use std::collections::BTreeSet;

use url::Url;

use crate::domain::{
    CollectorOutcome, ExecutionBudget, ExternalLinkCheck, ExternalLinkStatus, ExternalLinksEvidence,
};

use super::USER_AGENT;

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
    /// Checks external `http(s)` links from `hrefs`, bounded by `budget`.
    ///
    /// Links are external when their host differs from `origin_host` (compared
    /// case-insensitively). Candidates are deduplicated, fragment-stripped,
    /// per-host capped, and globally capped; unmet unique candidates are
    /// reported via `checks_truncated`, never silently dropped.
    pub async fn check_links<I>(
        &self,
        origin_host: &str,
        hrefs: I,
        budget: &ExecutionBudget,
    ) -> CollectorOutcome<ExternalLinksEvidence>
    where
        I: IntoIterator<Item = String>,
    {
        let mut refused_untrusted = 0usize;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut per_host: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut candidates: Vec<String> = Vec::new();
        let mut offered = 0usize;

        for href in hrefs {
            let Ok(mut url) = Url::parse(&href) else {
                // Not an absolute URL: relative or same-document references are
                // internal by construction, simply not external.
                continue;
            };
            if !matches!(url.scheme(), "http" | "https") {
                refused_untrusted += 1;
                continue;
            }
            url.set_fragment(None);
            let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if host.is_empty() || host.eq_ignore_ascii_case(origin_host) {
                continue;
            }
            if !seen.insert(url.as_str().to_owned()) {
                continue;
            }
            offered += 1;
            let key = String::from(url);
            let host_count = per_host.entry(host).or_default();
            if *host_count >= self.max_per_host || candidates.len() >= self.max_links {
                continue;
            }
            *host_count += 1;
            candidates.push(key);
        }

        let checks_truncated = offered > candidates.len();

        let client = match reqwest::Client::builder()
            .no_proxy()
            .timeout(budget.http_timeout)
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::limited(self.max_redirects))
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                return CollectorOutcome::Failed {
                    error: format!("failed to build external link client: {error}"),
                };
            }
        };

        let concurrency = budget.max_concurrency.clamp(1, 8);
        let (mut checks, aborted) = match tokio::time::timeout(
            budget.audit_timeout,
            run_checks(&client, candidates, concurrency, budget.http_timeout),
        )
        .await
        {
            Ok((checks, aborted)) => (checks, aborted),
            Err(_elapsed) => {
                return CollectorOutcome::Partial {
                    data: ExternalLinksEvidence {
                        origin_host: origin_host.to_ascii_lowercase(),
                        offered,
                        checks: Vec::new(),
                        refused_untrusted,
                        checks_truncated,
                    },
                    warnings: vec![format!(
                        "external link checks exceeded the audit timeout of {:?}",
                        budget.audit_timeout
                    )],
                };
            }
        };

        let mut warnings = Vec::new();
        if checks_truncated {
            warnings.push("external link checks truncated at the configured cap".to_owned());
        }
        if aborted > 0 {
            warnings.push(format!("{aborted} external link checks aborted"));
        }
        let evidence = ExternalLinksEvidence {
            origin_host: origin_host.to_ascii_lowercase(),
            offered,
            checks: std::mem::take(&mut checks),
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

/// Runs the bounded check set, returning completed checks and an abort count.
async fn run_checks(
    client: &reqwest::Client,
    candidates: Vec<String>,
    concurrency: usize,
    per_link_timeout: std::time::Duration,
) -> (Vec<ExternalLinkCheck>, usize) {
    let mut join: tokio::task::JoinSet<ExternalLinkCheck> = tokio::task::JoinSet::new();
    let mut candidate_iter = candidates.into_iter();
    let mut checks = Vec::new();
    let mut aborted = 0usize;

    for _ in 0..concurrency.max(1) {
        launch_next(&mut join, &mut candidate_iter, client, per_link_timeout);
    }
    while let Some(result) = join.join_next().await {
        match result {
            Ok(check) => checks.push(check),
            Err(_join_error) => aborted += 1,
        }
        launch_next(&mut join, &mut candidate_iter, client, per_link_timeout);
    }
    (checks, aborted)
}

/// Spawns the next check task when candidates remain.
fn launch_next(
    join: &mut tokio::task::JoinSet<ExternalLinkCheck>,
    candidate_iter: &mut impl Iterator<Item = String>,
    client: &reqwest::Client,
    per_link_timeout: std::time::Duration,
) {
    if let Some(url) = candidate_iter.next() {
        let client = client.clone();
        join.spawn(async move { check_one(&client, url, per_link_timeout).await });
    }
}

/// Performs one bounded reachability check and classifies the outcome.
async fn check_one(
    client: &reqwest::Client,
    url: String,
    per_link_timeout: std::time::Duration,
) -> ExternalLinkCheck {
    match tokio::time::timeout(per_link_timeout, head_or_get(client, &url)).await {
        Err(_elapsed) => ExternalLinkCheck {
            url: truncate(&url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some(format!("exceeded per-link timeout of {per_link_timeout:?}")),
        },
        Ok(outcome) => outcome,
    }
}

/// Sends HEAD and falls back to a bounded GET when HEAD is not supported.
///
/// The GET fallback never retains the body: the response is dropped after the
/// status is read, which cancels the download.
async fn head_or_get(client: &reqwest::Client, url: &str) -> ExternalLinkCheck {
    match client.head(url).send().await {
        Ok(response) => {
            let status = response.status();
            drop(response);
            if matches!(status.as_u16(), 405 | 501) {
                return get_status_only(client, url).await;
            }
            classify(url, status.as_u16(), None)
        }
        Err(error) if error.is_timeout() => ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some("request timed out".to_owned()),
        },
        Err(error) => ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Error,
            status_code: None,
            detail: Some(bounded_error_detail(&error)),
        },
    }
}

/// GET variant that reads only the status, dropping the body unread.
async fn get_status_only(client: &reqwest::Client, url: &str) -> ExternalLinkCheck {
    match client.get(url).send().await {
        Ok(response) => {
            let status = response.status();
            drop(response);
            classify(
                url,
                status.as_u16(),
                Some("HEAD unsupported; GET status used"),
            )
        }
        Err(error) if error.is_timeout() => ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Timeout,
            status_code: None,
            detail: Some("GET fallback timed out".to_owned()),
        },
        Err(error) => ExternalLinkCheck {
            url: truncate(url),
            status: ExternalLinkStatus::Error,
            status_code: None,
            detail: Some(bounded_error_detail(&error)),
        },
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
