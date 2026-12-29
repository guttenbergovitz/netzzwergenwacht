//! Bounded `GET` requests made with an identity, for access control probes (ADR 0051).
//!
//! Kept apart from the anonymous collector so that no audit can send a credential. A client is
//! bound to one origin, never follows a redirect and refuses a request to any other origin.

use reqwest::header::{HeaderName, HeaderValue};

use super::{
    RefusalKind, build_pinned_client, classify_http_refusal, decode_body_encoding,
    decode_body_text, format_error_chain, is_stale_pooled_connection, parse_retry_after_secs,
    read_bounded_body, resolve_and_validate, strip_ipv6_brackets,
};
use crate::domain::{AuditTarget, ExecutionBudget, HttpHeader, Origin, TargetPolicy};

/// Throttling or anti-automation challenge observed on an answer. Never a refusal of the resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThrottleSignal {
    /// Ordinary application answer.
    None,
    /// Rate limit (`429`, or `503`/`403` carrying limit signals).
    RateLimited,
    /// WAF or browser-interstitial challenge rather than application content.
    Challenged,
}

/// HTTP client pinned to the validated addresses of one origin.
pub(crate) struct IdentifiedClient {
    client: reqwest::Client,
    origin: Origin,
    max_response_bytes: usize,
}

/// The part of an answer a probe needs. The caller drops the body after looking for its markers.
pub(crate) struct IdentifiedResponse {
    pub(crate) status: u16,
    pub(crate) body_bytes: usize,
    pub(crate) body_truncated: bool,
    pub(crate) body_text: String,
    pub(crate) redirect_location: Option<String>,
    pub(crate) throttle: ThrottleSignal,
    pub(crate) retry_after_secs: Option<u64>,
}

impl IdentifiedClient {
    /// Resolves `origin` once under `policy` and pins the client to the result.
    pub(crate) async fn resolve(
        origin: &AuditTarget,
        budget: &ExecutionBudget,
        policy: TargetPolicy,
    ) -> Result<Self, String> {
        let addrs = resolve_and_validate(origin, policy)
            .await
            .map_err(|err| err.to_string())?;
        let host = strip_ipv6_brackets(origin.host());
        let client = build_pinned_client(host, &addrs, budget.http_timeout)
            .map_err(|err| err.to_string())?;
        Ok(Self {
            client,
            origin: Origin::from_target(origin),
            max_response_bytes: budget.max_response_bytes,
        })
    }

    /// Sends one `GET`, with `credential` when the request is made as an identity.
    pub(crate) async fn get(
        &self,
        target: &AuditTarget,
        credential: Option<(&HeaderName, &HeaderValue)>,
    ) -> Result<IdentifiedResponse, String> {
        if Origin::from_target(target) != self.origin {
            return Err("the request leaves the origin in scope".to_owned());
        }
        let send = || {
            let request = self.client.get(target.as_str());
            match credential {
                Some((name, value)) => request.header(name, value),
                None => request,
            }
            .send()
        };
        let mut response = match send().await {
            Err(err) if is_stale_pooled_connection(&err) => send().await,
            other => other,
        }
        .map_err(|err| format_error_chain(&err.without_url()))?;

        let status = response.status().as_u16();
        let headers: Vec<HttpHeader> = response
            .headers()
            .iter()
            .map(|(name, value)| HttpHeader {
                name: name.as_str().to_owned(),
                value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
            })
            .collect();
        let (raw, raw_truncated) = read_bounded_body(&mut response, self.max_response_bytes)
            .await
            .map_err(|_| "failed reading the response body".to_owned())?;
        let (body, decoded_truncated) =
            decode_body_encoding(&raw, &headers, target.as_str(), self.max_response_bytes);
        let body_text = decode_body_text(&body, &headers);
        let redirect_location = headers
            .iter()
            .find(|h| h.name == "location")
            .map(|h| h.value.clone());
        let has_header = |name: &str| {
            headers
                .iter()
                .find(|h| h.name == name)
                .map(|h| h.value.as_str())
        };
        let retry_after_secs = has_header("retry-after").and_then(parse_retry_after_secs);
        let retry_after = retry_after_secs.is_some();
        let remaining_zero = has_header("x-ratelimit-remaining").is_some_and(|v| v.trim() == "0");
        let rate_limited = status == 429
            || (status == 503 && retry_after)
            || (remaining_zero && matches!(status, 403 | 429));
        let cf_challenge = has_header("cf-mitigated")
            .is_some_and(|v| v.to_ascii_lowercase().contains("challenge"));
        let waf_challenge = matches!(
            classify_http_refusal(status, &headers, &body_text),
            Some(RefusalKind::WafChallenge)
        );
        let throttle = if rate_limited {
            ThrottleSignal::RateLimited
        } else if cf_challenge || waf_challenge {
            ThrottleSignal::Challenged
        } else {
            ThrottleSignal::None
        };
        Ok(IdentifiedResponse {
            status,
            body_bytes: body.len(),
            body_truncated: raw_truncated || decoded_truncated,
            body_text,
            redirect_location,
            throttle,
            retry_after_secs,
        })
    }
}
