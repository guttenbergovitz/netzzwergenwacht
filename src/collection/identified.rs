//! Bounded `GET` requests made with an identity, for access control probes (ADR 0051).
//!
//! Kept apart from the anonymous collector so that no audit can send a credential. A client is
//! bound to one origin, never follows a redirect and refuses a request to any other origin.

use reqwest::header::{HeaderName, HeaderValue};

use super::{
    build_pinned_client, decode_body_encoding, decode_body_text, format_error_chain,
    is_stale_pooled_connection, read_bounded_body, resolve_and_validate, strip_ipv6_brackets,
};
use crate::domain::{AuditTarget, ExecutionBudget, HttpHeader, Origin, TargetPolicy};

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
        Ok(IdentifiedResponse {
            status,
            body_bytes: body.len(),
            body_truncated: raw_truncated || decoded_truncated,
            body_text: decode_body_text(&body, &headers),
        })
    }
}
