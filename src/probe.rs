//! Active access control probes (ADR 0051).
//!
//! A probe asks whether one identity can read a resource that its operator declared to belong to
//! another. [`plan`] validates the file that is the scope, [`mod@evaluate`] draws the conclusion from
//! recorded exchanges without any I/O, and [`run()`] sends the requests in between.
//!
//! Nothing else in the engine starts a probe: audits, crawls, patrols and the MCP server stay
//! anonymous.

pub mod evaluate;
pub mod plan;

use std::time::Duration;

use serde::Serialize;
use tokio::time::Instant;
use url::Url;

use crate::brigade::DwarfId;
use crate::collection::identified::{IdentifiedClient, IdentifiedResponse, ThrottleSignal};
use crate::domain::{
    AnalyserResult, AuditTarget, CheckStatus, Confidence, EvidenceLevel, EvidenceRef,
    EvidenceSource, ExecutionBudget, Finding, FindingCategory, FindingFingerprint, FindingKind,
    Origin, RuleId, Severity, TargetPolicy,
};
use evaluate::{
    Actor, InconclusiveReason, MarkerObservation, ProbeAnswer, ProbeExchange, ProbeOutcome,
    ProbeStep, ThrottleObservation, controls_hold, evaluate,
};
use plan::{Credentials, Probe, ProbePlan};

const RULE_CROSS_IDENTITY_READ: &str = "sec.access.cross_identity_read";

const RULE_ANONYMOUS_READ: &str = "sec.access.anonymous_read";

/// Version of the JSON shape of [`ProbeReport`].
pub const PROBE_REPORT_SCHEMA_VERSION: u32 = 1;

/// The result of every probe in a file.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    /// Version of this report shape.
    pub schema_version: u32,
    /// The origin that was probed.
    pub origin: String,
    /// One entry per probe, in the order of the file.
    pub probes: Vec<ProbeResult>,
    /// The same outcomes as findings and checks, in the shape every analyser uses.
    pub analyser: AnalyserResult,
}

/// The outcome of one probe and the exchanges it rests on.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    /// Identifier from the file.
    pub id: String,
    /// The conclusion.
    pub outcome: ProbeOutcome,
    /// Exchanges of each pass. A second pass exists only when the first showed a violation.
    pub passes: Vec<Vec<ProbeExchange>>,
}

/// Runs every probe of `plan`, one request at a time.
///
/// `budget.audit_timeout` bounds the whole run. Requests that no longer fit are recorded as failed,
/// which makes their probe inconclusive.
///
/// # Errors
///
/// Returns the reason when the origin cannot be resolved or `policy` refuses its address.
pub async fn run(
    plan: &ProbePlan,
    credentials: &Credentials,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> Result<ProbeReport, String> {
    let deadline = Instant::now() + budget.audit_timeout;
    let addrs = tokio::time::timeout_at(
        deadline,
        crate::collection::resolve_and_validate(plan.origin(), policy),
    )
    .await
    .map_err(|_| "resolving the origin exceeded the time budget".to_owned())?
    .map_err(|err| err.to_string())?;
    if plan.origin().scheme() == crate::domain::TargetScheme::Http
        && !resolved_addrs_are_local(&addrs)
    {
        return Err(
            "a plain http probe origin resolves to a public address; refusing to send credentials              unencrypted (use https)"
                .to_owned(),
        );
    }
    let client = IdentifiedClient::resolve(plan.origin(), &addrs, budget)?;
    let mut runner = Runner {
        client,
        plan,
        credentials,
        deadline,
        throttle_until: None,
    };

    let mut probes = Vec::with_capacity(plan.probes().len());
    let mut analyser = AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        findings: Vec::new(),
        checks: Vec::new(),
    };
    for probe in plan.probes() {
        let result = runner.probe(probe).await;
        record(plan.origin(), &result, &mut analyser);
        probes.push(result);
    }
    Ok(ProbeReport {
        schema_version: PROBE_REPORT_SCHEMA_VERSION,
        origin: Origin::from_target(plan.origin()).canonical_string(),
        probes,
        analyser,
    })
}

struct Runner<'a> {
    client: IdentifiedClient,
    plan: &'a ProbePlan,
    credentials: &'a Credentials,
    deadline: Instant,
    throttle_until: Option<Instant>,
}

impl Runner<'_> {
    async fn probe(&mut self, probe: &Probe) -> ProbeResult {
        let first = self.pass(probe).await;
        let mut outcome = evaluate(&first);
        let mut passes = vec![first];
        if matches!(outcome, ProbeOutcome::Violated { .. }) {
            let second = self.pass(probe).await;
            if evaluate(&second) != outcome {
                outcome = ProbeOutcome::Inconclusive {
                    reason: InconclusiveReason::NotReproduced,
                };
            }
            passes.push(second);
        }
        ProbeResult {
            id: probe.id.clone(),
            outcome,
            passes,
        }
    }

    /// Sends the controls, and the two attempts only when the controls can support a conclusion.
    ///
    /// Stops a pass as soon as an answer is throttled or challenged so no further requests are
    /// sent on a rate limit or an intermediary challenge.
    async fn pass(&mut self, probe: &Probe) -> Vec<ProbeExchange> {
        let mut exchanges = Vec::with_capacity(ProbeStep::ALL.len());
        for step in ProbeStep::CONTROLS {
            let exchange = self.exchange(probe, step).await;
            let interrupted = exchange.throttle() != ThrottleObservation::None;
            exchanges.push(exchange);
            if interrupted {
                return exchanges;
            }
        }
        if controls_hold(&exchanges).is_ok() {
            for step in ProbeStep::ATTEMPTS {
                let exchange = self.exchange(probe, step).await;
                let interrupted = exchange.throttle() != ThrottleObservation::None;
                exchanges.push(exchange);
                if interrupted {
                    return exchanges;
                }
            }
        }
        exchanges
    }

    async fn exchange(&mut self, probe: &Probe, step: ProbeStep) -> ProbeExchange {
        if let Some(allowed_at) = self.throttle_until.filter(|t| *t > Instant::now()) {
            tokio::time::sleep_until(allowed_at.min(self.deadline)).await;
        }
        let (identity, target) = match step {
            ProbeStep::OwnerReadsResource => (Some(&probe.owner), &probe.resource.target),
            ProbeStep::OtherReadsOwnResource => (Some(&probe.other), &probe.other_resource.target),
            ProbeStep::OtherReadsMissingResource => (Some(&probe.other), &probe.missing),
            ProbeStep::OtherReadsResource => (Some(&probe.other), &probe.resource.target),
            ProbeStep::AnonymousReadsResource => (None, &probe.resource.target),
        };
        // A missing credential must not turn a request of an identity into an anonymous one.
        let answer = match identity.map(|name| self.credentials.get(name)) {
            Some(None) => Err("the identity has no credential".to_owned()),
            credential => {
                let request = self.client.get(target, credential.flatten());
                tokio::time::timeout_at(self.deadline, request)
                    .await
                    .unwrap_or_else(|_| Err("the time budget of the run is exhausted".to_owned()))
            }
        };
        if let Ok(response) = &answer
            && response.throttle != ThrottleSignal::None
        {
            let secs = response.retry_after_secs.unwrap_or(5).clamp(1, 30);
            self.throttle_until = Some(Instant::now() + Duration::from_secs(secs));
        }
        ProbeExchange {
            step,
            actor: identity.map_or(Actor::Anonymous, |name| Actor::Identity(name.clone())),
            path: path_of(target),
            answer: answer.map_or_else(
                |error| ProbeAnswer::Failed { error },
                |response| observe(&response, probe, self.plan),
            ),
        }
    }
}

/// Whether a redirect target is on the probe origin under a declared auth path prefix.
fn targets_auth_path(response: &IdentifiedResponse, plan: &ProbePlan) -> bool {
    if !(300..=399).contains(&response.status) || plan.refusal_paths().is_empty() {
        return false;
    }
    let Some(location) = &response.redirect_location else {
        return false;
    };
    let Ok(base) = Url::parse(plan.origin().as_str()) else {
        return false;
    };
    let Ok(resolved) = base.join(location) else {
        return false;
    };
    if resolved.origin().ascii_serialization() != base.origin().ascii_serialization() {
        return false;
    }
    plan.refusal_paths().iter().any(|prefix| {
        resolved
            .path()
            .strip_prefix(prefix.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Reduces a response to what the evidence keeps: neither the body nor a marker survives this.
fn observe(response: &IdentifiedResponse, probe: &Probe, plan: &ProbePlan) -> ProbeAnswer {
    let look_for = |marker: &str| {
        if response.body_text.contains(marker) {
            MarkerObservation::Present
        } else if response.body_truncated {
            MarkerObservation::Unknown
        } else {
            MarkerObservation::Absent
        }
    };
    let refusal_marker = if plan.refusal_markers().is_empty() {
        MarkerObservation::Absent
    } else if plan
        .refusal_markers()
        .iter()
        .any(|marker| response.body_text.contains(marker.as_str()))
    {
        MarkerObservation::Present
    } else if response.body_truncated {
        MarkerObservation::Unknown
    } else {
        MarkerObservation::Absent
    };
    ProbeAnswer::Received {
        status: response.status,
        body_bytes: response.body_bytes,
        owner_marker: look_for(&probe.resource.marker),
        other_marker: look_for(&probe.other_resource.marker),
        redirect_is_auth: targets_auth_path(response, plan),
        refusal_marker,
        throttle: match response.throttle {
            ThrottleSignal::None => ThrottleObservation::None,
            ThrottleSignal::RateLimited => ThrottleObservation::RateLimited,
            ThrottleSignal::Challenged => ThrottleObservation::Challenged,
        },
    }
}

/// The path without its query, which may carry sensitive values.
fn path_of(target: &AuditTarget) -> String {
    let url = target.as_str();
    let end = url.find('?').unwrap_or(url.len());
    let start = url
        .find("://")
        .and_then(|scheme| url[scheme + 3..].find('/').map(|slash| scheme + 3 + slash))
        .unwrap_or(end);
    url[start.min(end)..end].to_owned()
}

/// Adds the checks and findings of one probe.
fn record(origin: &AuditTarget, result: &ProbeResult, analyser: &mut AnalyserResult) {
    let level = EvidenceLevel::Source;
    let exchanges = result.passes.last().map_or(&[][..], Vec::as_slice);
    for (step, rule) in [
        (ProbeStep::OtherReadsResource, RULE_CROSS_IDENTITY_READ),
        (ProbeStep::AnonymousReadsResource, RULE_ANONYMOUS_READ),
    ] {
        let exchange = exchanges.iter().find(|exchange| exchange.step == step);
        let check = match (&result.outcome, exchange) {
            (ProbeOutcome::Violated { readers }, Some(exchange))
                if readers.contains(&exchange.actor) =>
            {
                analyser
                    .findings
                    .push(finding(origin, result, exchange, exchanges, rule));
                CheckStatus::failed(rule, level)
            }
            (ProbeOutcome::Enforced, _) => CheckStatus::passed(rule, level),
            (ProbeOutcome::Violated { .. }, Some(exchange)) if exchange.refused() => {
                CheckStatus::passed(rule, level)
            }
            (ProbeOutcome::Violated { .. }, _) => CheckStatus::unavailable(
                rule,
                level,
                format!(
                    "probe {}: {}",
                    result.id,
                    InconclusiveReason::AnswerNotClear
                ),
            ),
            (ProbeOutcome::Inconclusive { reason }, _) => {
                CheckStatus::unavailable(rule, level, format!("probe {}: {reason}", result.id))
            }
        };
        analyser.checks.push(check);
    }
}

fn finding(
    origin: &AuditTarget,
    result: &ProbeResult,
    read: &ProbeExchange,
    exchanges: &[ProbeExchange],
    rule: &'static str,
) -> Finding {
    let rule_id = RuleId::new(rule);
    Finding {
        fingerprint: FindingFingerprint::compute(origin.host(), &rule_id, &result.id),
        rule_id,
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::High,
        confidence: Confidence::High,
        title: format!("{} can read a resource of another identity", read.actor),
        summary: format!(
            "Probe {}: {} received {} with the content that the probe file declares to belong to \
             another identity. The controls held and a second pass gave the same result.",
            result.id, read.actor, read.path
        ),
        evidence_refs: exchanges
            .iter()
            .map(|exchange| EvidenceRef::new(EvidenceSource::ProbeExchange, exchange.to_string()))
            .collect(),
        remediation: Some(
            "Check on the server, for every request, that the caller may read the requested object."
                .to_owned(),
        ),
    }
}

/// Addresses from DNS are local only when every resolved address is loopback or private.
fn resolved_addrs_are_local(addrs: &[std::net::SocketAddr]) -> bool {
    !addrs.is_empty()
        && addrs
            .iter()
            .all(|addr| crate::domain::is_forbidden_ip(addr.ip()))
}

/// Budget of a probe run: a shorter per-request wait and a 2 MiB cap per response body.
#[must_use]
pub fn default_budget() -> ExecutionBudget {
    ExecutionBudget {
        http_timeout: Duration::from_secs(15),
        max_response_bytes: 2 * 1024 * 1024,
        ..ExecutionBudget::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_http_addrs_require_all_private_or_loopback() {
        let local_only = [
            "127.0.0.1:80".parse().unwrap(),
            "10.0.0.5:80".parse().unwrap(),
        ];
        assert!(resolved_addrs_are_local(&local_only));
        let mixed = [
            "127.0.0.1:80".parse().unwrap(),
            "93.184.216.34:80".parse().unwrap(),
        ];
        assert!(!resolved_addrs_are_local(&mixed));
        assert!(!resolved_addrs_are_local(&[]));
    }

    #[test]
    fn the_recorded_path_has_no_origin_and_no_query() {
        for (url, path) in [
            ("https://example.org/a/b?token=x", "/a/b"),
            ("https://example.org/a?next=/b", "/a"),
            ("https://example.org", "/"),
        ] {
            let target = AuditTarget::parse(url, TargetPolicy::PublicOnly).unwrap();
            assert_eq!(path_of(&target), path);
        }
    }
}
