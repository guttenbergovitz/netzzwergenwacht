//! Bounded Lighthouse subprocess adapter.
//!
//! Invokes the `lighthouse` CLI in headless mode with an explicit timeout and
//! parses its JSON report into typed [`LighthouseMetrics`].
//!
//! **Target policy boundary:** before spawning `lighthouse`, the target host is
//! resolved and validated with `collection::resolve_and_validate`, and
//! `PublicOnly` passes `--host-resolver-rules` blocking `localhost`, `*.localhost`,
//! `*.local`, `*.internal`, `*.home.arpa` and `*.corp`, plus WebRTC non-proxied
//! UDP and background-networking restrictions. Subresources fetched inside
//! Lighthouse's Chromium process are **not** routed through a DNS-pinning egress
//! proxy, so literal private IP addresses or DNS names resolving to private IPs
//! are not blocked by `--host-resolver-rules`. See `README.md#known-limitations`.

use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;

use crate::adapters::{AdapterError, run_bounded_command};
use crate::domain::{
    AuditTarget, CollectorOutcome, LighthouseMetrics, Measurement, MeasurementUnit, TargetPolicy,
};

/// Builds the `--chrome-flags` string for headless Lighthouse execution.
#[must_use]
pub fn build_lighthouse_chrome_flags(policy: TargetPolicy, allow_unsafe_sandbox: bool) -> String {
    let mut chrome_flags = "--headless --disable-gpu --disable-background-networking --disable-component-update --disable-extensions --force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned();
    if matches!(policy, TargetPolicy::PublicOnly) {
        chrome_flags.push_str(
            " --host-resolver-rules=\"MAP localhost ~NOTFOUND, MAP *.localhost ~NOTFOUND, MAP *.local ~NOTFOUND, MAP *.internal ~NOTFOUND, MAP *.home.arpa ~NOTFOUND, MAP *.corp ~NOTFOUND\"",
        );
    }
    if allow_unsafe_sandbox {
        chrome_flags.push_str(" --no-sandbox");
    }
    chrome_flags
}

/// Runs `lighthouse` against `target` within `timeout` using [`TargetPolicy::PublicOnly`].
///
/// If the `lighthouse` binary is not installed, returns [`CollectorOutcome::Unavailable`]
/// with a clear diagnostic rather than aborting the entire audit.
pub async fn run_lighthouse(
    target: &AuditTarget,
    timeout: Duration,
) -> CollectorOutcome<LighthouseMetrics> {
    run_lighthouse_with_policy(target, timeout, TargetPolicy::PublicOnly).await
}

/// Runs `lighthouse` against `target` within `timeout` while applying `policy`.
pub async fn run_lighthouse_with_policy(
    target: &AuditTarget,
    timeout: Duration,
    policy: TargetPolicy,
) -> CollectorOutcome<LighthouseMetrics> {
    if let Err(err) = crate::collection::resolve_and_validate(target, policy).await {
        return CollectorOutcome::Skipped {
            reason: format!("target rejected by TargetPolicy before running lighthouse: {err}"),
        };
    }
    run_lighthouse_with_bin("lighthouse", target, timeout, policy).await
}

async fn run_lighthouse_with_bin(
    bin: &str,
    target: &AuditTarget,
    timeout: Duration,
    policy: TargetPolicy,
) -> CollectorOutcome<LighthouseMetrics> {
    let allow_unsafe = std::env::var("NZW_ALLOW_UNSAFE_BROWSER_SANDBOX").as_deref() == Ok("1");
    let chrome_flags = build_lighthouse_chrome_flags(policy, allow_unsafe);

    let mut cmd = Command::new(bin);
    cmd.arg(target.as_str())
        .arg("--output=json")
        .arg("--output-path=stdout")
        .arg("--quiet")
        .arg(format!("--chrome-flags={chrome_flags}"));

    let stdout = match run_bounded_command("lighthouse", &mut cmd, timeout).await {
        Ok(out) => out,
        Err(error) if error.is_instrument_unavailable() => {
            return CollectorOutcome::Unavailable {
                reason: error.to_string(),
            };
        }
        Err(error) => {
            return CollectorOutcome::Failed {
                error: error.to_string(),
            };
        }
    };

    match parse_lighthouse_json(&stdout) {
        Ok(metrics) => CollectorOutcome::Captured { data: metrics },
        Err(error) => CollectorOutcome::Failed {
            error: error.to_string(),
        },
    }
}

/// Parses raw Lighthouse JSON output into typed [`LighthouseMetrics`].
///
/// # Errors
///
/// Returns an [`AdapterError`] if the payload is not valid JSON or lacks a
/// `lighthouseVersion` string.
pub fn parse_lighthouse_json(raw: &str) -> Result<LighthouseMetrics, AdapterError> {
    let root: Value = serde_json::from_str(raw).map_err(|source| AdapterError::InvalidJson {
        tool: "Lighthouse",
        source,
    })?;

    let version = root
        .get("lighthouseVersion")
        .and_then(Value::as_str)
        .ok_or(AdapterError::MalformedJson {
            tool: "Lighthouse",
            detail: "missing `lighthouseVersion`",
        })?
        .to_owned();

    let audits = root.get("audits");
    let lcp_ms = extract_ms_audit(audits, "largest-contentful-paint");
    let fcp_ms = extract_ms_audit(audits, "first-contentful-paint");
    let tbt_ms = extract_ms_audit(audits, "total-blocking-time");
    let cls_milli = extract_cls_milli(audits);

    let performance_score = root
        .pointer("/categories/performance/score")
        .and_then(Value::as_f64)
        .and_then(|s| {
            let pct = (s * 100.0).round();
            if (0.0..=100.0).contains(&pct) {
                #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "Percentage is checked to lie within 0.0..=100.0 immediately before the cast")]
                Some(pct as u8)
            } else {
                None
            }
        });

    let provenance = Some(crate::domain::MeasurementProvenance {
        viewport: root
            .pointer("/configSettings/formFactor")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        throttling_profile: root
            .pointer("/configSettings/throttlingMethod")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        origin: Some("lab".to_owned()),
        captured_at: root
            .get("fetchTime")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    });

    Ok(LighthouseMetrics {
        lighthouse_version: version,
        lcp_ms,
        cls_milli,
        fcp_ms,
        tbt_ms,
        performance_score,
        provenance,
    })
}

fn extract_ms_audit(audits: Option<&Value>, key: &str) -> Measurement<u64> {
    let Some(val) = audits
        .and_then(|a| a.get(key))
        .and_then(|item| item.get("numericValue"))
        .and_then(Value::as_f64)
    else {
        return Measurement::Unavailable {
            reason: format!("Lighthouse audit `{key}` numericValue absent"),
        };
    };

    if val.is_finite() && val >= 0.0 {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "Lighthouse millisecond metric is checked finite and non-negative and rounded to an integer before conversion"
        )]
        let rounded = val.round() as u64;
        Measurement::Measured {
            value: rounded,
            unit: MeasurementUnit::Milliseconds,
        }
    } else {
        Measurement::Failed {
            error: format!("Lighthouse audit `{key}` returned non-finite or negative value"),
        }
    }
}

fn extract_cls_milli(audits: Option<&Value>) -> Measurement<u64> {
    let Some(val) = audits
        .and_then(|a| a.get("cumulative-layout-shift"))
        .and_then(|item| item.get("numericValue"))
        .and_then(Value::as_f64)
    else {
        return Measurement::Unavailable {
            reason: "Lighthouse audit `cumulative-layout-shift` numericValue absent".to_owned(),
        };
    };

    if val.is_finite() && val >= 0.0 {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "Lighthouse fractional-second metric is checked finite and non-negative and scaled and rounded before conversion"
        )]
        let milli = (val * 1000.0).round() as u64;
        Measurement::Measured {
            value: milli,
            unit: MeasurementUnit::Count,
        }
    } else {
        Measurement::Failed {
            error: "Lighthouse CLS returned non-finite or negative value".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lighthouse_json_fixture() {
        let fixture = r#"{
            "lighthouseVersion": "12.2.0",
            "categories": {
                "performance": { "score": 0.92 }
            },
            "audits": {
                "largest-contentful-paint": { "numericValue": 1840.4 },
                "cumulative-layout-shift": { "numericValue": 0.045 },
                "first-contentful-paint": { "numericValue": 910.2 },
                "total-blocking-time": { "numericValue": 45.0 }
            }
        }"#;

        let metrics = parse_lighthouse_json(fixture).unwrap();
        assert_eq!(metrics.lighthouse_version, "12.2.0");
        assert_eq!(metrics.performance_score, Some(92));
        assert_eq!(
            metrics.lcp_ms,
            Measurement::Measured {
                value: 1840,
                unit: MeasurementUnit::Milliseconds
            }
        );
        assert_eq!(
            metrics.cls_milli,
            Measurement::Measured {
                value: 45,
                unit: MeasurementUnit::Count
            }
        );
    }

    #[test]
    fn missing_audits_are_recorded_as_unavailable_not_zero() {
        let fixture = r#"{ "lighthouseVersion": "12.2.0", "audits": {} }"#;
        let metrics = parse_lighthouse_json(fixture).unwrap();
        assert!(matches!(metrics.lcp_ms, Measurement::Unavailable { .. }));
        assert!(matches!(metrics.cls_milli, Measurement::Unavailable { .. }));
    }

    #[test]
    fn public_only_lighthouse_flags_block_localhost_and_keep_sandbox() {
        let flags = build_lighthouse_chrome_flags(TargetPolicy::PublicOnly, false);
        assert!(flags.contains("MAP localhost ~NOTFOUND"));
        assert!(!flags.contains("--no-sandbox"));

        let local_flags = build_lighthouse_chrome_flags(TargetPolicy::AllowPrivate, false);
        assert!(!local_flags.contains("NOTFOUND"));
    }
}

#[cfg(test)]
mod unavailable_tests {
    use super::*;

    #[tokio::test]
    async fn public_only_rejects_loopback_target_and_blocks_internal_suffixes() {
        let flags = build_lighthouse_chrome_flags(TargetPolicy::PublicOnly, false);
        assert!(flags.contains("*.localhost ~NOTFOUND"));
        assert!(flags.contains("*.internal ~NOTFOUND"));
        assert!(flags.contains("*.home.arpa ~NOTFOUND"));
        assert!(flags.contains("*.corp ~NOTFOUND"));
        assert!(flags.contains("disable_non_proxied_udp"));

        let target = AuditTarget::parse("http://127.0.0.1:8080/", TargetPolicy::AllowPrivate)
            .expect("valid target");
        let outcome =
            run_lighthouse_with_policy(&target, Duration::from_secs(2), TargetPolicy::PublicOnly)
                .await;
        assert!(matches!(outcome, CollectorOutcome::Skipped { .. }));
    }

    #[tokio::test]
    async fn missing_lighthouse_binary_is_unavailable_not_failed() {
        let target = AuditTarget::parse(
            "https://example.com/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .expect("valid target");
        let outcome = run_lighthouse_with_bin(
            "/nonexistent/nzw-missing-lighthouse-bin",
            &target,
            Duration::from_secs(2),
            TargetPolicy::PublicOnly,
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
    }
}
