//! Bounded `axe-core` subprocess adapter.
//!
//! Invokes the `@axe-core/cli` (`axe`) binary in headless mode with an explicit
//! timeout and parses its JSON report into typed [`AxeEvidence`].
//!
//! **Target policy boundary:** before spawning `axe`, the target host is
//! resolved and validated with `collection::resolve_and_validate`.
//! Subresources subsequently fetched by `@axe-core/cli`'s internal browser are
//! not routed through an egress proxy with DNS pinning; treat `PublicOnly`
//! enforcement here as pre-spawn origin validation rather than full subresource
//! isolation.

use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;

use crate::adapters::{AdapterError, run_bounded_command};
use crate::domain::{AuditTarget, AxeEvidence, AxeViolation, CollectorOutcome, TargetPolicy};

/// Runs `axe` against `target` within `timeout` using [`TargetPolicy::PublicOnly`].
///
/// Respects `NZW_AXE_BIN` if set, otherwise invokes `axe`. If the binary is
/// not installed, returns [`CollectorOutcome::Unavailable`] without aborting the
/// remaining audit stages.
pub async fn run_axe(target: &AuditTarget, timeout: Duration) -> CollectorOutcome<AxeEvidence> {
    run_axe_with_policy(target, timeout, TargetPolicy::PublicOnly).await
}

/// Runs `axe` against `target` within `timeout` after validating `policy` before spawn.
pub async fn run_axe_with_policy(
    target: &AuditTarget,
    timeout: Duration,
    policy: TargetPolicy,
) -> CollectorOutcome<AxeEvidence> {
    if let Err(err) = crate::collection::resolve_and_validate(target, policy).await {
        return CollectorOutcome::Skipped {
            reason: format!("target rejected by TargetPolicy before running axe: {err}"),
        };
    }
    let bin = std::env::var("NZW_AXE_BIN").unwrap_or_else(|_| "axe".to_owned());
    run_axe_with_bin(&bin, target, timeout).await
}

async fn run_axe_with_bin(
    bin: &str,
    target: &AuditTarget,
    timeout: Duration,
) -> CollectorOutcome<AxeEvidence> {
    let mut cmd = Command::new(bin);
    cmd.arg(target.as_str()).arg("--stdout");

    let stdout = match run_bounded_command("axe", &mut cmd, timeout).await {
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

    match parse_axe_json(&stdout) {
        Ok(evidence) => CollectorOutcome::Captured { data: evidence },
        Err(error) => CollectorOutcome::Failed {
            error: error.to_string(),
        },
    }
}

/// Parses raw `@axe-core/cli` JSON output (array or single report object) into
/// typed [`AxeEvidence`].
///
/// # Errors
///
/// Returns an [`AdapterError`] if the payload is not valid JSON or lacks a
/// `violations` array.
pub fn parse_axe_json(raw: &str) -> Result<AxeEvidence, AdapterError> {
    let root: Value = serde_json::from_str(raw).map_err(|source| AdapterError::InvalidJson {
        tool: "axe",
        source,
    })?;

    let report = match &root {
        Value::Array(items) => items.first().ok_or(AdapterError::MalformedJson {
            tool: "axe",
            detail: "array is empty",
        })?,
        Value::Object(_) => &root,
        _ => {
            return Err(AdapterError::MalformedJson {
                tool: "axe",
                detail: "must be an object or array",
            });
        }
    };

    let violations_val =
        report
            .get("violations")
            .and_then(Value::as_array)
            .ok_or(AdapterError::MalformedJson {
                tool: "axe",
                detail: "missing `violations` array",
            })?;

    let axe_version = report
        .pointer("/testEngine/version")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    let mut violations = Vec::with_capacity(violations_val.len());
    for v in violations_val {
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(AdapterError::MalformedJson {
                tool: "axe",
                detail: "violation entry is missing a non-empty `id`",
            })?
            .to_owned();
        let impact = v.get("impact").and_then(Value::as_str).map(str::to_owned);
        let description = v
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let help_url = v
            .get("helpUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let nodes_arr = v.get("nodes").and_then(Value::as_array);
        let nodes_count = nodes_arr.map_or(0, Vec::len);
        let target_selectors = nodes_arr
            .into_iter()
            .flatten()
            .filter_map(|node| node.get("target").and_then(Value::as_array))
            .filter_map(|targets| {
                let parts: Vec<&str> = targets.iter().filter_map(Value::as_str).collect();
                if parts.is_empty() {
                    None
                } else {
                    let joined = parts.join(" >> ");
                    Some(joined.chars().take(160).collect::<String>())
                }
            })
            .take(16)
            .collect();
        violations.push(AxeViolation {
            id,
            impact,
            description,
            help_url,
            nodes_count,
            target_selectors,
        });
    }

    let passes_count = report
        .get("passes")
        .and_then(Value::as_array)
        .ok_or(AdapterError::MalformedJson {
            tool: "axe",
            detail: "missing required `passes` array",
        })?
        .len();
    let incomplete_count = report
        .get("incomplete")
        .and_then(Value::as_array)
        .ok_or(AdapterError::MalformedJson {
            tool: "axe",
            detail: "missing required `incomplete` array",
        })?
        .len();

    Ok(AxeEvidence {
        axe_version,
        violations,
        passes_count,
        incomplete_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_axe_cli_array_output() {
        let raw = r#"[
            {
                "testEngine": { "version": "4.10.2" },
                "violations": [
                    {
                        "id": "color-contrast",
                        "impact": "serious",
                        "description": "Contrast ratio too low",
                        "helpUrl": "https://dequeuniversity.com/rules/axe/4.10/color-contrast",
                        "nodes": [{}, {}]
                    }
                ],
                "passes": [{}, {}, {}],
                "incomplete": [{}]
            }
        ]"#;

        let parsed = parse_axe_json(raw).unwrap();
        assert_eq!(parsed.axe_version, "4.10.2");
        assert_eq!(parsed.violations.len(), 1);
        assert_eq!(parsed.violations[0].id, "color-contrast");
        assert_eq!(parsed.violations[0].nodes_count, 2);
        assert_eq!(parsed.passes_count, 3);
        assert_eq!(parsed.incomplete_count, 1);
    }

    #[test]
    fn rejects_missing_violations_array() {
        let raw = r#"{ "testEngine": { "version": "4.10.2" } }"#;
        assert!(parse_axe_json(raw).is_err());
    }

    #[test]
    fn rejects_missing_passes_incomplete_or_violation_id() {
        let missing_passes = r#"{ "violations": [], "incomplete": [] }"#;
        assert!(parse_axe_json(missing_passes).is_err());
        let missing_incomplete = r#"{ "violations": [], "passes": [{}] }"#;
        assert!(parse_axe_json(missing_incomplete).is_err());
        let missing_id = r#"{ "violations": [{ "nodes": [] }], "passes": [{}], "incomplete": [] }"#;
        assert!(parse_axe_json(missing_id).is_err());
    }
}

#[cfg(test)]
mod unavailable_tests {
    use super::*;

    #[tokio::test]
    async fn public_only_rejects_loopback_target_before_spawn() {
        let target = AuditTarget::parse(
            "http://127.0.0.1:8080/",
            crate::domain::TargetPolicy::AllowPrivate,
        )
        .expect("valid target");
        let outcome =
            run_axe_with_policy(&target, Duration::from_secs(2), TargetPolicy::PublicOnly).await;
        assert!(matches!(outcome, CollectorOutcome::Skipped { .. }));
    }

    #[tokio::test]
    async fn missing_axe_binary_is_unavailable_and_serialises_tag() {
        let target = AuditTarget::parse(
            "https://example.com/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .expect("valid target");
        let outcome = run_axe_with_bin(
            "/nonexistent/nzw-missing-axe-bin",
            &target,
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
        assert_eq!(
            outcome.status_summary().0,
            crate::domain::CollectorState::Unavailable
        );
        assert_eq!(outcome.status_summary().0.as_str(), "unavailable");
        let value = serde_json::to_value(&outcome).expect("serialise outcome");
        assert_eq!(value["outcome"], "unavailable");
    }
}
