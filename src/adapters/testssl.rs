//! `testssl.sh` TLS protocol, cipher, and chain diagnostics adapter behind [`CollectorOutcome`].
//!
//! Invokes `testssl.sh` strictly against the single audited HTTPS origin (`host:port`,
//! ADR 0006 origin scope) within an explicit timeout and restricted environment.
//! Returns [`CollectorOutcome::Unavailable`] when `testssl.sh` is absent or the target
//! scheme is not HTTPS, and [`CollectorOutcome::Skipped`] when the target fails
//! [`TargetPolicy`] pre-spawn validation.
//!
//! **Target policy boundary:** `testssl.sh` resolves DNS again when connecting, so
//! `collection::resolve_and_validate` protects against configured private or
//! loopback targets before spawn but cannot eliminate post-validation DNS rebinding
//! inside the external shell script.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use url::Url;

use crate::domain::{AuditTarget, CollectorOutcome, TargetPolicy};

use super::{apply_restricted_environment, run_bounded_command};

/// Maximum retained `testssl.sh` diagnostic findings per target.
const MAX_TESTSSL_FINDINGS: usize = 50;

/// Legacy/insecure TLS protocol identifiers flagged when offered.
const WEAK_PROTOCOL_IDS: &[&str] = &["SSLv2", "SSLv3", "TLS1", "TLS1_1"];

/// Single non-passing diagnostic entry emitted by `testssl.sh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestsslFinding {
    /// `testssl.sh` check identifier (for example `"TLS1_1"` or `"chain_of_trust"`).
    pub id: String,
    /// Normalised `testssl.sh` severity (`"LOW"`, `"MEDIUM"`, `"HIGH"`, `"CRITICAL"`, `"WARN"`, `"FATAL"`).
    pub severity: String,
    /// Human-readable finding description reported by `testssl.sh`.
    pub finding: String,
}

/// Bounded TLS protocol, cipher, and chain evidence from `testssl.sh`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TestsslEvidence {
    /// Audited `host:port` target passed to `testssl.sh`.
    pub target: String,
    /// Deprecated or insecure protocols observed as offered (for example `SSLv3`, `TLS1`, `TLS1_1`).
    pub weak_protocols: Vec<String>,
    /// Bounded sample of non-passing `testssl.sh` findings (capped at 50).
    pub findings: Vec<TestsslFinding>,
    /// Whether additional findings were dropped at the retention cap.
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawTestsslOutput {
    Array(Vec<RawTestsslEntry>),
    Wrapped {
        #[serde(rename = "scanResult")]
        scan_result: Vec<RawTestsslEntry>,
    },
}

#[derive(Debug, Deserialize)]
struct RawTestsslEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    finding: String,
}

/// Runs `testssl.sh` against the single audited HTTPS `target_url` within `timeout`
/// under [`TargetPolicy::PublicOnly`].
///
/// Enforces ADR 0006 origin scope by restricting execution to `https` URLs and
/// passing only `<host>:<port>` (no crawling or arbitrary network escalation).
/// Returns [`CollectorOutcome::Unavailable`] when no `testssl.sh` binary can be
/// launched, or when `target_url` uses a scheme TLS diagnostics do not support.
pub async fn run_testssl_on_target(
    target_url: &Url,
    timeout: Duration,
) -> CollectorOutcome<TestsslEvidence> {
    run_testssl_on_target_with_policy(target_url, timeout, TargetPolicy::PublicOnly).await
}

/// Runs `testssl.sh` against `target_url` after validating `policy` before spawn.
pub async fn run_testssl_on_target_with_policy(
    target_url: &Url,
    timeout: Duration,
    policy: TargetPolicy,
) -> CollectorOutcome<TestsslEvidence> {
    if target_url.scheme() != "https" {
        return CollectorOutcome::Unavailable {
            reason: format!(
                "Target scheme `{}` is unsupported by testssl.sh (HTTPS required)",
                target_url.scheme()
            ),
        };
    }
    let audit_target = match AuditTarget::parse(target_url.as_str(), policy) {
        Ok(target) => target,
        Err(err) => {
            return CollectorOutcome::Skipped {
                reason: format!("target rejected by TargetPolicy before running testssl.sh: {err}"),
            };
        }
    };
    let addrs = match crate::collection::resolve_and_validate(&audit_target, policy).await {
        Ok(addrs) => addrs,
        Err(err) => {
            return CollectorOutcome::Skipped {
                reason: format!("target rejected by TargetPolicy before running testssl.sh: {err}"),
            };
        }
    };
    let pinned_ip = addrs.first().map(std::net::SocketAddr::ip);
    let bin = std::env::var("NZW_TESTSSL_BIN").unwrap_or_else(|_| "testssl.sh".to_owned());
    run_testssl_with_bin(&bin, target_url, timeout, pinned_ip).await
}

fn build_testssl_args(target: &str, pinned_ip: Option<std::net::IpAddr>) -> Vec<String> {
    let mut args = vec![
        "--quiet".to_owned(),
        "--color".to_owned(),
        "0".to_owned(),
        "--warnings".to_owned(),
        "batch".to_owned(),
        "--jsonfile".to_owned(),
        "-".to_owned(),
    ];
    // Pin connection to the validated IP to avoid a second DNS resolution (TOCTOU / rebinding).
    if let Some(ip) = pinned_ip {
        args.push("--ip".to_owned());
        args.push(ip.to_string());
    }
    args.push(target.to_owned());
    args
}

async fn run_testssl_with_bin(
    bin: &str,
    target_url: &Url,
    timeout: Duration,
    pinned_ip: Option<std::net::IpAddr>,
) -> CollectorOutcome<TestsslEvidence> {
    if target_url.scheme() != "https" {
        return CollectorOutcome::Unavailable {
            reason: format!(
                "Target scheme `{}` is unsupported by testssl.sh (HTTPS required)",
                target_url.scheme()
            ),
        };
    }

    let Some(host) = target_url.host_str() else {
        return CollectorOutcome::Skipped {
            reason: "Target URL has no host; testssl.sh skipped".to_owned(),
        };
    };

    let port = target_url.port_or_known_default().unwrap_or(443);
    let target = format!("{host}:{port}");

    let mut probe = Command::new(bin);
    probe.arg("--version");
    apply_restricted_environment(&mut probe);
    if let Err(error) =
        run_bounded_command("testssl.sh --version", &mut probe, Duration::from_secs(3)).await
    {
        return error.into_collector_outcome();
    }

    let mut cmd = Command::new(bin);
    cmd.args(build_testssl_args(&target, pinned_ip));
    apply_restricted_environment(&mut cmd);

    let raw = match run_bounded_command("testssl.sh", &mut cmd, timeout).await {
        Ok(stdout) => stdout,
        Err(error) => {
            return CollectorOutcome::Failed {
                error: error.to_string(),
            };
        }
    };

    parse_testssl_outcome(&target, &raw)
}

/// Parses raw `testssl.sh --jsonfile -` output into a bounded [`CollectorOutcome<TestsslEvidence>`].
#[must_use]
pub fn parse_testssl_outcome(target: &str, raw: &str) -> CollectorOutcome<TestsslEvidence> {
    let parsed: RawTestsslOutput = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(err) => {
            return CollectorOutcome::Failed {
                error: format!("testssl.sh JSON parse failed: {err}"),
            };
        }
    };

    let entries = match parsed {
        RawTestsslOutput::Array(items) => items,
        RawTestsslOutput::Wrapped { scan_result } => scan_result,
    };

    let mut evidence = TestsslEvidence {
        target: target.to_owned(),
        ..TestsslEvidence::default()
    };

    for entry in entries {
        let sev = entry.severity.trim().to_ascii_uppercase();
        if !matches!(
            sev.as_str(),
            "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "WARN" | "FATAL"
        ) {
            continue;
        }

        if WEAK_PROTOCOL_IDS.contains(&entry.id.as_str())
            && !evidence.weak_protocols.contains(&entry.id)
        {
            evidence.weak_protocols.push(entry.id.clone());
        }

        if evidence.findings.len() < MAX_TESTSSL_FINDINGS {
            evidence.findings.push(TestsslFinding {
                id: entry.id,
                severity: sev,
                finding: entry.finding,
            });
        } else {
            evidence.truncated = true;
        }
    }

    CollectorOutcome::Captured { data: evidence }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_testssl_json_array_and_flags_weak_protocols() {
        let raw = r#"[
            {"id": "TLS1_3", "severity": "OK", "finding": "offered"},
            {"id": "TLS1_1", "severity": "HIGH", "finding": "offered (deprecated)"},
            {"id": "cipherlist_DEPRECATED", "severity": "MEDIUM", "finding": "offered"},
            {"id": "chain_of_trust", "severity": "INFO", "finding": "chain ok"}
        ]"#;

        let outcome = parse_testssl_outcome("example.com:443", raw);
        let CollectorOutcome::Captured { data } = outcome else {
            panic!("expected captured testssl evidence");
        };
        assert_eq!(data.target, "example.com:443");
        assert_eq!(data.weak_protocols, vec!["TLS1_1".to_owned()]);
        assert_eq!(data.findings.len(), 2);
        assert_eq!(data.findings[0].severity, "HIGH");
        assert_eq!(data.findings[1].id, "cipherlist_DEPRECATED");
        assert!(!data.truncated);
    }

    #[test]
    fn build_testssl_args_pins_validated_ip_when_provided() {
        let ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        let args = build_testssl_args("example.com:443", Some(ip));
        assert!(args.windows(2).any(|w| w == ["--ip", "93.184.216.34"]));
        assert_eq!(args.last().map(String::as_str), Some("example.com:443"));

        let unpinned = build_testssl_args("example.com:443", None);
        assert!(!unpinned.iter().any(|a| a == "--ip"));
    }

    #[test]
    fn parses_wrapped_scan_result_format() {
        let raw = r#"{"scanResult": [
            {"id": "SSLv3", "severity": "CRITICAL", "finding": "offered"},
            {"id": "TLS1_2", "severity": "OK", "finding": "offered"}
        ]}"#;

        let outcome = parse_testssl_outcome("example.com:8443", raw);
        let CollectorOutcome::Captured { data } = outcome else {
            panic!("expected captured testssl evidence");
        };
        assert_eq!(data.weak_protocols, vec!["SSLv3".to_owned()]);
        assert_eq!(data.findings.len(), 1);
    }

    #[test]
    fn rejects_empty_json_object_instead_of_captured_zeros() {
        let outcome = parse_testssl_outcome("example.com:443", "{}");
        assert!(matches!(outcome, CollectorOutcome::Failed { .. }));
    }

    #[tokio::test]
    async fn public_only_rejects_loopback_https_target_before_spawn() {
        let url = Url::parse("https://127.0.0.1:8443/").expect("valid URL");
        let outcome = run_testssl_on_target_with_policy(
            &url,
            Duration::from_secs(2),
            TargetPolicy::PublicOnly,
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Skipped { .. }));
    }

    #[tokio::test]
    async fn non_https_target_returns_unavailable() {
        let url = Url::parse("http://example.com/").expect("valid URL");
        let outcome = run_testssl_on_target(&url, Duration::from_secs(2)).await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
    }

    #[tokio::test]
    async fn missing_testssl_binary_returns_unavailable() {
        let url = Url::parse("https://definitely-not-invoked.example/").expect("valid URL");
        let outcome = run_testssl_with_bin(
            "/nonexistent/nzw-missing-testssl-bin",
            &url,
            Duration::from_secs(2),
            None,
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
    }
}
