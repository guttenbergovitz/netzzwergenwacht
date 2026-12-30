//! Nu HTML Checker (`vnu`) adapter behind [`CollectorOutcome`].
//!
//! Validates captured HTML documents via `vnu --format json --stdout
//! --exit-zero-always -` over `stdin` so the subprocess never performs
//! network I/O. Returns [`CollectorOutcome::Unavailable`] when `vnu` is absent.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::domain::CollectorOutcome;

use super::{apply_restricted_environment, run_bounded_command_with_stdin};

/// Maximum retained `vnu` diagnostic messages per document.
const MAX_VNU_MESSAGES: usize = 50;

/// Single diagnostic message emitted by Nu HTML Checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VnuMessage {
    /// Severity classification (`"error"`, `"warning"`, or `"info"`).
    pub kind: String,
    /// Human-readable HTML5 conformance message.
    pub message: String,
    /// Optional 1-based source line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// Optional 1-based source column number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
}

/// Bounded HTML5 conformance evidence from Nu HTML Checker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VnuEvidence {
    /// Total number of `error` / `non-document-error` messages observed.
    pub error_count: usize,
    /// Total number of `info` (`subType = warning`) messages observed.
    pub warning_count: usize,
    /// Bounded sample of conformance messages (capped at 50).
    pub messages: Vec<VnuMessage>,
    /// Whether additional messages were dropped at the retention cap.
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
struct RawVnuOutput {
    messages: Vec<RawVnuMessage>,
}

#[derive(Debug, Deserialize)]
struct RawVnuMessage {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(rename = "subType", default)]
    sub_type: Option<String>,
    message: String,
    #[serde(rename = "lastLine", default)]
    last_line: Option<u64>,
    #[serde(rename = "firstColumn", default)]
    first_column: Option<u64>,
}

/// Runs `vnu` over `html` within `timeout` using a restricted environment.
///
/// Returns [`CollectorOutcome::Unavailable`] when no `vnu` binary can be launched.
pub async fn run_vnu_on_html(html: &str, timeout: Duration) -> CollectorOutcome<VnuEvidence> {
    let bin = std::env::var("NZW_VNU_BIN").unwrap_or_else(|_| "vnu".to_owned());
    run_vnu_with_bin(&bin, html, timeout).await
}

async fn run_vnu_with_bin(
    bin: &str,
    html: &str,
    timeout: Duration,
) -> CollectorOutcome<VnuEvidence> {
    let mut probe = Command::new(bin);
    probe.arg("--version");
    apply_restricted_environment(&mut probe);
    if let Err(error) =
        super::run_bounded_command("vnu --version", &mut probe, Duration::from_secs(3)).await
    {
        return error.into_collector_outcome();
    }

    let mut cmd = Command::new(bin);
    cmd.args(["--format", "json", "--stdout", "--exit-zero-always", "-"]);
    apply_restricted_environment(&mut cmd);

    let raw = match run_bounded_command_with_stdin("vnu", &mut cmd, timeout, html.as_bytes()).await
    {
        Ok(stdout) => stdout,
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

    parse_vnu_outcome(&raw)
}

/// Parses raw `vnu --format json` output into a bounded [`CollectorOutcome<VnuEvidence>`].
#[must_use]
pub fn parse_vnu_outcome(raw: &str) -> CollectorOutcome<VnuEvidence> {
    let parsed: RawVnuOutput = match serde_json::from_str(raw) {
        Ok(p) => p,
        Err(err) => {
            return CollectorOutcome::Failed {
                error: format!("invalid vnu JSON output: {err}"),
            };
        }
    };

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut messages = Vec::new();
    let mut truncated = false;

    for msg in parsed.messages {
        let kind = match (msg.msg_type.as_str(), msg.sub_type.as_deref()) {
            ("error" | "non-document-error", _) => {
                error_count += 1;
                "error".to_owned()
            }
            ("info", Some("warning")) => {
                warning_count += 1;
                "warning".to_owned()
            }
            _ => "info".to_owned(),
        };
        if messages.len() < MAX_VNU_MESSAGES {
            messages.push(VnuMessage {
                kind,
                message: msg.message,
                line: msg.last_line,
                column: msg.first_column,
            });
        } else {
            truncated = true;
        }
    }

    let evidence = VnuEvidence {
        error_count,
        warning_count,
        messages,
        truncated,
    };
    if truncated {
        CollectorOutcome::Partial {
            data: evidence,
            warnings: vec![format!(
                "vnu messages truncated at {MAX_VNU_MESSAGES} retained entries"
            )],
        }
    } else {
        CollectorOutcome::Captured { data: evidence }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vnu_json_errors_and_warnings() {
        let raw = r#"{
            "messages": [
                {
                    "type": "error",
                    "lastLine": 12,
                    "firstColumn": 5,
                    "message": "Stray end tag “div”."
                },
                {
                    "type": "info",
                    "subType": "warning",
                    "lastLine": 3,
                    "message": "Consider adding a “lang” attribute."
                }
            ]
        }"#;
        match parse_vnu_outcome(raw) {
            CollectorOutcome::Captured { data } => {
                assert_eq!(data.error_count, 1);
                assert_eq!(data.warning_count, 1);
                assert_eq!(data.messages.len(), 2);
                assert_eq!(data.messages[0].line, Some(12));
                assert!(!data.truncated);
            }
            other => panic!("expected Captured, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_json_object_instead_of_captured_zeros() {
        let outcome = parse_vnu_outcome("{}");
        assert!(matches!(outcome, CollectorOutcome::Failed { .. }));
    }

    #[tokio::test]
    async fn missing_vnu_binary_returns_unavailable() {
        let outcome = run_vnu_with_bin(
            "/nonexistent/nzw-missing-vnu-bin",
            "<p>test</p>",
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
    }
}
