//! Bounded headless Chromium browser runtime adapter.
//!
//! Launches a controlled Node.js + Chromium CDP subprocess within an explicit
//! timeout to capture [`BrowserEvidence`] (console errors, failed subresource
//! requests, and per-viewport layout / broken-image observations).

use std::time::Duration;

use tokio::process::Command;

use crate::adapters::{AdapterError, run_bounded_command_with_stdin};
use crate::domain::{AuditTarget, BrowserEvidence, CollectorOutcome, RenderedContentSegmentation};

const CDP_HARNESS_JS: &str = concat!(
    include_str!("browser_timeline.js"),
    include_str!("rendered_content.js"),
    include_str!("sensory_collectors.js"),
    include_str!("cdp_harness.js"),
);

/// Runs a headless Chromium CDP session against `target` within `timeout`
/// using [`crate::domain::TargetPolicy::PublicOnly`].
///
/// Requires `node` (v22+ with built-in `WebSocket`) and a Chromium binary
/// (`NZW_CHROMIUM_BIN` or `chromium` / `google-chrome`).
pub async fn run_browser(
    target: &AuditTarget,
    timeout: Duration,
) -> CollectorOutcome<BrowserEvidence> {
    run_browser_with_policy(target, timeout, crate::domain::TargetPolicy::PublicOnly).await
}

/// Runs a headless Chromium CDP session against `target` within `timeout`,
/// propagating `policy` to the CDP `Fetch` subresource/redirect guard.
pub async fn run_browser_with_policy(
    target: &AuditTarget,
    timeout: Duration,
    policy: crate::domain::TargetPolicy,
) -> CollectorOutcome<BrowserEvidence> {
    run_browser_with_program("node", target, timeout, policy, false).await
}

/// Runs a headless Chromium CDP session with interactive probes explicitly enabled
/// (`NZW_ALLOW_INTERACTIVE_PROBES=1`, for example to click a cookie banner reject button).
///
/// Passive audits must use [`run_browser_with_policy`], which leaves interactive probes disabled
/// unless the operator sets `NZW_ALLOW_INTERACTIVE_PROBES=1` in the environment.
pub async fn run_browser_with_interactive_probes(
    target: &AuditTarget,
    timeout: Duration,
    policy: crate::domain::TargetPolicy,
) -> CollectorOutcome<BrowserEvidence> {
    run_browser_with_program("node", target, timeout, policy, true).await
}

async fn run_browser_with_program(
    program: &str,
    target: &AuditTarget,
    timeout: Duration,
    policy: crate::domain::TargetPolicy,
    interactive_probes: bool,
) -> CollectorOutcome<BrowserEvidence> {
    let policy_env = match policy {
        crate::domain::TargetPolicy::PublicOnly => "public_only",
        crate::domain::TargetPolicy::AllowPrivate => "allow_private",
    };
    let load_timeout_ms = (timeout.as_millis() / 2).clamp(1000, 12000);
    let mut cmd = Command::new(program);
    cmd.arg("-")
        .arg(target.as_str())
        .arg(load_timeout_ms.to_string())
        .arg(policy_env);
    if interactive_probes {
        cmd.env("NZW_ALLOW_INTERACTIVE_PROBES", "1");
    }

    let stdout = match run_bounded_command_with_stdin(
        "browser",
        &mut cmd,
        timeout,
        CDP_HARNESS_JS.as_bytes(),
    )
    .await
    {
        Ok(out) => out,
        Err(error) => return browser_command_error(&error),
    };

    parse_browser_outcome(&stdout)
}

fn browser_command_error(error: &AdapterError) -> CollectorOutcome<BrowserEvidence> {
    if error.is_instrument_unavailable()
        || matches!(
            error,
            AdapterError::ExitedUnsuccessfully { stderr, .. } if stderr.contains("ENOENT")
        )
    {
        CollectorOutcome::Unavailable {
            reason: error.to_string(),
        }
    } else {
        CollectorOutcome::Failed {
            error: error.to_string(),
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct RawBrowserOutput {
    #[serde(default)]
    load_timed_out: bool,
    #[serde(default)]
    rendered_content_unavailable: bool,
    #[serde(flatten)]
    evidence: BrowserEvidence,
}

/// Parses raw JSON produced by the browser adapter into a [`CollectorOutcome`].
///
/// Returns [`CollectorOutcome::Partial`] when `load_timed_out` is `true` so
/// downstream analysers know `Page.loadEventFired` did not complete within
/// the navigation deadline.
#[must_use]
pub fn parse_browser_outcome(raw: &str) -> CollectorOutcome<BrowserEvidence> {
    let parsed: RawBrowserOutput = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return CollectorOutcome::Failed {
                error: format!("invalid browser evidence JSON: {e}"),
            };
        }
    };
    if parsed.evidence.final_url.trim().is_empty() {
        return CollectorOutcome::Failed {
            error: "browser evidence JSON has empty `final_url`".to_owned(),
        };
    }
    let mut warnings = Vec::new();
    if parsed.load_timed_out {
        warnings.push(
            "Page.loadEventFired timed out before full load; DOM metrics captured early".to_owned(),
        );
    }
    if parsed
        .evidence
        .timeline
        .as_ref()
        .is_some_and(|timeline| timeline.truncated)
    {
        warnings.push("Browser timeline truncated at 512 events".to_owned());
    }
    if parsed
        .evidence
        .rendered_content
        .as_ref()
        .is_some_and(RenderedContentSegmentation::is_partial)
    {
        warnings.push("Rendered content segmentation reached a collection limit".to_owned());
    }
    if parsed.rendered_content_unavailable {
        warnings.push("Rendered content segmentation was unavailable".to_owned());
    }
    if parsed.evidence.resources_truncated {
        warnings.push(
            "Browser subresource list truncated at 200 entries; waterfall analysis is partial"
                .to_owned(),
        );
    }
    if parsed.evidence.rendered_images_truncated {
        warnings.push(
            "Rendered image list truncated at 100 entries; image geometry analysis is partial"
                .to_owned(),
        );
    }
    if parsed
        .evidence
        .ax_tree
        .as_ref()
        .is_some_and(|t| t.truncated)
    {
        warnings.push(
            "Accessibility tree truncated at 5000 nodes; AX tree analysis is partial".to_owned(),
        );
    }
    if warnings.is_empty() {
        CollectorOutcome::Captured {
            data: parsed.evidence,
        }
    } else {
        CollectorOutcome::Partial {
            data: parsed.evidence,
            warnings,
        }
    }
}

/// Parses raw JSON produced by the browser adapter into [`BrowserEvidence`].
///
/// # Errors
///
/// Returns an [`AdapterError`] if the payload is not valid [`BrowserEvidence`] JSON
/// or has an empty `final_url`.
pub fn parse_browser_json(raw: &str) -> Result<BrowserEvidence, AdapterError> {
    let mut evidence: BrowserEvidence =
        serde_json::from_str(raw).map_err(|source| AdapterError::InvalidJson {
            tool: "browser evidence",
            source,
        })?;
    if evidence.final_url.trim().is_empty() {
        return Err(AdapterError::MalformedJson {
            tool: "browser evidence",
            detail: "has empty `final_url`",
        });
    }
    if let Some(perf) = &mut evidence.performance {
        if !perf.event_timing_observer_installed || perf.interaction_count.unwrap_or(0) == 0 {
            // ADR 0034: INP is undefined without an installed observer and at least
            // one observed interaction; never coerce absence to 0.
            perf.inp_ms = None;
            perf.inp_event_type = None;
            perf.inp_target = None;
        }
        if !perf.loaf_observer_installed {
            perf.loaf_count = None;
            perf.loaf_total_blocking_ms = None;
            perf.max_loaf_ms = None;
        }
    }
    Ok(evidence)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod unavailable_tests {
    use super::*;

    #[tokio::test]
    async fn missing_node_program_is_unavailable() {
        let target = AuditTarget::parse(
            "https://example.com/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .expect("valid target");
        let outcome = run_browser_with_program(
            "/nonexistent/nzw-missing-node-bin",
            &target,
            Duration::from_secs(2),
            crate::domain::TargetPolicy::PublicOnly,
            false,
        )
        .await;
        assert!(matches!(outcome, CollectorOutcome::Unavailable { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn missing_chromium_enoent_is_unavailable_but_crash_is_failed() {
        use std::os::unix::process::ExitStatusExt as _;
        let status = std::process::ExitStatus::from_raw(1 << 8);
        let enoent = AdapterError::ExitedUnsuccessfully {
            label: "browser".to_owned(),
            status,
            stderr: "Error: spawn chromium ENOENT".to_owned(),
        };
        assert!(matches!(
            browser_command_error(&enoent),
            CollectorOutcome::Unavailable { .. }
        ));

        let crashed = AdapterError::ExitedUnsuccessfully {
            label: "browser".to_owned(),
            status,
            stderr: "Chromium exited early (1): crash".to_owned(),
        };
        assert!(matches!(
            browser_command_error(&crashed),
            CollectorOutcome::Failed { .. }
        ));
    }
}
