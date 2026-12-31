//! Bounded external tool and browser adapters.
//!
//! External measurement engines (such as Lighthouse, headless Chromium, and
//! `axe-core`) run as isolated, timeout-bounded subprocesses with capped
//! stdout/stderr buffers and record tool version and execution status.

pub mod axe;
pub mod browser;
pub mod lighthouse;
pub mod testssl;
pub mod vnu;

use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Maximum bytes read from an external adapter's stdout or stderr (16 MiB).
const MAX_ADAPTER_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Environment variables an adapter subprocess may inherit.
///
/// Provider credentials never appear here. Measurement engines need the search path,
/// a writable temporary directory and their own `NZW_*` tuning knobs; everything else
/// is dropped so a pasted session credential cannot leak into a child process.
const SUBPROCESS_ENV_ALLOW_LIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CACHE_HOME",
    "NZW_CHROMIUM_BIN",
    "NZW_AXE_BIN",
    "NZW_VNU_BIN",
    "NZW_TESTSSL_BIN",
    "NZW_BROWSER_POLICY",
    "NZW_ALLOW_UNSAFE_BROWSER_SANDBOX",
    "NZW_ALLOW_INTERACTIVE_PROBES",
    "NZW_LOAD_TIMEOUT_MS",
    "NZW_TIMEOUT_MS",
];

/// Environment keys accepted ONLY when set explicitly by the Rust parent on `Command`.
/// Never inherited from the ambient process environment.
const PARENT_ONLY_ENV_KEYS: &[&str] = &[
    "NZW_SCREENSHOT_OUT_PATH",
    "NZW_SCREENSHOT_FULL_PAGE_OUT_PATH",
];

/// Restricts `cmd` to [`SUBPROCESS_ENV_ALLOW_LIST`] plus explicit [`PARENT_ONLY_ENV_KEYS`].
///
/// The child starts from an empty environment, so any variable not on the list —
/// including API keys and session credentials — is absent rather than merely
/// unmentioned.
fn apply_restricted_environment(cmd: &mut Command) {
    let explicit: Vec<(&'static str, std::ffi::OsString)> = cmd
        .as_std()
        .get_envs()
        .filter_map(|(key, val)| {
            let key_str = key.to_str()?;
            let &allowed = SUBPROCESS_ENV_ALLOW_LIST
                .iter()
                .chain(PARENT_ONLY_ENV_KEYS.iter())
                .find(|&&n| n == key_str)?;
            Some((allowed, val?.to_os_string()))
        })
        .collect();
    cmd.env_clear();
    for name in SUBPROCESS_ENV_ALLOW_LIST {
        if let Ok(value) = std::env::var(name) {
            cmd.env(name, value);
        }
    }
    for (name, value) in explicit {
        cmd.env(name, value);
    }
}

/// Failure of an external adapter: process execution or interpretation of its output.
///
/// Display text is what operators see in collector failure details, so each variant keeps
/// the tool label and the underlying cause instead of a pre-formatted message.
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    /// The process could not be started.
    #[error("failed to launch {label}: {source}")]
    Launch {
        /// Adapter label, for example `lighthouse`.
        label: String,
        /// Operating-system error.
        source: std::io::Error,
    },
    /// A standard stream the adapter needs was not captured.
    #[error("{label} {stream} pipe unavailable")]
    PipeUnavailable {
        /// Adapter label.
        label: String,
        /// Stream name (`stdout` or `stderr`).
        stream: &'static str,
    },
    /// Reading a captured stream failed.
    #[error("failed to read {label} {stream}: {source}")]
    Read {
        /// Adapter label.
        label: String,
        /// Stream name (`stdout` or `stderr`).
        stream: &'static str,
        /// Operating-system error.
        source: std::io::Error,
    },
    /// Waiting for the process to exit failed.
    #[error("failed to wait for {label}: {source}")]
    Wait {
        /// Adapter label.
        label: String,
        /// Operating-system error.
        source: std::io::Error,
    },
    /// The process exceeded its time budget and was terminated.
    #[error("{label} timed out after {timeout_ms} ms")]
    TimedOut {
        /// Adapter label.
        label: String,
        /// Budget that was exceeded, in milliseconds.
        timeout_ms: u128,
    },
    /// The process wrote more than the capture cap and was terminated.
    #[error("{label} stdout exceeded {limit} bytes cap")]
    OutputTooLarge {
        /// Adapter label.
        label: String,
        /// Capture cap in bytes.
        limit: usize,
    },
    /// The process exited unsuccessfully.
    #[error("{label} exited with {status}: {stderr}")]
    ExitedUnsuccessfully {
        /// Adapter label.
        label: String,
        /// Exit status.
        status: std::process::ExitStatus,
        /// Trimmed standard error output.
        stderr: String,
    },
    /// The tool output was not valid JSON for the expected document.
    #[error("invalid {tool} JSON: {source}")]
    InvalidJson {
        /// Human-readable tool or document name.
        tool: &'static str,
        /// Parser error.
        source: serde_json::Error,
    },
    /// The tool output was valid JSON but lacked required structure.
    #[error("{tool} JSON {detail}")]
    MalformedJson {
        /// Human-readable tool or document name.
        tool: &'static str,
        /// What is wrong, phrased to follow "JSON".
        detail: &'static str,
    },
}

impl AdapterError {
    /// Whether the instrument binary itself could not be launched (as opposed to running and failing).
    pub(crate) fn is_instrument_unavailable(&self) -> bool {
        matches!(self, Self::Launch { .. })
    }

    /// Maps an unlaunchable binary to `Unavailable` and an attempted execution error to `Failed`.
    pub(crate) fn into_collector_outcome<T>(self) -> crate::domain::CollectorOutcome<T> {
        let text = self.to_string();
        if self.is_instrument_unavailable() {
            crate::domain::CollectorOutcome::Unavailable { reason: text }
        } else {
            crate::domain::CollectorOutcome::Failed { error: text }
        }
    }
}

/// Executes an external command within `timeout`, returning stdout on success.
///
/// Ensures stdin is closed, stdout/stderr are piped and capped at
/// [`MAX_ADAPTER_OUTPUT_BYTES`], and the child process is killed on drop if
/// the timeout expires or the future is cancelled.
pub(crate) async fn run_bounded_command(
    label: &str,
    cmd: &mut Command,
    timeout: Duration,
) -> Result<String, AdapterError> {
    run_bounded_command_impl(label, cmd, timeout, None).await
}

/// Variant of [`run_bounded_command`] that pipes `stdin_payload` to the child process and closes
/// stdin immediately so large scripts do not need to be passed on the command line.
pub(crate) async fn run_bounded_command_with_stdin(
    label: &str,
    cmd: &mut Command,
    timeout: Duration,
    stdin_payload: &[u8],
) -> Result<String, AdapterError> {
    run_bounded_command_impl(label, cmd, timeout, Some(stdin_payload)).await
}

async fn run_bounded_command_impl(
    label: &str,
    cmd: &mut Command,
    timeout: Duration,
    stdin_payload: Option<&[u8]>,
) -> Result<String, AdapterError> {
    use tokio::io::AsyncWriteExt as _;

    tracing::debug!(
        adapter = label,
        timeout_ms = timeout.as_millis(),
        "spawning bounded adapter"
    );
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    apply_restricted_environment(cmd);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|source| AdapterError::Launch {
        label: label.to_owned(),
        source,
    })?;
    let child_pid = child.id();
    let mut group_guard = ProcessGroupGuard { pgid: child_pid };

    let stdin_pipe = if stdin_payload.is_some() {
        child.stdin.take()
    } else {
        None
    };

    let (stdout_pipe, stderr_pipe) = take_output_pipes(&mut child, label)?;

    let io_future = async {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut stdout_take = stdout_pipe.take((MAX_ADAPTER_OUTPUT_BYTES + 1) as u64);
        let mut stderr_take = stderr_pipe.take((MAX_ADAPTER_OUTPUT_BYTES + 1) as u64);
        // Write stdin concurrently with reading stdout/stderr under the same timeout so a
        // stalled child cannot deadlock before the timeout starts.
        let write_stdin = async {
            if let (Some(payload), Some(mut pipe)) = (stdin_payload, stdin_pipe) {
                let _ = pipe.write_all(payload).await;
                let _ = pipe.shutdown().await;
            }
        };
        let ((), out_res, err_res, status_res) = tokio::join!(
            write_stdin,
            stdout_take.read_to_end(&mut stdout_buf),
            stderr_take.read_to_end(&mut stderr_buf),
            child.wait(),
        );
        out_res.map_err(|source| AdapterError::Read {
            label: label.to_owned(),
            stream: "stdout",
            source,
        })?;
        err_res.map_err(|source| AdapterError::Read {
            label: label.to_owned(),
            stream: "stderr",
            source,
        })?;
        let status = status_res.map_err(|source| AdapterError::Wait {
            label: label.to_owned(),
            source,
        })?;
        Ok::<_, AdapterError>((stdout_buf, stderr_buf, status))
    };

    let (stdout_buf, stderr_buf, status) =
        if let Ok(res) = tokio::time::timeout(timeout, io_future).await {
            res?
        } else {
            terminate_process_group(&mut child, child_pid).await;
            group_guard.disarm();
            return Err(AdapterError::TimedOut {
                label: label.to_owned(),
                timeout_ms: timeout.as_millis(),
            });
        };

    // The child leader has already been reaped by `child.wait()`; disarm before any return
    // so we never signal a potentially reused process group id.
    group_guard.disarm();

    if stdout_buf.len() > MAX_ADAPTER_OUTPUT_BYTES {
        return Err(AdapterError::OutputTooLarge {
            label: label.to_owned(),
            limit: MAX_ADAPTER_OUTPUT_BYTES,
        });
    }

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf);
        return Err(AdapterError::ExitedUnsuccessfully {
            label: label.to_owned(),
            status,
            stderr: stderr.trim().to_owned(),
        });
    }

    Ok(String::from_utf8_lossy(&stdout_buf).into_owned())
}

/// Takes the child's stdout and stderr pipes, which `run_bounded_command_impl` always requests.
fn take_output_pipes(
    child: &mut tokio::process::Child,
    label: &str,
) -> Result<(tokio::process::ChildStdout, tokio::process::ChildStderr), AdapterError> {
    let pipe = |stream| AdapterError::PipeUnavailable {
        label: label.to_owned(),
        stream,
    };
    let stdout = child.stdout.take().ok_or_else(|| pipe("stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| pipe("stderr"))?;
    Ok((stdout, stderr))
}

/// Kills the adapter's whole process group if the adapter future is dropped mid-run.
///
/// `kill_on_drop` only reaches the direct child. When an outer deadline cancels the adapter,
/// grandchildren such as a browser launched by `node` would otherwise keep running past the
/// audit budget.
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // ponytail: a blocking `kill` in `drop`, because `unsafe` (and so `libc::kill`) is
            // forbidden here. It returns in milliseconds; switch to `nix` if that ever matters.
            let _ = std::process::Command::new("/bin/kill")
                .arg("-9")
                .arg(format!("-{pgid}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

async fn terminate_process_group(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pgid) = pid {
        let _ = Command::new("/bin/kill")
            .arg("-9")
            .arg(format!("-{pgid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.kill().await;
}

/// Optional external diagnostic instruments managed by `NetzZwergenWacht`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticInstrument {
    /// Headless Chromium runtime, DOM, `LoAF`, and heap telemetry.
    Browser,
    /// Google Lighthouse Core Web Vitals and performance audit.
    Lighthouse,
    /// `axe-core` rendered accessibility audit.
    Axe,
    /// Nu HTML Checker (`vnu`) HTML5 conformance validator.
    Vnu,
    /// `testssl.sh` TLS protocol, cipher, and chain diagnostics.
    Testssl,
}

/// Local availability of optional external diagnostic binaries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuntimeCapabilities {
    /// Set of locally callable external diagnostic instruments.
    pub available: std::collections::BTreeSet<DiagnosticInstrument>,
}

impl RuntimeCapabilities {
    /// Returns `true` when `instrument` was detected as locally callable.
    #[must_use]
    pub fn has(&self, instrument: DiagnosticInstrument) -> bool {
        self.available.contains(&instrument)
    }
}

/// Decision for a single [`DiagnosticInstrument`] produced by [`select_diagnostic_instruments`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrumentDecision {
    /// Instrument evaluated.
    pub instrument: DiagnosticInstrument,
    /// Whether the instrument should be executed.
    pub selected: bool,
    /// Explicit deterministic rationale for selection or skipping.
    pub reason: String,
}

/// Deterministic plan of optional diagnostic instruments for a target and budget.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstrumentPlan {
    /// Per-instrument decisions in execution order.
    pub decisions: Vec<InstrumentDecision>,
}

impl InstrumentPlan {
    /// Returns `true` if `instrument` was selected for execution.
    #[must_use]
    pub fn is_selected(&self, instrument: DiagnosticInstrument) -> bool {
        self.decisions
            .iter()
            .any(|d| d.instrument == instrument && d.selected)
    }
}

async fn probe_binary(env_var: Option<&str>, candidates: &[&str]) -> bool {
    if let Some(var) = env_var
        && let Ok(custom) = std::env::var(var)
        && !custom.trim().is_empty()
    {
        let mut cmd = Command::new(custom.trim());
        cmd.arg("--version");
        apply_restricted_environment(&mut cmd);
        return run_bounded_command("probe", &mut cmd, Duration::from_secs(2))
            .await
            .is_ok();
    }
    for bin in candidates {
        let mut cmd = Command::new(bin);
        cmd.arg("--version");
        apply_restricted_environment(&mut cmd);
        if run_bounded_command("probe", &mut cmd, Duration::from_secs(2))
            .await
            .is_ok()
        {
            return true;
        }
    }
    false
}

/// Probes locally installed optional diagnostic instruments concurrently within
/// a 2-second per-binary bound.
pub async fn probe_runtime_capabilities() -> RuntimeCapabilities {
    let (browser_available, lighthouse_available, axe_available, vnu_available, testssl_available) = tokio::join!(
        probe_binary(
            Some("NZW_CHROMIUM_BIN"),
            &[
                "chromium",
                "chromium-browser",
                "google-chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
            ]
        ),
        probe_binary(None, &["lighthouse"]),
        probe_binary(Some("NZW_AXE_BIN"), &["axe"]),
        probe_binary(Some("NZW_VNU_BIN"), &["vnu"]),
        probe_binary(Some("NZW_TESTSSL_BIN"), &["testssl.sh"]),
    );
    let mut available = std::collections::BTreeSet::new();
    if browser_available {
        available.insert(DiagnosticInstrument::Browser);
    }
    if lighthouse_available {
        available.insert(DiagnosticInstrument::Lighthouse);
    }
    if axe_available {
        available.insert(DiagnosticInstrument::Axe);
    }
    if vnu_available {
        available.insert(DiagnosticInstrument::Vnu);
    }
    if testssl_available {
        available.insert(DiagnosticInstrument::Testssl);
    }
    RuntimeCapabilities { available }
}

/// Deterministically selects which optional diagnostic instruments should run for
/// `target` given optional Level 1 `snapshot`, `capabilities`, and `budget`.
#[must_use]
pub fn select_diagnostic_instruments(
    target: &crate::domain::AuditTarget,
    snapshot: Option<&crate::domain::EvidenceSnapshot>,
    capabilities: &RuntimeCapabilities,
    budget: &crate::domain::ExecutionBudget,
) -> InstrumentPlan {
    let (content_type, body_text) = snapshot
        .and_then(|snap| match &snap.http {
            crate::domain::CollectorOutcome::Captured { data }
            | crate::domain::CollectorOutcome::Partial { data, .. } => Some((
                data.first_header_value("content-type").map(str::to_owned),
                data.body_text.as_str(),
            )),
            _ => None,
        })
        .unwrap_or((None, ""));
    select_diagnostic_instruments_for_response(
        target,
        content_type.as_deref(),
        body_text,
        capabilities,
        budget,
    )
}

/// Deterministically selects optional diagnostic instruments from `target`,
/// optional HTTP `content_type` and `body_text`, `capabilities`, and `budget`.
#[must_use]
pub fn select_diagnostic_instruments_for_response(
    target: &crate::domain::AuditTarget,
    content_type: Option<&str>,
    body_text: &str,
    capabilities: &RuntimeCapabilities,
    budget: &crate::domain::ExecutionBudget,
) -> InstrumentPlan {
    let is_https = target.as_str().starts_with("https://");
    let (is_html, has_spa_signals) = classify_html_signals(content_type, body_text);

    let decisions = vec![
        decide_instrument(
            DiagnosticInstrument::Browser,
            capabilities.has(DiagnosticInstrument::Browser)
                && is_html
                && budget.audit_timeout >= Duration::from_secs(5),
            if !capabilities.has(DiagnosticInstrument::Browser) {
                "Chromium binary unavailable".to_owned()
            } else if !is_html {
                "Target response is not HTML".to_owned()
            } else if budget.audit_timeout < Duration::from_secs(5) {
                "Remaining audit budget below 5s browser floor".to_owned()
            } else if has_spa_signals {
                "Selected: HTML with client-side script/app signals detected".to_owned()
            } else {
                "Selected: HTML document eligible for rendered inspection".to_owned()
            },
        ),
        decide_instrument(
            DiagnosticInstrument::Axe,
            capabilities.has(DiagnosticInstrument::Axe)
                && is_html
                && budget.audit_timeout >= Duration::from_secs(8),
            if !capabilities.has(DiagnosticInstrument::Axe) {
                "axe-core binary unavailable".to_owned()
            } else if !is_html {
                "Target response is not HTML".to_owned()
            } else if budget.audit_timeout < Duration::from_secs(8) {
                "Remaining audit budget below 8s axe floor".to_owned()
            } else {
                "Selected: HTML document eligible for rendered accessibility checks".to_owned()
            },
        ),
        decide_instrument(
            DiagnosticInstrument::Lighthouse,
            capabilities.has(DiagnosticInstrument::Lighthouse)
                && is_html
                && budget.audit_timeout >= Duration::from_secs(15),
            if !capabilities.has(DiagnosticInstrument::Lighthouse) {
                "Lighthouse binary unavailable".to_owned()
            } else if !is_html {
                "Target response is not HTML".to_owned()
            } else if budget.audit_timeout < Duration::from_secs(15) {
                "Remaining audit budget below 15s Lighthouse floor".to_owned()
            } else {
                "Selected: HTML document and budget support Core Web Vitals run".to_owned()
            },
        ),
        decide_instrument(
            DiagnosticInstrument::Vnu,
            capabilities.has(DiagnosticInstrument::Vnu) && is_html,
            if !capabilities.has(DiagnosticInstrument::Vnu) {
                "Nu HTML Checker (vnu) binary unavailable".to_owned()
            } else if !is_html {
                "Target response is not HTML".to_owned()
            } else {
                "Selected: captured HTML eligible for offline vnu conformance".to_owned()
            },
        ),
        decide_instrument(
            DiagnosticInstrument::Testssl,
            capabilities.has(DiagnosticInstrument::Testssl)
                && is_https
                && budget.audit_timeout >= Duration::from_secs(10),
            if !capabilities.has(DiagnosticInstrument::Testssl) {
                "testssl.sh binary unavailable".to_owned()
            } else if !is_https {
                "Target scheme is not HTTPS".to_owned()
            } else if budget.audit_timeout < Duration::from_secs(10) {
                "Remaining audit budget below 10s testssl.sh floor".to_owned()
            } else {
                "Selected: HTTPS origin eligible for TLS protocol/cipher audit".to_owned()
            },
        ),
    ];

    InstrumentPlan { decisions }
}

fn decide_instrument(
    instrument: DiagnosticInstrument,
    selected: bool,
    reason: String,
) -> InstrumentDecision {
    InstrumentDecision {
        instrument,
        selected,
        reason,
    }
}

fn classify_html_signals(content_type: Option<&str>, body_text: &str) -> (bool, bool) {
    let is_html = content_type.is_none_or(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.contains("text/html") || lower.contains("application/xhtml")
    });
    let lower_body = body_text.to_ascii_lowercase();
    let has_spa_signals = lower_body.contains("<script src=")
        || lower_body.contains("id=\"root\"")
        || lower_body.contains("id=\"app\"")
        || lower_body.contains("__next");
    (is_html, has_spa_signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_matches_the_messages_operators_already_see() {
        let timed_out = AdapterError::TimedOut {
            label: "axe".to_owned(),
            timeout_ms: 1500,
        };
        assert_eq!(timed_out.to_string(), "axe timed out after 1500 ms");

        let malformed = AdapterError::MalformedJson {
            tool: "axe",
            detail: "missing `violations` array",
        };
        assert_eq!(malformed.to_string(), "axe JSON missing `violations` array");

        let parsed = crate::adapters::axe::parse_axe_json("not json").unwrap_err();
        assert!(parsed.to_string().starts_with("invalid axe JSON: "));
    }

    #[tokio::test]
    async fn adapter_subprocess_environment_is_restricted_to_the_allow_list() {
        // `sh` adds a few variables of its own (`PWD`, `SHLVL`, `_`); everything else
        // must have come from the allow-list.
        const SHELL_INJECTED: &[&str] = &["PWD", "SHLVL", "_"];

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("env");
        let output = run_bounded_command("env probe", &mut cmd, Duration::from_secs(10))
            .await
            .expect("environment probe should run");

        let mut names = Vec::new();
        for line in output.lines() {
            if let Some((name, _)) = line.split_once('=') {
                names.push(name.to_owned());
            }
        }
        for name in &names {
            assert!(
                SUBPROCESS_ENV_ALLOW_LIST.contains(&name.as_str())
                    || SHELL_INJECTED.contains(&name.as_str()),
                "adapter subprocess inherited unexpected variable `{name}`"
            );
            assert!(
                !name.ends_with("_API_KEY") && !name.starts_with("NZW_LLM"),
                "credential variable `{name}` leaked into an adapter subprocess"
            );
        }
    }

    /// Spawns `sh` that starts a long-lived grandchild and records its pid in `pid_file`.
    #[cfg(unix)]
    fn grandchild_command(pid_file: &std::path::Path) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!(
            "sleep 30 & echo $! > '{}'; wait",
            pid_file.display()
        ));
        cmd
    }

    #[cfg(unix)]
    async fn pid_alive(pid: &str) -> bool {
        Command::new("kill")
            .arg("-0")
            .arg(pid)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|status| status.success())
    }

    #[cfg(unix)]
    async fn read_pid(pid_file: &std::path::Path) -> String {
        for _ in 0..50 {
            if let Ok(pid) = std::fs::read_to_string(pid_file)
                && !pid.trim().is_empty()
            {
                return pid.trim().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("grandchild pid was never written");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adapter_timeout_kills_the_whole_process_group() {
        let pid_file =
            std::env::temp_dir().join(format!("nzw-adapter-timeout-{}", std::process::id()));
        let mut cmd = grandchild_command(&pid_file);
        let started = std::time::Instant::now();
        let result = run_bounded_command("grandchild", &mut cmd, Duration::from_millis(300)).await;
        assert!(
            matches!(result, Err(AdapterError::TimedOut { .. })),
            "{result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        let pid = read_pid(&pid_file).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !pid_alive(&pid).await,
            "grandchild {pid} outlived the adapter timeout"
        );
        let _ = std::fs::remove_file(&pid_file);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_the_adapter_future_kills_the_whole_process_group() {
        let pid_file =
            std::env::temp_dir().join(format!("nzw-adapter-drop-{}", std::process::id()));
        let mut cmd = grandchild_command(&pid_file);
        // An outer deadline cancels the adapter by dropping its future.
        let outer = tokio::time::timeout(
            Duration::from_millis(300),
            run_bounded_command("grandchild", &mut cmd, Duration::from_secs(60)),
        )
        .await;
        assert!(outer.is_err(), "the outer deadline should have fired");
        let pid = read_pid(&pid_file).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let alive = pid_alive(&pid).await;
        let _ = Command::new("kill").arg("-9").arg(&pid).status().await;
        let _ = std::fs::remove_file(&pid_file);
        assert!(!alive, "grandchild {pid} outlived the cancelled adapter");
    }

    #[test]
    fn auto_selects_instruments_from_target_capabilities_and_budget() {
        use crate::domain::{AuditTarget, ExecutionBudget, TargetPolicy};

        let https_target =
            AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("target");
        let http_target =
            AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).expect("target");

        let all_caps = RuntimeCapabilities {
            available: [
                DiagnosticInstrument::Browser,
                DiagnosticInstrument::Lighthouse,
                DiagnosticInstrument::Axe,
                DiagnosticInstrument::Vnu,
                DiagnosticInstrument::Testssl,
            ]
            .into_iter()
            .collect(),
        };
        let full_budget = ExecutionBudget::default();

        let plan_https =
            select_diagnostic_instruments(&https_target, None, &all_caps, &full_budget);
        assert!(plan_https.is_selected(DiagnosticInstrument::Browser));
        assert!(plan_https.is_selected(DiagnosticInstrument::Lighthouse));
        assert!(plan_https.is_selected(DiagnosticInstrument::Axe));
        assert!(plan_https.is_selected(DiagnosticInstrument::Vnu));
        assert!(plan_https.is_selected(DiagnosticInstrument::Testssl));

        // Non-HTTPS skips testssl.sh automatically.
        let plan_http = select_diagnostic_instruments(&http_target, None, &all_caps, &full_budget);
        assert!(!plan_http.is_selected(DiagnosticInstrument::Testssl));

        // Non-HTML JSON endpoint skips Browser/Axe/Lighthouse/Vnu, keeps Testssl on HTTPS.
        let plan_json = select_diagnostic_instruments_for_response(
            &https_target,
            Some("application/json"),
            "{\"ok\":true}",
            &all_caps,
            &full_budget,
        );
        assert!(!plan_json.is_selected(DiagnosticInstrument::Browser));
        assert!(!plan_json.is_selected(DiagnosticInstrument::Vnu));
        assert!(plan_json.is_selected(DiagnosticInstrument::Testssl));

        // Tight 6s budget keeps Browser/Vnu, skips Lighthouse (15s floor) and Testssl (10s floor).
        let tight_budget = ExecutionBudget {
            audit_timeout: Duration::from_secs(6),
            ..ExecutionBudget::default()
        };
        let plan_tight =
            select_diagnostic_instruments(&https_target, None, &all_caps, &tight_budget);
        assert!(plan_tight.is_selected(DiagnosticInstrument::Browser));
        assert!(plan_tight.is_selected(DiagnosticInstrument::Vnu));
        assert!(!plan_tight.is_selected(DiagnosticInstrument::Lighthouse));
        assert!(!plan_tight.is_selected(DiagnosticInstrument::Testssl));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_stdin_times_out_instead_of_deadlocking() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 10"]);
        let payload = vec![b'x'; 512 * 1024];
        let res = run_bounded_command_with_stdin(
            "stalled-stdin",
            &mut cmd,
            Duration::from_millis(200),
            &payload,
        )
        .await;
        assert!(
            matches!(res, Err(AdapterError::TimedOut { .. })),
            "expected TimedOut, got {res:?}"
        );
    }
}
