//! Trusted runtime context injected by NZW code into reconstructed catalogue tools.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use crate::analysis::AuditReport;
use crate::analysis::journeys::JourneySafetyPolicy;
use crate::config::FindingWaiver;
use crate::domain::{AuditTarget, EvidenceSnapshot, InvestigationScope, TargetPolicy};
use crate::investigation::{BudgetLedger, InvestigationBudget, ToolInvocationRecord};

use super::super::backend::DiagnosticBackend;

/// Immutable runtime configuration supplied by the orchestrator (never by vector docs).
#[derive(Clone)]
pub struct SharedRunConfig {
    /// Authorised target at investigation start.
    pub target: AuditTarget,
    /// Network SSRF policy for targets.
    pub policy: TargetPolicy,
    /// Origin scope permitted to the mission.
    pub scope: InvestigationScope,
    /// Browser journey safety policy (`ReadOnlyOnly` by default).
    pub journey_policy: JourneySafetyPolicy,
    /// Canonicalised directories from which file-reading tools may read reports.
    pub allowed_read_roots: Vec<PathBuf>,
    /// Optional directory holding patrol `ApplicationMemory` JSON files.
    pub patrol_memory_dir: Option<PathBuf>,
    /// Read-only policy waivers (model can never add, edit or lift them).
    pub waivers: Vec<FindingWaiver>,
    /// Optional orchestrator-loaded baseline report for historical diffing.
    pub baseline_report: Option<Arc<AuditReport>>,
    /// Instrument identifiers probed as present (`chromium`, `node`, `axe`, `lighthouse`, ...).
    pub available_instruments: BTreeSet<String>,
    /// Diagnostic backend used for instrument/network tools.
    pub backend: Arc<dyn DiagnosticBackend>,
}

impl std::fmt::Debug for SharedRunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedRunConfig")
            .field("target", &self.target)
            .field("policy", &self.policy)
            .field("journey_policy", &self.journey_policy)
            .field("allowed_read_roots", &self.allowed_read_roots)
            .field("patrol_memory_dir", &self.patrol_memory_dir)
            .field("waivers_count", &self.waivers.len())
            .field("has_baseline_report", &self.baseline_report.is_some())
            .field("available_instruments", &self.available_instruments)
            .finish_non_exhaustive()
    }
}

/// Trusted state injected into reconstructed catalogue tools by Rust code.
///
/// Vector-store `context` documents never construct or mutate this value; the trusted
/// factory (`CatalogueTool::init`) only receives an `Arc<ToolRunContext>` from the orchestrator.
pub struct ToolRunContext {
    pub(crate) shared: SharedRunConfig,
    pub(crate) catalogue: std::sync::Arc<super::ToolCatalogue>,
    pub(crate) snapshot: tokio::sync::Mutex<EvidenceSnapshot>,
    pub(crate) ledger: tokio::sync::Mutex<BudgetLedger>,
    pub(crate) budget_started: Instant,
    pub(crate) tool_trace: tokio::sync::Mutex<Vec<ToolInvocationRecord>>,
}

impl ToolRunContext {
    /// Builds a trusted context rooted at `target` with initial `snapshot` and `budget`.
    #[must_use]
    pub fn new(
        target: AuditTarget,
        policy: TargetPolicy,
        snapshot: EvidenceSnapshot,
        backend: Arc<dyn DiagnosticBackend>,
        budget: InvestigationBudget,
        catalogue: std::sync::Arc<super::ToolCatalogue>,
    ) -> Self {
        let scope = InvestigationScope::for_target(&target, policy);
        Self {
            catalogue,
            shared: SharedRunConfig {
                target,
                policy,
                scope,
                journey_policy: JourneySafetyPolicy::ReadOnlyOnly,
                allowed_read_roots: Vec::new(),
                patrol_memory_dir: None,
                waivers: Vec::new(),
                baseline_report: None,
                available_instruments: BTreeSet::new(),
                backend,
            },
            snapshot: tokio::sync::Mutex::new(snapshot),
            ledger: tokio::sync::Mutex::new(BudgetLedger::new(budget)),
            budget_started: Instant::now(),
            tool_trace: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Sets `JourneySafetyPolicy` for interaction probes.
    #[must_use]
    pub fn with_journey_policy(mut self, policy: JourneySafetyPolicy) -> Self {
        self.shared.journey_policy = policy;
        self
    }

    /// Sets allowed read roots for local report files (canonicalised at configuration time).
    #[must_use]
    pub fn with_allowed_read_roots(mut self, roots: impl IntoIterator<Item = PathBuf>) -> Self {
        self.shared.allowed_read_roots = canonical_dirs(roots);
        self
    }

    /// Sets the patrol memory directory (canonicalised; ignored if not an existing directory).
    #[must_use]
    pub fn with_patrol_memory_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        if let Ok(canon) = std::fs::canonicalize(&dir)
            && canon.is_dir()
        {
            self.shared.patrol_memory_dir = Some(canon);
        }
        self
    }

    /// Sets read-only waivers from the run policy.
    #[must_use]
    pub fn with_waivers(mut self, waivers: Vec<FindingWaiver>) -> Self {
        self.shared.waivers = waivers;
        self
    }

    /// Sets an orchestrator-loaded baseline report for historical diffing.
    #[must_use]
    pub fn with_baseline_report(mut self, report: Arc<AuditReport>) -> Self {
        self.shared.baseline_report = Some(report);
        self
    }

    /// Sets the set of instruments treated as installed for availability cards and gates.
    #[must_use]
    pub fn with_available_instruments(mut self, instruments: BTreeSet<String>) -> Self {
        self.shared.available_instruments = instruments;
        self
    }

    /// Probes instruments on `PATH` (and specific binary env overrides, read-only).
    #[must_use]
    pub fn detect_instruments_with(env: &dyn Fn(&str) -> Option<String>) -> BTreeSet<String> {
        detect_available_instruments(env)
    }
}

/// Canonicalises existing directory roots, dropping paths that do not resolve to directories.
pub(crate) fn canonical_dirs(roots: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    roots
        .into_iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .filter(|p| p.is_dir())
        .collect()
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_on_path(binary: &str, env: &dyn Fn(&str) -> Option<String>) -> bool {
    let Some(path_var) = env("PATH") else {
        return false;
    };
    let names: Vec<String> = if cfg!(windows) {
        vec![
            format!("{binary}.exe"),
            format!("{binary}.cmd"),
            binary.to_owned(),
        ]
    } else {
        vec![binary.to_owned()]
    };
    std::env::split_paths(&path_var)
        .any(|dir| names.iter().any(|name| is_executable_file(&dir.join(name))))
}

fn binary_present(
    candidates: &[&str],
    override_env: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> bool {
    if let Some(override_name) = override_env
        && let Some(custom) = env(override_name)
        && is_executable_file(Path::new(&custom))
    {
        return true;
    }
    candidates
        .iter()
        .any(|candidate| find_on_path(candidate, env))
}

/// Probes supported external instruments using an injected read-only environment lookup.
///
/// Only real executable files count: in tests an empty `PATH` directory yields an empty set,
/// never a fabricated capability. `chromium` is reported when Chromium is found or when a
/// Chromium binary override is executable and `node` is also present.
pub fn detect_available_instruments(env: &dyn Fn(&str) -> Option<String>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let node = find_on_path("node", env);
    let chrome = binary_present(
        &["chromium", "chromium-browser", "google-chrome"],
        Some("NZW_CHROMIUM_BIN"),
        env,
    );
    if node && chrome {
        found.insert("chromium".to_owned());
    }
    if node {
        found.insert("node".to_owned());
    }
    if binary_present(&["axe"], Some("NZW_AXE_BIN"), env) {
        found.insert("axe".to_owned());
    }
    if binary_present(&["lighthouse"], None, env) {
        found.insert("lighthouse".to_owned());
    }
    if binary_present(&["testssl.sh"], Some("NZW_TESTSSL_BIN"), env) {
        found.insert("testssl.sh".to_owned());
    }
    if binary_present(&["vnu"], Some("NZW_VNU_BIN"), env) {
        found.insert("vnu".to_owned());
    }
    found
}
