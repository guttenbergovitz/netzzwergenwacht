//! Command-line grammar: the clap types, output formats and exit codes.

use clap::{Parser, Subcommand, ValueEnum};
use netzzwergenwacht::domain::{Severity, TargetPolicy};
use netzzwergenwacht::events::DiagnosticRunMode;
use std::path::PathBuf;

pub(crate) const EXIT_OK: u8 = 0;

pub(crate) const EXIT_FINDINGS: u8 = 1;

pub(crate) const EXIT_COLLECTION_OR_INPUT_ERROR: u8 = 2;

pub(crate) const EXIT_INSUFFICIENT_EVIDENCE: u8 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "nzw",
    version,
    about = "Evidence-driven external web quality and reliability auditing engine"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Manage non-secret LLM provider account profiles (ADR 0064).
    Auth(AuthArgs),
    /// Run a bounded deterministic audit against a target URL.
    Check(CheckArgs),
    /// Run a bounded deterministic audit over a list of URLs (one per line, `#` comments allowed).
    Batch(BatchArgs),
    /// Inspect the resolved configuration without starting a run.
    Config(ConfigArgs),
    /// Validate a target URL against target and SSRF policies without fetching.
    Validate(ValidateArgs),
    /// Report which local instruments and configuration are available.
    Doctor(DoctorArgs),
    /// Run deterministic application-wide reconnaissance and retain the evidence.
    ///
    /// Unlike `check`, which inspects a single page, `scan` crawls the same-origin
    /// application surface concurrently, acquires shared subresources once, records
    /// explicit coverage and stores the observations in the local evidence store.
    Scan(ScanArgs),
    /// Compare a baseline and current audit report (JSON or JSONL) for regressions.
    Diff(DiffArgs),
    /// Run a hypothesis-driven `KommandantZwerg` investigation (requires `NZW_LLM_API_KEY`).
    Investigate(InvestigateArgs),
    /// Re-audit a target and verify whether baseline findings are resolved or unverified.
    Verify(VerifyArgs),
    /// Inspect and verify exported evidence bundles offline.
    Evidence(EvidenceArgs),
    /// Run an autonomous recurring web quality patrol requiring only a target URL or `--targets`.
    Patrol(PatrolArgs),
    /// Test whether one identity can read a resource of another (active, needs a probe file).
    ///
    /// Sends `GET` requests with the credentials of the identities named in the file, only to its
    /// origin and path prefixes. Run it only against an application you are authorised to test.
    Probe(ProbeArgs),
    /// Present a stored Patrol, Investigation, or Audit JSON/JSONL report.
    Report(ReportArgs),
    /// Launch Zwergenleitstand, the interactive Ratatui investigation workbench.
    Tui(TuiArgs),
    /// Start an MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
    Mcp(McpArgs),
}

#[derive(Debug, Parser)]
pub(crate) struct AuthArgs {
    /// Override the path to `auth-profiles.toml`.
    #[arg(long, global = true)]
    pub(crate) profiles_file: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: AuthAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuthAction {
    /// Save a non-secret provider account profile (never stores plaintext secrets on disk).
    Login {
        /// Provider family.
        #[arg(value_enum)]
        provider: AuthProviderArg,
        /// Account label (ASCII letters, digits, '-' and '_').
        #[arg(long, default_value = "default")]
        account: String,
        /// Authentication method (`key`, `command`, or optional `device`).
        #[arg(long, value_enum, default_value_t = AuthMethodArg::Key)]
        method: AuthMethodArg,
        /// Optional custom endpoint override (`https://` or loopback `http://`).
        #[arg(long)]
        base_url: Option<String>,
        /// Optional default model identifier for this account.
        #[arg(long)]
        model: Option<String>,
        /// Environment variable name holding the credential (`--method key`).
        #[arg(long)]
        env: Option<String>,
        /// Credential command printing the secret on stdout (`--method command`).
        #[arg(long)]
        command: Option<String>,
    },
    /// List configured provider account profiles (never prints secrets).
    List {
        /// Output format (`text` or `json`).
        #[arg(short, long, value_enum, default_value_t = AuthListFormat::Text)]
        format: AuthListFormat,
    },
    /// Switch the active account for a provider.
    Switch {
        /// Provider family.
        #[arg(value_enum)]
        provider: AuthProviderArg,
        /// Account label to activate.
        account: String,
    },
    /// Remove a saved provider account profile.
    Logout {
        /// Provider family.
        #[arg(value_enum)]
        provider: AuthProviderArg,
        /// Account label to remove.
        account: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AuthProviderArg {
    Openai,
    Anthropic,
    Ollama,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AuthMethodArg {
    Key,
    Command,
    Device,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AuthListFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum TuiModeArg {
    Check,
    Scan,
    Investigate,
    Patrol,
}

impl From<TuiModeArg> for DiagnosticRunMode {
    fn from(value: TuiModeArg) -> Self {
        match value {
            TuiModeArg::Check => Self::DeterministicCheck,
            TuiModeArg::Scan => Self::ReconnaissanceCrawl,
            TuiModeArg::Investigate => Self::AgenticInvestigation,
            TuiModeArg::Patrol => Self::AutonomousPatrol,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum AudienceArg {
    Pm,
    Po,
    Cto,
    Technical,
}

impl From<AudienceArg> for netzzwergenwacht::investigation::RolePerspective {
    fn from(value: AudienceArg) -> Self {
        match value {
            AudienceArg::Pm => Self::ProjectManager,
            AudienceArg::Po => Self::ProductOwner,
            AudienceArg::Cto => Self::CtoEngineeringManager,
            AudienceArg::Technical => Self::TechnicalSpecialist,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ScanLevelArg {
    Quick,
    Surface,
    Full,
}

impl ScanLevelArg {
    pub(crate) const fn into_audit_level(self) -> netzzwergenwacht::analysis::AuditLevel {
        match self {
            Self::Quick => netzzwergenwacht::analysis::AuditLevel::Quick,
            Self::Surface => netzzwergenwacht::analysis::AuditLevel::Surface,
            Self::Full => netzzwergenwacht::analysis::AuditLevel::Full,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum CrawlStrategyArg {
    Http,
    Adaptive,
    Rendered,
}

impl CrawlStrategyArg {
    pub(crate) const fn into_crawl_strategy(self) -> netzzwergenwacht::discovery::CrawlStrategy {
        match self {
            Self::Http => netzzwergenwacht::discovery::CrawlStrategy::Http,
            Self::Adaptive => netzzwergenwacht::discovery::CrawlStrategy::Adaptive,
            Self::Rendered => netzzwergenwacht::discovery::CrawlStrategy::Rendered,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Markdown,
    Html,
    Sarif,
    Llm,
    Junit,
    Github,
    Sitemap,
    Llms,
    /// Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066).
    Handoff,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigAction {
    /// Print the effective configuration with credentials redacted.
    Show {
        /// Optional path to a TOML configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum FailOnSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl From<FailOnSeverity> for Severity {
    fn from(value: FailOnSeverity) -> Self {
        match value {
            FailOnSeverity::Critical => Self::Critical,
            FailOnSeverity::High => Self::High,
            FailOnSeverity::Medium => Self::Medium,
            FailOnSeverity::Low => Self::Low,
            FailOnSeverity::Info => Self::Info,
        }
    }
}

pub(crate) const fn target_policy(allow_private: bool) -> TargetPolicy {
    if allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    }
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat clap flags, not a state machine"
)]
pub(crate) struct CheckArgs {
    /// Target HTTP or HTTPS URL to audit.
    pub(crate) url: String,
    /// Optional path to a TOML configuration file (`nzw.toml`).
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Optional path to a versioned Application Quality Profile (`nzw-profile.toml`).
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Optional file path to write the rendered output (`json`, `html`, `markdown`, `text`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Per-request HTTP timeout in seconds.
    #[arg(long)]
    pub(crate) timeout_secs: Option<u64>,
    /// End-to-end collection deadline in seconds (including DNS and redirects).
    #[arg(long)]
    pub(crate) audit_timeout_secs: Option<u64>,
    /// Maximum number of HTTP redirects to follow.
    #[arg(long)]
    pub(crate) max_redirects: Option<usize>,
    /// Fail quality gate if any finding has severity >= this threshold.
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<FailOnSeverity>,
    /// Optional JSONL file path to append this audit report for history/regression tracking.
    #[arg(long)]
    pub(crate) history: Option<PathBuf>,
    /// Directory for the evidence store (defaults to `.nzw/evidence`).
    #[arg(long, conflicts_with = "no_store")]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Skip recording the run in the evidence store (leaves no `.nzw/` directory behind).
    #[arg(long, conflicts_with = "evidence_dir")]
    pub(crate) no_store: bool,
    /// Optional local source repository root for read-only, bounded correlation on `--format handoff` (ADR 0067).
    #[arg(long)]
    pub(crate) source_repo: Option<PathBuf>,
    /// Run optional Level 2 Lighthouse subprocess adapter for Core Web Vitals.
    #[arg(long)]
    pub(crate) lighthouse: bool,
    /// Run optional Level 2 headless Chromium subprocess adapter (`BrowserZwerg` & `GestaltungsZwerg`).
    #[arg(long)]
    pub(crate) browser: bool,
    /// Run optional Level 2 `axe-core` subprocess adapter (`ZugänglichkeitsZwerg`).
    #[arg(long)]
    pub(crate) axe: bool,
    /// Automatically select and run available diagnostic adapters (`browser`, `lighthouse`, `axe`, `vnu`, `testssl.sh`) based on target and budget.
    #[arg(long)]
    pub(crate) auto_instruments: bool,
    /// Opt in to bounded same-origin user-agent comparison re-fetches under the shared audit deadline (ADR 0035).
    #[arg(long)]
    pub(crate) user_agent_comparison: bool,
    /// Run optional `KommandantZwerg` AI synthesis (requires `NZW_LLM_API_KEY`).
    #[arg(long)]
    pub(crate) ai: bool,
    /// Launch the interactive Zwergenleitstand TUI workbench for this check.
    #[arg(long)]
    pub(crate) tui: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct BatchArgs {
    /// Path to a file containing target URLs.
    pub(crate) targets_file: PathBuf,
    /// Optional path to a TOML configuration file (`nzw.toml`).
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Optional file path to write the rendered batch report (`json`, `html`, `sarif`, `markdown`, `text`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Maximum concurrent targets.
    #[arg(long)]
    pub(crate) max_concurrency: Option<usize>,
    /// Fail quality gate if any target has a finding with severity >= this threshold.
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<FailOnSeverity>,
    /// Optional JSONL file path to append all generated audit reports.
    #[arg(long)]
    pub(crate) history: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ConfigArgs {
    #[command(subcommand)]
    pub(crate) action: ConfigAction,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ProbeFormat {
    Text,
    Json,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ProbeArgs {
    /// TOML file with the scope, the identities and the probes.
    pub(crate) file: PathBuf,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = ProbeFormat::Text)]
    pub(crate) format: ProbeFormat,
    /// Optional file path to write the rendered output.
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Allow loopback, private network and unencrypted `http` origins.
    #[arg(long)]
    pub(crate) allow_private: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ValidateArgs {
    /// Target URL to validate.
    pub(crate) url: String,
    /// Allow loopback and private network targets.
    #[arg(long)]
    pub(crate) allow_private: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    /// Optional path to a TOML configuration file (`nzw.toml`).
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat clap flags, not a state machine"
)]
pub(crate) struct ScanArgs {
    /// Target HTTP or HTTPS URL to reconnaissance.
    pub(crate) url: String,
    /// Optional path to a TOML configuration file (`nzw.toml`).
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Fail release gate if any finding has severity >= this threshold.
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<FailOnSeverity>,
    /// Maximum number of pages to acquire (overrides `--level` default).
    #[arg(long)]
    pub(crate) max_pages: Option<usize>,
    /// Maximum link-following depth from the seed URL (overrides `--level` default).
    #[arg(long)]
    pub(crate) max_depth: Option<usize>,
    /// Depth preset (`quick`, `surface`, or `full`).
    #[arg(long, value_enum, default_value_t = ScanLevelArg::Surface)]
    pub(crate) level: ScanLevelArg,
    /// Include only rules matching these IDs or trailing `*` prefix globs.
    #[arg(long = "rule-include")]
    pub(crate) rule_include: Vec<String>,
    /// Exclude rules matching these IDs or trailing `*` prefix globs.
    #[arg(long = "rule-exclude")]
    pub(crate) rule_exclude: Vec<String>,
    /// Optional ignore file path (defaults to `.nzwignore` when present).
    #[arg(long)]
    pub(crate) ignore_file: Option<PathBuf>,
    /// Opt-in check of external links discovered during the scan (up to 25 unique URLs).
    #[arg(long)]
    pub(crate) check_external: bool,
    /// End-to-end crawl deadline in seconds.
    #[arg(long)]
    pub(crate) audit_timeout_secs: Option<u64>,
    /// Run headless browser checks on up to N sampled pages from the crawl.
    #[arg(long, default_value_t = 0)]
    pub(crate) browser_sample: usize,
    /// Optional file path to write the rendered scan report (`json`, `html`, `markdown`, `text`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Directory for retained evidence (defaults to `.nzw/evidence`).
    #[arg(long)]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Reuse persisted `ETag`/`Last-Modified` validators for conditional re-crawls (enabled by default; retained for compatibility).
    #[arg(long)]
    pub(crate) reuse_cache: bool,
    /// Disable persisted conditional re-crawl cache for a cold scan.
    #[arg(long)]
    pub(crate) no_cache: bool,
    /// Automatically select and run available diagnostic instruments (enabled by default; retained for compatibility).
    #[arg(long)]
    pub(crate) auto_instruments: bool,
    /// Disable automatic diagnostic instrument selection (`browser` sampling, `testssl.sh`).
    #[arg(long)]
    pub(crate) no_auto_instruments: bool,
    /// Crawling strategy for page discovery (`http`, `adaptive`, or `rendered`). Defaults to
    /// `adaptive`, or to `http` with `--no-auto-instruments`; an explicit value always applies.
    #[arg(long, value_enum)]
    pub(crate) strategy: Option<CrawlStrategyArg>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct DiffArgs {
    /// Path to baseline JSON or JSONL report file.
    pub(crate) baseline: PathBuf,
    /// Path to current JSON or JSONL report file.
    pub(crate) current: PathBuf,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Optional file path to write the rendered diff (`json`, `html`, `sarif`, `markdown`, `text`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct InvestigateArgs {
    /// Target HTTP or HTTPS URL to investigate.
    pub(crate) url: String,
    /// Stakeholder objective guiding the investigation.
    #[arg(
        long,
        default_value = "Assess overall web quality and release readiness"
    )]
    pub(crate) objective: String,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Target stakeholder perspective for Markdown output.
    #[arg(long, value_enum, default_value_t = AudienceArg::Technical)]
    pub(crate) audience: AudienceArg,
    /// Include chronological `InvestigationEvent` trace in text output.
    #[arg(long)]
    pub(crate) events: bool,
    /// Launch the interactive Zwergenleitstand TUI workbench for this investigation.
    #[arg(long)]
    pub(crate) tui: bool,
    /// Path to a TOML configuration file (optional in CLI and TUI modes).
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Optional loopback-only HTTP embedder base URL for the tool catalogue (ADR 0060).
    #[arg(long)]
    pub(crate) embedder_url: Option<String>,
    /// Model identifier for `--embedder-url`.
    #[arg(long)]
    pub(crate) embedder_model: Option<String>,
    /// Wire API for `--embedder-url` (`ollama` or `openai-compatible`).
    #[arg(long, value_enum)]
    pub(crate) embedder_api: Option<EmbedderApiArg>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum EmbedderApiArg {
    Ollama,
    OpenAiCompatible,
}

impl From<EmbedderApiArg> for netzzwergenwacht::config::EmbedderApiKind {
    fn from(value: EmbedderApiArg) -> Self {
        match value {
            EmbedderApiArg::Ollama => Self::Ollama,
            EmbedderApiArg::OpenAiCompatible => Self::OpenAiCompatible,
        }
    }
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent CLI flags (--latest, --allow-private, --browser, --axe, --lighthouse) map directly to clap arguments"
)]
pub(crate) struct VerifyArgs {
    /// Path to baseline JSONL/JSON report file.
    #[arg(long, conflicts_with = "latest", required_unless_present = "latest")]
    pub(crate) baseline: Option<PathBuf>,
    /// Compare against the newest stored run for this URL that persisted its `evaluated_rules`.
    #[arg(
        long,
        conflicts_with = "baseline",
        required_unless_present = "baseline"
    )]
    pub(crate) latest: bool,
    /// Target HTTP or HTTPS URL to re-investigate.
    pub(crate) url: String,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Optional file path to write the rendered verification report.
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Optional rule identifier filter to scope verification to a single rule.
    #[arg(long)]
    pub(crate) rule: Option<String>,
    /// Optional baseline run ID for attaching visual screenshot pixel diffs from the evidence store.
    #[arg(long)]
    pub(crate) baseline_run_id: Option<String>,
    /// Optional current run ID for attaching visual screenshot pixel diffs from the evidence store.
    #[arg(long)]
    pub(crate) current_run_id: Option<String>,
    /// Enable headless Chromium collection during verification (auto-enabled when baseline used it).
    #[arg(long)]
    pub(crate) browser: bool,
    /// Enable `axe-core` rendered accessibility collection during verification.
    #[arg(long)]
    pub(crate) axe: bool,
    /// Enable Lighthouse performance collection during verification.
    #[arg(long)]
    pub(crate) lighthouse: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct EvidenceArgs {
    /// Evidence bundle action to perform.
    #[command(subcommand)]
    pub(crate) action: EvidenceAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EvidenceAction {
    /// Verify an exported evidence bundle offline without extracting it.
    Verify(EvidenceVerifyArgs),
    /// Capture, list and compare content-addressed screenshots retained in the evidence store.
    Screenshots(EvidenceScreenshotsArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct EvidenceScreenshotsArgs {
    /// Screenshot action to perform.
    #[command(subcommand)]
    pub(crate) action: ScreenshotAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ScreenshotAction {
    /// Capture viewport (and optional full-page) PNG screenshot(s) into the evidence store.
    Capture(ScreenshotCaptureArgs),
    /// List stored screenshot metadata for one run.
    List(ScreenshotListArgs),
    /// Compare retained screenshots between two runs.
    Diff(ScreenshotDiffArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct ScreenshotCaptureArgs {
    /// Target HTTP or HTTPS URL to render and capture.
    pub(crate) url: String,
    /// Run identifier linking the screenshot(s) in the evidence store.
    #[arg(long)]
    pub(crate) run_id: String,
    /// Also capture a full scrolled document screenshot (`captureBeyondViewport`).
    #[arg(long)]
    pub(crate) full_page: bool,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Browser capture timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub(crate) timeout_secs: u64,
    /// Directory for the evidence store (defaults to `.nzw/evidence`).
    #[arg(long)]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = EvidenceFormat::Text)]
    pub(crate) format: EvidenceFormat,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ScreenshotListArgs {
    /// Run identifier to list screenshots for.
    pub(crate) run_id: String,
    /// Directory for the evidence store (defaults to `.nzw/evidence`).
    #[arg(long)]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = EvidenceFormat::Text)]
    pub(crate) format: EvidenceFormat,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ScreenshotDiffArgs {
    /// Baseline run identifier.
    pub(crate) baseline_run_id: String,
    /// Current run identifier.
    pub(crate) current_run_id: String,
    /// Directory for the evidence store (defaults to `.nzw/evidence`).
    #[arg(long)]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = EvidenceFormat::Text)]
    pub(crate) format: EvidenceFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum EvidenceFormat {
    Text,
    Json,
}

#[derive(Debug, clap::Args)]
pub(crate) struct EvidenceVerifyArgs {
    /// Path to the evidence bundle ZIP archive.
    pub(crate) bundle: PathBuf,
    /// Expected lowercase or uppercase SHA-256 hex digest of the whole bundle file.
    #[arg(long)]
    pub(crate) sha256: Option<String>,
    /// Exit with code 3 when no `--sha256` external digest is supplied.
    #[arg(long)]
    pub(crate) require_external_digest: bool,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = EvidenceFormat::Text)]
    pub(crate) format: EvidenceFormat,
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat clap flags, not a state machine"
)]
pub(crate) struct PatrolArgs {
    /// Target HTTP or HTTPS URL to patrol (omit when using `--targets`).
    pub(crate) url: Option<String>,
    /// Optional TOML configuration file (`[budget]`, `[policy]`, `[models]`).
    #[arg(short, long)]
    pub(crate) config: Option<PathBuf>,
    /// Path to a portfolio TOML file (`applications.toml`).
    #[arg(long)]
    pub(crate) targets: Option<PathBuf>,
    /// Enable selective Level 2 headless browser diagnostics on deep samples.
    #[arg(long)]
    pub(crate) browser: bool,
    /// Opt in to AI specialist and `KommandantZwerg` escalation (never enabled by ambient API keys).
    #[arg(long)]
    pub(crate) ai: bool,
    /// Directory for persistent application memory (defaults to `.nzw/memory`).
    #[arg(long, default_value = netzzwergenwacht::patrol::memory::DEFAULT_MEMORY_DIR)]
    pub(crate) memory_dir: PathBuf,
    /// Maximum pages actively inspected per patrol.
    #[arg(long, default_value_t = 10)]
    pub(crate) max_pages: usize,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Target stakeholder perspective for Markdown output.
    #[arg(long, value_enum, default_value_t = AudienceArg::Technical)]
    pub(crate) audience: AudienceArg,
    /// Launch the interactive Zwergenleitstand TUI workbench for this patrol.
    #[arg(long)]
    pub(crate) tui: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ReportArgs {
    /// Path to stored JSON or JSONL report file.
    pub(crate) file: PathBuf,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Optional file path to write the rendered report.
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Target stakeholder perspective for Markdown output.
    #[arg(long, value_enum, default_value_t = AudienceArg::Technical)]
    pub(crate) audience: AudienceArg,
    /// Optional local source repository root for read-only, bounded correlation on `--format handoff` (ADR 0067).
    #[arg(long)]
    pub(crate) source_repo: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat clap flags, not a state machine"
)]
pub(crate) struct TuiArgs {
    /// Optional target HTTP or HTTPS URL to audit or investigate immediately.
    pub(crate) url: Option<String>,
    /// Optional path to a saved JSON report (`AuditReport`, `InvestigationReport`, or `PatrolReport`) to explore offline.
    #[arg(long)]
    pub(crate) report: Option<PathBuf>,
    /// Optional path to a JSONL audit history file for offline regression analysis.
    #[arg(long)]
    pub(crate) history: Option<PathBuf>,
    /// Optional default output path when saving reports from the workbench (`w`).
    #[arg(short, long)]
    pub(crate) output: Option<PathBuf>,
    /// Initial diagnostic mode (`check`, `scan`, `investigate`, `patrol`).
    #[arg(short, long, value_enum, default_value_t = TuiModeArg::Check)]
    pub(crate) mode: TuiModeArg,
    /// Enable Level 2 headless Chromium collection (`BrowserZwerg` & `GestaltungsZwerg`).
    #[arg(long)]
    pub(crate) browser: bool,
    /// Enable Level 2 `axe-core` collection (`ZugänglichkeitsZwerg`).
    #[arg(long)]
    pub(crate) axe: bool,
    /// Enable Level 2 Lighthouse collection (`LeistungsZwerg`).
    #[arg(long)]
    pub(crate) lighthouse: bool,
    /// Allow loopback and private network targets (for local testing only).
    #[arg(long)]
    pub(crate) allow_private: bool,
    /// Optional path to a TOML configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Force monochrome rendering (`NO_COLOR` mode).
    #[arg(long)]
    pub(crate) monochrome: bool,
    /// Force high-contrast rendering.
    #[arg(long)]
    pub(crate) high_contrast: bool,
    /// Force ASCII-only borders and indicators.
    #[arg(long)]
    pub(crate) ascii: bool,
    /// Directory for persistent patrol memory shared with `nzw patrol` (defaults to `.nzw/memory`).
    #[arg(long, default_value = netzzwergenwacht::patrol::memory::DEFAULT_MEMORY_DIR)]
    pub(crate) memory_dir: PathBuf,
    /// Directory for the application-wide evidence store written by reconnaissance crawls.
    #[arg(long, default_value = ".nzw/evidence")]
    pub(crate) evidence_dir: PathBuf,
    /// Page bound for reconnaissance crawls launched from the workbench.
    #[arg(long, default_value_t = 50)]
    pub(crate) max_pages: usize,
    /// Link-following depth bound for reconnaissance crawls.
    #[arg(long, default_value_t = 2)]
    pub(crate) max_depth: usize,
}

#[derive(Debug, clap::Args)]
pub(crate) struct McpArgs {
    /// Allow loopback and private network targets for all MCP tool calls.
    #[arg(long)]
    pub(crate) allow_private: bool,

    /// Directory holding `evidence.db`, which the tools that read through the Workbench service
    /// use. A tool call cannot change it.
    #[arg(long, default_value = ".nzw/evidence")]
    pub(crate) evidence_dir: std::path::PathBuf,
}
