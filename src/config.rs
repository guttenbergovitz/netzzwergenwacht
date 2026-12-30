//! TOML configuration loading and policy quality-gate evaluation.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::analysis::AuditReport;
use crate::brigade::DwarfId;
use crate::domain::{CollectorOutcome, ExecutionBudget, Severity, TargetPolicy};

/// Errors returned when loading or validating an [`AppConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read configuration file.
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to parse TOML syntax or fields.
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
    /// The file parsed but contains values that cannot be used.
    #[error("invalid configuration at `{field}`: {message}")]
    Validation {
        /// Dotted path of the offending field.
        field: String,
        /// Why the value is unusable.
        message: String,
    },
}

impl ConfigError {
    /// Builds a [`ConfigError::Validation`] for `field`.
    fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Top-level application configuration loaded from TOML.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    /// Resource governance limits.
    pub budget: BudgetConfig,
    /// Audit policy and CI quality-gate thresholds.
    pub policy: PolicyConfig,
    /// Per-role and per-dwarf LLM provider/model routing.
    pub models: ModelRoutingConfig,
    /// External diagnostic dependencies such as the DNS resolver.
    pub dns: DnsConfig,
    /// Optional loopback-only HTTP embedder for the dynamic tool catalogue (ADR 0060).
    pub embedder: EmbedderConfig,
}

impl AppConfig {
    /// Loads and parses an [`AppConfig`] from a TOML file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read or contains invalid TOML.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    /// Converts [`BudgetConfig`] into a validated [`ExecutionBudget`].
    #[must_use]
    pub fn execution_budget(&self) -> ExecutionBudget {
        let defaults = ExecutionBudget::default();
        ExecutionBudget {
            audit_timeout: Duration::from_secs(
                self.budget
                    .audit_timeout_secs
                    .unwrap_or(defaults.audit_timeout.as_secs())
                    .max(1),
            ),
            http_timeout: Duration::from_secs(
                self.budget
                    .http_timeout_secs
                    .unwrap_or(defaults.http_timeout.as_secs())
                    .max(1),
            ),
            max_redirects: self.budget.max_redirects.unwrap_or(defaults.max_redirects),
            max_response_bytes: self
                .budget
                .max_response_bytes
                .unwrap_or(defaults.max_response_bytes)
                .max(1),
            max_concurrency: self
                .budget
                .max_concurrency
                .unwrap_or(defaults.max_concurrency)
                .max(1),
        }
    }

    /// Returns the effective [`TargetPolicy`].
    #[must_use]
    pub const fn target_policy(&self) -> TargetPolicy {
        if self.policy.allow_private {
            TargetPolicy::AllowPrivate
        } else {
            TargetPolicy::PublicOnly
        }
    }
}

/// Supported `rig-core` LLM provider families.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Default,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// `OpenAI` and OpenAI-compatible endpoints (`OpenRouter`, vLLM, `LiteLLM`).
    #[default]
    #[serde(rename = "openai")]
    OpenAi,
    /// Anthropic Claude Messages API.
    Anthropic,
    /// Local Ollama server.
    Ollama,
}

/// Provider and model selection for an agent role or specific dwarf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelSpec {
    /// Provider family (`openai`, `anthropic`, `ollama`).
    ///
    /// The historical `kind` spelling is accepted as an alias so configuration files
    /// written against the older documentation keep working.
    #[serde(alias = "kind")]
    pub provider: ProviderKind,
    /// Model identifier (for example `"gpt-4o-mini"` or `"claude-3-5-sonnet-latest"`).
    pub model: String,
    /// Optional base URL override.
    pub base_url: Option<String>,
    /// Optional environment variable name holding the API key.
    pub api_key_env: Option<String>,
}

impl Default for ModelSpec {
    fn default() -> Self {
        Self {
            provider: ProviderKind::OpenAi,
            model: "gpt-4o-mini".to_owned(),
            base_url: None,
            api_key_env: None,
        }
    }
}

/// Wire format for the optional loopback HTTP embedder (`[embedder].api`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbedderApiKind {
    /// Ollama native `POST {base_url}/api/embed`.
    #[default]
    Ollama,
    /// OpenAI-compatible `POST {base_url}/v1/embeddings`.
    OpenAiCompatible,
}

/// Optional loopback-only HTTP embedder configuration (`[embedder]`, ADR 0060).
///
/// When `base_url` is unset, the tool catalogue uses the offline deterministic
/// feature-hash embedder. Public hosted hosts are rejected so model-written
/// queries derived from audited pages never leave the local machine.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmbedderConfig {
    /// Loopback HTTP(S) base URL (for example `http://127.0.0.1:11434`).
    pub base_url: Option<String>,
    /// Embedding model identifier expected by the local endpoint.
    pub model: Option<String>,
    /// Wire protocol spoken by the endpoint.
    pub api: EmbedderApiKind,
}

/// External diagnostic dependency configuration (`[dns]`).
///
/// `NetzZwergenWacht` is local-first: no external resolver is contacted unless an
/// endpoint is configured here. The endpoint is recorded with the observation so
/// a reader can tell which resolver produced the answer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Optional DNS-over-HTTPS JSON endpoint used for CAA lookups.
    ///
    /// The endpoint must use `https`. When absent, CAA acquisition is not attempted
    /// and the observation records [`crate::domain::CaaLookupOutcome::NotAttempted`]
    /// rather than an empty successful result.
    pub caa_doh_endpoint: Option<String>,
}

/// Per-role and per-dwarf model routing configuration (`[models]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelRoutingConfig {
    /// Default fallback model used when no role or dwarf override is set.
    pub default: ModelSpec,
    /// Optional model override for `KommandantZwerg`.
    pub kommandant: Option<ModelSpec>,
    /// Optional model override for specialist dwarfs.
    pub specialist: Option<ModelSpec>,
    /// Optional model override for `DokumentationsZwerg`.
    pub dokumentation: Option<ModelSpec>,
    /// Optional per-dwarf overrides keyed by lowercase dwarf ID (e.g. `"leistungs"`, `"gestaltungs"`).
    pub dwarfs: BTreeMap<String, ModelSpec>,
}

impl ModelSpec {
    /// Returns a specification for `provider`/`model` that keeps this specification's
    /// endpoint and credential variable when the provider is unchanged.
    ///
    /// A custom endpoint belongs to the provider it was configured for; borrowing it for
    /// a different provider would silently redirect traffic.
    #[must_use]
    pub fn with_model_override(&self, provider: ProviderKind, model: &str) -> Self {
        if self.provider == provider {
            Self {
                provider,
                model: model.to_owned(),
                base_url: self.base_url.clone(),
                api_key_env: self.api_key_env.clone(),
            }
        } else {
            Self {
                provider,
                model: model.to_owned(),
                base_url: None,
                api_key_env: None,
            }
        }
    }
}

impl ModelRoutingConfig {
    /// Resolves the effective [`ModelSpec`] for `dwarf_id`.
    #[must_use]
    pub fn resolve_for_dwarf(&self, dwarf_id: DwarfId) -> &ModelSpec {
        if let Some(specific) = self.dwarfs.get(dwarf_id.config_key()) {
            return specific;
        }
        match dwarf_id {
            DwarfId::Kommandant => self.kommandant.as_ref().unwrap_or(&self.default),
            DwarfId::Dokumentations => self.dokumentation.as_ref().unwrap_or(&self.default),
            _ => self.specialist.as_ref().unwrap_or(&self.default),
        }
    }

    /// Describes where the effective specification for `dwarf_id` came from.
    ///
    /// The label is stable and safe to display: it names the configuration table that
    /// supplied the value, never a credential.
    #[must_use]
    pub fn resolve_origin_for_dwarf(&self, dwarf_id: DwarfId) -> &'static str {
        if self.dwarfs.contains_key(dwarf_id.config_key()) {
            return "models.dwarfs";
        }
        match dwarf_id {
            DwarfId::Kommandant if self.kommandant.is_some() => "models.kommandant",
            DwarfId::Dokumentations if self.dokumentation.is_some() => "models.dokumentation",
            _ if self.specialist.is_some() => "models.specialist",
            _ => "models.default",
        }
    }
}

/// Resource budget configuration section (`[budget]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// End-to-end collection deadline in seconds.
    pub audit_timeout_secs: Option<u64>,
    /// Per-request HTTP timeout in seconds.
    pub http_timeout_secs: Option<u64>,
    /// Maximum HTTP redirects to follow.
    pub max_redirects: Option<usize>,
    /// Maximum response payload bytes.
    pub max_response_bytes: Option<usize>,
    /// Maximum concurrent targets in batch mode.
    pub max_concurrency: Option<usize>,
}

/// Policy quality-gate thresholds (`[policy]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Fail quality gate if any finding has severity `>= fail_on_severity`.
    pub fail_on_severity: Option<Severity>,
    /// Maximum allowed critical findings before failing.
    pub max_critical: Option<usize>,
    /// Maximum allowed high findings before failing.
    pub max_high: Option<usize>,
    /// Permit private/loopback targets (for local testing only).
    pub allow_private: bool,
    /// Verify external (third-party) link reachability during `check` (ADR 0040).
    /// Off by default: enabling contacts third-party hosts from the auditor.
    #[serde(default)]
    pub external_link_checks: bool,
    /// Optional Level 2 collectors (`"browser"`, `"lighthouse"`, `"axe"`) that must
    /// produce `"captured"` evidence for the quality gate to pass.
    pub require_collectors: Vec<String>,
    /// Optional upper bound on `skipped_checks + unavailable_checks` for coverage-aware gates.
    #[serde(default)]
    pub max_skipped_checks: Option<usize>,
    /// When `true`, fail the release gate if `overall_verdict` lacks evidence (`InsufficientEvidence` or `NotEvaluated`).
    /// Defaults to `false` for ad-hoc interactive CLI runs; CI profiles and non-interactive orchestrator
    /// invocations (ADR 0061 Milestone 4) should set it to `true` for the commissioned scope.
    #[serde(default)]
    pub require_complete_coverage: bool,
    /// Explicit finding waivers with mandatory expiry timestamps.
    #[serde(default)]
    pub waivers: Vec<FindingWaiver>,
}

/// Time-bounded finding waiver for release quality gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingWaiver {
    /// Exact rule identifier to waive (for example `"sec.headers.hsts"`).
    pub rule_id: String,
    /// Optional exact finding fingerprint restricting the waiver to one finding instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional exact application/seed URL restricting where this waiver applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    /// Optional exact page URL restricting where this waiver applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_url: Option<String>,
    /// Mandatory non-empty audit-trail justification for waiving this finding.
    pub reason: String,
    /// Unix epoch timestamp (seconds) after which this waiver is expired and ignored.
    pub expires_at_unix_secs: i64,
}

pub use nzw_contracts::verdict::AcceptanceOutcome;

/// One finding that an active waiver suppressed, with the waiver that did it.
///
/// Recorded with the policy outcome so an interface can mark the finding and show why it does
/// not count against the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaivedFinding {
    /// Rule the finding was raised by.
    pub rule_id: String,
    /// Page the finding was raised on; `None` for an application-level finding.
    pub page_url: Option<String>,
    /// Identity of the finding, which with the rule and page identifies it in the run.
    pub fingerprint: String,
    /// The justification recorded with the waiver.
    pub reason: String,
    /// When the waiver stops applying, in Unix seconds.
    pub expires_at_unix_secs: i64,
}

/// Result of evaluating an [`AuditReport`] or [`crate::discovery::CrawlSummary`]
/// against a [`PolicyConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PolicyEvaluation {
    /// Canonical acceptance outcome (`pass`, `fail`, `insufficient_evidence`, `error`).
    pub outcome: AcceptanceOutcome,
    /// Whether the audit satisfied all configured policy gates (`outcome == Pass`).
    pub passed: bool,
    /// Human-readable gate violations when `passed` is `false`.
    pub violations: Vec<String>,
    /// Multi-dimensional quality assessment underlying this evaluation.
    #[serde(default)]
    pub quality_assessment: Option<crate::analysis::assessment::QualityAssessment>,
    /// Number of findings suppressed by active (non-expired) waivers.
    #[serde(default)]
    pub waived_findings: usize,
    /// Which findings those were and why. Empty for a run evaluated before this was recorded,
    /// so a count above an empty list means "not recorded", not "none".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waived: Vec<WaivedFinding>,
    /// Identifiers of configured waivers that were expired at evaluation time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expired_waivers: Vec<String>,
}

impl<'de> Deserialize<'de> for PolicyEvaluation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)]
            outcome: Option<AcceptanceOutcome>,
            passed: bool,
            violations: Vec<String>,
            #[serde(default)]
            quality_assessment: Option<crate::analysis::assessment::QualityAssessment>,
            #[serde(default)]
            waived_findings: usize,
            #[serde(default)]
            waived: Vec<WaivedFinding>,
            #[serde(default)]
            expired_waivers: Vec<String>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let outcome = wire.outcome.unwrap_or(if wire.passed {
            AcceptanceOutcome::Pass
        } else {
            AcceptanceOutcome::Fail
        });
        Ok(Self {
            outcome,
            passed: wire.passed,
            violations: wire.violations,
            quality_assessment: wire.quality_assessment,
            waived_findings: wire.waived_findings,
            waived: wire.waived,
            expired_waivers: wire.expired_waivers,
        })
    }
}

/// Evaluates `report` against `policy`.
///
/// When no explicit threshold (`fail_on_severity`, `max_critical`, `max_high`)
/// is configured, any finding of `Low` or higher severity (or `Partial`
/// collection) fails the gate.
#[must_use]
pub fn evaluate_policy(report: &AuditReport, policy: &PolicyConfig) -> PolicyEvaluation {
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    evaluate_policy_at(report, policy, now_unix_secs)
}

/// Evaluates `report` against `policy` at an explicit Unix timestamp (`now_unix_secs`)
/// so waiver expiry checks are deterministic in tests and offline replay.
#[must_use]
pub fn evaluate_policy_at(
    report: &AuditReport,
    policy: &PolicyConfig,
    now_unix_secs: i64,
) -> PolicyEvaluation {
    let mut violations = Vec::new();
    let mut coverage_insufficient = false;
    let mut execution_error = false;
    let (active_waivers, expired_waivers) = partition_waivers(
        &policy.waivers,
        report.target.as_str(),
        report.target.as_str(),
        now_unix_secs,
    );

    if let Some(err) = &report.store_error {
        execution_error = true;
        violations.push(format!("evidence persistence failed: {err}"));
    }
    if report.cancelled {
        execution_error = true;
        violations.push("the run was cancelled; the report is partial".to_owned());
    }
    if matches!(report.http, CollectorOutcome::Failed { .. }) {
        execution_error = true;
        violations.push("HTTP collection failed".to_owned());
    } else if matches!(report.http, CollectorOutcome::Skipped { .. }) {
        coverage_insufficient = true;
        violations.push("HTTP collection was skipped".to_owned());
    } else if let CollectorOutcome::Unavailable { reason } = &report.http {
        coverage_insufficient = true;
        violations.push(format!("HTTP collection was unavailable: {reason}"));
    } else if matches!(report.http, CollectorOutcome::Partial { .. }) {
        coverage_insufficient = true;
        violations.push("HTTP collection was partial (response truncated)".to_owned());
    }

    let before_req = violations.len();
    check_required_collectors(report, &policy.require_collectors, &mut violations);
    if violations.len() > before_req {
        coverage_insufficient = true;
    }

    let finding_stats = count_unwaived_findings(
        report
            .analysers
            .iter()
            .flat_map(|a| a.findings.iter())
            .map(|f| FindingGateInput {
                rule_id: f.rule_id.as_str(),
                fingerprint: &f.fingerprint.0,
                severity: f.severity,
                page_url: Some(report.target.as_str()),
            }),
        &active_waivers,
        report.target.as_str(),
        policy.fail_on_severity,
    );
    let has_finding_violation = apply_finding_thresholds(policy, &finding_stats, &mut violations);

    let incomplete_checks = report.summary.skipped_checks + report.summary.unavailable_checks;
    if let Some(max_skipped) = policy.max_skipped_checks
        && incomplete_checks > max_skipped
    {
        coverage_insufficient = true;
        violations.push(format!(
            "incomplete checks ({incomplete_checks} skipped/unavailable) exceeded max_skipped_checks ({max_skipped})"
        ));
    }

    let assessment = crate::analysis::assessment::assess_audit_report(report);
    if policy.require_complete_coverage && assessment.overall_verdict.lacks_evidence() {
        coverage_insufficient = true;
        violations.push(format!(
            "coverage-aware gate failed: overall quality verdict is {:?}",
            assessment.overall_verdict
        ));
    }

    let outcome = resolve_acceptance_outcome(
        execution_error,
        has_finding_violation,
        coverage_insufficient,
    );

    PolicyEvaluation {
        outcome,
        passed: outcome == AcceptanceOutcome::Pass,
        violations,
        quality_assessment: Some(assessment),
        waived_findings: finding_stats.waived.len(),
        waived: finding_stats.waived,
        expired_waivers,
    }
}

/// Evaluates an application-wide [`crate::discovery::CrawlSummary`] against
/// `policy`, incorporating page, resource, systemic, graph, coverage,
/// interruption, and persistence outcomes.
#[must_use]
pub fn evaluate_crawl_policy(
    summary: &crate::discovery::CrawlSummary,
    policy: &PolicyConfig,
    deadline_exceeded: bool,
    persistence_error: Option<&str>,
) -> PolicyEvaluation {
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    evaluate_crawl_policy_at(
        summary,
        policy,
        deadline_exceeded,
        persistence_error,
        now_unix_secs,
    )
}

/// Deterministic variant of [`evaluate_crawl_policy`] at an explicit Unix
/// timestamp (`now_unix_secs`).
#[must_use]
pub fn evaluate_crawl_policy_at(
    summary: &crate::discovery::CrawlSummary,
    policy: &PolicyConfig,
    deadline_exceeded: bool,
    persistence_error: Option<&str>,
    now_unix_secs: i64,
) -> PolicyEvaluation {
    let mut violations = Vec::new();
    let mut execution_error = false;
    let mut coverage_insufficient = false;

    if let Some(err) = persistence_error {
        execution_error = true;
        violations.push(format!("evidence persistence failed: {err}"));
    }

    if !summary.recovery_errors.is_empty() {
        execution_error = true;
        violations.push(format!(
            "crawl checkpoint/recovery error(s): {}",
            summary.recovery_errors.join("; ")
        ));
    }

    if summary.coverage.analysed_urls == 0 && summary.coverage.failed_urls > 0 && !deadline_exceeded
    {
        execution_error = true;
        violations.push("seed acquisition failed; zero pages analysed".to_owned());
    }
    if summary.coverage.analysed_urls == 0 && !execution_error {
        coverage_insufficient = true;
        violations.push("no pages were analysed; acceptance cannot pass".to_owned());
    }
    if deadline_exceeded {
        coverage_insufficient = true;
        violations.push("audit deadline exceeded; results are incomplete".to_owned());
    }
    if summary.coverage.cancelled_by_request {
        coverage_insufficient = true;
        violations.push("scan cancelled by request; results are incomplete".to_owned());
    }

    let (active_waivers, expired_waivers) = partition_waivers(
        &policy.waivers,
        summary.seed.as_str(),
        summary.seed.as_str(),
        now_unix_secs,
    );

    // Gate-eligible findings, each counted once:
    // - page findings, including browser-sampled ones, scoped to their page;
    // - application-level graph results, including the resource analyser, scoped to the
    //   application (no page), so a page-scoped waiver cannot reach them.
    // Systemic issues are excluded because they cluster page findings already counted.
    // External link checks are opt-in observations about third parties, not findings.
    let page_findings = summary.page_diagnostics.iter().flat_map(|d| {
        d.findings.iter().map(move |f| FindingGateInput {
            rule_id: f.rule_id.as_str(),
            fingerprint: &f.fingerprint.0,
            severity: f.severity,
            page_url: Some(d.url.as_str()),
        })
    });
    let graph_findings = summary.graph_results.iter().flat_map(|a| {
        a.findings.iter().map(|f| FindingGateInput {
            rule_id: f.rule_id.as_str(),
            fingerprint: &f.fingerprint.0,
            severity: f.severity,
            page_url: None,
        })
    });
    let finding_stats = count_unwaived_findings(
        page_findings.chain(graph_findings),
        &active_waivers,
        summary.seed.as_str(),
        policy.fail_on_severity,
    );
    let has_finding_violation = apply_finding_thresholds(policy, &finding_stats, &mut violations);

    let incomplete_crawl = deadline_exceeded
        || summary.budget_exhausted
        || summary.coverage.cancelled_urls > 0
        || summary.coverage.skipped_budget_urls > 0
        || summary.coverage.failed_urls > 0
        || summary.coverage.resources.failed_resources > 0
        || summary.coverage.resources.cancelled_resources > 0;
    if policy.require_complete_coverage && incomplete_crawl {
        coverage_insufficient = true;
        violations.push(format!(
            "incomplete crawl coverage (analysed={}, failed={}, skipped={}, cancelled={}, deadline_exceeded={deadline_exceeded})",
            summary.coverage.analysed_urls,
            summary.coverage.failed_urls,
            summary.coverage.skipped_budget_urls,
            summary.coverage.cancelled_urls,
        ));
    }

    let assessment = crate::analysis::assessment::assess_crawl_summary(summary);
    if policy.require_complete_coverage && assessment.overall_verdict.lacks_evidence() {
        coverage_insufficient = true;
        violations.push(format!(
            "coverage-aware gate failed: overall quality verdict is {:?}",
            assessment.overall_verdict
        ));
    }

    let outcome = resolve_acceptance_outcome(
        execution_error,
        has_finding_violation,
        coverage_insufficient,
    );

    PolicyEvaluation {
        outcome,
        passed: outcome == AcceptanceOutcome::Pass,
        violations,
        quality_assessment: Some(assessment),
        waived_findings: finding_stats.waived.len(),
        waived: finding_stats.waived,
        expired_waivers,
    }
}

struct FindingGateInput<'a> {
    rule_id: &'a str,
    fingerprint: &'a str,
    severity: Severity,
    /// Page the finding was raised on; `None` for application-level (graph) findings, which a
    /// page-scoped waiver must not match.
    page_url: Option<&'a str>,
}

#[derive(Default)]
struct FindingGateStats {
    waived: Vec<WaivedFinding>,
    critical: usize,
    high: usize,
    actionable: usize,
    threshold_matches: usize,
}

fn count_unwaived_findings<'a>(
    findings: impl Iterator<Item = FindingGateInput<'a>>,
    active_waivers: &[&FindingWaiver],
    application: &str,
    fail_on_severity: Option<Severity>,
) -> FindingGateStats {
    let mut stats = FindingGateStats::default();
    for item in findings {
        let covering = active_waivers.iter().find(|w| {
            waiver_matches(
                w,
                item.rule_id,
                item.fingerprint,
                application,
                item.page_url,
            )
        });
        if let Some(waiver) = covering {
            stats.waived.push(WaivedFinding {
                rule_id: item.rule_id.to_owned(),
                page_url: item.page_url.map(str::to_owned),
                fingerprint: item.fingerprint.to_owned(),
                reason: waiver.reason.clone(),
                expires_at_unix_secs: waiver.expires_at_unix_secs,
            });
            continue;
        }
        if item.severity == Severity::Critical {
            stats.critical += 1;
        } else if item.severity == Severity::High {
            stats.high += 1;
        }
        if item.severity >= Severity::Low {
            stats.actionable += 1;
        }
        if fail_on_severity.is_some_and(|threshold| item.severity >= threshold) {
            stats.threshold_matches += 1;
        }
    }
    stats
}

fn apply_finding_thresholds(
    policy: &PolicyConfig,
    stats: &FindingGateStats,
    violations: &mut Vec<String>,
) -> bool {
    let mut failed = false;
    let has_explicit_thresholds = policy.fail_on_severity.is_some()
        || policy.max_critical.is_some()
        || policy.max_high.is_some();

    if let Some(threshold) = policy.fail_on_severity
        && stats.threshold_matches > 0
    {
        failed = true;
        violations.push(format!(
            "{} findings met or exceeded severity threshold {threshold:?}",
            stats.threshold_matches
        ));
    }
    if let Some(max_crit) = policy.max_critical
        && stats.critical > max_crit
    {
        failed = true;
        violations.push(format!(
            "critical findings ({}) exceeded max_critical ({max_crit})",
            stats.critical
        ));
    }
    if let Some(max_high) = policy.max_high
        && stats.high > max_high
    {
        failed = true;
        violations.push(format!(
            "high findings ({}) exceeded max_high ({max_high})",
            stats.high
        ));
    }
    if !has_explicit_thresholds && stats.actionable > 0 {
        failed = true;
        violations.push(format!(
            "{} actionable findings detected under default policy",
            stats.actionable
        ));
    }
    failed
}

const fn resolve_acceptance_outcome(
    execution_error: bool,
    has_finding_violation: bool,
    coverage_insufficient: bool,
) -> AcceptanceOutcome {
    if execution_error {
        AcceptanceOutcome::Error
    } else if has_finding_violation {
        AcceptanceOutcome::Fail
    } else if coverage_insufficient {
        AcceptanceOutcome::InsufficientEvidence
    } else {
        AcceptanceOutcome::Pass
    }
}

fn waiver_matches(
    waiver: &FindingWaiver,
    rule_id: &str,
    fingerprint: &str,
    application: &str,
    page_url: Option<&str>,
) -> bool {
    if waiver.reason.trim().is_empty() || waiver.rule_id.trim() != rule_id {
        return false;
    }
    if let Some(fp) = waiver.fingerprint.as_deref()
        && fp.trim() != fingerprint
    {
        return false;
    }
    if let Some(app) = waiver.application.as_deref()
        && app.trim() != application
    {
        return false;
    }
    if let Some(page) = waiver.page_url.as_deref()
        && page_url.is_none_or(|url| page.trim() != url)
    {
        return false;
    }
    true
}

fn partition_waivers<'a>(
    waivers: &'a [FindingWaiver],
    application: &str,
    page_url: &str,
    now_unix_secs: i64,
) -> (Vec<&'a FindingWaiver>, Vec<String>) {
    let mut active = Vec::new();
    let mut expired = Vec::new();
    for waiver in waivers {
        if waiver.reason.trim().is_empty() {
            continue;
        }
        let app_ok = waiver
            .application
            .as_deref()
            .is_none_or(|a| a.trim() == application);
        let page_ok = waiver
            .page_url
            .as_deref()
            .is_none_or(|p| p.trim() == page_url);
        if !app_ok && !page_ok {
            continue;
        }
        if waiver.expires_at_unix_secs <= now_unix_secs {
            expired.push(format!(
                "{} (expired at {})",
                waiver.rule_id, waiver.expires_at_unix_secs
            ));
        } else {
            active.push(waiver);
        }
    }
    (active, expired)
}

fn check_required_collectors(
    report: &AuditReport,
    require_collectors: &[String],
    violations: &mut Vec<String>,
) {
    for req in require_collectors {
        let name = req.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        match report
            .level2_collectors
            .iter()
            .find(|c| c.collector.as_str() == name)
        {
            Some(status) if status.state == crate::domain::CollectorState::Captured => {}
            Some(status) => {
                let detail = status.detail.as_deref().unwrap_or("no detail");
                violations.push(format!(
                    "required collector `{name}` did not capture evidence (state={}, {detail})",
                    status.state
                ));
            }
            None => {
                violations.push(format!(
                    "required collector `{name}` outcome is missing from report"
                ));
            }
        }
    }
}

/// Where the effective configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// A file named explicitly with `--config`.
    ExplicitFile(std::path::PathBuf),
    /// A file named by the `NZW_CONFIG` environment variable.
    EnvironmentFile(std::path::PathBuf),
    /// `nzw.toml` found in the current working directory.
    WorkingDirectory(std::path::PathBuf),
    /// The user configuration file under `$XDG_CONFIG_HOME` or `$HOME/.config`.
    UserConfig(std::path::PathBuf),
    /// No file was found; built-in defaults are in effect.
    BuiltInDefaults,
}

impl ConfigSource {
    /// Returns a human-readable description suitable for `nzw config show`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::ExplicitFile(path) => format!("explicit file {}", path.display()),
            Self::EnvironmentFile(path) => format!("NZW_CONFIG {}", path.display()),
            Self::WorkingDirectory(path) => format!("working directory {}", path.display()),
            Self::UserConfig(path) => format!("user configuration {}", path.display()),
            Self::BuiltInDefaults => "built-in defaults".to_owned(),
        }
    }
}

/// A parsed configuration together with the source that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    /// Validated configuration.
    pub config: AppConfig,
    /// Where it came from.
    pub source: ConfigSource,
}

/// Configuration discovery inputs, resolved in precedence order.
///
/// The struct is explicit so discovery is testable without mutating process-wide
/// environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiscovery {
    /// Path supplied with `--config`.
    pub explicit: Option<std::path::PathBuf>,
    /// Path supplied by `NZW_CONFIG`.
    pub environment: Option<std::path::PathBuf>,
    /// Directory searched for `nzw.toml`.
    pub working_directory: std::path::PathBuf,
    /// User configuration path, when one can be determined.
    pub user_config: Option<std::path::PathBuf>,
}

impl ConfigDiscovery {
    /// Collects discovery inputs from the current process environment.
    #[must_use]
    pub fn from_process() -> Self {
        let environment = std::env::var("NZW_CONFIG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(std::path::PathBuf::from);
        let user_config = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .map(|home| std::path::PathBuf::from(home).join(".config"))
            })
            .map(|root| root.join("netzzwergenwacht").join("nzw.toml"));
        Self {
            explicit: None,
            environment,
            working_directory: std::env::current_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from(".")),
            user_config,
        }
    }

    /// Resolves the configuration that applies to this invocation.
    ///
    /// A missing discovered file is not an error: built-in defaults apply and the
    /// source says so. A file that exists but cannot be parsed or validated is an
    /// error, because silently ignoring an operator's configuration would be worse
    /// than refusing to start.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a named or existing file cannot be read, parsed or
    /// validated.
    pub fn resolve(&self) -> Result<LoadedConfig, ConfigError> {
        if let Some(path) = &self.explicit {
            return Ok(LoadedConfig {
                config: load_validated(path)?,
                source: ConfigSource::ExplicitFile(path.clone()),
            });
        }
        if let Some(path) = &self.environment {
            return Ok(LoadedConfig {
                config: load_validated(path)?,
                source: ConfigSource::EnvironmentFile(path.clone()),
            });
        }
        let local = self.working_directory.join("nzw.toml");
        if local.is_file() {
            let config = load_validated(&local)?;
            if config.policy.allow_private {
                return Err(ConfigError::validation(
                    "policy.allow_private",
                    "working-directory nzw.toml may not silently enable allow_private; pass --allow-private or --config explicitly",
                ));
            }
            return Ok(LoadedConfig {
                config,
                source: ConfigSource::WorkingDirectory(local),
            });
        }
        if let Some(user) = &self.user_config
            && user.is_file()
        {
            return Ok(LoadedConfig {
                config: load_validated(user)?,
                source: ConfigSource::UserConfig(user.clone()),
            });
        }
        let config = AppConfig::default();
        config.validate()?;
        Ok(LoadedConfig {
            config,
            source: ConfigSource::BuiltInDefaults,
        })
    }
}

fn load_validated(path: &Path) -> Result<AppConfig, ConfigError> {
    let config = AppConfig::from_toml_file(path)?;
    config.validate()?;
    Ok(config)
}

/// Resolved provider and model for one agent, with its configuration origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveRoute {
    /// Lowercase configuration key of the agent.
    pub agent: String,
    /// German display name (`KommandantZwerg`, `NetzZwerg`, …).
    pub display_name: String,
    /// Provider family.
    pub provider: String,
    /// Model identifier.
    pub model: String,
    /// Configured endpoint override, if any.
    pub base_url: Option<String>,
    /// Where the credential is expected to come from, without revealing it.
    pub credential_reference: String,
    /// Configuration table that supplied this route.
    pub origin: String,
}

/// Redacted, resolved view of an [`AppConfig`].
///
/// Secrets never appear: routes name the credential *source* only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveConfiguration {
    /// Human-readable configuration source.
    pub source: String,
    /// Effective target policy (`public_only` or `allow_private`).
    pub target_policy: String,
    /// End-to-end collection deadline in seconds.
    pub audit_timeout_secs: u64,
    /// Per-request HTTP timeout in seconds.
    pub http_timeout_secs: u64,
    /// Maximum redirects.
    pub max_redirects: usize,
    /// Maximum response bytes.
    pub max_response_bytes: usize,
    /// Maximum concurrency.
    pub max_concurrency: usize,
    /// Collectors the policy gate requires.
    pub require_collectors: Vec<String>,
    /// Configured DNS-over-HTTPS endpoint for CAA, if any.
    pub dns_caa_endpoint: Option<String>,
    /// Resolved model route per agent.
    pub routes: Vec<EffectiveRoute>,
    /// Whether opt-in third-party external link reachability checks are enabled.
    pub external_link_checks: bool,
}

impl EffectiveConfiguration {
    /// Renders the configuration as terminal lines for `nzw config show` and the
    /// Mission Review panel.
    #[must_use]
    pub fn render_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("Configuration source : {}", self.source),
            format!("Target policy        : {}", self.target_policy),
            format!(
                "Budget               : audit {} s, http {} s, redirects {}, response {} B, concurrency {}",
                self.audit_timeout_secs,
                self.http_timeout_secs,
                self.max_redirects,
                self.max_response_bytes,
                self.max_concurrency
            ),
            format!(
                "Required collectors  : {}",
                if self.require_collectors.is_empty() {
                    "none".to_owned()
                } else {
                    self.require_collectors.join(", ")
                }
            ),
            format!(
                "DNS CAA endpoint     : {}",
                self.dns_caa_endpoint.as_deref().unwrap_or("not configured")
            ),
            format!(
                "External link checks : {}",
                if self.external_link_checks {
                    "enabled (third-party hosts will be contacted)"
                } else {
                    "disabled (default)"
                }
            ),
            "Model routing        :".to_owned(),
        ];
        for route in &self.routes {
            let endpoint = route.base_url.as_deref().unwrap_or("provider default");
            lines.push(format!(
                "  {:<18} {:<22} {:>8} / {}  [{}] endpoint={} credential={}",
                route.agent,
                route.display_name,
                route.provider,
                route.model,
                route.origin,
                endpoint,
                route.credential_reference
            ));
        }
        lines
    }
}

impl ProviderKind {
    /// Returns the canonical configuration spelling of this provider.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Ollama => "ollama",
        }
    }
}

fn is_local_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

pub(crate) fn validate_endpoint(field: &str, raw: &str) -> Result<(), ConfigError> {
    let url = url::Url::parse(raw)
        .map_err(|err| ConfigError::validation(field, format!("not a valid URL: {err}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::validation(
            field,
            "must not contain embedded credentials",
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(ConfigError::validation(field, "must name a host"));
    };
    match url.scheme() {
        "https" => {}
        "http" if is_local_host(host) => {}
        "http" => {
            return Err(ConfigError::validation(
                field,
                "plain http is only permitted for loopback endpoints; use https",
            ));
        }
        other => {
            return Err(ConfigError::validation(
                field,
                format!("unsupported scheme `{other}`"),
            ));
        }
    }
    Ok(())
}

fn validate_embedder_config(embedder: &EmbedderConfig) -> Result<(), ConfigError> {
    let Some(base_url) = &embedder.base_url else {
        return Ok(());
    };
    validate_endpoint("embedder.base_url", base_url)?;
    let parsed = url::Url::parse(base_url).map_err(|err| {
        ConfigError::validation("embedder.base_url", format!("not a valid URL: {err}"))
    })?;
    let is_loopback = parsed.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if !is_loopback {
        return Err(ConfigError::validation(
            "embedder.base_url",
            "must be a loopback host (127.0.0.0/8, ::1 or localhost) so tool queries never leave the host",
        ));
    }
    let model = embedder.model.as_deref().map_or("", str::trim);
    if model.is_empty() {
        return Err(ConfigError::validation(
            "embedder.model",
            "must be set and non-empty when embedder.base_url is configured",
        ));
    }
    if model.len() > 200 || model.chars().any(char::is_control) {
        return Err(ConfigError::validation(
            "embedder.model",
            "model identifier must be at most 200 characters and free of control characters",
        ));
    }
    Ok(())
}

fn validate_model_spec(field: &str, spec: &ModelSpec) -> Result<(), ConfigError> {
    if spec.model.trim().is_empty() {
        return Err(ConfigError::validation(
            format!("{field}.model"),
            "model identifier must not be empty",
        ));
    }
    if spec.model.len() > 200 || spec.model.chars().any(char::is_control) {
        return Err(ConfigError::validation(
            format!("{field}.model"),
            "model identifier must be at most 200 characters and free of control characters",
        ));
    }
    if let Some(base_url) = &spec.base_url {
        validate_endpoint(&format!("{field}.base_url"), base_url)?;
    }
    if let Some(env) = &spec.api_key_env {
        let valid = !env.is_empty()
            && env
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !valid {
            return Err(ConfigError::validation(
                format!("{field}.api_key_env"),
                "must be an environment variable name (A-Z, 0-9, underscore)",
            ));
        }
    }
    Ok(())
}

fn validate_budget(budget: &BudgetConfig) -> Result<(), ConfigError> {
    if budget.audit_timeout_secs == Some(0) {
        return Err(ConfigError::validation(
            "budget.audit_timeout_secs",
            "must be at least 1 second",
        ));
    }
    if let Some(secs) = budget.audit_timeout_secs
        && secs > ExecutionBudget::MAX_AUDIT_TIMEOUT_SECS
    {
        return Err(ConfigError::validation(
            "budget.audit_timeout_secs",
            format!(
                "must not exceed {} seconds",
                ExecutionBudget::MAX_AUDIT_TIMEOUT_SECS
            ),
        ));
    }
    if budget.http_timeout_secs == Some(0) {
        return Err(ConfigError::validation(
            "budget.http_timeout_secs",
            "must be at least 1 second",
        ));
    }
    if let Some(secs) = budget.http_timeout_secs
        && secs > ExecutionBudget::MAX_HTTP_TIMEOUT_SECS
    {
        return Err(ConfigError::validation(
            "budget.http_timeout_secs",
            format!(
                "must not exceed {} seconds",
                ExecutionBudget::MAX_HTTP_TIMEOUT_SECS
            ),
        ));
    }
    if let Some(redirects) = budget.max_redirects
        && redirects > ExecutionBudget::MAX_REDIRECTS
    {
        return Err(ConfigError::validation(
            "budget.max_redirects",
            format!("must not exceed {}", ExecutionBudget::MAX_REDIRECTS),
        ));
    }
    if budget.max_response_bytes == Some(0) {
        return Err(ConfigError::validation(
            "budget.max_response_bytes",
            "must be at least 1 byte",
        ));
    }
    if let Some(bytes) = budget.max_response_bytes
        && bytes > ExecutionBudget::MAX_RESPONSE_BYTES
    {
        return Err(ConfigError::validation(
            "budget.max_response_bytes",
            format!(
                "must not exceed {} bytes",
                ExecutionBudget::MAX_RESPONSE_BYTES
            ),
        ));
    }
    if budget.max_concurrency == Some(0) {
        return Err(ConfigError::validation(
            "budget.max_concurrency",
            "must be at least 1",
        ));
    }
    if let Some(concurrency) = budget.max_concurrency
        && concurrency > ExecutionBudget::MAX_CONCURRENCY
    {
        return Err(ConfigError::validation(
            "budget.max_concurrency",
            format!("must not exceed {}", ExecutionBudget::MAX_CONCURRENCY),
        ));
    }
    Ok(())
}

impl AppConfig {
    /// Validates values that TOML syntax alone cannot reject.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] naming the offending field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_budget(&self.budget)?;

        for collector in &self.policy.require_collectors {
            let name = collector.trim().to_ascii_lowercase();
            if !matches!(name.as_str(), "browser" | "lighthouse" | "axe") {
                return Err(ConfigError::validation(
                    "policy.require_collectors",
                    format!(
                        "unknown collector `{collector}`; supported names are browser, lighthouse and axe"
                    ),
                ));
            }
        }

        if let Some(endpoint) = &self.dns.caa_doh_endpoint {
            validate_endpoint("dns.caa_doh_endpoint", endpoint)?;
        }

        validate_embedder_config(&self.embedder)?;

        validate_model_spec("models.default", &self.models.default)?;
        if let Some(spec) = &self.models.kommandant {
            validate_model_spec("models.kommandant", spec)?;
        }
        if let Some(spec) = &self.models.specialist {
            validate_model_spec("models.specialist", spec)?;
        }
        if let Some(spec) = &self.models.dokumentation {
            validate_model_spec("models.dokumentation", spec)?;
        }
        for (key, spec) in &self.models.dwarfs {
            if DwarfId::from_config_key(key).is_none() {
                return Err(ConfigError::validation(
                    format!("models.dwarfs.{key}"),
                    "unknown dwarf key; see `nzw config show` for the supported keys",
                ));
            }
            validate_model_spec(&format!("models.dwarfs.{key}"), spec)?;
        }
        Ok(())
    }

    /// Resolves the effective route for every agent in the brigade registry.
    #[must_use]
    pub fn effective_routes(&self) -> Vec<EffectiveRoute> {
        crate::brigade::ZWERGENBRIGADE
            .iter()
            .map(|profile| {
                let spec = self.models.resolve_for_dwarf(profile.id);
                EffectiveRoute {
                    agent: profile.id.config_key().to_owned(),
                    display_name: profile.display_name.to_owned(),
                    provider: spec.provider.as_str().to_owned(),
                    model: spec.model.clone(),
                    base_url: spec.base_url.clone(),
                    credential_reference: spec
                        .api_key_env
                        .as_ref()
                        .map_or_else(|| "provider default".to_owned(), |env| format!("env:{env}")),
                    origin: self.models.resolve_origin_for_dwarf(profile.id).to_owned(),
                }
            })
            .collect()
    }

    /// Returns a redacted, resolved view of this configuration.
    #[must_use]
    pub fn effective(&self, source: &ConfigSource) -> EffectiveConfiguration {
        let budget = self.execution_budget();
        EffectiveConfiguration {
            source: source.label(),
            target_policy: match self.target_policy() {
                TargetPolicy::PublicOnly => "public_only".to_owned(),
                TargetPolicy::AllowPrivate => "allow_private".to_owned(),
            },
            audit_timeout_secs: budget.audit_timeout.as_secs(),
            http_timeout_secs: budget.http_timeout.as_secs(),
            max_redirects: budget.max_redirects,
            max_response_bytes: budget.max_response_bytes,
            max_concurrency: budget.max_concurrency,
            require_collectors: self.policy.require_collectors.clone(),
            dns_caa_endpoint: self.dns.caa_doh_endpoint.clone(),
            routes: self.effective_routes(),
            external_link_checks: self.policy.external_link_checks,
        }
    }
}

#[cfg(test)]
mod tests;
