//! Autonomous Web Quality Patrol engine.
//!
//! Orchestrates application cartography, institutional memory retrieval,
//! stratified sampling, low-cost deterministic diagnostics, anomaly detection,
//! selective specialist investigation via `KommandantZwerg`, and change-oriented
//! stakeholder reporting.

pub mod lessons;
pub mod memory;
pub mod portfolio;
mod run;
pub mod sampling;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::analysis::{self, AuditReport};
use crate::brigade::DwarfId;
use crate::collection;
use crate::discovery::{
    PageType, classify_page, detect_locale, discover_same_origin_links, seed_sitemap_urls,
    template_fingerprint,
};
use crate::domain::{
    AuditTarget, CollectorOutcome, ExecutionBudget, Finding, Origin, Severity, TargetPolicy,
};
use crate::intelligence::{LlmBudget, LlmProvider, ProviderRouter};
use crate::investigation::{DiagnosticBackend, InvestigationBudget, InvestigationReport, prompts};
use crate::persistence::{self, RegressionReport};

pub use self::lessons::{
    LessonDisposition, LessonError, LessonEvidence, LessonKind, LessonMode, LessonOutcomeInput,
    LessonSelectionOutput, LessonStore, MAX_LESSON_ACTION_CHARS, MAX_LESSON_BLOCK_CHARS,
    MAX_SELECTED_LESSONS, OperationalLesson,
};
pub use self::memory::{
    ApplicationId, ApplicationMemory, CATALOG_SCHEMA_VERSION, CatalogAnomalyFilter,
    CatalogAnomalyRow, CatalogPageRow, CatalogRunRow, CatalogTargetRow, DEFAULT_MEMORY_DIR,
    EvidenceFreshness, PatrolIndexCatalog, RememberedPage, hash_body, load_memory,
    load_or_rebuild_catalog, query_catalog_anomalies, query_catalog_runs,
    query_catalog_stale_pages, query_catalog_targets, record_patrol_run, save_memory,
};
use self::sampling::{SampleSelection, SamplingPlan, build_sampling_plan};

/// Topology map learned and updated across patrols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationMap {
    /// Canonical origin of the application.
    pub origin: String,
    /// Discovered URLs on this origin.
    pub discovered_urls: Vec<String>,
    /// Distinct locale/market tags observed.
    pub locales_observed: Vec<String>,
    /// Classified page types keyed by URL.
    pub page_types: BTreeMap<String, PageType>,
    /// Structural template fingerprints keyed by URL.
    pub template_families: BTreeMap<String, String>,
    /// Unix timestamp when this map was updated.
    pub last_patrolled_unix_secs: u64,
}

/// Classification of an anomaly detected during deterministic patrol checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyCategory {
    /// High or critical defect observed on first encounter.
    NewDefect,
    /// New or reintroduced finding compared with prior patrol memory.
    MaterialRegression,
    /// Previously unseen page or URL discovered on the origin.
    TopologyChange,
}

/// Anomaly detected between deterministic inspection and institutional memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatrolAnomaly {
    /// Stable anomaly identifier for this patrol.
    pub id: String,
    /// Anomaly category.
    pub category: AnomalyCategory,
    /// Affected URL.
    pub affected_url: String,
    /// Preliminary severity.
    pub severity: Severity,
    /// Human-readable description of the anomaly.
    pub summary: String,
    /// Specialist dwarf competency best suited to investigate.
    pub suggested_competency: DwarfId,
}

/// Resource and escalation bounds governing a single patrol run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatrolBudget {
    /// Maximum pages actively inspected per patrol.
    pub max_pages: usize,
    /// Maximum pages eligible for Level 2 deep diagnostics.
    pub max_deep_samples: usize,
    /// Freshness TTL in seconds before a healthy remembered page is re-sampled.
    pub freshness_ttl_secs: u64,
    /// Explicit opt-in: whether material anomalies may trigger LLM escalation (off by default).
    pub allow_ai_escalation: bool,
    /// Whether `Level2Deep` samples should execute headless browser diagnostics.
    pub enable_level2: bool,
}

impl Default for PatrolBudget {
    fn default() -> Self {
        Self {
            max_pages: 25,
            max_deep_samples: 2,
            freshness_ttl_secs: 3_600,
            allow_ai_escalation: false,
            enable_level2: false,
        }
    }
}

/// Explicit coverage accounting across discovery, sampling, reuse, and limitations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CoverageMatrix {
    /// Total URLs discovered on the origin.
    pub discovered_urls: usize,
    /// URLs actively inspected during this patrol.
    pub inspected_urls: usize,
    /// URLs inspected with Level 2 deep browser diagnostics.
    pub deep_inspected_urls: usize,
    /// Healthy remembered URLs whose prior observations were reused.
    pub reused_urls: usize,
    /// Distinct locale/market tags observed.
    pub locales_observed: Vec<String>,
    /// Distinct page types observed.
    pub page_types_observed: usize,
    /// Distinct structural template families observed.
    pub template_families_observed: usize,
    /// Explicit limitations and unverified scope boundaries.
    pub limitations: Vec<String>,
}

/// Resource consumption ledger recorded for a single patrol run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PatrolResourceLedger {
    /// HTTP requests made during sitemap/`robots.txt` discovery.
    #[serde(default)]
    pub discovery_requests: usize,
    /// Total HTTP page fetches executed during sampling.
    pub http_requests: usize,
    /// Total Level 2 headless browser sessions executed.
    pub browser_sessions: usize,
    /// Total LLM turns consumed by selective specialist escalation.
    pub llm_requests: usize,
    /// Total diagnostic tool invocations consumed during specialist escalation.
    #[serde(default)]
    pub investigation_tool_calls: usize,
    /// Conditional HTTP revalidation checks (`If-None-Match` / `If-Modified-Since`).
    #[serde(default)]
    pub conditional_checks: usize,
    /// Healthy remembered page observations verified unchanged via conditional HTTP.
    pub reused_observations: usize,
    /// Total patrol wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Structured JSON contract returned by a delegated specialist dwarf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecialistOutput {
    /// Confirmed observations grounded in collected evidence.
    #[serde(default)]
    pub confirmed_observations: Vec<String>,
    /// Evidence or rule references cited by the specialist.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    /// Remaining uncertainty or missing evidence.
    pub remaining_uncertainty: String,
    /// Optional authorised diagnostic tool requested for follow-up evidence.
    #[serde(default)]
    pub requested_tool: Option<String>,
    /// Concise recommendation handed back to `KommandantZwerg`.
    pub recommendation: String,
}

/// Result of delegating a material patrol anomaly to a specialist dwarf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecialistDelegation {
    /// Anomaly identifier addressed by this specialist.
    pub anomaly_id: String,
    /// Specialist dwarf competency invoked.
    pub dwarf_id: DwarfId,
    /// Model identifier used for this specialist's reasoning.
    pub model_used: String,
    /// Target URL inspected.
    pub target_url: String,
    /// Concise specialist assessment grounded in the anomaly observations.
    pub assessment: String,
    /// Parsed structured output when the specialist returned valid contract JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<SpecialistOutput>,
    /// Diagnostic tool executed on behalf of the specialist, if requested and authorised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_executed: Option<String>,
    /// Number of findings produced by the executed specialist tool.
    #[serde(default)]
    pub tool_findings_count: usize,
}

/// Change-oriented report produced by [`run_patrol`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatrolReport {
    /// Unique patrol run identifier.
    pub patrol_id: String,
    /// Sequential patrol number (`1` = first encounter, `2+` = recurring patrol).
    pub patrol_number: usize,
    /// Primary application target.
    pub target: AuditTarget,
    /// Whether the patrol completed primary collection without fatal failure.
    pub execution_succeeded: bool,
    /// Reconciled application topology.
    pub application_map: ApplicationMap,
    /// Explicit sampling plan with selection reasons and reused URLs.
    pub sampling_plan: SamplingPlan,
    /// Number of remembered healthy pages whose prior observations were reused.
    pub reused_page_count: usize,
    /// Structured coverage accounting and limitations.
    #[serde(default)]
    pub coverage_matrix: CoverageMatrix,
    /// Resource and AI expenditure ledger for this patrol.
    #[serde(default)]
    pub resource_ledger: PatrolResourceLedger,
    /// Anomalies detected during this patrol.
    pub anomalies: Vec<PatrolAnomaly>,
    /// Cross-page Application Graph results evaluated over inspected patrol pages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graph_results: Vec<crate::domain::AnalyserResult>,
    /// Specialist competencies activated for anomaly investigation.
    pub specialist_escalations: Vec<DwarfId>,
    /// Per-anomaly specialist assessments produced using per-dwarf model routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub specialist_delegations: Vec<SpecialistDelegation>,
    /// Optional targeted `KommandantZwerg` investigation triggered by anomalies.
    pub investigation: Option<InvestigationReport>,
    /// Optional regression diff against the previous patrol's seed report.
    pub regression: Option<RegressionReport>,
    /// Explicit human-readable coverage boundaries.
    pub coverage_summary: String,
    /// Concise change-oriented stakeholder summary.
    pub executive_summary: String,
    /// `true` when stopped by a cooperative operator [`crate::cancellation::CancellationSignal`].
    #[serde(default)]
    pub cancelled: bool,
    /// `true` when no material changes, anomalies, or unverified gaps were detected.
    pub is_quiet_patrol: bool,
    /// Non-empty when loading existing [`ApplicationMemory`] failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_load_error: Option<String>,
    /// Non-empty when persisting updated [`ApplicationMemory`] failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_save_error: Option<String>,
    /// Why the run's evidence could not be retained in the evidence store, if it was not.
    ///
    /// Set by the caller after persistence; a run whose evidence was lost fails acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_error: Option<String>,
}

fn extract_first_url_from_summary(summary: &str) -> Option<String> {
    summary
        .split_whitespace()
        .map(|tok| tok.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '(' | '`')))
        .find(|tok| tok.starts_with("http://") || tok.starts_with("https://"))
        .map(str::to_owned)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct SingleProviderRouter<'a>(Option<&'a dyn LlmProvider>);

impl ProviderRouter for SingleProviderRouter<'_> {
    fn resolve_for_dwarf(&self, _dwarf_id: DwarfId) -> Option<&dyn LlmProvider> {
        self.0
    }
}

/// Executes an autonomous web quality patrol against `seed` using a single optional LLM provider.
pub async fn run_patrol(
    seed: AuditTarget,
    policy: TargetPolicy,
    exec_budget: ExecutionBudget,
    patrol_budget: PatrolBudget,
    memory_dir: Option<&Path>,
    llm: Option<&dyn LlmProvider>,
    backend: Arc<dyn DiagnosticBackend>,
) -> PatrolReport {
    let router = SingleProviderRouter(llm);
    Box::pin(run_patrol_with_router(
        seed,
        policy,
        exec_budget,
        patrol_budget,
        memory_dir,
        Some(&router),
        backend,
    ))
    .await
}

/// Executes an autonomous web quality patrol against `seed` with per-dwarf [`ProviderRouter`].
pub async fn run_patrol_with_router(
    seed: AuditTarget,
    policy: TargetPolicy,
    exec_budget: ExecutionBudget,
    patrol_budget: PatrolBudget,
    memory_dir: Option<&Path>,
    router: Option<&dyn ProviderRouter>,
    backend: Arc<dyn DiagnosticBackend>,
) -> PatrolReport {
    Box::pin(run_patrol_with_router_cancellable(
        seed,
        policy,
        exec_budget,
        patrol_budget,
        memory_dir,
        router,
        backend,
        &crate::cancellation::CancellationSignal::never(),
    ))
    .await
}

/// Executes an autonomous web quality patrol with cooperative cancellation support.
///
/// When `cancel` fires, the patrol stops promptly, marks [`PatrolReport::cancelled`]
/// `true` and [`PatrolReport::execution_succeeded`] `false`, and skips overwriting
/// retained institutional memory.
#[expect(
    clippy::too_many_arguments,
    reason = "Cancellable variant shares patrol parameters plus explicit CancellationSignal"
)]
pub async fn run_patrol_with_router_cancellable(
    seed: AuditTarget,
    policy: TargetPolicy,
    exec_budget: ExecutionBudget,
    patrol_budget: PatrolBudget,
    memory_dir: Option<&Path>,
    router: Option<&dyn ProviderRouter>,
    backend: Arc<dyn DiagnosticBackend>,
    cancel: &crate::cancellation::CancellationSignal,
) -> PatrolReport {
    let mut run = run::PatrolRun::start(run::PatrolStart {
        seed,
        policy,
        exec_budget,
        patrol_budget,
        memory_dir,
        router,
        backend,
        cancel,
    })
    .await;
    run.inspect_sample().await;
    run.verify_reused().await;
    run.inspect_seed_links().await;
    let (regression, subpage_regressions) = run.compare_history();
    let (graph_results, anomalies, current_graph_rules) =
        run.analyse_graph(regression.as_ref(), &subpage_regressions);
    let delegation = run.delegate(&anomalies).await;
    run.finish(
        run::Findings {
            regression,
            subpage_regressions,
            graph_results,
            anomalies,
            current_graph_rules,
        },
        delegation,
    )
}

/// Renders a change-oriented Markdown situation report for the requested stakeholder perspective.
#[must_use]
pub fn render_patrol_markdown(
    report: &PatrolReport,
    audience: crate::investigation::reporting::RolePerspective,
) -> String {
    use std::fmt::Write as _;
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# NetzZwergenWacht — Routine Patrol #{} ({audience:?})\n",
        report.patrol_number
    );
    let _ = writeln!(md, "**Application:** `{}`  ", report.target.as_str());
    let _ = writeln!(md, "**Overall assessment:** {}\n", report.executive_summary);

    if report.is_quiet_patrol {
        let persisting = report
            .regression
            .as_ref()
            .map_or(0, |r| r.summary.persisting_count);
        let _ = writeln!(
            md,
            "No material changes detected within the investigated scope ({persisting} previously known finding(s) persisting).\n"
        );
    } else if !report.anomalies.is_empty() {
        let _ = writeln!(md, "## Material Anomalies\n");
        for a in &report.anomalies {
            let _ = writeln!(
                md,
                "- **[{}]** ({:?}, `{}`) {}",
                a.id, a.severity, a.affected_url, a.summary
            );
        }
        let _ = writeln!(md);
    }

    if let Some(reg) = &report.regression {
        let _ = writeln!(md, "## Changes Since Previous Patrol\n");
        let _ = writeln!(
            md,
            "- New: {} | Persisting: {} | Resolved: {} | Reintroduced: {} | Unverified: {}\n",
            reg.summary.new_count,
            reg.summary.persisting_count,
            reg.summary.resolved_count,
            reg.summary.reintroduced_count,
            reg.summary.unverified_count
        );
    }

    let _ = writeln!(md, "## Coverage & Limitations\n");
    let _ = writeln!(
        md,
        "- Discovered URLs: {} | Inspected: {} | Deep Level 2: {} | Reused healthy: {}",
        report.coverage_matrix.discovered_urls,
        report.coverage_matrix.inspected_urls,
        report.coverage_matrix.deep_inspected_urls,
        report.coverage_matrix.reused_urls
    );
    if !report.coverage_matrix.locales_observed.is_empty() {
        let _ = writeln!(
            md,
            "- Locales observed: {}",
            report.coverage_matrix.locales_observed.join(", ")
        );
    }
    for lim in &report.coverage_matrix.limitations {
        let _ = writeln!(md, "- Limitation: {lim}");
    }
    md
}

fn suggested_competency(f: &Finding) -> DwarfId {
    let prefix = f.rule_id.as_str().split('.').next().unwrap_or("");
    match prefix {
        "sec" => DwarfId::Sicherheits,
        "perf" => DwarfId::Leistungs,
        "a11y" => DwarfId::Zugaenglichkeits,
        "seo" => DwarfId::Such,
        "content" => DwarfId::Inhalts,
        "sem" => DwarfId::Struktur,
        "browser" => DwarfId::Browser,
        "visual" => DwarfId::Gestaltungs,
        _ => DwarfId::Netz,
    }
}

fn push_regression_anomalies(reg: &RegressionReport, anomalies: &mut Vec<PatrolAnomaly>) {
    for f in &reg.new_findings {
        if f.severity >= Severity::Medium {
            anomalies.push(PatrolAnomaly {
                id: format!("ANO-{}", anomalies.len() + 1),
                category: AnomalyCategory::MaterialRegression,
                affected_url: reg.current_target.clone(),
                severity: f.severity,
                summary: format!("New finding `{}`: {}", f.rule_id.as_str(), f.title),
                suggested_competency: suggested_competency(f),
            });
        }
    }
    for f in &reg.reintroduced_findings {
        anomalies.push(PatrolAnomaly {
            id: format!("ANO-{}", anomalies.len() + 1),
            category: AnomalyCategory::MaterialRegression,
            affected_url: reg.current_target.clone(),
            severity: f.severity,
            summary: format!("Reintroduced finding `{}`: {}", f.rule_id.as_str(), f.title),
            suggested_competency: suggested_competency(f),
        });
    }
}

fn detect_anomalies(
    page_reports: &[(SampleSelection, AuditReport, Option<String>, Option<String>)],
    regression: Option<&RegressionReport>,
    subpage_regressions: &[RegressionReport],
    is_returning: bool,
) -> Vec<PatrolAnomaly> {
    let mut anomalies = Vec::new();
    if let Some(reg) = regression {
        push_regression_anomalies(reg, &mut anomalies);
    }
    for reg in subpage_regressions {
        push_regression_anomalies(reg, &mut anomalies);
    }
    if !is_returning {
        for (sel, report, _, _) in page_reports {
            for analyser in &report.analysers {
                for f in &analyser.findings {
                    if f.severity >= Severity::High {
                        anomalies.push(PatrolAnomaly {
                            id: format!("ANO-{}", anomalies.len() + 1),
                            category: AnomalyCategory::NewDefect,
                            affected_url: sel.url.as_str().to_owned(),
                            severity: f.severity,
                            summary: format!(
                                "{} on {}: {}",
                                f.rule_id.as_str(),
                                sel.url.as_str(),
                                f.title
                            ),
                            suggested_competency: suggested_competency(f),
                        });
                    }
                }
            }
        }
    }
    anomalies
}

fn build_executive_summary(
    patrol_number: usize,
    execution_succeeded: bool,
    is_quiet_patrol: bool,
    anomalies: &[PatrolAnomaly],
    regression: Option<&RegressionReport>,
) -> String {
    if !execution_succeeded {
        return format!(
            "Patrol #{patrol_number} failed primary HTTP collection; application health could not be verified."
        );
    }
    if is_quiet_patrol {
        let persisting = regression.map_or(0, |r| r.summary.persisting_count);
        return format!(
            "Patrol #{patrol_number}: no material changes or new anomalies detected within investigated scope ({persisting} previously known finding(s) persisting)."
        );
    }
    let resolved = regression.map_or(0, |r| r.summary.resolved_count);
    format!(
        "Patrol #{patrol_number}: detected {} material anomaly(ies); {resolved} prior finding(s) verified resolved.",
        anomalies.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_patrol_stops_promptly_and_skips_memory_overwrite() {
        let (handle, signal) = crate::cancellation::CancellationSignal::channel();
        handle.cancel();
        let seed = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "nzw-patrol-cancel-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let report = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            Box::pin(run_patrol_with_router_cancellable(
                seed,
                TargetPolicy::PublicOnly,
                ExecutionBudget::default(),
                PatrolBudget::default(),
                Some(&tmp),
                None,
                Arc::new(crate::investigation::LiveDiagnosticBackend),
                &signal,
            )),
        )
        .await
        .expect("cancelled patrol must return promptly");
        assert!(report.cancelled);
        assert!(!report.execution_succeeded);
        assert!(!report.is_quiet_patrol);
        assert!(!tmp.exists(), "cancelled patrol must not write memory");
    }
}
