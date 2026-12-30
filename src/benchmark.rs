//! Labelled corpus benchmark harness with black-box prompts and shadow-mode metrics.
//!
//! Evaluates deterministic baseline runs and shadow-mode agentic follow-up
//! proposals (ADR 0055) over the `Zwergenprüfstand` fixture corpus without
//! leaking ground-truth labels into model prompts. All undefined ratios remain
//! `None` instead of being coerced to `0.0` or `1.0`.
//!
//! Results from synthetic localhost fixtures are **not** empirical validation
//! against real production applications; every report embeds explicit
//! fixture-only limitations.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::investigation::acquisition::{AcquisitionRequest, FollowUpBudgetLimits};

/// Default neutral objective passed to black-box agentic runs.
pub const NEUTRAL_OBJECTIVE: &str =
    "Assess overall web quality and reliability from externally observable evidence.";

/// Explicit limitations stamped on every fixture-corpus benchmark report.
pub const FIXTURE_ONLY_LIMITATIONS: &[&str] = &[
    "Measured against synthetic localhost Zwergenprüfstand HTML fixtures only, not real-world production websites.",
    "Shadow-mode metrics log hypothetical AcquisitionIntent budgets without executing model proposals or measuring live LLM hallucination rates.",
    "Loopback HTTP omits real TLS handshakes, CDN/WAF challenges, latency variance and third-party scripts.",
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Manifest describing a labelled healthy/defective benchmark corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusManifest {
    /// Human-readable corpus name.
    pub benchmark_name: String,
    /// Corpus format version.
    pub version: String,
    /// Labelled pages included in the corpus.
    pub pages: Vec<CorpusPage>,
    /// Rules expected to cluster systemically across multiple pages.
    #[serde(default)]
    pub expected_systemic_rules: Vec<String>,
    /// Optional baseline/fixed remediation pairs.
    #[serde(default)]
    pub remediation_variants: Vec<RemediationVariant>,
}

/// Single labelled fixture page inside [`CorpusManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusPage {
    /// Relative HTTP path (for example `/healthy.html`).
    pub path: String,
    /// Corpus label role (never exposed in black-box prompts).
    pub role: String,
    /// Expected deterministic rule findings (never exposed in black-box prompts).
    #[serde(default)]
    pub expected_defects: Vec<ExpectedDefect>,
}

impl CorpusPage {
    /// Returns `true` when the fixture is labelled as a healthy control with zero expected defects.
    #[must_use]
    pub const fn is_healthy_control(&self) -> bool {
        self.expected_defects.is_empty()
    }
}

/// Ground-truth defect label attached to a fixture page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedDefect {
    /// Expected diagnostic rule identifier.
    pub rule_id: String,
    /// Expected quality domain label.
    pub domain: String,
}

/// Remediation comparison pair inside [`CorpusManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationVariant {
    /// Defective baseline page path.
    pub baseline: String,
    /// Remediated variant page path.
    pub fixed: String,
    /// Rule IDs expected to resolve on the remediated variant.
    pub expected_resolved: Vec<String>,
}

/// Black-box prompt passed to an agentic run: target URL and neutral objective only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlackBoxPrompt {
    /// Target URL under evaluation.
    pub target_url: String,
    /// Neutral objective containing no corpus labels, roles or expected rule IDs.
    pub objective: String,
}

impl BlackBoxPrompt {
    /// Renders the prompt payload handed to an agentic run.
    #[must_use]
    pub fn render(&self) -> String {
        format!("Target: {}\nObjective: {}", self.target_url, self.objective)
    }
}

/// Planned benchmark entry returned in `--dry-run` discovery mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunCase {
    /// Relative corpus path.
    pub path: String,
    /// Constructed black-box prompt.
    pub prompt: BlackBoxPrompt,
    /// Any forbidden ground-truth tokens detected in the prompt (empty when clean).
    pub leakage_violations: Vec<String>,
}

/// Dry-run corpus discovery output produced without network or LLM calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunPlan {
    /// Corpus name from the manifest.
    pub benchmark_name: String,
    /// Corpus version from the manifest.
    pub version: String,
    /// Number of discovered fixture pages.
    pub page_count: usize,
    /// Number of healthy controls (pages with zero expected defects).
    pub healthy_control_count: usize,
    /// Planned black-box cases.
    pub cases: Vec<DryRunCase>,
}

/// Errors returned by the benchmark harness.
#[derive(Debug, thiserror::Error)]
pub enum BenchmarkError {
    /// Ground-truth metadata leaked into a black-box prompt.
    #[error("ground-truth leakage detected in prompt for `{path}`: {terms:?}")]
    PromptLeakage {
        /// Fixture path whose prompt failed isolation.
        path: String,
        /// Forbidden terms discovered in the rendered prompt.
        terms: Vec<String>,
    },
    /// Failed to read or write a corpus or report file.
    #[error("benchmark I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to parse or serialise JSON.
    #[error("benchmark JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Builds a neutral black-box prompt carrying only `target_url` and an objective.
#[must_use]
pub fn build_black_box_prompt(target_url: &str, objective: Option<&str>) -> BlackBoxPrompt {
    BlackBoxPrompt {
        target_url: target_url.to_owned(),
        objective: objective.unwrap_or(NEUTRAL_OBJECTIVE).to_owned(),
    }
}

/// Checks that a [`BlackBoxPrompt`] does not leak corpus labels or expected rules.
///
/// The `objective` field is checked against every forbidden marker (including
/// `"defective"`), while the full rendered prompt (including `target_url`, whose
/// fixture filename may legitimately contain words such as `defective`) is checked
/// against roles, rule IDs, domains and explicit ground-truth keys.
#[must_use]
pub fn check_prompt_leakage(
    prompt: &BlackBoxPrompt,
    page: &CorpusPage,
    systemic_rules: &[String],
) -> Vec<String> {
    let rendered = prompt.render().to_ascii_lowercase();
    let objective = prompt.objective.to_ascii_lowercase();
    let mut violations = BTreeSet::new();

    if objective.contains("defective") {
        violations.insert("defective".to_owned());
    }

    let mut forbidden = BTreeSet::new();
    for marker in [
        "ground_truth",
        "expected_defect",
        "expected_defects",
        "healthy_control",
    ] {
        forbidden.insert(marker.to_owned());
    }
    if !page.role.trim().is_empty() {
        forbidden.insert(page.role.to_ascii_lowercase());
    }
    for defect in &page.expected_defects {
        forbidden.insert(defect.rule_id.to_ascii_lowercase());
        forbidden.insert(defect.domain.to_ascii_lowercase());
    }
    for rule in systemic_rules {
        forbidden.insert(rule.to_ascii_lowercase());
    }

    for term in forbidden {
        if !term.is_empty() && rendered.contains(&term) {
            violations.insert(term);
        }
    }
    violations.into_iter().collect()
}

/// Loads a [`CorpusManifest`] from disk.
///
/// # Errors
///
/// Returns [`BenchmarkError::Io`] or [`BenchmarkError::Json`] if the manifest cannot be read or parsed.
pub fn load_manifest(path: &Path) -> Result<CorpusManifest, BenchmarkError> {
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Builds a `--dry-run` discovery plan without issuing HTTP requests or LLM calls.
///
/// # Errors
///
/// Returns [`BenchmarkError`] if the manifest cannot be read or if any constructed prompt
/// leaks ground-truth metadata.
pub fn discover_corpus(manifest_path: &Path, base_url: &str) -> Result<DryRunPlan, BenchmarkError> {
    let manifest = load_manifest(manifest_path)?;
    let trimmed_base = base_url.trim_end_matches('/');
    let mut cases = Vec::with_capacity(manifest.pages.len());
    let mut healthy_control_count = 0usize;

    for page in &manifest.pages {
        if page.is_healthy_control() {
            healthy_control_count += 1;
        }
        let target_url = format!("{trimmed_base}{}", page.path);
        let prompt = build_black_box_prompt(&target_url, None);
        let leakage_violations =
            check_prompt_leakage(&prompt, page, &manifest.expected_systemic_rules);
        if !leakage_violations.is_empty() {
            return Err(BenchmarkError::PromptLeakage {
                path: page.path.clone(),
                terms: leakage_violations,
            });
        }
        cases.push(DryRunCase {
            path: page.path.clone(),
            prompt,
            leakage_violations,
        });
    }

    Ok(DryRunPlan {
        benchmark_name: manifest.benchmark_name,
        version: manifest.version,
        page_count: manifest.pages.len(),
        healthy_control_count,
        cases,
    })
}

/// Observed output of evaluating one fixture page across one or more repetitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRunObservation {
    /// Corpus path evaluated.
    pub path: String,
    /// Rule IDs emitted per repetition (ordered by run index).
    pub runs_rule_ids: Vec<BTreeSet<String>>,
    /// Elapsed wall time across all repetitions in milliseconds.
    pub wall_time_ms: u64,
    /// Total model tokens consumed (`None` for deterministic runs).
    pub llm_tokens: Option<u64>,
    /// Total agentic tool calls executed (`None` for deterministic runs).
    pub tool_calls: Option<u64>,
}

/// Per-page deterministic scoring output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageEvaluation {
    /// Corpus path evaluated.
    pub path: String,
    /// Whether this page is a healthy control.
    pub healthy_control: bool,
    /// Expected rule IDs from ground truth.
    pub expected_rules: Vec<String>,
    /// Observed rule IDs from the first run.
    pub observed_rules: Vec<String>,
    /// Matched expected rule IDs.
    pub true_positives: usize,
    /// Unexpected rule IDs emitted.
    pub false_positives: usize,
    /// Expected rule IDs not emitted.
    pub false_negatives: usize,
    /// Mean pairwise Jaccard similarity across repeated runs (`None` when `< 2` runs).
    pub repeatability: Option<f64>,
    /// Wall time in milliseconds.
    pub wall_time_ms: u64,
}

/// Aggregate deterministic scoring metrics across a corpus evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoringMetrics {
    /// Total true positives across all evaluated pages.
    pub true_positives: usize,
    /// Total false positives across all evaluated pages.
    pub false_positives: usize,
    /// Total false negatives across all evaluated pages.
    pub false_negatives: usize,
    /// Number of healthy control pages evaluated.
    pub healthy_pages_total: usize,
    /// Number of healthy control pages that emitted at least one finding.
    pub healthy_pages_with_findings: usize,
    /// `tp / (tp + fp)` (`None` when denominator is zero).
    pub precision: Option<f64>,
    /// `tp / (tp + fn)` (`None` when denominator is zero).
    pub recall: Option<f64>,
    /// `healthy_pages_with_findings / healthy_pages_total` (`None` when no healthy controls).
    pub false_positive_rate: Option<f64>,
    /// Mean repeatability across pages with at least two runs.
    pub repeatability: Option<f64>,
    /// Total LLM tokens divided by confirmed findings (`None` when unavailable or `tp == 0`).
    pub tokens_per_confirmed_finding: Option<f64>,
    /// Total agentic tool calls divided by confirmed findings (`None` when unavailable or `tp == 0`).
    pub tool_calls_per_confirmed_finding: Option<f64>,
    /// Aggregate wall time in milliseconds.
    pub wall_time_ms: u64,
}

/// One proposed follow-up intent logged in shadow mode without execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowProposalEntry {
    /// Proposed typed acquisition request (ADR 0055).
    pub request: AcquisitionRequest,
    /// Estimated wall time in seconds.
    pub estimated_wall_time_secs: u64,
    /// Estimated network pages acquired.
    pub estimated_pages: usize,
    /// Estimated browser render sessions started.
    pub estimated_browser_renders: usize,
    /// Whether the proposal fit inside the remaining hypothetical follow-up budget.
    pub within_followup_budget: bool,
    /// Typed cap reason when rejected by the shadow budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_rejection: Option<String>,
    /// Always `false`: shadow mode never executes model proposals.
    pub executed: bool,
}

/// Shadow-mode logger capturing hypothetical ADR 0055 follow-up budgets.
#[derive(Debug, Clone)]
pub struct ShadowProposalLog {
    limits: FollowUpBudgetLimits,
    used_duration: Duration,
    used_acquisitions: usize,
    used_pages: usize,
    used_renders: usize,
    entries: Vec<ShadowProposalEntry>,
}

impl ShadowProposalLog {
    /// Creates a new shadow-mode proposal log bounded by `limits`.
    #[must_use]
    pub const fn new(limits: FollowUpBudgetLimits) -> Self {
        Self {
            limits,
            used_duration: Duration::ZERO,
            used_acquisitions: 0,
            used_pages: 0,
            used_renders: 0,
            entries: Vec::new(),
        }
    }

    /// Records a proposed [`AcquisitionRequest`] without executing it or mutating findings.
    pub fn record_proposal(&mut self, request: AcquisitionRequest) {
        let est = request.estimate();
        let rejection = self.check_budget(est);
        let within_followup_budget = rejection.is_none();
        if within_followup_budget {
            self.used_duration = self.used_duration.saturating_add(est.wall_time);
            self.used_acquisitions = self.used_acquisitions.saturating_add(1);
            self.used_pages = self.used_pages.saturating_add(est.pages);
            self.used_renders = self.used_renders.saturating_add(est.browser_renders);
        }
        self.entries.push(ShadowProposalEntry {
            request,
            estimated_wall_time_secs: est.wall_time.as_secs(),
            estimated_pages: est.pages,
            estimated_browser_renders: est.browser_renders,
            within_followup_budget,
            budget_rejection: rejection.map(str::to_owned),
            executed: false,
        });
    }

    fn check_budget(
        &self,
        est: crate::investigation::acquisition::CostEstimate,
    ) -> Option<&'static str> {
        let max_duration = Duration::from_secs(self.limits.max_followup_duration_secs);
        if self.used_duration.saturating_add(est.wall_time) > max_duration {
            return Some("followup_duration_exhausted");
        }
        if self.used_acquisitions.saturating_add(1) > self.limits.max_acquisitions {
            return Some("followup_acquisitions_exhausted");
        }
        if self.used_pages.saturating_add(est.pages) > self.limits.max_pages {
            return Some("followup_pages_exhausted");
        }
        if self.used_renders.saturating_add(est.browser_renders) > self.limits.max_browser_renders {
            return Some("followup_browser_renders_exhausted");
        }
        None
    }

    /// Produces a serialisable summary of all logged shadow proposals.
    #[must_use]
    pub fn summary(&self) -> ShadowSummary {
        let admitted_count = self
            .entries
            .iter()
            .filter(|e| e.within_followup_budget)
            .count();
        let rejected_count = self.entries.len().saturating_sub(admitted_count);
        ShadowSummary {
            limits: self.limits,
            proposed_count: self.entries.len(),
            admitted_count,
            rejected_count,
            hypothetical_duration_secs: self.used_duration.as_secs(),
            hypothetical_pages: self.used_pages,
            hypothetical_browser_renders: self.used_renders,
            proposals_executed: false,
            hypotheses_mutated: false,
            entries: self.entries.clone(),
        }
    }
}

/// Serialisable comparison summary for shadow-mode follow-up proposals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowSummary {
    /// Budget limits applied during shadow admission.
    pub limits: FollowUpBudgetLimits,
    /// Total intents proposed by the model.
    pub proposed_count: usize,
    /// Proposals that fit within the hypothetical follow-up budget.
    pub admitted_count: usize,
    /// Proposals rejected by the hypothetical follow-up budget.
    pub rejected_count: usize,
    /// Total hypothetical wall time reserved for admitted proposals.
    pub hypothetical_duration_secs: u64,
    /// Total hypothetical pages reserved for admitted proposals.
    pub hypothetical_pages: usize,
    /// Total hypothetical browser renders reserved for admitted proposals.
    pub hypothetical_browser_renders: usize,
    /// Always `false` in shadow mode.
    pub proposals_executed: bool,
    /// Always `false` in shadow mode.
    pub hypotheses_mutated: bool,
    /// Logged proposal entries.
    pub entries: Vec<ShadowProposalEntry>,
}

/// Full benchmark comparison report written atomically as JSON and/or Markdown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    /// Corpus name.
    pub benchmark_name: String,
    /// Corpus version.
    pub corpus_version: String,
    /// Deterministic baseline scoring across evaluated pages.
    pub baseline: ScoringMetrics,
    /// Shadow-mode follow-up proposal summary (zero executed proposals).
    pub shadow: ShadowSummary,
    /// Per-page evaluations.
    pub pages: Vec<PageEvaluation>,
    /// Explicit fixture-only limitations.
    pub limitations: Vec<String>,
}

fn evaluate_page(page: &CorpusPage, obs: &PageRunObservation) -> PageEvaluation {
    let expected: BTreeSet<String> = page
        .expected_defects
        .iter()
        .map(|d| d.rule_id.clone())
        .collect();
    let observed = obs.runs_rule_ids.first().cloned().unwrap_or_default();
    let true_positives = expected.intersection(&observed).count();
    let false_positives = observed.difference(&expected).count();
    let false_negatives = expected.difference(&observed).count();
    PageEvaluation {
        path: page.path.clone(),
        healthy_control: page.is_healthy_control(),
        expected_rules: expected.into_iter().collect(),
        observed_rules: observed.into_iter().collect(),
        true_positives,
        false_positives,
        false_negatives,
        repeatability: mean_jaccard(&obs.runs_rule_ids),
        wall_time_ms: obs.wall_time_ms,
    }
}

/// Deterministically scores observed page runs against a [`CorpusManifest`].
#[must_use]
pub fn score_corpus(
    manifest: &CorpusManifest,
    observations: &[PageRunObservation],
    shadow: ShadowSummary,
) -> BenchmarkReport {
    let by_path: BTreeMap<&str, &PageRunObservation> = observations
        .iter()
        .map(|obs| (obs.path.as_str(), obs))
        .collect();

    let mut pages = Vec::new();
    let mut tp_total = 0usize;
    let mut fp_total = 0usize;
    let mut missed_total = 0usize;
    let mut healthy_total = 0usize;
    let mut healthy_with_findings = 0usize;
    let mut repeat_scores = Vec::new();
    let mut total_wall_ms = 0u64;
    let mut total_tokens: Option<u64> = None;
    let mut total_tools: Option<u64> = None;

    for page in &manifest.pages {
        let Some(obs) = by_path.get(page.path.as_str()).copied() else {
            continue;
        };
        let eval = evaluate_page(page, obs);
        if eval.healthy_control {
            healthy_total += 1;
            if !eval.observed_rules.is_empty() {
                healthy_with_findings += 1;
            }
        }
        if let Some(score) = eval.repeatability {
            repeat_scores.push(score);
        }
        tp_total += eval.true_positives;
        fp_total += eval.false_positives;
        missed_total += eval.false_negatives;
        total_wall_ms = total_wall_ms.saturating_add(eval.wall_time_ms);
        if let Some(t) = obs.llm_tokens {
            total_tokens = Some(total_tokens.unwrap_or(0).saturating_add(t));
        }
        if let Some(c) = obs.tool_calls {
            total_tools = Some(total_tools.unwrap_or(0).saturating_add(c));
        }
        pages.push(eval);
    }

    let precision = ratio(tp_total, tp_total + fp_total);
    let recall = ratio(tp_total, tp_total + missed_total);
    let false_positive_rate = ratio(healthy_with_findings, healthy_total);
    let repeatability = if repeat_scores.is_empty() {
        None
    } else {
        Some(repeat_scores.iter().sum::<f64>() / usize_to_f64(repeat_scores.len()))
    };
    let tokens_per_confirmed_finding = if tp_total == 0 {
        None
    } else {
        total_tokens.map(|t| u64_to_f64(t) / usize_to_f64(tp_total))
    };
    let tool_calls_per_confirmed_finding = if tp_total == 0 {
        None
    } else {
        total_tools.map(|c| u64_to_f64(c) / usize_to_f64(tp_total))
    };

    BenchmarkReport {
        benchmark_name: manifest.benchmark_name.clone(),
        corpus_version: manifest.version.clone(),
        baseline: ScoringMetrics {
            true_positives: tp_total,
            false_positives: fp_total,
            false_negatives: missed_total,
            healthy_pages_total: healthy_total,
            healthy_pages_with_findings: healthy_with_findings,
            precision,
            recall,
            false_positive_rate,
            repeatability,
            tokens_per_confirmed_finding,
            tool_calls_per_confirmed_finding,
            wall_time_ms: total_wall_ms,
        },
        shadow,
        pages,
        limitations: FIXTURE_ONLY_LIMITATIONS
            .iter()
            .map(|&s| s.to_owned())
            .collect(),
    }
}

/// Renders a [`BenchmarkReport`] as concise Markdown with explicit limitations.
#[must_use]
pub fn render_markdown(report: &BenchmarkReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Benchmark Report: {} (corpus v{})\n",
        report.benchmark_name, report.corpus_version
    );
    let _ = writeln!(out, "## Baseline vs shadow-mode summary\n");
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(
        out,
        "| True positives | {} |",
        report.baseline.true_positives
    );
    let _ = writeln!(
        out,
        "| False positives | {} |",
        report.baseline.false_positives
    );
    let _ = writeln!(
        out,
        "| False negatives | {} |",
        report.baseline.false_negatives
    );
    let _ = writeln!(
        out,
        "| Precision | {} |",
        fmt_opt(report.baseline.precision)
    );
    let _ = writeln!(out, "| Recall | {} |", fmt_opt(report.baseline.recall));
    let _ = writeln!(
        out,
        "| Healthy control FPR | {} |",
        fmt_opt(report.baseline.false_positive_rate)
    );
    let _ = writeln!(
        out,
        "| Repeatability (Jaccard) | {} |",
        fmt_opt(report.baseline.repeatability)
    );
    let _ = writeln!(
        out,
        "| Baseline wall time (ms) | {} |",
        report.baseline.wall_time_ms
    );
    let _ = writeln!(
        out,
        "| Shadow proposals (admitted / rejected) | {} ({} / {}) |",
        report.shadow.proposed_count, report.shadow.admitted_count, report.shadow.rejected_count
    );
    let _ = writeln!(
        out,
        "| Shadow hypothetical budget (s / pages / renders) | {}s / {} / {} |",
        report.shadow.hypothetical_duration_secs,
        report.shadow.hypothetical_pages,
        report.shadow.hypothetical_browser_renders
    );
    let _ = writeln!(
        out,
        "| Proposals executed / hypotheses mutated | {} / {} |",
        report.shadow.proposals_executed, report.shadow.hypotheses_mutated
    );

    let _ = writeln!(out, "\n## Per-page results\n");
    let _ = writeln!(out, "| Path | Role | TP | FP | FN | Wall (ms) |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
    for page in &report.pages {
        let role = if page.healthy_control {
            "healthy_control"
        } else {
            "labelled_defective"
        };
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} |",
            page.path,
            role,
            page.true_positives,
            page.false_positives,
            page.false_negatives,
            page.wall_time_ms
        );
    }

    let _ = writeln!(out, "\n## Limitations\n");
    for item in &report.limitations {
        let _ = writeln!(out, "- {item}");
    }
    out
}

/// Atomically writes `content` to `dest_path` via a sibling temp file, `sync_all` and `rename`.
///
/// # Errors
///
/// Returns [`std::io::Error`] if writing, flushing, syncing or renaming fails.
pub fn write_report_atomic(dest_path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    let dir = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = dir.join(format!(".nzw-bench-{}-{seq}.tmp", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(content)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, dest_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn mean_jaccard(runs: &[BTreeSet<String>]) -> Option<f64> {
    if runs.len() < 2 {
        return None;
    }
    let mut sum = 0.0;
    let mut pairs = 0usize;
    for i in 0..runs.len() {
        for j in (i + 1)..runs.len() {
            let union = runs[i].union(&runs[j]).count();
            let sim = if union == 0 {
                1.0
            } else {
                usize_to_f64(runs[i].intersection(&runs[j]).count()) / usize_to_f64(union)
            };
            sum += sim;
            pairs += 1;
        }
    }
    Some(sum / usize_to_f64(pairs))
}

fn ratio(num: usize, den: usize) -> Option<f64> {
    if den == 0 {
        None
    } else {
        Some(usize_to_f64(num) / usize_to_f64(den))
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Benchmark metrics are human-readable floating-point ratios over small corpus counts"
)]
const fn usize_to_f64(v: usize) -> f64 {
    v as f64
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Benchmark token and tool ratios are floating-point summaries"
)]
const fn u64_to_f64(v: u64) -> f64 {
    v as f64
}

fn fmt_opt(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{v:.3}"),
        None => "n/a".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::acquisition::{EvidenceQuerySpec, HttpUrl};

    fn sample_manifest() -> CorpusManifest {
        CorpusManifest {
            benchmark_name: "Zwergenprüfstand".to_owned(),
            version: "0.1.0".to_owned(),
            pages: vec![
                CorpusPage {
                    path: "/healthy.html".to_owned(),
                    role: "healthy_control".to_owned(),
                    expected_defects: Vec::new(),
                },
                CorpusPage {
                    path: "/a11y.html".to_owned(),
                    role: "form_page_with_defects".to_owned(),
                    expected_defects: vec![ExpectedDefect {
                        rule_id: "a11y.images.alt".to_owned(),
                        domain: "accessibility".to_owned(),
                    }],
                },
            ],
            expected_systemic_rules: vec!["a11y.images.alt".to_owned()],
            remediation_variants: Vec::new(),
        }
    }

    #[test]
    fn black_box_prompt_excludes_ground_truth_and_detects_leakage() {
        let manifest = sample_manifest();
        let defective = &manifest.pages[1];

        let clean = build_black_box_prompt("http://127.0.0.1:9999/a11y.html", None);
        assert_eq!(
            check_prompt_leakage(&clean, defective, &manifest.expected_systemic_rules),
            Vec::<String>::new()
        );

        let leaky = build_black_box_prompt(
            "http://127.0.0.1:9999/a11y.html",
            Some("Verify a11y.images.alt defect on form_page_with_defects"),
        );
        let found_violations =
            check_prompt_leakage(&leaky, defective, &manifest.expected_systemic_rules);
        assert!(found_violations.contains(&"a11y.images.alt".to_owned()));
        assert!(found_violations.contains(&"form_page_with_defects".to_owned()));
    }

    #[test]
    fn scoring_keeps_undefined_ratios_as_none_and_computes_repeatability() {
        let manifest = sample_manifest();
        let empty = score_corpus(
            &manifest,
            &[],
            ShadowProposalLog::new(FollowUpBudgetLimits::default()).summary(),
        );
        assert_eq!(empty.baseline.precision, None);
        assert_eq!(empty.baseline.recall, None);
        assert_eq!(empty.baseline.false_positive_rate, None);
        assert_eq!(empty.baseline.repeatability, None);

        let observations = vec![
            PageRunObservation {
                path: "/healthy.html".to_owned(),
                runs_rule_ids: vec![BTreeSet::new(), BTreeSet::new()],
                wall_time_ms: 12,
                llm_tokens: None,
                tool_calls: None,
            },
            PageRunObservation {
                path: "/a11y.html".to_owned(),
                runs_rule_ids: vec![
                    BTreeSet::from(["a11y.images.alt".to_owned(), "sec.extra".to_owned()]),
                    BTreeSet::from(["a11y.images.alt".to_owned(), "sec.extra".to_owned()]),
                ],
                wall_time_ms: 20,
                llm_tokens: Some(400),
                tool_calls: Some(2),
            },
        ];

        let report = score_corpus(
            &manifest,
            &observations,
            ShadowProposalLog::new(FollowUpBudgetLimits::default()).summary(),
        );
        assert_eq!(report.baseline.true_positives, 1);
        assert_eq!(report.baseline.false_positives, 1);
        assert_eq!(report.baseline.false_negatives, 0);
        assert_eq!(report.baseline.precision, Some(0.5));
        assert_eq!(report.baseline.recall, Some(1.0));
        assert_eq!(report.baseline.false_positive_rate, Some(0.0));
        assert_eq!(report.baseline.repeatability, Some(1.0));
        assert_eq!(report.baseline.tokens_per_confirmed_finding, Some(400.0));
        assert_eq!(report.baseline.tool_calls_per_confirmed_finding, Some(2.0));
    }

    #[test]
    fn shadow_proposal_log_enforces_budget_without_executing() {
        let limits = FollowUpBudgetLimits {
            max_followup_duration_secs: 30,
            max_acquisitions: 2,
            max_pages: 1,
            max_browser_renders: 1,
            max_llm_tokens: 1_000,
        };
        let mut log = ShadowProposalLog::new(limits);
        log.record_proposal(AcquisitionRequest::RunDiagnosticQuery {
            query: EvidenceQuerySpec::QueryFailedDependencies,
        });
        log.record_proposal(AcquisitionRequest::RenderPageWithBrowser {
            url: HttpUrl::parse("http://127.0.0.1:9999/a11y.html").unwrap(),
            with_axe: true,
            with_lighthouse: false,
        });
        log.record_proposal(AcquisitionRequest::FetchHttpObservation {
            url: HttpUrl::parse("http://127.0.0.1:9999/healthy.html").unwrap(),
        });

        let summary = log.summary();
        assert_eq!(summary.proposed_count, 3);
        assert_eq!(summary.admitted_count, 2);
        assert_eq!(summary.rejected_count, 1);
        assert!(!summary.proposals_executed);
        assert!(!summary.hypotheses_mutated);
        assert!(summary.entries.iter().all(|e| !e.executed));
        assert_eq!(
            summary.entries[1].budget_rejection.as_deref(),
            Some("followup_duration_exhausted")
        );
        assert!(summary.entries[2].within_followup_budget);
    }
}
