//! The Audit history screen: the runs the evidence store holds, one opened at a time, and the
//! comparison of two of them.
//!
//! The screen lists and opens recorded runs and shows a comparison the engine made. It decides
//! nothing about comparability: when the engine refuses a comparison, the screen gives every
//! reason in words and compares nothing, and a finding the engine could not confirm is shown as
//! unconfirmed, never as resolved or new.

use dioxus::prelude::*;
use nzw_contracts::sites::{RUNS_READ, sites};
use nzw_contracts::workbench::{
    CheckLimit, ComparedRuns, FindingChangeView, NotComparable, RunComparisonView, RunDetailView,
    RunRef, RunSummaryView, UnconfirmedView,
};

use crate::VerdictBadge;
use crate::components::{Button, Lead, Panel, Select, SelectList};
use crate::icons::IconName;
use crate::overview::{acceptance_label, format_utc, severity_label, stop_cause};
use nzw_contracts::verdict::DomainVerdict;

/// How many findings of one kind the comparison lists. A longer list says how many are not shown.
pub const COMPARISON_LIST_LIMIT: usize = 100;

/// What the list of runs has to show right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryState {
    /// The evidence store is being read.
    Loading,
    /// It could not be read. Nothing is claimed about earlier runs.
    Unavailable(String),
    /// The recorded runs, newest first. Empty when nothing was recorded.
    Loaded(Vec<RunSummaryView>),
}

/// The run that is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedState {
    /// No run was opened yet.
    Nothing,
    /// The run is being read.
    Loading(RunRef),
    /// It could not be read.
    Unavailable(String),
    /// It is not in the store any more.
    Missing,
    /// The run in full.
    Loaded(Box<RunDetailView>),
}

/// The outcome of asking the engine to compare two runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComparisonState {
    /// No comparison was asked for.
    Idle,
    /// The engine is comparing.
    Loading,
    /// The comparison could not be made.
    Unavailable(String),
    /// One of the runs is not in the store.
    Missing,
    /// What the engine concluded.
    Done(Box<RunComparisonView>),
}

/// State of an interactive one-click `verify_latest` action on the History screen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum VerifyState {
    /// No verification run requested yet.
    #[default]
    Idle,
    /// Re-audit against the latest stored baseline is running.
    Running,
    /// Verification completed and persisted updated lifecycle records.
    Done(nzw_contracts::workbench::VerifyLatestResultView),
    /// Verification could not run or complete.
    Failed(String),
}

/// Everything the History screen shows, so the shell passes one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryModel {
    /// The recorded runs.
    pub runs: HistoryState,
    /// The run that is open.
    pub opened: OpenedState,
    /// The latest comparison.
    pub comparison: ComparisonState,
    /// The run the Findings and Evidence screens show, when it is not the latest.
    pub chosen: Option<RunRef>,
    /// Ranked `AssetGraph` coverage gaps, `AuthBoundary` counts and blast radius for the site.
    pub topology_risk: Option<nzw_contracts::workbench::TopologyRiskSummaryView>,
    /// Outcome of the latest one-click `Verify latest fix` action.
    pub verify: VerifyState,
}

impl HistoryModel {
    /// The model before anything was read.
    #[must_use]
    pub const fn loading() -> Self {
        Self {
            runs: HistoryState::Loading,
            opened: OpenedState::Nothing,
            comparison: ComparisonState::Idle,
            chosen: None,
            topology_risk: None,
            verify: VerifyState::Idle,
        }
    }
}

/// The words for a reason two runs cannot be compared.
#[must_use]
pub fn not_comparable_words(reason: &NotComparable) -> String {
    reason.words()
}

/// The words for why a finding could not be confirmed. `run` names the run that was supposed to
/// confirm it.
#[must_use]
pub fn check_limit_words(limit: CheckLimit, run: &str) -> String {
    limit.words(run)
}

/// How the severity of a persistent finding changed.
#[must_use]
pub fn severity_change(change: &FindingChangeView) -> String {
    match (change.before, change.after) {
        (Some(before), Some(after)) if before == after => severity_label(after).to_owned(),
        (Some(before), Some(after)) => {
            let direction = if after > before { "worse" } else { "better" };
            format!(
                "{} to {} ({direction})",
                severity_label(before),
                severity_label(after)
            )
        }
        (Some(only), None) | (None, Some(only)) => severity_label(only).to_owned(),
        (None, None) => String::new(),
    }
}

fn run_option(run: &RunSummaryView) -> String {
    format!(
        "{}  {}",
        run.run.as_str(),
        format_utc(run.recorded_at_unix_secs)
    )
}

/// The Audit history screen. `onopen` asks the host to read a run, and `oncompare` to compare a
/// baseline with a current run.
#[component]
pub fn AuditHistory(
    model: HistoryModel,
    onopen: EventHandler<RunRef>,
    oncompare: EventHandler<(RunRef, RunRef)>,
    onchoose: EventHandler<RunRef>,
    #[props(default)] onverify: Option<EventHandler<String>>,
) -> Element {
    match model.runs {
        HistoryState::Loading => rsx! {
            Panel { title: "Audit history".to_owned(), p { "Reading the evidence store…" } }
        },
        HistoryState::Unavailable(reason) => rsx! {
            Panel { title: "Audit history".to_owned(),
                p { class: "nzw-notice",
                    "The evidence store could not be read, so nothing is known about earlier runs: {reason}"
                }
            }
        },
        HistoryState::Loaded(runs) if runs.is_empty() => rsx! {
            Panel { title: "Audit history".to_owned(),
                p { "Nothing was recorded yet. Start an audit to create the first run." }
            }
        },
        HistoryState::Loaded(runs) => rsx! {
            Runs {
                runs,
                opened: model.opened,
                comparison: model.comparison,
                chosen: model.chosen,
                topology_risk: model.topology_risk,
                verify: model.verify,
                onopen,
                oncompare,
                onchoose,
                onverify,
            }
        },
    }
}

/// The marker that leads a list line: the verdict of the run in words, so colour is never the
/// only signal.
fn verdict_lead(run: &RunSummaryView) -> Lead {
    Lead {
        text: run
            .overall
            .map_or("No verdict", |v| crate::verdict_label(v))
            .to_owned(),
        tone: match run.overall {
            Some(DomainVerdict::Pass) => "lead-pass",
            Some(DomainVerdict::Fail | DomainVerdict::ExecutionError) => "lead-critical",
            Some(_) => "lead-high",
            None => "lead-none",
        },
    }
}

fn runs_word(count: usize) -> String {
    if count == 1 {
        "1 run".to_owned()
    } else {
        format!("{count} runs")
    }
}

#[component]
fn Runs(
    runs: Vec<RunSummaryView>,
    opened: OpenedState,
    comparison: ComparisonState,
    chosen: Option<RunRef>,
    topology_risk: Option<nzw_contracts::workbench::TopologyRiskSummaryView>,
    verify: VerifyState,
    onopen: EventHandler<RunRef>,
    oncompare: EventHandler<(RunRef, RunRef)>,
    onchoose: EventHandler<RunRef>,
    onverify: Option<EventHandler<String>>,
) -> Element {
    let all_sites = sites(&runs);
    let lengths: Vec<usize> = all_sites.iter().map(|s| s.runs.len()).collect();
    // The screen opens on the site of the run the other screens show.
    let first_site = chosen
        .as_ref()
        .and_then(|run| {
            all_sites
                .iter()
                .position(|s| s.runs.iter().any(|r| &r.run == run))
        })
        .unwrap_or(0);
    let mut site = use_signal(|| first_site);
    let mut selected = use_signal(|| 0_usize);
    let mut baseline = use_signal(|| 1_usize);
    let mut current = use_signal(|| 0_usize);

    let site_at = site().min(all_sites.len().saturating_sub(1));
    let Some(shown) = all_sites.get(site_at) else {
        return rsx! {};
    };
    let site_items: Vec<String> = all_sites
        .iter()
        .map(|s| {
            let latest = s
                .latest()
                .map_or_else(String::new, |r| format_utc(r.recorded_at_unix_secs));
            format!(
                "{}  {}  latest {latest}",
                s.application,
                runs_word(s.runs.len())
            )
        })
        .collect();
    let site_leads: Vec<Lead> = all_sites
        .iter()
        .map(|s| {
            s.latest().map_or_else(
                || Lead {
                    text: "No run".to_owned(),
                    tone: "lead-none",
                },
                verdict_lead,
            )
        })
        .collect();
    let run_items: Vec<String> = shown
        .runs
        .iter()
        .map(|run| {
            format!(
                "{}  {} URL(s)  {}",
                format_utc(run.recorded_at_unix_secs),
                run.discovered_urls,
                run.run.as_str()
            )
        })
        .collect();
    let run_leads: Vec<Lead> = shown.runs.iter().map(verdict_lead).collect();
    let options: Vec<String> = shown.runs.iter().map(run_option).collect();
    let last = shown.runs.len().saturating_sub(1);
    let (baseline_at, current_at) = (baseline().min(last), current().min(last));
    let open_runs = shown.runs.clone();
    let compare_runs = shown.runs.clone();
    let title = format!("Runs of {}", shown.application);
    let site_count = all_sites.len();
    let cut = runs.len() >= RUNS_READ;
    rsx! {
        div { class: "nzw-grid-2",
            Panel { title: "Sites".to_owned(),
                p { "{site_count} audited site(s), the one with the newest run first. Select one to list its runs." }
                div { class: "nzw-mono",
                    SelectList {
                        id: "history-sites".to_owned(),
                        label: "Audited sites".to_owned(),
                        items: site_items,
                        leads: site_leads,
                        selected: site_at,
                        onselect: move |index: usize| {
                            site.set(index);
                            selected.set(0);
                            baseline.set(1.min(lengths.get(index).copied().unwrap_or(1).saturating_sub(1)));
                            current.set(0);
                        },
                        onactivate: |_| {},
                    }
                }
                if cut {
                    p { class: "nzw-notice",
                        "Only the newest {RUNS_READ} runs are read, so older runs of these or of other sites are not listed."
                    }
                }
            }
            Panel { title,
                p { "Newest first. Select a run to open it." }
                div { class: "nzw-mono",
                    SelectList {
                        id: "history-runs".to_owned(),
                        label: "Runs of the site".to_owned(),
                        items: run_items,
                        leads: run_leads,
                        selected: selected().min(last),
                        onselect: move |index: usize| selected.set(index),
                        onactivate: move |index: usize| {
                            selected.set(index);
                            if let Some(run) = open_runs.get(index) {
                                onopen.call(run.run.clone());
                            }
                        },
                    }
                }
                p { class: "nzw-hint", "Enter or a click opens the run." }
            }
        }
        {opened_run(&opened, chosen.as_ref(), onchoose)}
        Panel { title: "Compare two runs of this site".to_owned(),
            div { class: "nzw-filters",
                Select {
                    id: "compare-baseline".to_owned(),
                    label: "Baseline (the older run)".to_owned(),
                    options: options.clone(),
                    selected: baseline_at,
                    onchange: move |index| baseline.set(index),
                }
                Select {
                    id: "compare-current".to_owned(),
                    label: "Current run".to_owned(),
                    options,
                    selected: current_at,
                    onchange: move |index| current.set(index),
                }
            }
            div { class: "nzw-actions",
                Button {
                    label: "Compare".to_owned(),
                    icon: IconName::ArrowUpRight,
                    onclick: move |()| {
                        if let (Some(before), Some(now)) = (
                            compare_runs.get(baseline_at),
                            compare_runs.get(current_at),
                        ) {
                            oncompare.call((before.run.clone(), now.run.clone()));
                        }
                    },
                }
            }
        }
        {comparison_view(
            &comparison,
            shown
                .runs
                .first()
                .map_or(shown.application.as_str(), |r| r.seed_url.as_str()),
            &verify,
            onverify,
        )}
        if let Some(risk) = &topology_risk {
            {topology_risk_panel(risk)}
        }
    }
}

fn opened_run(
    opened: &OpenedState,
    chosen: Option<&RunRef>,
    onchoose: EventHandler<RunRef>,
) -> Element {
    match opened {
        OpenedState::Nothing => rsx! {},
        OpenedState::Loading(run) => rsx! {
            Panel { title: "Run".to_owned(), p { "Reading {run.as_str()}…" } }
        },
        OpenedState::Unavailable(reason) => rsx! {
            Panel { title: "Run".to_owned(),
                p { class: "nzw-notice", "The run could not be read: {reason}" }
            }
        },
        OpenedState::Missing => rsx! {
            Panel { title: "Run".to_owned(), p { "This run is not in the evidence store any more." } }
        },
        OpenedState::Loaded(detail) => opened_detail(detail, chosen, onchoose),
    }
}

fn opened_detail(
    detail: &RunDetailView,
    chosen: Option<&RunRef>,
    onchoose: EventHandler<RunRef>,
) -> Element {
    let summary = &detail.summary;
    let shown = chosen == Some(&summary.run);
    let run = summary.run.clone();
    let coverage = &detail.coverage;
    let recorded = format_utc(summary.recorded_at_unix_secs);
    rsx! {
        Panel { title: format!("Run {}", summary.run.as_str()),
            dl { class: "nzw-facts",
                dt { "Application" }
                dd { code { "{summary.application}" } }
                dt { "Seed" }
                dd { code { "{summary.seed_url}" } }
                dt { "Recorded" }
                dd { "{recorded}" }
                dt { "Verdict" }
                dd {
                    if let Some(verdict) = summary.overall {
                        VerdictBadge { verdict }
                    } else {
                        "No verdict was recorded with this run."
                    }
                }
                dt { "Policy" }
                dd {
                    if let Some(outcome) = summary.acceptance {
                        "{acceptance_label(outcome)}"
                    } else {
                        "No policy was evaluated for this run."
                    }
                }
                dt { "Analysed" }
                dd { "{coverage.analysed} of {coverage.discovered} discovered" }
                dt { "Ended" }
                dd { "{stop_cause(coverage)}" }
            }
            if shown {
                p { class: "nzw-notice",
                    "The Findings and Evidence screens show this run."
                }
            } else {
                Button {
                    label: "Show its findings and evidence".to_owned(),
                    icon: IconName::Microscope,
                    onclick: move |()| onchoose.call(run.clone()),
                }
            }
            if let Some(verdicts) = detail.verdicts.as_ref() {
                table { class: "nzw-table",
                    caption { "Quality domains" }
                    thead {
                        tr {
                            th { scope: "col", "Domain" }
                            th { scope: "col", "Verdict" }
                            th { scope: "col", "Critical or high" }
                            th { scope: "col", "Medium" }
                            th { scope: "col", "Low or info" }
                            th { scope: "col", "Checks not run" }
                        }
                    }
                    tbody {
                        for domain in verdicts.domains.iter() {
                            tr { key: "{domain.domain.label()}",
                                td { "{domain.domain.label()}" }
                                td { VerdictBadge { verdict: domain.verdict } }
                                td { "{domain.critical_high}" }
                                td { "{domain.medium}" }
                                td { "{domain.low_info}" }
                                td { "{domain.checks_unavailable}" }
                            }
                        }
                    }
                }
            } else {
                p { "This run was recorded without verdicts, and none is computed afterwards." }
            }
        }
    }
}

fn comparison_view(
    state: &ComparisonState,
    seed_url: &str,
    verify: &VerifyState,
    onverify: Option<EventHandler<String>>,
) -> Element {
    match state {
        ComparisonState::Idle => rsx! {},
        ComparisonState::Loading => rsx! {
            Panel { title: "Comparison".to_owned(), p { "Comparing…" } }
        },
        ComparisonState::Unavailable(reason) => rsx! {
            Panel { title: "Comparison".to_owned(),
                p { class: "nzw-notice", "The runs could not be compared: {reason}" }
            }
        },
        ComparisonState::Missing => rsx! {
            Panel { title: "Comparison".to_owned(),
                p { "One of the runs is not in the evidence store any more." }
            }
        },
        ComparisonState::Done(done) => match &**done {
            RunComparisonView::NotComparable { reasons } => rsx! {
                Panel { title: "Comparison".to_owned(),
                    p { class: "nzw-notice", "These runs cannot be compared, so nothing is shown as new or resolved." }
                    ul {
                        for (index , reason) in reasons.iter().enumerate() {
                            li { key: "{index}", "{not_comparable_words(reason)}" }
                        }
                    }
                }
            },
            RunComparisonView::Compared(compared) => {
                compared_view(compared, seed_url, verify, onverify)
            }
        },
    }
}

fn compared_view(
    compared: &ComparedRuns,
    seed_url: &str,
    verify: &VerifyState,
    onverify: Option<EventHandler<String>>,
) -> Element {
    let verify_cmd = format!("nzw verify --latest {seed_url}");
    let target_for_verify = seed_url.to_owned();
    let verify_busy = *verify == VerifyState::Running;
    rsx! {
        Panel { title: "Comparison".to_owned(),
            ul { class: "nzw-tally",
                li { "New: {compared.new.len()}" }
                li { "Persistent: {compared.persistent.len()}" }
                li { "Resolved: {compared.resolved.len()}" }
                li { "Unverified: {compared.unverified.len()}" }
                li { "Not checked before: {compared.not_previously_checked.len()}" }
            }
            p {
                "Unverified findings were in the baseline and are absent now, but the current run could not confirm they are gone. Findings not checked before are in the current run only, and the baseline could not have found them. Neither is counted as resolved or new."
            }
            p { class: "nzw-notice",
                "Verify remediation against the latest stored run: "
                code { "{verify_cmd}" }
            }
            if let Some(handler) = onverify {
                div { class: "nzw-actions",
                    Button {
                        label: if verify_busy { "Verifying…".to_owned() } else { "Verify latest fix".to_owned() },
                        disabled: verify_busy,
                        onclick: move |()| handler.call(target_for_verify.clone()),
                    }
                }
            }
            match verify {
                VerifyState::Idle => rsx! {},
                VerifyState::Running => rsx! {
                    p { role: "status", "Re-auditing target against the latest stored baseline…" }
                },
                VerifyState::Done(summary) => rsx! {
                    p { class: "nzw-notice", role: "status",
                        "Verified against run {summary.baseline_run_id}: {summary.resolved} resolved, {summary.persisting} persisting, {summary.new} new, {summary.unverified} unverified ({summary.lifecycle_updates} lifecycle record(s) updated)."
                    }
                },
                VerifyState::Failed(reason) => rsx! {
                    p { class: "nzw-notice", role: "alert", "Verification failed: {reason}" }
                },
            }
        }
        if let Some(delta) = &compared.coverage_delta {
            {coverage_delta_panel(delta)}
        }
        if !compared.screenshot_diffs.is_empty() {
            {screenshot_diff_panel(&compared.screenshot_diffs)}
        }
        {changes("New findings", &compared.new)}
        {changes("Persistent findings", &compared.persistent)}
        {changes("Resolved findings", &compared.resolved)}
        {unconfirmed("Unverified", &compared.unverified, "current run")}
        {unconfirmed("Not checked before", &compared.not_previously_checked, "baseline")}
    }
}

fn topology_risk_panel(risk: &nzw_contracts::workbench::TopologyRiskSummaryView) -> Element {
    rsx! {
        Panel { title: "Topology, auth boundaries & coverage gaps".to_owned(),
            ul { class: "nzw-tally",
                li { "Nodes: {risk.total_nodes}" }
                li { "Edges: {risk.total_edges}" }
                li { "Auth boundaries: {risk.auth_boundaries}" }
            }
            if !risk.top_gaps.is_empty() {
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Priority" }
                            th { scope: "col", "Kind" }
                            th { scope: "col", "Asset" }
                            th { scope: "col", "Reason" }
                        }
                    }
                    tbody {
                        for (index, gap) in risk.top_gaps.iter().enumerate() {
                            tr { key: "gap-{index}",
                                td { "{gap.priority_score}" }
                                td { "{gap.kind}" }
                                td { code { "{gap.canonical_key}" } }
                                td { "{gap.reason}" }
                            }
                        }
                    }
                }
            }
            if !risk.top_blast_radius.is_empty() {
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Affected nodes" }
                            th { scope: "col", "Affected endpoints" }
                            th { scope: "col", "Kind" }
                            th { scope: "col", "Root asset" }
                        }
                    }
                    tbody {
                        for (index, row) in risk.top_blast_radius.iter().enumerate() {
                            tr { key: "blast-{index}",
                                td { "{row.affected_nodes}" }
                                td { "{row.affected_endpoints}" }
                                td { "{row.kind}" }
                                td { code { "{row.root_key}" } }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn coverage_delta_panel(delta: &nzw_contracts::workbench::CoverageDeltaView) -> Element {
    let base_complete = if delta.baseline_complete { "yes" } else { "no" };
    let cur_complete = if delta.current_complete { "yes" } else { "no" };
    rsx! {
        Panel { title: "Coverage differences".to_owned(),
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Measure" }
                        th { scope: "col", "Baseline" }
                        th { scope: "col", "Current" }
                    }
                }
                tbody {
                    tr {
                        td { "Observed pages" }
                        td { "{delta.baseline_observed_pages}" }
                        td { "{delta.current_observed_pages}" }
                    }
                    tr {
                        td { "Unavailable checks" }
                        td { "{delta.baseline_unavailable_checks}" }
                        td { "{delta.current_unavailable_checks}" }
                    }
                    tr {
                        td { "Crawl complete" }
                        td { "{base_complete}" }
                        td { "{cur_complete}" }
                    }
                }
            }
            p { class: "nzw-notice",
                "Pages added in current: {delta.pages_added}. Pages missing from current: {delta.pages_missing_in_current}."
            }
        }
    }
}

fn screenshot_diff_panel(diffs: &[nzw_contracts::workbench::ScreenshotDiffView]) -> Element {
    use nzw_contracts::workbench::ScreenshotDiffKindView;
    rsx! {
        Panel { title: "Visual screenshot diffs".to_owned(),
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Page" }
                        th { scope: "col", "Viewport" }
                        th { scope: "col", "Status" }
                        th { scope: "col", "Pixels / size" }
                        th { scope: "col", "Region" }
                    }
                }
                tbody {
                    for (index, entry) in diffs.iter().enumerate() {
                        tr { key: "{index}",
                            td { code { "{entry.url}" } }
                            td { "{entry.viewport_kind}" }
                            match &entry.status {
                                ScreenshotDiffKindView::Unchanged => rsx! {
                                    td { "Unchanged" }
                                    td { "0.00% (identical)" }
                                    td { "—" }
                                },
                                ScreenshotDiffKindView::Added => rsx! {
                                    td { "Added" }
                                    td { "new capture" }
                                    td { "—" }
                                },
                                ScreenshotDiffKindView::MissingInCurrent => rsx! {
                                    td { "Missing in current" }
                                    td { "absent" }
                                    td { "—" }
                                },
                                ScreenshotDiffKindView::Changed { byte_delta, pixel_diff } => {
                                    let metrics = pixel_diff.map_or_else(
                                        || format!("pixel diff unavailable ({byte_delta:+} B)"),
                                        |d| {
                                            let whole = d.changed_ratio_bps / 100;
                                            let frac = d.changed_ratio_bps % 100;
                                            let dims = if d.dimensions_changed {
                                                format!(
                                                    "{}x{} -> {}x{}",
                                                    d.baseline_width,
                                                    d.baseline_height,
                                                    d.current_width,
                                                    d.current_height
                                                )
                                            } else {
                                                format!("{}x{}", d.current_width, d.current_height)
                                            };
                                            format!(
                                                "{whole}.{frac:02}% ({}/{} px, {dims}, {byte_delta:+} B)",
                                                d.changed_pixels, d.compared_pixels
                                            )
                                        },
                                    );
                                    let bbox = pixel_diff
                                        .and_then(|d| d.changed_bbox)
                                        .map_or_else(
                                            || "—".to_owned(),
                                            |[x, y, w, h]| format!("{x},{y} {w}x{h}"),
                                        );
                                    rsx! {
                                        td { "Changed" }
                                        td { "{metrics}" }
                                        td { "{bbox}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn more(total: usize) -> Element {
    if total <= COMPARISON_LIST_LIMIT {
        return rsx! {};
    }
    let hidden = total - COMPARISON_LIST_LIMIT;
    rsx! {
        p { class: "nzw-notice", "{hidden} more are not shown." }
    }
}

fn changes(title: &str, list: &[FindingChangeView]) -> Element {
    if list.is_empty() {
        return rsx! {};
    }
    let title = title.to_owned();
    rsx! {
        Panel { title,
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Severity" }
                        th { scope: "col", "Rule" }
                        th { scope: "col", "Page" }
                    }
                }
                tbody {
                    for (index , item) in list.iter().take(COMPARISON_LIST_LIMIT).enumerate() {
                        tr { key: "{index}",
                            td { "{severity_change(item)}" }
                            td { code { "{item.rule_id}" } }
                            td { code { "{item.page_url}" } }
                        }
                    }
                }
            }
            {more(list.len())}
        }
    }
}

fn unconfirmed(title: &str, list: &[UnconfirmedView], run: &str) -> Element {
    if list.is_empty() {
        return rsx! {};
    }
    let title = title.to_owned();
    rsx! {
        Panel { title,
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Severity" }
                        th { scope: "col", "Rule" }
                        th { scope: "col", "Page" }
                        th { scope: "col", "Why it is unconfirmed" }
                    }
                }
                tbody {
                    for (index , item) in list.iter().take(COMPARISON_LIST_LIMIT).enumerate() {
                        tr { key: "{index}",
                            td { "{severity_change(&item.finding)}" }
                            td { code { "{item.finding.rule_id}" } }
                            td { code { "{item.finding.page_url}" } }
                            td { "{check_limit_words(item.limit, run)}" }
                        }
                    }
                }
            }
            {more(list.len())}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::Severity;
    use nzw_contracts::workbench::{CoverageView, CrawlBounds};

    fn summary(id: &str, at: u64) -> RunSummaryView {
        RunSummaryView {
            run: RunRef(id.to_owned()),
            application: "https://x.test".to_owned(),
            seed_url: "https://x.test/".to_owned(),
            recorded_at_unix_secs: at,
            complete: true,
            discovered_urls: 5,
            overall: None,
            acceptance: None,
        }
    }

    fn change(rule: &str, before: Option<Severity>, after: Option<Severity>) -> FindingChangeView {
        FindingChangeView {
            page_url: "https://x.test/a".to_owned(),
            rule_id: rule.to_owned(),
            title: "t".to_owned(),
            before,
            after,
        }
    }

    fn render(model: HistoryModel) -> String {
        fn app(model: HistoryModel) -> Element {
            rsx! { AuditHistory { model, onopen: |_| {}, oncompare: |_| {}, onchoose: |_| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, model);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    fn model(comparison: ComparisonState) -> HistoryModel {
        HistoryModel {
            runs: HistoryState::Loaded(vec![
                summary("run-2", 1_700_000_100),
                summary("run-1", 1_700_000_000),
            ]),
            opened: OpenedState::Nothing,
            comparison,
            chosen: None,
            topology_risk: None,
            verify: VerifyState::Idle,
        }
    }

    fn at_site(
        id: &str,
        application: &str,
        at: u64,
        overall: Option<DomainVerdict>,
    ) -> RunSummaryView {
        RunSummaryView {
            application: application.to_owned(),
            overall,
            ..summary(id, at)
        }
    }

    fn three_sites(chosen: Option<RunRef>, extra: usize) -> HistoryModel {
        let mut runs = vec![
            at_site("z2", "https://z.test", 900, Some(DomainVerdict::Pass)),
            at_site("x2", "https://x.test", 800, Some(DomainVerdict::Fail)),
            at_site("y1", "https://y.test", 700, None),
            at_site("x1", "https://x.test", 600, Some(DomainVerdict::Pass)),
            at_site("z1", "https://z.test", 500, Some(DomainVerdict::Fail)),
        ];
        for n in 0..extra {
            runs.push(at_site(&format!("old-{n}"), "https://old.test", 100, None));
        }
        HistoryModel {
            runs: HistoryState::Loaded(runs),
            opened: OpenedState::Nothing,
            comparison: ComparisonState::Idle,
            chosen,
            topology_risk: None,
            verify: VerifyState::Idle,
        }
    }

    #[test]
    fn each_site_is_listed_once_with_its_runs_and_the_runs_of_one_site_are_not_mixed_with_another()
    {
        let html = render(three_sites(None, 0));
        assert!(html.contains("3 audited site(s)"), "{html}");
        let z = html.find("https://z.test  2 runs").expect("z");
        let x = html.find("https://x.test  2 runs").expect("x");
        let y = html.find("https://y.test  1 run").expect("y");
        assert!(z < x && x < y, "the site with the newest run first: {html}");
        // The runs list and the comparison hold the runs of the first site, and no other.
        assert!(html.contains("Runs of https://z.test"), "{html}");
        assert!(
            html.contains("  z2</span>") && html.contains("  z1</span>"),
            "{html}"
        );
        assert!(
            !html.contains("  x2</span>") && !html.contains("  y1</span>"),
            "{html}"
        );
        assert!(
            html.contains("<option value=\"0\" selected=true>z2"),
            "{html}"
        );
        assert!(
            !html.contains(">x2  "),
            "the comparison offers only this site: {html}"
        );
        assert!(html.contains("Compare two runs of this site"), "{html}");
    }

    #[test]
    fn the_latest_result_of_each_site_is_said_in_words() {
        let html = render(three_sites(None, 0));
        assert!(
            html.contains(
                "lead-pass\">Passed</span><span class=\"nzw-option-text\">https://z.test"
            ),
            "{html}"
        );
        assert!(
            html.contains(
                "lead-critical\">Failed</span><span class=\"nzw-option-text\">https://x.test"
            ),
            "{html}"
        );
        assert!(
            html.contains(
                "lead-none\">No verdict</span><span class=\"nzw-option-text\">https://y.test"
            ),
            "{html}"
        );
    }

    #[test]
    fn the_screen_opens_on_the_site_of_the_run_the_other_screens_show() {
        let html = render(three_sites(Some(RunRef("x1".to_owned())), 0));
        assert!(html.contains("Runs of https://x.test"), "{html}");
        assert!(
            html.contains("  x2</span>") && html.contains("  x1</span>"),
            "{html}"
        );
        assert!(!html.contains("  z2</span>"), "{html}");
    }

    #[test]
    fn a_store_that_holds_more_runs_than_are_read_says_that_older_runs_are_missing() {
        let few = render(three_sites(None, 0));
        assert!(!few.contains("are not listed"), "{few}");
        let many = render(three_sites(None, nzw_contracts::sites::RUNS_READ));
        assert!(
            many.contains("Only the newest 100 runs are read, so older runs of these or of other sites are not listed."),
            "{many}"
        );
    }

    #[test]
    fn a_severity_change_is_said_in_words_with_its_direction() {
        let was = Some(Severity::Medium);
        let is = Some(Severity::High);
        assert_eq!(
            severity_change(&change("r", was, is)),
            "Medium to High (worse)"
        );
        assert_eq!(
            severity_change(&change("r", is, was)),
            "High to Medium (better)"
        );
        assert_eq!(severity_change(&change("r", is, is)), "High");
        assert_eq!(severity_change(&change("r", None, is)), "High");
    }

    #[test]
    fn every_reason_a_comparison_is_refused_has_its_own_words() {
        let bounds = |pages| CrawlBounds {
            max_pages: pages,
            max_depth: 2,
        };
        let reasons = [
            NotComparable::SameRun,
            NotComparable::BaselineNotOlder,
            NotComparable::DifferentApplication {
                baseline: "a".into(),
                current: "b".into(),
            },
            NotComparable::DifferentSeed {
                baseline: "a".into(),
                current: "b".into(),
            },
            NotComparable::DifferentBounds {
                baseline: bounds(50),
                current: bounds(100),
            },
            NotComparable::TooLarge,
        ];
        let words: std::collections::BTreeSet<_> =
            reasons.iter().map(not_comparable_words).collect();
        assert_eq!(words.len(), reasons.len());
        assert!(not_comparable_words(&reasons[4]).contains("50 pages, depth 2 against 100 pages"));
    }

    #[test]
    fn the_run_that_must_confirm_a_finding_is_named() {
        assert_eq!(
            check_limit_words(CheckLimit::PageNotFullyObserved, "current run"),
            "the current run did not fully observe this page"
        );
        assert!(check_limit_words(CheckLimit::ChecksUnavailable, "baseline").contains("baseline"));
    }

    #[test]
    fn the_list_offers_every_run_and_defaults_the_comparison_to_the_two_newest() {
        let html = render(model(ComparisonState::Idle));
        assert!(html.contains("1 audited site(s)"), "{html}");
        assert!(
            html.contains("https://x.test  2 runs  latest 2023-11-14"),
            "{html}"
        );
        assert!(
            html.contains("2023-11-14 22:15 UTC  5 URL(s)  run-2"),
            "{html}"
        );
        assert!(html.contains("for=\"compare-baseline\""), "{html}");
        assert!(html.contains("for=\"compare-current\""), "{html}");
        assert!(
            html.contains("<option value=\"1\" selected=true>run-1"),
            "the older run is the default baseline: {html}"
        );
        assert!(
            html.contains("<option value=\"0\" selected=true>run-2"),
            "{html}"
        );
    }

    #[test]
    fn a_refused_comparison_shows_every_reason_and_no_findings() {
        let html = render(model(ComparisonState::Done(Box::new(
            RunComparisonView::NotComparable {
                reasons: vec![
                    NotComparable::BaselineNotOlder,
                    NotComparable::DifferentBounds {
                        baseline: CrawlBounds {
                            max_pages: 50,
                            max_depth: 2,
                        },
                        current: CrawlBounds {
                            max_pages: 10,
                            max_depth: 1,
                        },
                    },
                ],
            },
        ))));
        assert!(html.contains("cannot be compared"), "{html}");
        assert!(
            html.contains("recorded after the run it is compared with"),
            "{html}"
        );
        assert!(html.contains("different bounds"), "{html}");
        assert!(!html.contains("Resolved"), "{html}");
    }

    #[test]
    fn a_comparison_counts_each_kind_and_never_calls_unconfirmed_findings_resolved() {
        let compared = ComparedRuns {
            new: vec![change("n", None, Some(Severity::High))],
            persistent: vec![change("p", Some(Severity::Low), Some(Severity::High))],
            resolved: vec![change("r", Some(Severity::Low), None)],
            unverified: vec![UnconfirmedView {
                finding: change("u", Some(Severity::High), None),
                limit: CheckLimit::PageNotFullyObserved,
            }],
            not_previously_checked: vec![UnconfirmedView {
                finding: change("c", None, Some(Severity::Low)),
                limit: CheckLimit::ChecksUnavailable,
            }],
            coverage_delta: Some(nzw_contracts::workbench::CoverageDeltaView {
                baseline_observed_pages: 10,
                current_observed_pages: 12,
                pages_added: 3,
                pages_missing_in_current: 1,
                baseline_unavailable_checks: 5,
                current_unavailable_checks: 2,
                baseline_complete: false,
                current_complete: true,
            }),
            screenshot_diffs: vec![nzw_contracts::workbench::ScreenshotDiffView {
                url: "https://example.org/".to_owned(),
                viewport_kind: "desktop".to_owned(),
                status: nzw_contracts::workbench::ScreenshotDiffKindView::Changed {
                    byte_delta: 42,
                    pixel_diff: Some(nzw_contracts::workbench::VisualPixelDiffView {
                        baseline_width: 1280,
                        baseline_height: 720,
                        current_width: 1280,
                        current_height: 720,
                        dimensions_changed: false,
                        compared_pixels: 921_600,
                        changed_pixels: 1_234,
                        changed_ratio_bps: 13,
                        changed_bbox: Some([10, 20, 100, 50]),
                    }),
                },
            }],
        };
        let html = render(model(ComparisonState::Done(Box::new(
            RunComparisonView::Compared(compared),
        ))));
        for count in [
            "New: 1",
            "Persistent: 1",
            "Resolved: 1",
            "Unverified: 1",
            "Not checked before: 1",
            "Coverage differences",
            "Pages added in current: 3. Pages missing from current: 1.",
            "Visual screenshot diffs",
            "0.13% (1234/921600 px, 1280x720, +42 B)",
            "10,20 100x50",
        ] {
            assert!(html.contains(count), "{count}: {html}");
        }
        assert!(html.contains("Low to High (worse)"), "{html}");
        assert!(
            html.contains("the current run did not fully observe this page"),
            "{html}"
        );
        assert!(
            html.contains("the baseline had more checks unavailable"),
            "{html}"
        );
        assert!(
            html.contains("Neither is counted as resolved or new."),
            "{html}"
        );
    }

    #[test]
    fn a_long_list_says_how_many_findings_it_leaves_out() {
        let many: Vec<_> = (0..COMPARISON_LIST_LIMIT + 7)
            .map(|index| change(&format!("r{index:03}"), None, Some(Severity::Low)))
            .collect();
        let compared = ComparedRuns {
            new: many,
            ..ComparedRuns::default()
        };
        let html = render(model(ComparisonState::Done(Box::new(
            RunComparisonView::Compared(compared),
        ))));
        assert!(html.contains("7 more are not shown."), "{html}");
        assert!(
            !html.contains(&format!("r{:03}", COMPARISON_LIST_LIMIT + 1)),
            "{html}"
        );
    }

    #[test]
    fn screens_without_runs_claim_nothing() {
        for (runs, words) in [
            (HistoryState::Loading, "Reading the evidence store"),
            (
                HistoryState::Unavailable("gone".into()),
                "nothing is known about earlier runs: gone",
            ),
            (HistoryState::Loaded(Vec::new()), "Nothing was recorded yet"),
        ] {
            let html = render(HistoryModel {
                runs,
                opened: OpenedState::Nothing,
                comparison: ComparisonState::Idle,
                chosen: None,
                topology_risk: None,
                verify: VerifyState::Idle,
            });
            assert!(html.contains(words), "{html}");
            assert!(!html.contains("Compare two runs"), "{html}");
        }
    }

    #[test]
    fn an_opened_run_offers_to_become_the_one_the_other_screens_show_until_it_is() {
        let detail = RunDetailView {
            summary: summary("run-2", 1_700_000_100),
            coverage: CoverageView {
                discovered: 5,
                fetched: 4,
                analysed: 4,
                failed: 0,
                skipped_budget: 1,
                cancelled: 0,
                robots_blocked: 0,
                complete: true,
                budget_exhausted: false,
                deadline_reached: Some(false),
                cancelled_by_request: Some(false),
            },
            verdicts: None,
        };
        let mut shown = model(ComparisonState::Idle);
        shown.opened = OpenedState::Loaded(Box::new(detail));
        let offer = render(shown.clone());
        assert!(offer.contains("Show its findings and evidence"), "{offer}");
        assert!(!offer.contains("screens show this run"), "{offer}");
        shown.chosen = Some(RunRef("run-2".to_owned()));
        let chosen = render(shown);
        assert!(
            chosen.contains("The Findings and Evidence screens show this run."),
            "{chosen}"
        );
        assert!(
            !chosen.contains("Show its findings and evidence"),
            "{chosen}"
        );
    }

    #[test]
    fn an_opened_run_without_verdicts_says_none_is_computed_afterwards() {
        let detail = RunDetailView {
            summary: summary("run-2", 1_700_000_100),
            coverage: CoverageView {
                discovered: 5,
                fetched: 4,
                analysed: 4,
                failed: 0,
                skipped_budget: 1,
                cancelled: 0,
                robots_blocked: 0,
                complete: false,
                budget_exhausted: true,
                deadline_reached: Some(false),
                cancelled_by_request: Some(false),
            },
            verdicts: None,
        };
        let mut shown = model(ComparisonState::Idle);
        shown.opened = OpenedState::Loaded(Box::new(detail));
        let html = render(shown);
        assert!(html.contains("Run run-2"), "{html}");
        assert!(html.contains("4 of 5 discovered"), "{html}");
        assert!(
            html.contains("No verdict was recorded with this run."),
            "{html}"
        );
        assert!(
            html.contains("recorded without verdicts, and none is computed afterwards"),
            "{html}"
        );
    }

    #[test]
    fn topology_risk_panel_and_verify_command_render_when_present() {
        let mut shown = model(ComparisonState::Done(Box::new(
            RunComparisonView::Compared(ComparedRuns::default()),
        )));
        shown.topology_risk = Some(nzw_contracts::workbench::TopologyRiskSummaryView {
            total_nodes: 14,
            total_edges: 21,
            auth_boundaries: 2,
            top_gaps: vec![nzw_contracts::workbench::CoverageGapView {
                node_id: "n-1".to_owned(),
                kind: "auth_boundary".to_owned(),
                state: "active".to_owned(),
                canonical_key: "https://example.org/admin".to_owned(),
                reason: "no_lineage_target".to_owned(),
                priority_score: 135,
            }],
            top_blast_radius: vec![nzw_contracts::workbench::BlastRadiusView {
                root_key: "https://example.org/app.js".to_owned(),
                kind: "resource".to_owned(),
                affected_nodes: 7,
                affected_endpoints: 6,
            }],
        });
        let html = render(shown);
        for needle in [
            "nzw verify --latest https://x.test/",
            "Topology, auth boundaries &#38; coverage gaps",
            "Auth boundaries: 2",
            "135",
            "https://example.org/admin",
            "https://example.org/app.js",
        ] {
            assert!(html.contains(needle), "missing `{needle}` in: {html}");
        }
    }

    #[test]
    fn verify_state_outcome_renders_honestly_on_comparison_screen() {
        let mut shown = model(ComparisonState::Done(Box::new(
            RunComparisonView::Compared(ComparedRuns::default()),
        )));
        shown.verify = VerifyState::Done(nzw_contracts::workbench::VerifyLatestResultView {
            baseline_run_id: "run-42".to_owned(),
            target_url: "https://x.test/".to_owned(),
            resolved: 3,
            persisting: 1,
            new: 0,
            unverified: 2,
            lifecycle_updates: 6,
        });
        let html = render(shown);
        assert!(
            html.contains(
                "Verified against run run-42: 3 resolved, 1 persisting, 0 new, 2 unverified (6 lifecycle record(s) updated)."
            ),
            "{html}"
        );
    }
}
