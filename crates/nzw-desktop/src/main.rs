//! Native desktop host for the Workbench.
//!
//! The host owns what a shared component must not touch: the window and the local application
//! service that runs the engine and reads its evidence store. It starts runs, follows their
//! events, turns what the service returns into plain data and hands it to `nzw-ui`, which
//! decides nothing about it.
//!
//! The evidence store is the one the `nzw` command line writes (`.nzw/evidence` in the working
//! directory), unless `NZW_EVIDENCE_DIR` names another.

use std::path::{Path, PathBuf};

use dioxus::prelude::*;
use netzzwergenwacht::application::{LocalWorkbench, ServiceError, WorkbenchConfig};
use netzzwergenwacht::config::PolicyConfig;
use netzzwergenwacht::domain::ExecutionBudget;
use nzw_contracts::export::{ExportFile, ExportRequest};
use nzw_contracts::summary::SummaryView;
use nzw_contracts::trend::{TREND_RUNS, TrendView};
use nzw_contracts::workbench::{
    OverviewView, RunComparisonView, RunDetailView, RunEvent, RunRef, RunRequest, RunSummaryView,
    ToolView,
};
use nzw_ui::findings::EXPLORER_LIMIT;
use nzw_ui::resources::RESOURCE_READ_LIMIT;
use nzw_ui::{
    AuditProgress, ComparisonState, ExportState, FindingsData, FindingsState, HistoryModel,
    HistoryState, InvestigationState, OpenedState, OverviewState, Shell, SummaryState, ToolsState,
    TrendState, VerifyState,
};

/// Environment variable that names the evidence directory.
const EVIDENCE_DIR_VARIABLE: &str = "NZW_EVIDENCE_DIR";

/// What the overview shows for the outcome of reading the evidence store. Nothing is read yet
/// while `read` is `None`.
fn overview_state(read: Option<&Result<Option<OverviewView>, ServiceError>>) -> OverviewState {
    match read {
        None => OverviewState::Loading,
        Some(Err(error)) => OverviewState::Unavailable(error.to_string()),
        Some(Ok(None)) => OverviewState::NeverAudited,
        Some(Ok(Some(overview))) => OverviewState::Loaded(Box::new(overview.clone())),
    }
}

/// Writes an export to the path the operator chose.
fn write_export(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

/// What the screen says after the operator was asked where to save. `chosen` is `None` when the
/// dialog was closed, in which case nothing was written.
fn export_state(chosen: Option<&Path>, written: std::io::Result<()>) -> ExportState {
    match (chosen, written) {
        (None, _) => ExportState::Cancelled,
        (Some(path), Ok(())) => ExportState::Saved(path.display().to_string()),
        (Some(_), Err(error)) => ExportState::Failed(error.to_string()),
    }
}

/// Asks the service for the file, or says why it cannot be built.
async fn prepare_export(
    workbench: &LocalWorkbench,
    request: &ExportRequest,
) -> Result<ExportFile, ExportState> {
    match workbench.export(request).await {
        Ok(Some(file)) => Ok(file),
        Ok(None) => Err(ExportState::Failed(
            "The run is not in the evidence store any more.".to_owned(),
        )),
        Err(error) => Err(ExportState::Failed(error.to_string())),
    }
}

/// Builds the file, lets the operator choose where it goes and writes it. Nothing is written
/// unless the operator chooses a place.
async fn run_export(workbench: &LocalWorkbench, request: &ExportRequest) -> ExportState {
    let file = match prepare_export(workbench, request).await {
        Ok(file) => file,
        Err(state) => return state,
    };
    let extension = request.format.extension();
    let chosen = rfd::AsyncFileDialog::new()
        .set_file_name(&file.file_name)
        .add_filter(request.format.label(), &[extension])
        .save_file()
        .await;
    let Some(handle) = chosen else {
        return export_state(None, Ok(()));
    };
    let path = handle.path().to_path_buf();
    let written = write_export(&path, &file.bytes);
    export_state(Some(&path), written)
}

/// How many recorded runs the History screen lists.
const HISTORY_RUNS: usize = nzw_contracts::sites::RUNS_READ;

/// What the History screen shows for the outcome of listing the recorded runs.
fn history_state(read: Option<&Result<Vec<RunSummaryView>, ServiceError>>) -> HistoryState {
    match read {
        None => HistoryState::Loading,
        Some(Err(error)) => HistoryState::Unavailable(error.to_string()),
        Some(Ok(runs)) => HistoryState::Loaded(runs.clone()),
    }
}

/// What the History screen shows for the run the operator opened. `asked` is that run, and
/// `read` is the outcome of reading it, which is `None` while it is being read.
fn opened_state(
    asked: Option<&RunRef>,
    read: Option<&Result<Option<RunDetailView>, ServiceError>>,
) -> OpenedState {
    match (asked, read) {
        (None, _) => OpenedState::Nothing,
        (Some(run), None) => OpenedState::Loading(run.clone()),
        (Some(_), Some(Err(error))) => OpenedState::Unavailable(error.to_string()),
        (Some(_), Some(Ok(None))) => OpenedState::Missing,
        (Some(_), Some(Ok(Some(detail)))) => OpenedState::Loaded(Box::new(detail.clone())),
    }
}

/// What the History screen shows for a comparison. `asked` says whether one was requested, and
/// `read` is its outcome, which is `None` while the engine compares.
fn comparison_state(
    asked: bool,
    read: Option<&Result<Option<RunComparisonView>, ServiceError>>,
) -> ComparisonState {
    match (asked, read) {
        (false, _) => ComparisonState::Idle,
        (true, None) => ComparisonState::Loading,
        (true, Some(Err(error))) => ComparisonState::Unavailable(error.to_string()),
        (true, Some(Ok(None))) => ComparisonState::Missing,
        (true, Some(Ok(Some(view)))) => ComparisonState::Done(Box::new(view.clone())),
    }
}

/// What the Tools screen shows for the outcome of looking for the instruments. Nothing is known
/// while `read` is `None`.
fn tools_state(read: Option<&Result<Vec<ToolView>, ServiceError>>) -> ToolsState {
    match read {
        None => ToolsState::Loading,
        Some(Err(error)) => ToolsState::Unavailable(error.to_string()),
        Some(Ok(tools)) => ToolsState::Loaded(tools.clone()),
    }
}

/// What the explorer shows for the outcome of reading a run's findings. Nothing is read yet while
/// `read` is `None`. `chosen` says whether the operator picked a run, which tells a run that is
/// gone from a store that never held one.
fn findings_state(
    read: Option<&Result<Option<FindingsData>, ServiceError>>,
    chosen: bool,
) -> FindingsState {
    match read {
        None => FindingsState::Loading,
        Some(Err(error)) => FindingsState::Unavailable(error.to_string()),
        Some(Ok(None)) if chosen => FindingsState::Unavailable(
            "The run you chose is not in the evidence store any more.".to_owned(),
        ),
        Some(Ok(None)) => FindingsState::NoRun,
        Some(Ok(Some(data))) => FindingsState::Loaded(Box::new(data.clone())),
    }
}

/// What the summary at the top of the dashboard shows for the outcome of writing it. `chosen`
/// says whether the operator picked the run.
fn summary_state(
    read: Option<&Result<Option<SummaryView>, ServiceError>>,
    chosen: bool,
) -> SummaryState {
    match read {
        None => SummaryState::Loading,
        Some(Err(error)) => SummaryState::Unavailable(error.to_string()),
        Some(Ok(None)) if chosen => SummaryState::Unavailable(
            "The run you chose is not in the evidence store any more.".to_owned(),
        ),
        Some(Ok(None)) => SummaryState::Unavailable("No run is recorded yet.".to_owned()),
        Some(Ok(Some(view))) => SummaryState::Loaded(Box::new(view.clone())),
    }
}

/// Writes the summary of the run the dashboard shows: `chosen`, otherwise the latest.
///
/// # Errors
///
/// Returns the service's reason when the evidence store cannot be read.
async fn read_summary(
    workbench: &LocalWorkbench,
    chosen: Option<&RunRef>,
) -> Result<Option<SummaryView>, ServiceError> {
    let anchor = match chosen {
        Some(run) => run.clone(),
        None => match workbench.runs(1).await?.into_iter().next() {
            Some(latest) => latest.run,
            None => return Ok(None),
        },
    };
    workbench.summary(&anchor).await
}

/// What the dashboard's "Over time" row shows for the outcome of reading the comparable runs.
/// `chosen` says whether the operator picked the run, which tells a run that is gone from a
/// store that never held one.
fn trend_state(read: Option<&Result<Option<TrendView>, ServiceError>>, chosen: bool) -> TrendState {
    match read {
        None => TrendState::Loading,
        Some(Err(error)) => TrendState::Unavailable(error.to_string()),
        Some(Ok(None)) if chosen => TrendState::Unavailable(
            "The run you chose is not in the evidence store any more.".to_owned(),
        ),
        Some(Ok(None)) => TrendState::Unavailable("No run is recorded yet.".to_owned()),
        Some(Ok(Some(view))) => TrendState::Loaded(Box::new(view.clone())),
    }
}

/// Reads the trend up to the run the dashboard shows: `chosen`, otherwise the latest.
///
/// # Errors
///
/// Returns the service's reason when the evidence store cannot be read.
async fn read_trend(
    workbench: &LocalWorkbench,
    chosen: Option<&RunRef>,
) -> Result<Option<TrendView>, ServiceError> {
    let anchor = match chosen {
        Some(run) => run.clone(),
        None => match workbench.runs(1).await?.into_iter().next() {
            Some(latest) => latest.run,
            None => return Ok(None),
        },
    };
    workbench.trend(&anchor, TREND_RUNS).await
}

/// Reads the findings of a recorded run: `chosen` when the operator picked one, otherwise the
/// latest. `None` means there is nothing to show, because nothing was ever recorded or the chosen
/// run is not in the store any more.
///
/// # Errors
///
/// Returns the service's reason when the evidence store cannot be read.
async fn read_findings(
    workbench: &LocalWorkbench,
    chosen: Option<&RunRef>,
) -> Result<Option<FindingsData>, ServiceError> {
    let Some(latest) = workbench.runs(1).await?.into_iter().next() else {
        return Ok(None);
    };
    let (run, is_latest) = match chosen {
        Some(run) if *run != latest.run => (run.clone(), false),
        _ => (latest.run, true),
    };
    let Some(detail) = workbench.run(&run).await? else {
        return Ok(None);
    };
    let read = workbench.all_findings(&run, EXPLORER_LIMIT).await?;
    let resources = workbench.resources(&run, RESOURCE_READ_LIMIT).await?;
    let waived_findings = detail
        .verdicts
        .as_ref()
        .and_then(|verdicts| verdicts.acceptance.as_ref())
        .map(|acceptance| acceptance.waived_findings);
    Ok(Some(FindingsData {
        run_summary: Some(detail.summary),
        verdicts: detail.verdicts,
        coverage: Some(detail.coverage),
        run,
        is_latest,
        truncated: read.truncated,
        waivers_recorded: read.waivers_recorded,
        resources: resources.resources,
        resources_truncated: resources.truncated,
        findings: read.findings,
        waived_findings,
    }))
}

/// Starts a run and hands every event to `on_event` until the run ends. `on_started` learns the
/// run's identifier first, so it can be cancelled.
///
/// # Errors
///
/// Returns the service's reason when the run is refused before it starts.
async fn follow_run(
    workbench: &LocalWorkbench,
    request: RunRequest,
    on_started: impl FnOnce(RunRef),
    mut on_event: impl FnMut(&RunEvent),
) -> Result<(), ServiceError> {
    let mut started = workbench.start(request)?;
    on_started(started.run.clone());
    while let Some(event) = started.events.recv().await {
        on_event(&event);
        if matches!(event, RunEvent::Finished { .. }) {
            break;
        }
    }
    Ok(())
}

fn workbench() -> LocalWorkbench {
    let evidence_dir = std::env::var_os(EVIDENCE_DIR_VARIABLE)
        .map_or_else(|| PathBuf::from(".nzw/evidence"), PathBuf::from);
    LocalWorkbench::new(WorkbenchConfig {
        evidence_dir,
        budget: ExecutionBudget::default(),
        policy: PolicyConfig::default(),
    })
}

fn use_history_model(
    workbench: &LocalWorkbench,
    refresh: Signal<u32>,
    opened: Signal<Option<RunRef>>,
    compared: Signal<Option<(RunRef, RunRef)>>,
    chosen: Signal<Option<RunRef>>,
    verify: Signal<VerifyState>,
) -> HistoryModel {
    let history_reader = workbench.clone();
    let history = use_resource(move || {
        let _ = refresh();
        let workbench = history_reader.clone();
        async move { workbench.runs(HISTORY_RUNS).await }
    });
    let opened_reader = workbench.clone();
    let opened_detail = use_resource(move || {
        let _ = refresh();
        let run = opened();
        let workbench = opened_reader.clone();
        async move {
            match run {
                Some(run) => workbench.run(&run).await,
                None => Ok(None),
            }
        }
    });
    let compare_reader = workbench.clone();
    let comparison = use_resource(move || {
        let pair = compared();
        let workbench = compare_reader.clone();
        async move {
            match pair {
                Some((baseline, current)) => workbench.compare(&baseline, &current).await,
                None => Ok(None),
            }
        }
    });
    let app_for_risk = history
        .read()
        .as_ref()
        .and_then(|res| res.as_ref().ok())
        .and_then(|runs| runs.first().map(|r| r.application.clone()));
    let risk_reader = workbench.clone();
    let topology_risk = use_resource(move || {
        let app = app_for_risk.clone();
        let workbench = risk_reader.clone();
        async move {
            match app {
                Some(application) => workbench.topology_risk(&application).await,
                None => Ok(None),
            }
        }
    });
    let resolved_risk = topology_risk
        .read()
        .as_ref()
        .and_then(|res| res.as_ref().ok())
        .and_then(Clone::clone);
    HistoryModel {
        runs: history_state(history.read().as_ref()),
        opened: opened_state(opened().as_ref(), opened_detail.read().as_ref()),
        comparison: comparison_state(compared().is_some(), comparison.read().as_ref()),
        chosen: chosen(),
        topology_risk: resolved_risk,
        verify: verify(),
    }
}

fn app() -> Element {
    let workbench = use_context::<LocalWorkbench>();
    let mut progress = use_signal(AuditProgress::new);
    let mut current = use_signal(|| None::<RunRef>);
    let mut refresh = use_signal(|| 0_u32);
    let mut recheck = use_signal(|| 0_u32);
    let mut opened = use_signal(|| None::<RunRef>);
    let mut compared = use_signal(|| None::<(RunRef, RunRef)>);
    let mut chosen = use_signal(|| None::<RunRef>);
    let mut export = use_signal(ExportState::default);
    let mut verify = use_signal(VerifyState::default);
    let investigation = use_signal(|| InvestigationState::Idle);
    let mut session_creds = use_signal(netzzwergenwacht::credentials::SessionCredentialStore::new);
    let cred_source = desktop_credential_source(&session_creds.read());

    let reader = workbench.clone();
    let overview = use_resource(move || {
        // Reading the counter makes the overview read again after each run.
        let _ = refresh();
        let workbench = reader.clone();
        async move { workbench.overview().await }
    });

    let findings_reader = workbench.clone();
    let findings = use_resource(move || {
        let _ = refresh();
        let run = chosen();
        let workbench = findings_reader.clone();
        async move { read_findings(&workbench, run.as_ref()).await }
    });

    let tools_reader = workbench.clone();
    let trend_reader = workbench.clone();
    let trend = use_resource(move || {
        let _ = refresh();
        let run = chosen();
        let workbench = trend_reader.clone();
        async move { read_trend(&workbench, run.as_ref()).await }
    });
    let summary_reader = workbench.clone();
    let summary = use_resource(move || {
        let _ = refresh();
        let run = chosen();
        let workbench = summary_reader.clone();
        async move { read_summary(&workbench, run.as_ref()).await }
    });
    let brigade = use_hook(netzzwergenwacht::brigade::view);
    let tools = use_resource(move || {
        // Reading the counter makes the instruments be looked for again on request.
        let _ = recheck();
        let workbench = tools_reader.clone();
        async move { workbench.tools().await }
    });
    let history = use_history_model(&workbench, refresh, opened, compared, chosen, verify);

    let exporter = workbench.clone();
    let verifier = workbench.clone();
    let starter = workbench.clone();
    let canceller = workbench;
    rsx! {
        Shell {
            overview: overview_state(overview.read().as_ref()),
            findings: findings_state(findings.read().as_ref(), chosen().is_some()),
            summary: summary_state(summary.read().as_ref(), chosen().is_some()),
            brigade,
            trend: trend_state(trend.read().as_ref(), chosen().is_some()),
            tools: tools_state(tools.read().as_ref()),
            history,
            onopen: move |run| opened.set(Some(run)),
            oncompare: move |pair| compared.set(Some(pair)),
            onverify: Some(EventHandler::new(move |url: String| {
                let workbench = verifier.clone();
                spawn(async move {
                    verify.set(VerifyState::Running);
                    match workbench.verify_latest(&url, false).await {
                        Ok(summary) => {
                            verify.set(VerifyState::Done(summary));
                            *refresh.write() += 1;
                        }
                        Err(err) => verify.set(VerifyState::Failed(err.to_string())),
                    }
                });
            })),
            onchoose: move |run| chosen.set(Some(run)),
            onlatest: move |()| chosen.set(None),
            export: export(),
            onexport: move |request: ExportRequest| {
                let workbench = exporter.clone();
                spawn(async move {
                    export.set(ExportState::Working);
                    export.set(run_export(&workbench, &request).await);
                });
            },
            onrecheck: move |()| *recheck.write() += 1,
            audit: progress(),
            investigation: investigation(),
            credential_source: Some(cred_source),
            on_save_session_key: Some(EventHandler::new(move |raw: String| {
                let spec = default_kommandant_spec();
                if let Ok(secret) = netzzwergenwacht::credentials::SessionSecret::new(raw) {
                    let scope = netzzwergenwacht::credentials::CredentialScope::for_model_spec(&spec);
                    session_creds.write().insert(scope, secret);
                }
            })),
            on_clear_session_key: Some(EventHandler::new(move |()| {
                let spec = default_kommandant_spec();
                let scope = netzzwergenwacht::credentials::CredentialScope::for_model_spec(&spec);
                let _ = session_creds.write().remove(&scope);
            })),
            on_investigate: move |req| {
                let resolved_cred = session_creds.read().resolve(&default_kommandant_spec());
                launch_desktop_investigation(investigation, req, resolved_cred);
            },
            onstart: move |request| {
                let workbench = starter.clone();
                spawn(async move {
                    progress.write().reset();
                    let result = follow_run(
                            &workbench,
                            request,
                            |run| current.set(Some(run)),
                            |event| progress.write().apply(event),
                        )
                        .await;
                    if let Err(error) = result {
                        progress.write().refuse(error.to_string());
                    }
                    current.set(None);
                    // A new run is the latest, and the screens follow it.
                    chosen.set(None);
                    export.set(ExportState::Idle);
                    *refresh.write() += 1;
                });
            },
            oncancel: move |()| {
                if let Some(run) = current() {
                    let _ = canceller.cancel(&run);
                }
            },
        }
    }
}

fn default_kommandant_spec() -> netzzwergenwacht::config::ModelSpec {
    netzzwergenwacht::config::ModelRoutingConfig::default()
        .resolve_for_dwarf(netzzwergenwacht::brigade::DwarfId::Kommandant)
        .clone()
}

fn desktop_credential_source(
    store: &netzzwergenwacht::credentials::SessionCredentialStore,
) -> String {
    let spec = default_kommandant_spec();
    store
        .resolve(&spec)
        .map_or_else(|| "none".to_owned(), |r| r.source.label())
}

fn launch_desktop_investigation(
    mut investigation: Signal<InvestigationState>,
    req: nzw_contracts::hypothesis::InvestigationLaunchRequest,
    resolved_cred: Option<netzzwergenwacht::credentials::ResolvedCredential>,
) {
    spawn(async move {
        investigation.set(InvestigationState::Running {
            stage: nzw_contracts::hypothesis::InvestigationProgressStage::Baseline,
            active_detail: format!("Running investigation for {}...", req.target_url),
            partial_board: None,
        });
        investigation.set(Box::pin(execute_desktop_investigation(req, resolved_cred)).await);
    });
}

async fn execute_desktop_investigation(
    req: nzw_contracts::hypothesis::InvestigationLaunchRequest,
    resolved_cred: Option<netzzwergenwacht::credentials::ResolvedCredential>,
) -> InvestigationState {
    use nzw_contracts::hypothesis::InvestigationHypothesisBoard;

    let policy = netzzwergenwacht::domain::TargetPolicy::PublicOnly;
    let target = match netzzwergenwacht::domain::AuditTarget::parse(&req.target_url, policy) {
        Ok(t) => t,
        Err(err) => {
            return InvestigationState::Failed(format!("target refused by policy: {err}"));
        }
    };
    let spec = default_kommandant_spec();
    let llm_result = resolved_cred.as_ref().map_or_else(
        netzzwergenwacht::intelligence::OpenAiCompatibleProvider::from_env,
        |cred| {
            netzzwergenwacht::intelligence::OpenAiCompatibleProvider::from_resolved_spec(
                &spec, cred,
            )
        },
    );
    let llm = match llm_result {
        Ok(provider) => provider,
        Err(reason) => {
            let mut budget = ExecutionBudget::default();
            let run_deadline =
                netzzwergenwacht::orchestration::RunDeadline::start(budget.audit_timeout);
            let deadline = run_deadline.absolute();
            budget.audit_timeout = run_deadline.work_budget();
            let report = netzzwergenwacht::orchestration::execute_check(
                &netzzwergenwacht::orchestration::CheckExecutionRequest {
                    target: target.clone(),
                    budget,
                    policy,
                    caa_doh_endpoint: None,
                    requested_instruments: std::collections::BTreeSet::new(),
                    auto_instruments: false,
                    check_external: false,
                    user_agent_comparison: false,
                },
            )
            .await;
            let ev_dir = std::env::var_os(EVIDENCE_DIR_VARIABLE).map(PathBuf::from);
            let store_path =
                netzzwergenwacht::orchestration::default_evidence_db_path(ev_dir.as_deref());
            let run_id = netzzwergenwacht::orchestration::unique_run_id("desktop-baseline");
            let _ = netzzwergenwacht::orchestration::persist_audit_run(
                &store_path,
                &run_id,
                &report,
                None,
                deadline,
            )
            .await;
            return InvestigationState::Done(InvestigationHypothesisBoard {
                investigation_id: run_id,
                objective: req.objective,
                conclusion: format!(
                    "Deterministic baseline completed and retained; no LLM provider is configured ({reason}, ADR 0026 Option A)."
                ),
                hypotheses: Vec::new(),
            });
        }
    };

    let backend = std::sync::Arc::new(netzzwergenwacht::investigation::LiveDiagnosticBackend);
    let mut budget = netzzwergenwacht::investigation::InvestigationBudget::default();
    let run_deadline = netzzwergenwacht::orchestration::RunDeadline::start(budget.max_duration);
    let deadline = run_deadline.absolute();
    budget.max_duration = run_deadline.work_budget();
    let report = netzzwergenwacht::investigation::run_investigation_with_embedder(
        target,
        req.objective,
        policy,
        budget,
        backend,
        &llm,
        None,
    )
    .await;
    let ev_dir = std::env::var_os(EVIDENCE_DIR_VARIABLE).map(PathBuf::from);
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(ev_dir.as_deref());
    let board = netzzwergenwacht::investigation::reporting::hypothesis_board_view(&report);
    if let Err(err) =
        netzzwergenwacht::orchestration::persist_investigation_run(&store_path, &report, deadline)
            .await
    {
        return InvestigationState::Failed(format!(
            "Investigation produced {} hypothesis/hypotheses, but saving evidence failed: {err}",
            board.hypotheses.len()
        ));
    }
    InvestigationState::Done(board)
}

fn main() {
    dioxus::LaunchBuilder::desktop()
        .with_context(workbench())
        .launch(app);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nzw_contracts::run_lifecycle::RunLifecycleState;
    use nzw_contracts::workbench::{CheckRequest, ScanRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn nothing_read_yet_is_loading_not_empty() {
        assert_eq!(overview_state(None), OverviewState::Loading);
    }

    #[test]
    fn the_history_screen_never_reads_a_missing_run_or_a_failed_read_as_a_result() {
        let run = RunRef("run-1".to_owned());
        assert_eq!(opened_state(None, None), OpenedState::Nothing);
        assert_eq!(
            opened_state(Some(&run), None),
            OpenedState::Loading(run.clone())
        );
        assert_eq!(
            opened_state(Some(&run), Some(&Ok(None))),
            OpenedState::Missing
        );
        let failed = || ServiceError::Tools("x".to_owned());
        assert!(matches!(
            opened_state(Some(&run), Some(&Err(failed()))),
            OpenedState::Unavailable(_)
        ));
        assert_eq!(comparison_state(false, None), ComparisonState::Idle);
        assert_eq!(comparison_state(true, None), ComparisonState::Loading);
        assert_eq!(
            comparison_state(true, Some(&Ok(None))),
            ComparisonState::Missing
        );
        assert_eq!(history_state(None), HistoryState::Loading);
        assert!(matches!(
            history_state(Some(&Err(failed()))),
            HistoryState::Unavailable(_)
        ));
    }

    #[test]
    fn the_explorer_never_reads_a_missing_store_as_an_empty_run() {
        assert_eq!(findings_state(None, false), FindingsState::Loading);
        assert_eq!(findings_state(Some(&Ok(None)), false), FindingsState::NoRun);
        assert!(
            matches!(findings_state(Some(&Ok(None)), true), FindingsState::Unavailable(reason) if reason.contains("not in the evidence store")),
            "a chosen run that is gone is not an empty store"
        );
        let error = ServiceError::Store(netzzwergenwacht::evidence_store::StoreError::Path(
            "denied".to_owned(),
        ));
        assert!(
            matches!(findings_state(Some(&Err(error)), false), FindingsState::Unavailable(reason) if reason.contains("denied"))
        );
    }

    #[tokio::test]
    async fn the_tools_screen_lists_what_the_service_found_and_reports_a_failed_check() {
        let workbench = workbench_in("tools");
        let read = workbench.tools().await;
        let state = tools_state(Some(&read));
        assert!(
            matches!(&state, ToolsState::Loaded(tools) if tools.len() == 6),
            "{state:?}"
        );
        assert_eq!(tools_state(None), ToolsState::Loading);
        let failed = Err(ServiceError::Tools("panicked".to_owned()));
        assert!(
            matches!(tools_state(Some(&failed)), ToolsState::Unavailable(reason) if reason.contains("panicked"))
        );
    }

    #[test]
    fn a_store_that_was_never_written_is_an_unaudited_product() {
        assert_eq!(overview_state(Some(&Ok(None))), OverviewState::NeverAudited);
    }

    #[test]
    fn a_store_that_cannot_be_read_is_reported_not_treated_as_empty() {
        let error = ServiceError::Store(netzzwergenwacht::evidence_store::StoreError::Path(
            "denied".to_owned(),
        ));
        let state = overview_state(Some(&Err(error)));
        assert!(
            matches!(&state, OverviewState::Unavailable(reason) if reason.contains("denied")),
            "{state:?}"
        );
    }

    async fn site(answer: bool) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                if !answer {
                    held.push(socket);
                    continue;
                }
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 2048];
                    let _ = socket.read(&mut buffer).await;
                    let body = "<!doctype html><html lang=\"en\"><head><title>Home</title></head><body><h1>Home</h1></body></html>";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        address
    }

    fn workbench_in(label: &str) -> LocalWorkbench {
        LocalWorkbench::new(WorkbenchConfig {
            evidence_dir: std::env::temp_dir()
                .join(format!("nzw-desktop-{label}-{}", std::process::id())),
            budget: ExecutionBudget {
                audit_timeout: Duration::from_secs(20),
                http_timeout: Duration::from_secs(5),
                ..ExecutionBudget::default()
            },
            policy: PolicyConfig::default(),
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_started_from_the_screen_ends_recorded_with_a_verdict() {
        let address = site(true).await;
        let workbench = workbench_in("check");
        let mut progress = AuditProgress::new();
        follow_run(
            &workbench,
            RunRequest::Check(CheckRequest {
                url: format!("http://{address}/"),
                allow_private: true,
            }),
            |_| {},
            |event| progress.apply(event),
        )
        .await
        .expect("the check starts");

        assert!(!progress.is_running(), "{progress:?}");
        assert!(
            matches!(
                progress.lifecycle,
                Some(RunLifecycleState::Completed | RunLifecycleState::Partial)
            ),
            "{progress:?}"
        );
        let recorded = progress.outcome_line().expect("the run ended");
        assert!(recorded.starts_with("Recorded as app-check-"), "{recorded}");
        let overview = workbench
            .overview()
            .await
            .expect("overview")
            .expect("the run is now the latest");
        assert!(recorded.contains(overview.run.summary.run.as_str()));

        let explorer = read_findings(&workbench, None)
            .await
            .expect("findings")
            .expect("the run has findings to read");
        assert_eq!(explorer.run, overview.run.summary.run);
        assert!(!explorer.findings.is_empty(), "a bare page raises findings");
        assert!(!explorer.truncated);
    }

    #[test]
    fn bytes_are_written_to_the_chosen_path_and_a_failure_names_its_reason() {
        let dir = std::env::temp_dir().join(format!("nzw-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("a.csv");
        write_export(&path, b"x").expect("written");
        assert_eq!(std::fs::read(&path).expect("read"), b"x");
        let missing = dir.join("no-such-dir").join("a.csv");
        assert!(write_export(&missing, b"x").is_err());
        assert_eq!(
            export_state(Some(&path), Ok(())),
            ExportState::Saved(path.display().to_string())
        );
        let failed = export_state(Some(&missing), write_export(&missing, b"x"));
        assert!(matches!(failed, ExportState::Failed(reason) if !reason.is_empty()));
    }

    #[test]
    fn a_closed_dialog_is_a_cancellation_not_a_failure() {
        assert_eq!(export_state(None, Ok(())), ExportState::Cancelled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_export_is_built_for_a_recorded_run_and_refused_for_a_missing_one() {
        use nzw_contracts::export::{ExportFormat, ExportScope};

        let address = site(true).await;
        let workbench = workbench_in("export");
        let run = record_check(&workbench, address).await;
        let request = |run: RunRef| ExportRequest {
            run,
            format: ExportFormat::Csv,
            scope: ExportScope::WholeRun,
        };
        let file = prepare_export(&workbench, &request(run))
            .await
            .expect("a file for a recorded run");
        assert!(
            file.findings > 0
                && std::path::Path::new(&file.file_name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
        );
        let gone = prepare_export(&workbench, &request(RunRef("absent".to_owned())))
            .await
            .expect_err("no file for a missing run");
        assert!(
            matches!(gone, ExportState::Failed(reason) if reason.contains("not in the evidence store"))
        );
    }

    async fn record_check(workbench: &LocalWorkbench, address: std::net::SocketAddr) -> RunRef {
        let mut progress = AuditProgress::new();
        follow_run(
            workbench,
            RunRequest::Check(CheckRequest {
                url: format!("http://{address}/"),
                allow_private: true,
            }),
            |_| {},
            |event| progress.apply(event),
        )
        .await
        .expect("the check starts");
        workbench
            .overview()
            .await
            .expect("overview")
            .expect("the run is recorded")
            .run
            .summary
            .run
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_explorers_follow_the_run_the_operator_chose_and_say_when_it_is_not_the_latest() {
        let address = site(true).await;
        let workbench = workbench_in("choose-run");
        let first = record_check(&workbench, address).await;
        // Runs recorded in the same second are told apart by the order they were stored in.
        let second = record_check(&workbench, address).await;
        assert_ne!(first, second);

        let latest = read_findings(&workbench, None)
            .await
            .expect("read")
            .expect("data");
        assert_eq!(
            (latest.run.clone(), latest.is_latest),
            (second.clone(), true)
        );

        let older = read_findings(&workbench, Some(&first))
            .await
            .expect("read")
            .expect("data");
        assert_eq!((older.run.clone(), older.is_latest), (first.clone(), false));
        assert_eq!(
            older.run_summary.as_ref().map(|s| s.run.clone()),
            Some(first),
            "the provenance is the chosen run's"
        );

        let same = read_findings(&workbench, Some(&second))
            .await
            .expect("read")
            .expect("data");
        assert!(
            same.is_latest,
            "choosing the latest run is not an older run"
        );

        let gone = RunRef("absent".to_owned());
        assert!(
            read_findings(&workbench, Some(&gone))
                .await
                .expect("read")
                .is_none()
        );
        assert!(
            read_trend(&workbench, Some(&gone))
                .await
                .expect("read")
                .is_none(),
            "a run that is gone has no trend"
        );
        let trend = read_trend(&workbench, None)
            .await
            .expect("read")
            .expect("a trend");
        assert_eq!(trend.anchor, second, "the latest run anchors the trend");
        assert!(matches!(
            trend_state(Some(&Ok(None)), true),
            TrendState::Unavailable(_)
        ));

        let summary = read_summary(&workbench, None)
            .await
            .expect("read")
            .expect("a summary");
        assert_eq!(summary.run, second, "the latest run is the one summarised");
        assert!(
            read_summary(&workbench, Some(&gone))
                .await
                .expect("read")
                .is_none()
        );
        assert!(matches!(summary_state(None, false), SummaryState::Loading));
        assert!(matches!(
            summary_state(Some(&Ok(None)), true),
            SummaryState::Unavailable(_)
        ));
        assert!(matches!(
            summary_state(Some(&Ok(Some(summary))), false),
            SummaryState::Loaded(_)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_scan_cancelled_from_the_screen_stops_and_records_nothing() {
        let address = site(false).await;
        let workbench = workbench_in("cancel");
        let (run_tx, run_rx) = tokio::sync::oneshot::channel();
        let canceller = workbench.clone();
        tokio::spawn(async move {
            if let Ok(run) = run_rx.await {
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert!(canceller.cancel(&run), "the run was running");
            }
        });

        let mut progress = AuditProgress::new();
        follow_run(
            &workbench,
            RunRequest::Scan(ScanRequest {
                url: format!("http://{address}/"),
                max_pages: 5,
                max_depth: 1,
                allow_private: true,
            }),
            |run| {
                let _ = run_tx.send(run);
            },
            |event| progress.apply(event),
        )
        .await
        .expect("the scan starts");

        assert_eq!(progress.lifecycle, Some(RunLifecycleState::Cancelled));
        assert_eq!(
            progress.outcome_line().as_deref(),
            Some("Cancelled. Nothing was recorded.")
        );
        assert_eq!(workbench.overview().await.expect("overview"), None);
        assert!(
            read_findings(&workbench, None)
                .await
                .expect("findings")
                .is_none(),
            "a cancelled run leaves no findings to explore"
        );
    }

    #[tokio::test]
    async fn a_refused_target_is_reported_before_anything_runs() {
        let workbench = workbench_in("refused");
        let refused = follow_run(
            &workbench,
            RunRequest::Check(CheckRequest {
                url: "http://127.0.0.1:9/".to_owned(),
                allow_private: false,
            }),
            |_| panic!("a refused run never starts"),
            |_| panic!("a refused run has no events"),
        )
        .await;
        assert!(matches!(refused, Err(ServiceError::InvalidTarget(_))));
    }
}
