//! Native desktop host for the Workbench.
//!
//! The host owns what a shared component must not touch: the window and the local application
//! service that runs the engine and reads its evidence store. It starts runs, follows their
//! events, turns what the service returns into plain data and hands it to `nzw-ui`, which
//! decides nothing about it.
//!
//! The evidence store is the one the `nzw` command line writes (`.nzw/evidence` in the working
//! directory), unless `NZW_EVIDENCE_DIR` names another.

use std::path::PathBuf;

use dioxus::prelude::*;
use netzzwergenwacht::application::{LocalWorkbench, ServiceError, WorkbenchConfig};
use netzzwergenwacht::config::PolicyConfig;
use netzzwergenwacht::domain::ExecutionBudget;
use nzw_contracts::workbench::{
    FindingQuery, OverviewView, RunEvent, RunRef, RunRequest, ToolView,
};
use nzw_ui::findings::EXPLORER_LIMIT;
use nzw_ui::{AuditProgress, FindingsData, FindingsState, OverviewState, Shell, ToolsState};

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

/// What the Tools screen shows for the outcome of looking for the instruments. Nothing is known
/// while `read` is `None`.
fn tools_state(read: Option<&Result<Vec<ToolView>, ServiceError>>) -> ToolsState {
    match read {
        None => ToolsState::Loading,
        Some(Err(error)) => ToolsState::Unavailable(error.to_string()),
        Some(Ok(tools)) => ToolsState::Loaded(tools.clone()),
    }
}

/// What the explorer shows for the outcome of reading the latest run's findings. Nothing is read
/// yet while `read` is `None`.
fn findings_state(read: Option<&Result<Option<FindingsData>, ServiceError>>) -> FindingsState {
    match read {
        None => FindingsState::Loading,
        Some(Err(error)) => FindingsState::Unavailable(error.to_string()),
        Some(Ok(None)) => FindingsState::NoRun,
        Some(Ok(Some(data))) => FindingsState::Loaded(Box::new(data.clone())),
    }
}

/// Reads the findings of the latest recorded run, or `None` when nothing was ever recorded.
///
/// # Errors
///
/// Returns the service's reason when the evidence store cannot be read.
async fn read_findings(workbench: &LocalWorkbench) -> Result<Option<FindingsData>, ServiceError> {
    let Some(latest) = workbench.runs(1).await?.into_iter().next() else {
        return Ok(None);
    };
    let findings = workbench
        .findings(
            &latest.run,
            &FindingQuery {
                page_url: None,
                severity: None,
                limit: EXPLORER_LIMIT,
            },
        )
        .await?;
    let detail = workbench.run(&latest.run).await?;
    let waived_findings = detail
        .as_ref()
        .and_then(|detail| detail.verdicts.as_ref())
        .and_then(|verdicts| verdicts.acceptance.as_ref())
        .map(|acceptance| acceptance.waived_findings);
    Ok(Some(FindingsData {
        run_summary: detail.map(|detail| detail.summary),
        run: latest.run,
        truncated: findings.len() >= EXPLORER_LIMIT,
        findings,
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

fn app() -> Element {
    let workbench = use_context::<LocalWorkbench>();
    let mut progress = use_signal(AuditProgress::new);
    let mut current = use_signal(|| None::<RunRef>);
    let mut refresh = use_signal(|| 0_u32);
    let mut recheck = use_signal(|| 0_u32);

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
        let workbench = findings_reader.clone();
        async move { read_findings(&workbench).await }
    });

    let tools_reader = workbench.clone();
    let tools = use_resource(move || {
        // Reading the counter makes the instruments be looked for again on request.
        let _ = recheck();
        let workbench = tools_reader.clone();
        async move { workbench.tools().await }
    });

    let starter = workbench.clone();
    let canceller = workbench;
    rsx! {
        Shell {
            overview: overview_state(overview.read().as_ref()),
            findings: findings_state(findings.read().as_ref()),
            tools: tools_state(tools.read().as_ref()),
            onrecheck: move |()| *recheck.write() += 1,
            audit: progress(),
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
    fn the_explorer_never_reads_a_missing_store_as_an_empty_run() {
        assert_eq!(findings_state(None), FindingsState::Loading);
        assert_eq!(findings_state(Some(&Ok(None))), FindingsState::NoRun);
        let error = ServiceError::Store(netzzwergenwacht::evidence_store::StoreError::Path(
            "denied".to_owned(),
        ));
        assert!(
            matches!(findings_state(Some(&Err(error))), FindingsState::Unavailable(reason) if reason.contains("denied"))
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

        let explorer = read_findings(&workbench)
            .await
            .expect("findings")
            .expect("the run has findings to read");
        assert_eq!(explorer.run, overview.run.summary.run);
        assert!(!explorer.findings.is_empty(), "a bare page raises findings");
        assert!(!explorer.truncated);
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
            read_findings(&workbench).await.expect("findings").is_none(),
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
