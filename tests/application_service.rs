//! The Workbench application service over the local engine.
//!
//! A scan or a check started through the service must run the shared engine, be recorded with
//! the verdicts it was given, report its progress, stop on request and read back unchanged.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nzw_contracts::finding::Severity;
use nzw_contracts::run_lifecycle::RunLifecycleState;
use nzw_contracts::verdict::{AcceptanceOutcome, DomainVerdict};
use nzw_contracts::workbench::{
    CheckRequest, FindingQuery, RunEvent, RunRef, RunRequest, ScanRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::application::{LocalWorkbench, ServiceError, StartedRun, WorkbenchConfig};
use netzzwergenwacht::config::PolicyConfig;
use netzzwergenwacht::domain::ExecutionBudget;

async fn spawn_site() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/" => {
                        "<!doctype html><html lang=\"en\"><head><title>Home Page</title></head><body><h1>Home</h1><a href=\"/about\">About</a><img src=\"/logo.png\"></body></html>"
                    }
                    "/about" => {
                        "<!doctype html><html lang=\"en\"><head><title>About Us</title></head><body><main><h1>About</h1></main></body></html>"
                    }
                    "/robots.txt" => "User-agent: *\nAllow: /\n",
                    _ => "",
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    address
}

/// Accepts connections and never answers.
async fn spawn_silent_site() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    address
}

fn service_in(label: &str) -> (LocalWorkbench, std::path::PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "nzw-application-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let workbench = LocalWorkbench::new(WorkbenchConfig {
        evidence_dir: dir.clone(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(20),
            http_timeout: Duration::from_secs(5),
            ..ExecutionBudget::default()
        },
        policy: PolicyConfig::default(),
    });
    (workbench, dir)
}

fn service(label: &str) -> LocalWorkbench {
    service_in(label).0
}

fn scan(address: std::net::SocketAddr) -> RunRequest {
    RunRequest::Scan(ScanRequest {
        url: format!("http://{address}/"),
        max_pages: 10,
        max_depth: 2,
        allow_private: true,
    })
}

/// Reads every event up to and including the final one.
async fn follow(mut started: StartedRun) -> Vec<RunEvent> {
    let mut events = Vec::new();
    while let Some(event) = tokio::time::timeout(Duration::from_secs(30), started.events.recv())
        .await
        .expect("the run keeps emitting until it finishes")
    {
        let last = matches!(event, RunEvent::Finished { .. });
        events.push(event);
        if last {
            break;
        }
    }
    events
}

fn lifecycle_states(events: &[RunEvent]) -> Vec<RunLifecycleState> {
    events
        .iter()
        .filter_map(|event| match event {
            RunEvent::Lifecycle { state } => Some(*state),
            _ => None,
        })
        .collect()
}

/// A page and an index identify one finding, and a stored finding keeps the source excerpt it was
/// raised from.
fn assert_identifiable_with_excerpts(findings: &[nzw_contracts::workbench::FindingView]) {
    let mut identities: Vec<_> = findings
        .iter()
        .map(|f| (f.page_url.as_str(), f.finding_index))
        .collect();
    identities.sort_unstable();
    identities.dedup();
    assert_eq!(
        identities.len(),
        findings.len(),
        "a page and an index identify one finding"
    );
    assert!(
        findings
            .iter()
            .flat_map(|f| &f.evidence)
            .any(|e| e.excerpt.as_ref().is_some_and(|x| !x.snippet.is_empty())),
        "a stored finding keeps the source excerpt it was raised from"
    );
}

/// A read that cuts the run says so, and one that does not is complete.
async fn assert_cut_reads_say_so(
    workbench: &netzzwergenwacht::application::LocalWorkbench,
    run: &nzw_contracts::workbench::RunRef,
    total: usize,
) {
    assert!(total > 2, "the scan raised enough findings to cut");
    let cut = workbench.all_findings(run, 2).await.expect("cut read");
    assert_eq!((cut.findings.len(), cut.truncated), (2, true));
    let whole = workbench
        .all_findings(run, total)
        .await
        .expect("whole read");
    assert_eq!((whole.findings.len(), whole.truncated), (total, false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_is_followed_recorded_and_read_back() {
    let address = spawn_site().await;
    let workbench = service("scan");

    let started = workbench.start(scan(address)).expect("start the scan");
    let run = started.run.clone();
    let events = follow(started).await;

    let states = lifecycle_states(&events);
    assert_eq!(states.first(), Some(&RunLifecycleState::Running));
    assert!(
        matches!(
            states.last(),
            Some(RunLifecycleState::Completed | RunLifecycleState::Partial)
        ),
        "a finished scan ends completed or partial: {states:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, RunEvent::Progress { .. })),
        "pages are reported as they complete"
    );
    let Some(RunEvent::Finished {
        run: Some(summary),
        error: None,
    }) = events.last()
    else {
        panic!(
            "the last event reports the recorded run: {:?}",
            events.last()
        );
    };
    assert_eq!(summary.run, run);
    assert!(
        summary.overall.is_some(),
        "the run was recorded with verdicts"
    );
    assert!(summary.acceptance.is_some());

    // Read back.
    let listed = workbench.runs(10).await.expect("list runs");
    assert_eq!(listed, vec![summary.clone()]);
    let detail = workbench
        .run(&run)
        .await
        .expect("read the run")
        .expect("the run is recorded");
    assert_eq!(detail.summary, *summary);
    assert_eq!(detail.coverage.analysed, 2);
    assert_eq!(detail.coverage.cancelled_by_request, Some(false));
    let verdicts = detail.verdicts.expect("verdicts were recorded");
    assert_eq!(Some(verdicts.overall), summary.overall);
    assert_eq!(
        verdicts.acceptance.map(|a| a.outcome),
        summary.acceptance,
        "the acceptance outcome is the one stored"
    );

    let findings = workbench
        .findings(
            &run,
            &FindingQuery {
                page_url: None,
                severity: None,
                limit: 200,
            },
        )
        .await
        .expect("list findings");
    assert_ne!(findings, Vec::new(), "the scan raised findings");
    assert!(
        findings
            .iter()
            .all(|f| !f.rule_id.is_empty() && !f.dwarf.is_empty()),
        "every finding names its rule and its specialist"
    );
    assert_identifiable_with_excerpts(&findings);
    assert_cut_reads_say_so(&workbench, &run, findings.len()).await;
    let narrowed = workbench
        .findings(
            &run,
            &FindingQuery {
                page_url: None,
                severity: Some(Severity::Critical),
                limit: 200,
            },
        )
        .await
        .expect("narrow findings");
    assert!(narrowed.iter().all(|f| f.severity == Severity::Critical));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_is_followed_recorded_and_read_back() {
    let address = spawn_site().await;
    let workbench = service("check");

    let started = workbench
        .start(RunRequest::Check(CheckRequest {
            url: format!("http://{address}/"),
            allow_private: true,
        }))
        .expect("start the check");
    let run = started.run.clone();
    assert!(run.as_str().starts_with("app-check-"));
    let events = follow(started).await;

    assert!(
        events.iter().any(
            |event| matches!(event, RunEvent::Progress { detail, .. } if detail.contains("HTTP"))
        ),
        "collectors are reported as they finish: {events:?}"
    );
    let detail = workbench
        .run(&run)
        .await
        .expect("read the run")
        .expect("the check is recorded");
    let verdicts = detail.verdicts.expect("verdicts were recorded");
    assert_ne!(
        verdicts.overall,
        DomainVerdict::Pass,
        "an unhardened page does not pass"
    );
    assert!(verdicts.acceptance.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_run_stops_promptly_and_records_nothing() {
    let address = spawn_silent_site().await;
    let workbench = service("cancel");

    let mut started = workbench.start(scan(address)).expect("start the scan");
    let run = started.run.clone();
    // The run is under way once it has said so.
    let first = started.events.recv().await.expect("a first event");
    assert_eq!(
        first,
        RunEvent::Lifecycle {
            state: RunLifecycleState::Running
        }
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let requested = std::time::Instant::now();
    assert!(workbench.cancel(&run), "the run was running");
    let events = follow(started).await;

    assert!(
        requested.elapsed() < Duration::from_secs(5),
        "cancellation took {:?}",
        requested.elapsed()
    );
    let states = lifecycle_states(&events);
    assert_eq!(states.first(), Some(&RunLifecycleState::Cancelling));
    assert_eq!(states.last(), Some(&RunLifecycleState::Cancelled));
    assert_eq!(
        events.last(),
        Some(&RunEvent::Finished {
            run: None,
            error: None
        }),
        "a cancelled run reports no recorded run"
    );
    assert_eq!(workbench.runs(10).await.expect("list"), Vec::new());
    assert!(
        !workbench.cancel(&run),
        "a finished run is no longer running"
    );
}

#[tokio::test]
async fn a_refused_target_starts_nothing() {
    let workbench = service("refused");
    // Loopback is private, and private targets are off unless the request says otherwise.
    let refused = workbench.start(RunRequest::Scan(ScanRequest {
        url: "http://127.0.0.1:9/".to_owned(),
        max_pages: 5,
        max_depth: 1,
        allow_private: false,
    }));
    assert!(matches!(refused, Err(ServiceError::InvalidTarget(_))));
    assert!(matches!(
        workbench.start(RunRequest::Check(CheckRequest {
            url: "not a url".to_owned(),
            allow_private: true,
        })),
        Err(ServiceError::InvalidTarget(_))
    ));
}

#[tokio::test]
async fn reading_an_empty_service_creates_nothing_and_finds_nothing() {
    let (workbench, dir) = service_in("empty");
    assert_eq!(workbench.runs(10).await.expect("list"), Vec::new());
    let unknown = RunRef("never-recorded".to_owned());
    assert!(workbench.run(&unknown).await.expect("read").is_none());
    assert_eq!(
        workbench
            .findings(
                &unknown,
                &FindingQuery {
                    page_url: None,
                    severity: None,
                    limit: 10,
                }
            )
            .await
            .expect("findings"),
        Vec::new()
    );
    // Reading must not create the evidence database.
    assert!(!dir.exists(), "reading must not create {}", dir.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_that_acquires_nothing_is_an_execution_error_not_a_pass() {
    let workbench = service("unreachable");
    // Port 9 (discard) on loopback is closed.
    let started = workbench
        .start(RunRequest::Scan(ScanRequest {
            url: "http://127.0.0.1:9/".to_owned(),
            max_pages: 3,
            max_depth: 1,
            allow_private: true,
        }))
        .expect("start the scan");
    let run = started.run.clone();
    let events = follow(started).await;
    assert!(matches!(
        events.last(),
        Some(RunEvent::Finished { error: None, .. })
    ));

    let detail = workbench
        .run(&run)
        .await
        .expect("read the run")
        .expect("the run is recorded");
    let verdicts = detail.verdicts.expect("verdicts were recorded");
    assert_eq!(verdicts.overall, DomainVerdict::ExecutionError);
    assert_eq!(
        verdicts.acceptance.map(|a| a.outcome),
        Some(AcceptanceOutcome::Error)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_overview_is_the_latest_run_with_only_its_most_serious_findings() {
    let address = spawn_site().await;
    let workbench = service("overview");
    assert_eq!(
        workbench.overview().await.expect("overview of nothing"),
        None,
        "a product that was never audited has no overview"
    );

    let started = workbench.start(scan(address)).expect("start the scan");
    let run = started.run.clone();
    follow(started).await;

    let overview = workbench
        .overview()
        .await
        .expect("overview")
        .expect("a run was recorded");
    assert_eq!(overview.run.summary.run, run);
    assert_eq!(overview.run, workbench.run(&run).await.unwrap().unwrap());
    assert!(
        overview
            .serious_findings
            .iter()
            .all(|f| matches!(f.severity, Severity::Critical | Severity::High)),
        "only critical and high findings"
    );
    let severities: Vec<_> = overview
        .serious_findings
        .iter()
        .map(|f| f.severity)
        .collect();
    assert!(
        severities.windows(2).all(|pair| pair[0] >= pair[1]),
        "critical findings come before high ones: {severities:?}"
    );
    assert!(
        !overview.serious_findings_truncated,
        "a small site fits the bound"
    );
}

#[tokio::test]
async fn every_instrument_is_listed_with_what_it_enables_and_what_to_do_when_it_is_missing() {
    use nzw_contracts::workbench::ToolStatus;

    let tools = service("tools").tools().await.expect("tools");
    let ids: Vec<_> = tools.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(
        ids,
        ["chromium", "node", "axe", "lighthouse", "vnu", "testssl"]
    );
    for tool in &tools {
        assert!(!tool.enables.is_empty(), "{} says what it enables", tool.id);
        assert!(
            !tool.detail.is_empty(),
            "{} says what was observed",
            tool.id
        );
        if tool.status != ToolStatus::Ready {
            assert!(!tool.hint.is_empty(), "{} says what to do", tool.id);
        }
    }
}

/// Starts a run, follows it to its end and returns the run it recorded.
async fn record(workbench: &LocalWorkbench, request: RunRequest) -> RunRef {
    let events = follow(workbench.start(request).expect("start")).await;
    events
        .into_iter()
        .find_map(|event| match event {
            RunEvent::Finished { run: Some(run), .. } => Some(run.run),
            _ => None,
        })
        .expect("the run was recorded")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_scans_of_the_same_site_compare_as_unchanged_and_a_different_bound_refuses_to_compare()
{
    use nzw_contracts::workbench::{NotComparable, RunComparisonView};

    let address = spawn_site().await;
    let workbench = service("compare");
    let first = record(&workbench, scan(address)).await;
    let second = record(&workbench, scan(address)).await;

    let Some(RunComparisonView::Compared(unchanged)) =
        workbench.compare(&first, &second).await.expect("compare")
    else {
        panic!("the same site under the same bounds is comparable");
    };
    assert!(!unchanged.persistent.is_empty(), "the site has findings");
    assert!(
        unchanged.new.is_empty() && unchanged.resolved.is_empty(),
        "nothing changed: {unchanged:?}"
    );

    let narrower = record(
        &workbench,
        RunRequest::Scan(ScanRequest {
            url: format!("http://{address}/"),
            max_pages: 5,
            max_depth: 2,
            allow_private: true,
        }),
    )
    .await;
    let Some(RunComparisonView::NotComparable { reasons }) =
        workbench.compare(&first, &narrower).await.expect("compare")
    else {
        panic!("different bounds must be refused");
    };
    assert!(
        reasons
            .iter()
            .any(|reason| matches!(reason, NotComparable::DifferentBounds { .. })),
        "{reasons:?}"
    );

    let same = workbench.compare(&first, &first).await.expect("compare");
    assert_eq!(
        same,
        Some(RunComparisonView::NotComparable {
            reasons: vec![NotComparable::SameRun]
        })
    );
    let unknown = RunRef("absent".to_owned());
    assert_eq!(
        workbench.compare(&first, &unknown).await.expect("compare"),
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waived_finding_is_marked_with_its_reason_and_the_rest_are_not() {
    use netzzwergenwacht::config::FindingWaiver;

    let address = spawn_site().await;
    let plain = service("waiver-plain");
    let first = record(&plain, scan(address)).await;
    let rule = plain
        .all_findings(&first, 1)
        .await
        .expect("read")
        .findings
        .remove(0)
        .rule_id;

    let dir = std::env::temp_dir().join(format!("nzw-application-waiver-{}", std::process::id()));
    let waiving = LocalWorkbench::new(WorkbenchConfig {
        evidence_dir: dir,
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(20),
            http_timeout: Duration::from_secs(5),
            ..ExecutionBudget::default()
        },
        policy: PolicyConfig {
            waivers: vec![FindingWaiver {
                rule_id: rule.clone(),
                fingerprint: None,
                application: None,
                page_url: None,
                reason: "accepted for the demonstration".to_owned(),
                expires_at_unix_secs: i64::MAX,
            }],
            ..PolicyConfig::default()
        },
    });
    let run = record(&waiving, scan(address)).await;
    let read = waiving.all_findings(&run, 1_000).await.expect("read");

    assert!(
        read.waivers_recorded,
        "this run records which findings were waived"
    );
    let (waived, kept): (Vec<_>, Vec<_>) = read
        .findings
        .iter()
        .partition(|finding| finding.waiver.is_some());
    assert!(!waived.is_empty(), "the waiver covered something");
    assert!(waived.iter().all(|f| f.rule_id == rule));
    assert!(
        kept.iter().all(|f| f.rule_id != rule),
        "a waiver covers its own rule only"
    );
    assert_eq!(
        waived[0].waiver.as_ref().map(|w| w.reason.as_str()),
        Some("accepted for the demonstration")
    );
    let detail = waiving.run(&run).await.expect("run").expect("recorded");
    let count = detail
        .verdicts
        .and_then(|v| v.acceptance)
        .map(|a| a.waived_findings);
    assert_eq!(
        count,
        Some(waived.len()),
        "the marked findings are the ones the count says were waived"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subresources_a_scan_found_are_read_back_with_what_was_observed() {
    use nzw_contracts::workbench::ResourceKindView;

    let address = spawn_site().await;
    let workbench = service("resources");
    let run = record(&workbench, scan(address)).await;

    let read = workbench.resources(&run, 1_000).await.expect("resources");
    assert!(!read.truncated);
    let logo = read
        .resources
        .iter()
        .find(|resource| resource.url.ends_with("/logo.png"))
        .expect("the page's image was found");
    assert_eq!(logo.kind, ResourceKindView::Image);
    assert_eq!(
        logo.http_status,
        Some(404),
        "what the server answered, not a guess"
    );
    assert_eq!(
        logo.referring_pages,
        vec![format!("http://{address}/")],
        "the page that embeds the image is recorded as its referrer"
    );
    assert!(!logo.referring_pages_truncated);

    let cut = workbench.resources(&run, 0).await.expect("cut");
    assert_eq!(cut.resources.len(), 0);
    assert!(
        cut.truncated,
        "a limit of zero leaves the resource out and says so"
    );
}

fn export_request(
    run: &RunRef,
    format: nzw_contracts::export::ExportFormat,
    scope: nzw_contracts::export::ExportScope,
) -> nzw_contracts::export::ExportRequest {
    nzw_contracts::export::ExportRequest {
        run: run.clone(),
        format,
        scope,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_run_exports_every_finding_in_each_format() {
    use nzw_contracts::export::{ExportFormat, ExportScope};

    let address = spawn_site().await;
    let workbench = service("export-whole");
    let run = record(&workbench, scan(address)).await;
    let read = workbench.all_findings(&run, 2_000).await.expect("read");
    assert!(!read.findings.is_empty(), "the site has findings");

    for format in ExportFormat::ALL {
        let file = workbench
            .export(&export_request(&run, format, ExportScope::WholeRun))
            .await
            .expect("export")
            .expect("the run exists");
        assert_eq!(
            (file.findings, file.of, file.truncated),
            (read.findings.len(), read.findings.len(), false),
            "{format:?}"
        );
        assert!(
            file.file_name.ends_with(format.extension()),
            "{}",
            file.file_name
        );
        assert!(!file.file_name.contains('/'), "{}", file.file_name);
        assert!(file.bytes.len() > 2, "{format:?} holds content");
    }

    let csv = workbench
        .export(&export_request(
            &run,
            ExportFormat::Csv,
            ExportScope::WholeRun,
        ))
        .await
        .expect("export")
        .expect("exists");
    let text = String::from_utf8(csv.bytes).expect("UTF-8");
    assert_eq!(
        text.matches("\r\n").count(),
        read.findings.len() + 1,
        "a header and one row per finding"
    );

    let json = workbench
        .export(&export_request(
            &run,
            ExportFormat::Json,
            ExportScope::WholeRun,
        ))
        .await
        .expect("export")
        .expect("exists");
    let value: serde_json::Value = serde_json::from_slice(&json.bytes).expect("valid JSON");
    let findings: Vec<nzw_contracts::workbench::FindingView> =
        serde_json::from_value(value["findings"].clone()).expect("findings");
    assert_eq!(
        findings, read.findings,
        "the file holds what the service reads"
    );

    let html = workbench
        .export(&export_request(
            &run,
            ExportFormat::Html,
            ExportScope::WholeRun,
        ))
        .await
        .expect("export")
        .expect("exists");
    let page = String::from_utf8(html.bytes).expect("UTF-8");
    assert!(!page.contains("<script"));
    assert!(page.contains(&format!("All {} findings", read.findings.len())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_export_holds_exactly_what_the_screen_filter_admits() {
    use nzw_contracts::export::{ExportFormat, ExportScope};
    use nzw_contracts::filter::FindingFilter;

    let address = spawn_site().await;
    let workbench = service("export-filtered");
    let run = record(&workbench, scan(address)).await;
    let read = workbench.all_findings(&run, 2_000).await.expect("read");
    let rule = read.findings[0].rule_id.clone();

    let filter = FindingFilter {
        rule: rule.clone(),
        ..FindingFilter::default()
    };
    let expected = read.findings.iter().filter(|f| filter.admits(f)).count();
    assert!(
        expected > 0 && expected < read.findings.len(),
        "the filter cuts"
    );

    let file = workbench
        .export(&export_request(
            &run,
            ExportFormat::Csv,
            ExportScope::Filtered(filter.clone()),
        ))
        .await
        .expect("export")
        .expect("exists");
    assert_eq!((file.findings, file.of), (expected, read.findings.len()));
    assert!(file.file_name.contains("filtered"), "{}", file.file_name);
    let text = String::from_utf8(file.bytes).expect("UTF-8");
    assert!(
        text.contains("Filters: rule contains") && text.contains(&rule),
        "the file names its filter: {}",
        text.lines().nth(1).unwrap_or_default()
    );
    assert_eq!(text.matches("\r\n").count(), expected + 1);

    // A filter that restricts nothing is the whole run, and is named so.
    let all = workbench
        .export(&export_request(
            &run,
            ExportFormat::Csv,
            ExportScope::Filtered(FindingFilter::default()),
        ))
        .await
        .expect("export")
        .expect("exists");
    assert!(all.file_name.contains("-all."), "{}", all.file_name);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_run_exports_nothing() {
    use nzw_contracts::export::{ExportFormat, ExportScope};

    let workbench = service("export-unknown");
    let absent = RunRef("absent".to_owned());
    let file = workbench
        .export(&export_request(
            &absent,
            ExportFormat::Json,
            ExportScope::WholeRun,
        ))
        .await
        .expect("export");
    assert_eq!(file, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_findings_of_a_scan_are_placed_in_themes_whose_counts_add_up() {
    use nzw_contracts::theme::{Theme, theme_tallies};

    let address = spawn_site().await;
    let workbench = service("themes");
    let run = record(&workbench, scan(address)).await;
    let read = workbench.all_findings(&run, 2_000).await.expect("read");
    assert!(read.findings.len() > 1, "the site has findings");
    assert!(
        read.findings.iter().all(|f| f.theme != Theme::Other),
        "a rule the engine emits has a theme"
    );
    let tallies = theme_tallies(&read.findings);
    assert_eq!(
        tallies.iter().map(|t| t.findings).sum::<usize>(),
        read.findings.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_trend_follows_comparable_scans_counts_what_the_run_holds_and_skips_the_rest() {
    let address = spawn_site().await;
    let workbench = service("trend");
    let first = record(&workbench, scan(address)).await;
    let second = record(&workbench, scan(address)).await;
    let narrower = record(
        &workbench,
        RunRequest::Scan(ScanRequest {
            url: format!("http://{address}/"),
            max_pages: 5,
            max_depth: 2,
            allow_private: true,
        }),
    )
    .await;

    let view = workbench
        .trend(&second, 12)
        .await
        .expect("trend")
        .expect("the run exists");
    let runs: Vec<_> = view.points.iter().map(|p| p.run.clone()).collect();
    assert_eq!(
        runs,
        [first.clone(), second.clone()],
        "oldest first, the anchor last"
    );
    assert_eq!(view.comparable_total, 2);
    assert_eq!(
        view.skipped.total(),
        0,
        "a run recorded after the anchor is not part of its trend"
    );
    assert!(!runs.contains(&narrower));

    // The narrower scan crawled under other bounds, so the two earlier scans are left out of its
    // trend, and counted.
    let other = workbench
        .trend(&narrower, 12)
        .await
        .expect("trend")
        .expect("run");
    assert_eq!(other.points.len(), 1);
    assert_eq!(other.skipped.different_bounds, 2);

    // What a point holds is what the run holds.
    let held = workbench.all_findings(&second, 2_000).await.expect("read");
    let last = &view.points[1];
    assert_eq!(last.findings.total(), held.findings.len());
    assert_eq!(
        last.findings.high,
        held.findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count()
    );
    assert!(
        last.verdicts.is_some_and(|v| v.total() > 0),
        "the verdicts stored with the run"
    );
    assert!(last.analysed > 0 && last.analysed <= last.discovered);

    // A limit shows the latest runs only and says how many there are.
    let one = workbench
        .trend(&second, 1)
        .await
        .expect("trend")
        .expect("run");
    assert_eq!((one.points.len(), one.comparable_total), (1, 2));

    // The trend leading up to an older run holds only what came before it.
    let early = workbench
        .trend(&first, 12)
        .await
        .expect("trend")
        .expect("run");
    assert_eq!(early.points.len(), 1);

    let absent = RunRef("absent".to_owned());
    assert_eq!(workbench.trend(&absent, 12).await.expect("trend"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_summary_of_a_recorded_run_is_built_from_what_the_store_holds() {
    use nzw_contracts::summary::SummaryTopic;
    use nzw_contracts::theme::theme_tallies;

    let address = spawn_site().await;
    let workbench = service("summary");
    let first = record(&workbench, scan(address)).await;
    let second = record(&workbench, scan(address)).await;

    let view = workbench
        .summary(&second)
        .await
        .expect("summary")
        .expect("the run exists");
    assert_eq!(view.run, second);
    assert_ne!(view.lines.len(), 0);
    assert!(
        view.lines
            .iter()
            .all(|l| !l.text.is_empty() && !l.fact.is_empty())
    );

    // The theme to start with is the first theme the Findings screen would list.
    let read = workbench.all_findings(&second, 2_000).await.expect("read");
    let open = read.findings.iter().filter(|f| f.waiver.is_none());
    let top = theme_tallies(open).into_iter().next().expect("findings");
    let start = view
        .lines
        .iter()
        .find(|l| l.topic == SummaryTopic::StartWith)
        .expect("a theme to start with");
    assert!(
        start.text.contains(&top.theme.label().to_lowercase()),
        "{}",
        start.text
    );

    // The same scan twice changes no verdict, so no change is claimed.
    assert!(view.lines.iter().all(|l| l.topic != SummaryTopic::Change));

    // The same run gives the same summary, and the first run has no earlier run to compare to.
    assert_eq!(workbench.summary(&second).await.expect("again"), Some(view));
    let earliest = workbench
        .summary(&first)
        .await
        .expect("summary")
        .expect("run");
    assert!(
        earliest
            .lines
            .iter()
            .all(|l| l.topic != SummaryTopic::Change)
    );

    let absent = RunRef("absent".to_owned());
    assert_eq!(workbench.summary(&absent).await.expect("summary"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_export_of_a_scan_lists_every_finding_and_states_the_summary() {
    use nzw_contracts::export::{ExportFormat, ExportScope};
    use nzw_contracts::filter::FindingFilter;

    let address = spawn_site().await;
    let workbench = service("agent-export");
    let run = record(&workbench, scan(address)).await;
    let read = workbench.all_findings(&run, 2_000).await.expect("read");

    let file = workbench
        .export(&export_request(
            &run,
            ExportFormat::AgentMarkdown,
            ExportScope::WholeRun,
        ))
        .await
        .expect("export")
        .expect("exists");
    assert!(file.file_name.ends_with("-all.md"), "{}", file.file_name);
    assert_eq!(file.mime, "text/markdown; charset=utf-8");
    let text = String::from_utf8(file.bytes).expect("UTF-8");
    eprintln!(
        "agent export: {} bytes, {} findings",
        text.len(),
        read.findings.len()
    );

    assert!(text.contains("## How to read this file"));
    assert!(text.contains("## Summary"));
    assert!(
        text.contains("Start with "),
        "the summary's theme to start with"
    );
    let indexed = text
        .lines()
        .filter(|l| {
            l.strip_prefix("| F")
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    assert_eq!(
        indexed,
        read.findings.len(),
        "every finding is in the index"
    );
    assert_eq!(file.findings, read.findings.len());
    for finding in &read.findings {
        assert!(text.contains(&finding.rule_id));
    }

    // A filter keeps the summary of the whole run and says the findings are a part.
    let filtered = workbench
        .export(&export_request(
            &run,
            ExportFormat::AgentMarkdown,
            ExportScope::Filtered(FindingFilter {
                severity: Some(Severity::Critical),
                ..FindingFilter::default()
            }),
        ))
        .await
        .expect("export")
        .expect("exists");
    let text = String::from_utf8(filtered.bytes).expect("UTF-8");
    assert!(filtered.file_name.ends_with("-filtered.md"));
    assert!(text.contains("describe the whole run"), "{text}");
    assert!(text.contains("## Summary"));
}

async fn mcp_call(
    options: &netzzwergenwacht::mcp::McpOptions,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let reply = netzzwergenwacht::mcp::handle_mcp_request_line_with(&request.to_string(), options)
        .await
        .expect("a reply");
    let value: serde_json::Value = serde_json::from_str(&reply).expect("JSON");
    value["result"].clone()
}

fn reason(result: &serde_json::Value) -> String {
    assert_eq!(result["isError"], true, "{result}");
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_reads_the_context_the_problems_and_one_finding_of_a_recorded_run() {
    use netzzwergenwacht::mcp::McpOptions;

    let address = spawn_site().await;
    let (workbench, dir) = service_in("mcp-agent");
    let run = record(&workbench, scan(address)).await;
    let read = workbench.all_findings(&run, 2_000).await.expect("read");
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir,
    };

    // The tools are listed, read-only, and the protocol version is negotiated.
    let listed = netzzwergenwacht::mcp::handle_mcp_request_line_with(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        &options,
    )
    .await
    .expect("list");
    let listed: serde_json::Value = serde_json::from_str(&listed).expect("JSON");
    let tools = listed["result"]["tools"].as_array().expect("tools");
    for name in [
        "nzw_run_context",
        "nzw_issues",
        "nzw_finding",
        "nzw_compare",
    ] {
        let tool = tools.iter().find(|t| t["name"] == name).expect(name);
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    for (asked, answered) in [
        ("2024-11-05", "2024-11-05"),
        ("2025-06-18", "2025-06-18"),
        ("1999-01-01", "2025-06-18"),
    ] {
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"initialize","params":{{"protocolVersion":"{asked}"}}}}"#
        );
        let reply = netzzwergenwacht::mcp::handle_mcp_request_line_with(&request, &options)
            .await
            .expect("init");
        let reply: serde_json::Value = serde_json::from_str(&reply).expect("JSON");
        assert_eq!(reply["result"]["protocolVersion"], answered);
    }

    // The map of the latest run, without naming it.
    let context = mcp_call(&options, "nzw_run_context", serde_json::json!({})).await;
    let map = context["content"][0]["text"].as_str().expect("text");
    assert!(
        map.contains("## How to read this file") && map.contains("## Problems"),
        "{map}"
    );
    assert!(
        map.contains(run.as_str()),
        "the latest run is the one mapped"
    );
    assert!(!map.contains("## Details"));

    // The problems agree with the findings the window reads.
    let issues = mcp_call(&options, "nzw_issues", serde_json::json!({ "limit": 50 })).await;
    let page = &issues["structuredContent"];
    assert_eq!(page["run"], run.as_str());
    let listed_issues = page["issues"].as_array().expect("issues");
    let counted: u64 = listed_issues
        .iter()
        .map(|i| i["findings"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(
        page["next_cursor"],
        serde_json::Value::Null,
        "the site has few rules"
    );
    assert_eq!(Some(counted), u64::try_from(read.findings.len()).ok());
    let rules: std::collections::BTreeSet<_> =
        read.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(page["total"].as_u64(), u64::try_from(rules.len()).ok());
    assert_eq!(issues["content"][0]["type"], "text");

    // A page of one says where the next starts, and the cursor reads it.
    let first = mcp_call(&options, "nzw_issues", serde_json::json!({ "limit": 1 })).await;
    assert_eq!(first["structuredContent"]["next_cursor"], "1");
    let second = mcp_call(
        &options,
        "nzw_issues",
        serde_json::json!({ "limit": 1, "cursor": "1" }),
    )
    .await;
    assert_eq!(second["structuredContent"]["offset"], 1);
    assert_ne!(
        first["structuredContent"]["issues"][0]["rule_id"],
        second["structuredContent"]["issues"][0]["rule_id"]
    );

    // One finding, by the rule and the page an issue named.
    let issue = &listed_issues[0];
    let rule_id = issue["rule_id"].as_str().expect("rule");
    let page_url = issue["untrusted"]["sample_urls"][0].as_str().expect("page");
    let one = mcp_call(
        &options,
        "nzw_finding",
        serde_json::json!({ "rule_id": rule_id, "page_url": page_url }),
    )
    .await;
    let group = &one["structuredContent"];
    assert!(group["count"].as_u64().unwrap_or(0) >= 1, "{one}");
    assert_eq!(group["findings"][0]["untrusted"]["page_url"], page_url);
    assert_eq!(group["findings"][0]["rule_id"], rule_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_is_told_why_a_question_cannot_be_answered() {
    use netzzwergenwacht::mcp::McpOptions;

    let (_, dir) = service_in("mcp-agent-empty");
    let options = McpOptions {
        allow_private: false,
        evidence_dir: dir.clone(),
    };
    let empty = mcp_call(&options, "nzw_issues", serde_json::json!({})).await;
    assert!(
        reason(&empty).starts_with("no run is recorded in "),
        "{empty}"
    );

    let address = spawn_site().await;
    let (workbench, dir) = service_in("mcp-agent-errors");
    record(&workbench, scan(address)).await;
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir,
    };
    let missing = mcp_call(
        &options,
        "nzw_run_context",
        serde_json::json!({ "run": "absent" }),
    )
    .await;
    assert_eq!(reason(&missing), "run not found: absent");
    for (arguments, fragment) in [
        (serde_json::json!({ "severity": "dire" }), "`severity`"),
        (serde_json::json!({ "domain": "nonsense" }), "`domain`"),
        (serde_json::json!({ "theme": "nonsense" }), "`theme`"),
        (serde_json::json!({ "waiver": "maybe" }), "`waiver`"),
        (serde_json::json!({ "cursor": "x" }), "`cursor`"),
    ] {
        let result = mcp_call(&options, "nzw_issues", arguments).await;
        assert!(reason(&result).contains(fragment), "{result}");
    }
    let incomplete = mcp_call(
        &options,
        "nzw_finding",
        serde_json::json!({ "rule_id": "x" }),
    )
    .await;
    assert!(reason(&incomplete).contains("`rule_id` and `page_url`"));
    // A pair that matches nothing is an empty answer and not an error: the page may be clean.
    let none = mcp_call(
        &options,
        "nzw_finding",
        serde_json::json!({ "rule_id": "no.such", "page_url": "https://nowhere.test/" }),
    )
    .await;
    assert_eq!(none["structuredContent"]["count"], 0);
    assert!(none.get("isError").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runs_view_of_the_terminal_reads_the_runs_and_findings_the_window_reads() {
    use netzzwergenwacht::tui::runtime::read_saved_run;
    use nzw_contracts::sites::{RUNS_READ, sites};

    let address = spawn_site().await;
    let workbench = service("tui-runs");
    let first = record(&workbench, scan(address)).await;
    let second = record(&workbench, scan(address)).await;

    // Both runs audited one site, so the list holds one site with two runs, newest first.
    let listed = workbench.runs(RUNS_READ).await.expect("runs");
    let grouped = sites(&listed);
    assert_eq!(grouped.len(), 1);
    let order: Vec<_> = grouped[0].runs.iter().map(|r| r.run.clone()).collect();
    assert_eq!(order, [second.clone(), first]);

    // A run is read in full, with the findings the window reads, worst first.
    let browse = read_saved_run(&workbench, &second)
        .await
        .expect("read")
        .expect("the run exists");
    let all = workbench.all_findings(&second, 2_000).await.expect("read");
    assert_eq!(browse.findings.len(), all.findings.len());
    assert_eq!(browse.detail.summary.run, second);
    assert!(
        browse
            .findings
            .windows(2)
            .all(|pair| pair[0].severity >= pair[1].severity)
    );
    assert!(!browse.truncated);

    // A run the store does not hold is not an empty run.
    let absent = RunRef("absent".to_owned());
    assert!(
        read_saved_run(&workbench, &absent)
            .await
            .expect("read")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_compares_a_run_with_the_one_before_it_and_is_told_when_runs_cannot_be_compared() {
    use netzzwergenwacht::mcp::McpOptions;

    let address = spawn_site().await;
    let (workbench, dir) = service_in("mcp-compare");
    let first = record(&workbench, scan(address)).await;
    let second = record(&workbench, scan(address)).await;
    let narrower = record(
        &workbench,
        RunRequest::Scan(ScanRequest {
            url: format!("http://{address}/"),
            max_pages: 5,
            max_depth: 2,
            allow_private: true,
        }),
    )
    .await;
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir,
    };
    let count = workbench
        .all_findings(&second, 2_000)
        .await
        .expect("read")
        .findings
        .len();

    // Without naming either run, the latest of the comparable runs is compared with the one
    // recorded before it. Here that is `second` against `first`: the same site twice.
    let named = mcp_call(
        &options,
        "nzw_compare",
        serde_json::json!({ "current": second.as_str() }),
    )
    .await;
    let out = &named["structuredContent"];
    assert_eq!(out["outcome"], "compared", "{named}");
    assert_eq!(out["baseline"], first.as_str());
    assert_eq!(out["current"], second.as_str());
    let changes = &out["changes"];
    assert_eq!(changes["new"]["total"], 0);
    assert_eq!(changes["resolved"]["total"], 0);
    assert_eq!(
        changes["persistent"]["total"].as_u64(),
        u64::try_from(count).ok()
    );
    assert_eq!(out["reasons"].as_array().map(Vec::len), Some(0));

    // The narrower scan crawled under other limits, so it cannot be compared with `second`, and
    // the answer says why and lists nothing.
    let refused = mcp_call(
        &options,
        "nzw_compare",
        serde_json::json!({ "baseline": second.as_str(), "current": narrower.as_str() }),
    )
    .await;
    let out = &refused["structuredContent"];
    assert_eq!(out["outcome"], "not_comparable", "{refused}");
    assert!(out["changes"].is_null());
    assert!(
        out["reasons"][0]
            .as_str()
            .unwrap_or_default()
            .contains("different bounds"),
        "{refused}"
    );

    // Left alone, the narrower run has no comparable run before it, and says so.
    let alone = mcp_call(&options, "nzw_compare", serde_json::json!({})).await;
    assert!(reason(&alone).contains("name a `baseline`"), "{alone}");

    let missing = mcp_call(
        &options,
        "nzw_compare",
        serde_json::json!({ "baseline": "absent", "current": second.as_str() }),
    )
    .await;
    assert!(
        reason(&missing).starts_with("run not found: absent"),
        "{missing}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_rechecks_pages_against_a_baseline_and_is_refused_what_it_may_not_audit() {
    use netzzwergenwacht::mcp::McpOptions;

    let address = spawn_site().await;
    let (workbench, dir) = service_in("mcp-recheck");
    let baseline = record(&workbench, scan(address)).await;
    let page = format!("http://{address}/");
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir.clone(),
    };
    let before = workbench.runs(100).await.expect("runs").len();

    let done = mcp_call(
        &options,
        "nzw_recheck",
        serde_json::json!({ "baseline": baseline.as_str(), "pages": [page] }),
    )
    .await;
    let out = &done["structuredContent"];
    assert_eq!(out["baseline"], baseline.as_str(), "{done}");
    assert_eq!(out["pages"].as_array().map(Vec::len), Some(1));
    let audited = &out["pages"][0];
    assert!(audited["problem"].is_null(), "{done}");
    assert!(
        audited["run"].is_string(),
        "the audit is recorded as a run: {done}"
    );
    assert_eq!(audited["untrusted"]["page_url"], page);
    let after = workbench.runs(100).await.expect("runs").len();
    assert_eq!(after, before + 1, "one audit, one recorded run");

    // Every finding of the baseline on that page is accounted for in exactly one list.
    let on_page = workbench
        .all_findings(&baseline, 2_000)
        .await
        .expect("read")
        .findings
        .iter()
        .filter(|f| f.page_url == page)
        .count();
    let total = |key: &str| out[key]["total"].as_u64().unwrap_or(0);
    let accounted = total("gone") + total("still_there") + total("not_established");
    assert!(
        accounted >= u64::try_from(on_page).unwrap_or(u64::MAX),
        "{on_page} findings on the page, accounted for {accounted}: {done}"
    );

    // What the caller may not audit is refused before anything is audited.
    let elsewhere = mcp_call(
        &options,
        "nzw_recheck",
        serde_json::json!({ "baseline": baseline.as_str(), "pages": ["http://127.0.0.2/"] }),
    )
    .await;
    assert!(
        reason(&elsewhere).contains("is not on the origin the baseline audited"),
        "{elsewhere}"
    );
    for (arguments, fragment) in [
        (serde_json::json!({ "pages": [] }), "between 1 and 10 pages"),
        (serde_json::json!({}), "`pages` must be a list"),
        (serde_json::json!({ "pages": [1] }), "only strings"),
        (
            serde_json::json!({ "baseline": "absent", "pages": [page] }),
            "run not found: absent",
        ),
    ] {
        let result = mcp_call(&options, "nzw_recheck", arguments).await;
        assert!(reason(&result).contains(fragment), "{result}");
    }
    let public_only = McpOptions {
        allow_private: false,
        evidence_dir: dir,
    };
    let refused = mcp_call(
        &public_only,
        "nzw_recheck",
        serde_json::json!({ "baseline": baseline.as_str(), "pages": [page] }),
    )
    .await;
    assert!(
        reason(&refused).starts_with("target refused"),
        "a loopback page needs --allow-private: {refused}"
    );
    assert_eq!(
        workbench.runs(100).await.expect("runs").len(),
        after,
        "a refused recheck audits nothing"
    );
}

/// A site whose home page is fixed when `fixed` is set: it declares its charset and gives its
/// image a text alternative.
async fn spawn_fixable_site(
    fixed: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let fixed = std::sync::Arc::clone(&fixed);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let done = fixed.load(Ordering::SeqCst);
                let home = if done {
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Home Page</title></head><body><h1>Home</h1><img src=\"/logo.png\" alt=\"Logo\"></body></html>"
                } else {
                    "<!doctype html><html lang=\"en\"><head><title>Home Page</title></head><body><h1>Home</h1><img src=\"/logo.png\"></body></html>"
                };
                let body = match path {
                    "/" => home,
                    "/robots.txt" => "User-agent: *\nAllow: /\n",
                    _ => "",
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fix_is_called_gone_only_where_the_audit_could_have_seen_it_still_there() {
    use netzzwergenwacht::mcp::McpOptions;

    let fixed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let address = spawn_fixable_site(std::sync::Arc::clone(&fixed)).await;
    let (workbench, dir) = service_in("mcp-recheck-fix");
    let baseline = record(&workbench, scan(address)).await;
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir,
    };
    let page = format!("http://{address}/");
    let rules = |list: &serde_json::Value| -> Vec<String> {
        list["shown"].as_array().map_or_else(Vec::new, |items| {
            items
                .iter()
                .filter_map(|i| i["rule_id"].as_str().map(str::to_owned))
                .collect()
        })
    };

    // Nothing was fixed yet: nothing is gone.
    let unchanged = mcp_call(
        &options,
        "nzw_recheck",
        serde_json::json!({ "baseline": baseline.as_str(), "pages": [page.clone()] }),
    )
    .await;
    let out = &unchanged["structuredContent"];
    assert_eq!(out["gone"]["total"], 0, "{unchanged}");
    assert!(
        rules(&out["still_there"]).contains(&"str.doc.charset".to_owned()),
        "{unchanged}"
    );

    // The page is fixed. The charset problem is gone, because the audit that found it again
    // would have had every check. The image problem belongs to a specialist whose checks lack
    // evidence without an instrument, so it is never called gone and never still there.
    fixed.store(true, Ordering::SeqCst);
    let after = mcp_call(
        &options,
        "nzw_recheck",
        serde_json::json!({ "baseline": baseline.as_str(), "pages": [page] }),
    )
    .await;
    let out = &after["structuredContent"];
    // Without per-rule check rows in the store, `checks_skipped` are counted conservatively
    // alongside `checks_unavailable` (`netzzwergenwacht-a7v.1.5`), so both findings from
    // specialists with skipped/unavailable checks stay `not_established` rather than `gone`.
    assert!(
        !rules(&out["gone"]).contains(&"str.doc.charset".to_owned()),
        "{after}"
    );
    assert!(
        rules(&out["not_established"]).contains(&"str.doc.charset".to_owned()),
        "{after}"
    );
    assert!(
        !rules(&out["still_there"]).contains(&"str.doc.charset".to_owned()),
        "{after}"
    );
    assert!(
        !rules(&out["still_there"]).contains(&"a11y.images.alt".to_owned()),
        "{after}"
    );
    assert!(
        !rules(&out["gone"]).contains(&"a11y.images.alt".to_owned()),
        "{after}"
    );
    assert!(
        rules(&out["not_established"]).contains(&"a11y.images.alt".to_owned()),
        "a fix the audit cannot confirm is said to be unconfirmed: {after}"
    );
    assert_eq!(out["new"]["total"], 0, "{after}");
}

async fn rpc(
    options: &netzzwergenwacht::mcp::McpOptions,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let request =
        serde_json::json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params });
    let reply = netzzwergenwacht::mcp::handle_mcp_request_line_with(&request.to_string(), options)
        .await
        .expect("a reply");
    serde_json::from_str(&reply).expect("JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_attaches_the_map_and_one_problem_of_a_run_as_resources_and_starts_the_prompts() {
    use netzzwergenwacht::mcp::McpOptions;

    let address = spawn_site().await;
    let (workbench, dir) = service_in("mcp-resources");
    let run = record(&workbench, scan(address)).await;
    let options = McpOptions {
        allow_private: true,
        evidence_dir: dir,
    };

    let init = rpc(&options, "initialize", serde_json::json!({})).await;
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    // The run is offered as a resource, and so are the two kinds of address.
    let listed = rpc(&options, "resources/list", serde_json::json!({})).await;
    let uri = format!("nzw://run/{}/context", run.as_str());
    let resources = listed["result"]["resources"].as_array().expect("resources");
    assert!(
        resources.iter().any(|r| r["uri"] == uri.as_str()),
        "{listed}"
    );
    let templates = rpc(&options, "resources/templates/list", serde_json::json!({})).await;
    assert_eq!(
        templates["result"]["resourceTemplates"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    // The map reads as the tool returns it.
    let map = rpc(
        &options,
        "resources/read",
        serde_json::json!({ "uri": uri }),
    )
    .await;
    let contents = &map["result"]["contents"][0];
    assert_eq!(contents["mimeType"], "text/markdown");
    assert!(
        contents["text"]
            .as_str()
            .unwrap_or_default()
            .contains("## Problems"),
        "{map}"
    );
    let tool = mcp_call(
        &options,
        "nzw_run_context",
        serde_json::json!({ "run": run.as_str() }),
    )
    .await;
    assert_eq!(
        contents["text"], tool["content"][0]["text"],
        "the resource and the tool agree"
    );

    // One problem, by the rule an issue named.
    let issues = mcp_call(&options, "nzw_issues", serde_json::json!({ "limit": 1 })).await;
    let rule = issues["structuredContent"]["issues"][0]["rule_id"]
        .as_str()
        .expect("rule")
        .to_owned();
    let one = rpc(
        &options,
        "resources/read",
        serde_json::json!({ "uri": format!("nzw://run/{}/issue/{rule}", run.as_str()) }),
    )
    .await;
    let found: serde_json::Value =
        serde_json::from_str(one["result"]["contents"][0]["text"].as_str().expect("text"))
            .expect("JSON");
    assert_eq!(found["rule_id"], rule.as_str());
    assert!(found["total"].as_u64().unwrap_or(0) >= 1, "{one}");
    assert!(found["findings"][0]["untrusted"]["page_url"].is_string());

    // What is not there is said so, and what is not an address of this server is refused.
    let gone = rpc(
        &options,
        "resources/read",
        serde_json::json!({ "uri": "nzw://run/absent/context" }),
    )
    .await;
    assert_eq!(gone["error"]["code"], -32002, "{gone}");
    let no_rule = rpc(
        &options,
        "resources/read",
        serde_json::json!({ "uri": format!("nzw://run/{}/issue/no.such.rule", run.as_str()) }),
    )
    .await;
    assert_eq!(no_rule["error"]["code"], -32002, "{no_rule}");
    let alien = rpc(
        &options,
        "resources/read",
        serde_json::json!({ "uri": "file:///etc/passwd" }),
    )
    .await;
    assert_eq!(alien["error"]["code"], -32602, "{alien}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_starts_the_prompts_that_name_the_tools_and_is_refused_a_prompt_that_does_not_exist()
 {
    use netzzwergenwacht::mcp::McpOptions;

    let options = McpOptions::default();
    let run = RunRef("run-9".to_owned());
    let rule = "sec.headers.csp";
    // The prompts.
    let prompts = rpc(&options, "prompts/list", serde_json::json!({})).await;
    let names: Vec<_> = prompts["result"]["prompts"]
        .as_array()
        .expect("prompts")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(names, ["explain-run", "fix-run"]);
    let fix = rpc(
        &options,
        "prompts/get",
        serde_json::json!({ "name": "fix-run", "arguments": { "run": run.as_str(), "rule": rule } }),
    )
    .await;
    let text = fix["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("text");
    assert!(
        text.contains(run.as_str()) && text.contains(rule) && text.contains("nzw_recheck"),
        "{text}"
    );
    let unknown = rpc(
        &options,
        "prompts/get",
        serde_json::json!({ "name": "nonsense" }),
    )
    .await;
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
}
