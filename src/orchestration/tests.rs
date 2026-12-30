use tokio::io::AsyncWriteExt;

use super::*;

#[tokio::test]
async fn scan_enforces_strict_end_to_end_deadline_against_slow_server() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let req = ScanExecutionRequest {
        target,
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_millis(250),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_millis(300),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: true,
        browser_sample: 0,
        check_external: true,
        evidence_dir: std::env::temp_dir().join("nzw-orch-test"),
    };

    let result = execute_scan(&req).await;
    assert!(
        result.duration_ms < 1500,
        "expected strict end-to-end deadline, took {} ms",
        result.duration_ms
    );
}

#[tokio::test]
async fn unified_evidence_lifecycle_persists_scan_check_patrol_and_investigate() {
    let dir = std::env::temp_dir().join(format!(
        "nzw-lifecycle-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let db_path = default_evidence_db_path(Some(&dir));
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        external_links: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        user_agent_comparisons: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
    };
    let report = analysis::run_all(&snap);

    persist_audit_run(
        &db_path,
        "check-1700000000",
        &report,
        None,
        tokio::time::Instant::now() + Duration::from_secs(10),
    )
    .await
    .expect("persist check");

    let summary = CrawlSummary {
        seed: target.clone(),
        pages: Vec::new(),
        systemic_issues: Vec::new(),
        budget_exhausted: false,
        graph_results: Vec::new(),
        coverage: crate::discovery::CrawlCoverage::default(),
        resources: Vec::new(),
        page_resources: Vec::new(),
        analysis_totals: Vec::new(),
        page_diagnostics: Vec::new(),
        page_validators: Vec::new(),
        recovery_errors: Vec::new(),
        browser_sampling: None,
    };
    persist_crawl_run(
        &db_path,
        "scan-1700000001",
        target.as_str(),
        &summary,
        1_700_000_001,
        None,
        None,
    )
    .await
    .expect("persist scan");

    let store = EvidenceStore::open(&db_path).await.expect("open store");
    let runs = store.runs(10).await.expect("list runs");
    let run_ids: Vec<&str> = runs.iter().map(|r| r.run_id.as_str()).collect();
    assert!(run_ids.contains(&"check-1700000000"), "{run_ids:?}");
    assert!(run_ids.contains(&"scan-1700000001"), "{run_ids:?}");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "One fixture-and-assert scenario; splitting it would hide the setup"
)]
async fn interrupted_scan_saves_checkpoint_and_resumes_cleanly() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req_head = String::from_utf8_lossy(&buf[..n]);
                let body = if req_head.starts_with("GET /about") {
                    "<html><head><title>About</title></head><body><h1>About</h1></body></html>"
                } else if req_head.starts_with("GET /robots.txt") {
                    "User-agent: *\nAllow: /\n"
                } else {
                    "<html><head><title>Home</title></head><body><a href=\"/about\">About</a></body></html>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "nzw-resume-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let mut req = ScanExecutionRequest {
        target: target.clone(),
        crawl_budget: CrawlBudget {
            max_pages: 1,
            max_depth: 2,
            max_duration: Duration::from_secs(5),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: true,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: dir.clone(),
    };

    let first = execute_scan(&req).await;
    assert!(first.summary.budget_exhausted);

    let store = EvidenceStore::open(&default_evidence_db_path(Some(&dir)))
        .await
        .unwrap();
    let cp = store
        .load_checkpoint(target.as_str())
        .await
        .unwrap()
        .expect("interrupted scan should persist checkpoint");
    assert!(
        cp.frontier_urls.iter().any(|u| u.ends_with("/about")),
        "{:?}",
        cp.frontier_urls
    );

    req.crawl_budget.max_pages = 5;
    let resumed = execute_scan(&req).await;
    assert!(!resumed.summary.budget_exhausted);
    assert!(
        store
            .load_checkpoint(target.as_str())
            .await
            .unwrap()
            .is_some(),
        "a finished crawl must keep its checkpoint until the final run is recorded"
    );

    persist_crawl_run(
        &default_evidence_db_path(Some(&dir)),
        "scan-1700000002",
        target.as_str(),
        &resumed.summary,
        1_700_000_002,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(
        store
            .load_checkpoint(target.as_str())
            .await
            .unwrap()
            .is_none(),
        "recording the completed run should clear the checkpoint"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "One fixture-and-assert scenario; splitting it would hide the setup"
)]
async fn cold_and_warm_scan_produce_equivalent_routes_findings_and_resources() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conditional_requests = Arc::new(AtomicUsize::new(0));
    let responses_304 = Arc::new(AtomicUsize::new(0));
    let cond_srv = Arc::clone(&conditional_requests);
    let r304_srv = Arc::clone(&responses_304);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cond_req = Arc::clone(&cond_srv);
            let r304 = Arc::clone(&r304_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req_head = String::from_utf8_lossy(&buf[..n]);
                let has_inm = req_head
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));
                if has_inm {
                    cond_req.fetch_add(1, Ordering::Relaxed);
                }
                let resp = if req_head.starts_with("GET /robots.txt") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n\r\nUser-agent: *\nAllow: /\n"
                        .to_owned()
                } else if req_head.starts_with("GET /app.css") {
                    let css = "body { color: #111; }";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nETag: \"css-v1\"\r\nContent-Length: {}\r\n\r\n{css}",
                        css.len()
                    )
                } else if has_inm {
                    r304.fetch_add(1, Ordering::Relaxed);
                    "HTTP/1.1 304 Not Modified\r\nETag: \"page-v1\"\r\n\r\n".to_owned()
                } else if req_head.starts_with("GET /about") {
                    let html = "<!doctype html><html lang=\"en\"><head><title>About Us</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><h1>About</h1></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"page-v1\"\r\nContent-Length: {}\r\n\r\n{html}",
                        html.len()
                    )
                } else {
                    let html = "<!doctype html><html lang=\"en\"><head><title>Home Page</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><h1>Home</h1><a href=\"/about\">About</a></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"page-v1\"\r\nContent-Length: {}\r\n\r\n{html}",
                        html.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "nzw-cold-warm-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let req = ScanExecutionRequest {
        target: target.clone(),
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_secs(5),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: true,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: dir.clone(),
    };

    let cold = execute_scan(&req).await;
    assert_eq!(cold.summary.pages.len(), 2);
    // Every gate-eligible finding needs a stable identity for scoped waivers.
    let page_fps = cold
        .summary
        .page_diagnostics
        .iter()
        .flat_map(|d| d.findings.iter().map(|f| &f.fingerprint.0));
    let graph_fps = cold
        .summary
        .graph_results
        .iter()
        .flat_map(|a| a.findings.iter().map(|f| &f.fingerprint.0));
    let mut fps = page_fps.chain(graph_fps).peekable();
    assert!(fps.peek().is_some(), "fixture should produce findings");
    assert!(
        fps.all(|fp| !fp.is_empty()),
        "page and graph findings must carry fingerprints"
    );
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    persist_crawl_run(
        &default_evidence_db_path(Some(&dir)),
        "cold-1",
        target.as_str(),
        &cold.summary,
        now_secs,
        None,
        None,
    )
    .await
    .unwrap();

    let warm = execute_scan(&req).await;
    assert!(
        conditional_requests.load(Ordering::Relaxed) >= 1,
        "warm scan must send conditional requests"
    );
    assert!(
        responses_304.load(Ordering::Relaxed) >= 1,
        "warm scan must receive 304 Not Modified responses"
    );
    assert!(
        warm.summary.coverage.reused_evidence_urls >= 1,
        "warm scan must reuse persisted evidence: {:?}",
        warm.summary.coverage
    );
    assert_page_counts_are_consistent(&cold.summary);
    assert_page_counts_are_consistent(&warm.summary);
    let differences = crate::discovery::canonical::CanonicalCrawl::of(&cold.summary).differences(
        &crate::discovery::canonical::CanonicalCrawl::of(&warm.summary),
    );
    assert!(
        differences.is_empty(),
        "warm scan must reach the same diagnosis as the cold scan:\n{}",
        differences.join("\n")
    );
}

#[tokio::test]
async fn deadline_expiry_preserves_already_collected_partial_crawl_evidence() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /slow") {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                let body = if req.starts_with("GET /robots.txt") {
                    "User-agent: *\nAllow: /\n"
                } else {
                    "<!doctype html><html lang=\"en\"><head><title>Fast Seed</title></head><body><a href=\"/slow\">Slow</a></body></html>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let req = ScanExecutionRequest {
        target,
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_millis(400),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_millis(450),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join("nzw-partial-preserve"),
    };

    let result = execute_scan(&req).await;
    assert!(
        result.duration_ms < 1500,
        "expected bounded execution, took {} ms",
        result.duration_ms
    );
    assert!(
        result.summary.coverage.analysed_urls >= 1,
        "expected fast seed page to be preserved, got {:?}",
        result.summary.coverage
    );
    assert!(
        !result.summary.page_diagnostics.is_empty(),
        "expected preserved page diagnostics"
    );
}

#[test]
fn finalisation_headroom_is_a_tenth_capped_at_150_ms() {
    assert_eq!(
        finalisation_headroom(Duration::from_millis(500)),
        Duration::from_millis(50)
    );
    assert_eq!(
        finalisation_headroom(Duration::from_secs(60)),
        Duration::from_millis(150)
    );
}

/// The workbench sees a check through the event stream, so the shared audit must report each
/// collector it ran, and only those.
#[tokio::test]
async fn observed_check_reports_collectors_and_analysis_through_events() {
    use crate::events::{CollectorId, DiagnosticEventPayload, RunId, diagnostic_event_channel};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let body = "<!doctype html><html lang=\"en\"><head><title>Check</title></head><body><h1>Check</h1></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    let (sink, mut rx) = diagnostic_event_channel(RunId::new("check-events"));
    let req = CheckExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    };
    let execution = execute_check_observed(&req, &sink, &CancellationSignal::never()).await;
    drop(sink);
    let mut payloads = Vec::new();
    while let Some(event) = rx.recv().await {
        payloads.push(event.payload);
    }

    assert!(matches!(
        execution.snapshot.http,
        CollectorOutcome::Captured { .. }
    ));
    assert!(payloads.iter().any(|p| matches!(
        p,
        DiagnosticEventPayload::CollectionStarted {
            collector: CollectorId::Http
        }
    )));
    assert!(payloads.iter().any(|p| matches!(
        p,
        DiagnosticEventPayload::CollectionCompleted {
            collector: CollectorId::Http,
            partial: false,
            ..
        }
    )));
    assert!(
        payloads
            .iter()
            .any(|p| matches!(p, DiagnosticEventPayload::AnalysisCompleted { .. })),
        "analysis progress must reach the workbench"
    );
    assert!(
        !payloads.iter().any(|p| matches!(
            p,
            DiagnosticEventPayload::CollectionStarted {
                collector: CollectorId::Browser
            }
        )),
        "an instrument that was not requested must not appear to run"
    );
}

/// A large write must stop close to the audit deadline instead of running to completion: the
/// store answers in-process, so without explicit yield points the deadline timer never runs.
#[tokio::test]
async fn large_persistence_stops_near_the_deadline() {
    use crate::discovery::{PageCrawlStatus, PageDiagnostics, PageFinding, PageType};
    use crate::domain::{
        Confidence, EvidenceRef, EvidenceSource, FindingFingerprint, RuleId, Severity,
    };

    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let finding = |index: usize| PageFinding {
        rule_id: RuleId::new("sec.headers.csp"),
        dwarf_id: crate::brigade::DwarfId::Sicherheits,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!("Finding {index}"),
        summary: "A synthetic finding with a summary long enough to cost something.".to_owned(),
        remediation: Some("Remediate it.".to_owned()),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpHeaders,
            "header=absent",
        )],
        fingerprint: FindingFingerprint(format!("{index:016x}")),
    };
    let page_diagnostics: Vec<PageDiagnostics> = (0..4000)
        .map(|page| PageDiagnostics {
            url: format!("https://example.org/p/{page}"),
            http_status: Some(200),
            page_type: PageType::Unknown,
            status: PageCrawlStatus::Investigated,
            checks_passed: 10,
            checks_failed: 10,
            checks_skipped: 0,
            checks_unavailable: 0,
            findings: (0..10).map(finding).collect(),
            external_links: Vec::new(),
        })
        .collect();
    let summary = CrawlSummary {
        seed: target.clone(),
        pages: Vec::new(),
        systemic_issues: Vec::new(),
        budget_exhausted: false,
        graph_results: Vec::new(),
        coverage: crate::discovery::CrawlCoverage::default(),
        resources: Vec::new(),
        page_resources: Vec::new(),
        analysis_totals: Vec::new(),
        page_diagnostics,
        page_validators: Vec::new(),
        recovery_errors: Vec::new(),
        browser_sampling: None,
    };
    let dir = std::env::temp_dir().join(format!(
        "nzw-persist-deadline-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = default_evidence_db_path(Some(&dir));
    // Open once so the bounded call measures the write, not schema creation.
    drop(EvidenceStore::open(&db_path).await.unwrap());

    let budget = Duration::from_millis(50);
    let started = std::time::Instant::now();
    let outcome = persist_crawl_run(
        &db_path,
        "scan-deadline",
        target.as_str(),
        &summary,
        1_700_000_000,
        None,
        Some(tokio::time::Instant::now() + budget),
    )
    .await;
    let elapsed = started.elapsed();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(outcome, Err(PersistError::TimedOut)),
        "{outcome:?}"
    );
    assert!(
        elapsed < budget + Duration::from_millis(250),
        "persistence ran {elapsed:?} against a {budget:?} deadline"
    );
}

#[test]
fn run_deadline_leaves_the_finalisation_headroom_outside_the_work_budget() {
    for total in [
        Duration::ZERO,
        Duration::from_millis(500),
        Duration::from_secs(60),
    ] {
        let before = Instant::now();
        let deadline = RunDeadline::start(total);
        let after = Instant::now();
        assert_eq!(
            deadline.work_budget(),
            total.saturating_sub(finalisation_headroom(total)),
            "work budget for {total:?}"
        );
        assert!(deadline.absolute() >= before + total);
        assert!(deadline.absolute() <= after + total);
    }
}

/// Accepts connections and never answers, so a run against it can only end by deadline or
/// cancellation.
async fn silent_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    addr
}

fn cancel_after(delay: Duration) -> CancellationSignal {
    let (handle, signal) = CancellationSignal::channel();
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        handle.cancel();
    });
    signal
}

#[tokio::test]
async fn cancelling_a_check_stops_it_promptly_and_marks_the_evidence_skipped() {
    let addr = silent_server().await;
    let req = CheckExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(30),
            http_timeout: Duration::from_secs(30),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: std::collections::BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    };
    let started = std::time::Instant::now();
    let execution = execute_check_observed(
        &req,
        &crate::events::DiagnosticEventSink::noop(),
        &cancel_after(Duration::from_millis(100)),
    )
    .await;

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cancellation took {:?}",
        started.elapsed()
    );
    assert!(execution.cancelled);
    assert!(
        matches!(
            &execution.snapshot.http,
            CollectorOutcome::Skipped { reason } if reason == CANCELLED_REASON
        ),
        "an unfinished collector is recorded as skipped by cancellation, not as passed"
    );
}

#[tokio::test]
async fn an_uncancelled_check_reports_that_it_was_not_cancelled() {
    let req = CheckExecutionRequest {
        target: AuditTarget::parse("http://127.0.0.1:9/", TargetPolicy::AllowPrivate).unwrap(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(2),
            http_timeout: Duration::from_secs(1),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: std::collections::BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    };
    let execution = execute_check_observed(
        &req,
        &crate::events::DiagnosticEventSink::noop(),
        &CancellationSignal::never(),
    )
    .await;
    assert!(!execution.cancelled);
}

#[tokio::test]
async fn cancelling_a_scan_keeps_partial_coverage_and_says_why() {
    let addr = silent_server().await;
    let req = ScanExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap(),
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 1,
            max_duration: Duration::from_secs(30),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(30),
            http_timeout: Duration::from_secs(30),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join("nzw-orch-cancel-test"),
    };
    let started = std::time::Instant::now();
    let result =
        execute_scan_observed(&req, &|_| {}, &cancel_after(Duration::from_millis(150))).await;

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cancellation took {:?}",
        started.elapsed()
    );
    assert!(result.cancelled);
    assert!(result.summary.coverage.cancelled_by_request);
    assert!(!result.summary.coverage.deadline_reached);
    assert!(!result.summary.coverage.complete);
    assert!(
        result
            .quality_assessment
            .limitations
            .iter()
            .any(|limitation| limitation.contains("cancelled by request")),
        "the assessment states that the scan was cancelled"
    );
}

/// Serves a small two-page site with a stylesheet.
async fn small_site() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let (kind, body) = if head.starts_with("GET /robots.txt") {
                    ("text/plain", "User-agent: *\nAllow: /\n")
                } else if head.starts_with("GET /about") {
                    (
                        "text/html",
                        "<!doctype html><html lang=\"en\"><head><title>About</title></head><body><h1>About</h1></body></html>",
                    )
                } else {
                    (
                        "text/html",
                        "<!doctype html><html lang=\"en\"><head><title>Home</title></head><body><h1>Home</h1><a href=\"/about\">About</a></body></html>",
                    )
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_stored_scan_returns_the_verdicts_the_live_scan_produced() {
    let addr = small_site().await;
    let dir = std::env::temp_dir().join(format!(
        "nzw-verdicts-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let req = ScanExecutionRequest {
        target: target.clone(),
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_secs(5),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: dir.clone(),
    };
    let live = execute_scan(&req).await;
    let acceptance = crate::config::evaluate_crawl_policy(
        &live.summary,
        &crate::config::PolicyConfig::default(),
        live.deadline_exceeded,
        None,
    );

    let db_path = default_evidence_db_path(Some(&dir));
    persist_crawl_run(
        &db_path,
        "scan-verdicts",
        target.as_str(),
        &live.summary,
        1_700_000_000,
        Some(RunVerdicts {
            assessment: &live.quality_assessment,
            acceptance: Some(&acceptance),
        }),
        None,
    )
    .await
    .expect("persist scan");

    let store = EvidenceStore::open(&db_path).await.unwrap();
    let stored = store
        .run_verdicts("scan-verdicts")
        .await
        .unwrap()
        .expect("verdicts were stored with the run");
    assert_eq!(stored.assessment, live.quality_assessment);
    assert_eq!(stored.acceptance, Some(acceptance));
    let coverage = store.coverage("scan-verdicts").await.unwrap().unwrap();
    assert_eq!(coverage.deadline_reached, Some(false));
    assert_eq!(coverage.cancelled_by_request, Some(false));
}

#[tokio::test]
async fn a_scan_that_acquires_nothing_is_an_execution_error_in_every_verdict() {
    // Port 9 (discard) on loopback is closed, so the seed cannot be acquired.
    let req = ScanExecutionRequest {
        target: AuditTarget::parse("http://127.0.0.1:9/", TargetPolicy::AllowPrivate).unwrap(),
        crawl_budget: CrawlBudget {
            max_pages: 3,
            max_depth: 1,
            max_duration: Duration::from_secs(5),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(1),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join("nzw-orch-unreachable-test"),
    };
    let result = execute_scan(&req).await;
    assert_eq!(result.summary.coverage.analysed_urls, 0);
    assert_eq!(
        result.quality_assessment.overall_verdict,
        crate::analysis::assessment::DomainVerdict::ExecutionError,
        "a seed that could not be acquired is an audit fault, not merely missing evidence"
    );
    let acceptance = crate::config::evaluate_crawl_policy(
        &result.summary,
        &crate::config::PolicyConfig::default(),
        result.deadline_exceeded,
        None,
    );
    assert_eq!(acceptance.outcome, crate::config::AcceptanceOutcome::Error);
}

#[tokio::test]
async fn a_cancelled_scan_never_passes_acceptance_even_without_a_coverage_requirement() {
    let addr = silent_server().await;
    let req = ScanExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap(),
        crawl_budget: CrawlBudget {
            max_pages: 5,
            max_depth: 1,
            max_duration: Duration::from_secs(30),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(30),
            http_timeout: Duration::from_secs(30),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join("nzw-orch-cancel-acceptance-test"),
    };
    let result =
        execute_scan_observed(&req, &|_| {}, &cancel_after(Duration::from_millis(150))).await;
    assert!(result.cancelled);

    let lenient = crate::config::PolicyConfig {
        require_complete_coverage: false,
        ..crate::config::PolicyConfig::default()
    };
    let acceptance = crate::config::evaluate_crawl_policy(
        &result.summary,
        &lenient,
        result.deadline_exceeded,
        None,
    );
    assert_ne!(
        acceptance.outcome,
        crate::config::AcceptanceOutcome::Pass,
        "{:?}",
        acceptance.violations
    );
    assert!(
        acceptance
            .violations
            .iter()
            .any(|violation| violation.contains("cancelled by request"))
    );
}

/// Serves a binary tree of pages (`/p/N` links to `/p/2N+1` and `/p/2N+2`, up to `pages`), a
/// `robots.txt` that disallows `/private`, and a `/private` page that the seed links to.
async fn tree_site(pages: usize) -> std::net::SocketAddr {
    use std::fmt::Write as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let body = if path == "/robots.txt" {
                    "User-agent: *\nDisallow: /private\n".to_owned()
                } else {
                    let index: usize = path
                        .strip_prefix("/p/")
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                    let mut links = String::new();
                    if index == 0 {
                        links.push_str("<a href=\"/private\">private</a>");
                    }
                    for child in [2 * index + 1, 2 * index + 2] {
                        if child < pages {
                            let _ = write!(links, "<a href=\"/p/{child}\">c</a>");
                        }
                    }
                    format!(
                        "<!doctype html><html lang=\"en\"><head><title>Page {index}</title></head><body><h1>Page {index}</h1>{links}</body></html>"
                    )
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n{body}",
                    if path == "/robots.txt" {
                        "text/plain"
                    } else {
                        "text/html"
                    },
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

/// The relationships between a crawl's page list and its coverage counters that an interface may
/// rely on when it shows page counts.
fn assert_page_counts_are_consistent(summary: &CrawlSummary) {
    use crate::discovery::PageCrawlStatus as Status;
    let coverage = &summary.coverage;
    let count = |wanted: &[Status]| {
        summary
            .pages
            .iter()
            .filter(|page| wanted.contains(&page.status))
            .count()
    };
    let analysed = count(&[
        Status::Investigated,
        Status::PartiallyInvestigated,
        Status::ReusedEvidence,
    ]);
    let failed = count(&[Status::Unreachable]);
    let skipped = count(&[Status::SkippedBudget]);
    let unknown = count(&[Status::Unknown]);
    let excluded = count(&[Status::Excluded]);

    assert_eq!(
        coverage.discovered_urls,
        summary.pages.len() + coverage.robots_blocked_urls,
        "discovered = listed pages + pages refused by robots.txt"
    );
    assert_eq!(coverage.analysed_urls, analysed, "analysed");
    assert_eq!(coverage.failed_urls, failed, "failed");
    assert_eq!(coverage.skipped_budget_urls, skipped, "skipped by budget");
    assert_eq!(coverage.unknown_urls, unknown, "unknown");
    assert_eq!(
        summary.pages.len(),
        analysed + failed + skipped + unknown + excluded,
        "every listed page has exactly one outcome"
    );
    assert_eq!(
        coverage.fetched_urls,
        count(&[Status::Investigated, Status::PartiallyInvestigated]) + failed,
        "fetched = pages fetched afresh, whether or not they were then analysed"
    );
    assert!(
        coverage.analysed_urls <= coverage.max_pages,
        "no more pages are analysed than the page budget allows"
    );
    assert!(
        coverage.cancelled_urls <= coverage.skipped_budget_urls,
        "a cancelled acquisition is also counted as skipped"
    );
}

fn tree_scan_request(addr: std::net::SocketAddr, max_pages: usize) -> ScanExecutionRequest {
    ScanExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/p/0"), TargetPolicy::AllowPrivate)
            .unwrap(),
        crawl_budget: CrawlBudget {
            max_pages,
            max_depth: 12,
            max_duration: Duration::from_secs(20),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(20),
            http_timeout: Duration::from_secs(5),
            ..ExecutionBudget::default()
        },
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join("nzw-orch-page-counts-test"),
    }
}

#[tokio::test]
async fn a_scan_cut_by_the_page_budget_lists_every_discovered_page_with_its_outcome() {
    let addr = tree_site(200).await;
    let result = execute_scan(&tree_scan_request(addr, 20)).await;
    let coverage = &result.summary.coverage;

    assert_eq!(
        coverage.analysed_urls, 20,
        "the budget bounds analysed pages"
    );
    assert!(
        result.summary.pages.len() > coverage.max_pages,
        "the page list also holds discovered pages that were never fetched ({} listed)",
        result.summary.pages.len()
    );
    assert!(coverage.skipped_budget_urls > 0 && !coverage.complete);
    assert_eq!(
        coverage.robots_blocked_urls, 1,
        "/private is refused by robots.txt"
    );
    assert_page_counts_are_consistent(&result.summary);
}

#[tokio::test]
async fn a_scan_that_finishes_inside_its_budget_has_nothing_skipped() {
    let addr = tree_site(7).await;
    let result = execute_scan(&tree_scan_request(addr, 20)).await;

    assert_eq!(result.summary.coverage.analysed_urls, 7);
    assert_eq!(result.summary.coverage.skipped_budget_urls, 0);
    assert_eq!(result.summary.pages.len(), 7);
    assert_page_counts_are_consistent(&result.summary);
}

#[tokio::test]
async fn a_cancelled_scan_keeps_its_page_counts_consistent() {
    let addr = silent_server().await;
    let mut request = tree_scan_request(addr, 5);
    request.crawl_budget.max_duration = Duration::from_secs(30);
    request.exec_budget.audit_timeout = Duration::from_secs(30);
    request.exec_budget.http_timeout = Duration::from_secs(30);
    let result =
        execute_scan_observed(&request, &|_| {}, &cancel_after(Duration::from_millis(150))).await;

    assert!(result.cancelled);
    assert_page_counts_are_consistent(&result.summary);
}

/// A cancelled check keeps its partial report, and the report itself records the
/// cancellation, so no consumer can read the partial evidence as a verdict on the target.
#[tokio::test]
async fn a_cancelled_check_keeps_a_partial_report_marked_cancelled() {
    let (handle, signal) = crate::cancellation::CancellationSignal::channel();
    handle.cancel();
    let req = CheckExecutionRequest {
        target: AuditTarget::parse("http://127.0.0.1:9/", TargetPolicy::AllowPrivate).unwrap(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    };
    let execution =
        execute_check_observed(&req, &crate::events::DiagnosticEventSink::noop(), &signal).await;

    assert!(
        execution.cancelled,
        "the execution records the cancellation"
    );
    assert!(
        execution.report.cancelled,
        "the partial report keeps the cancellation with it"
    );
    assert!(
        !matches!(execution.report.http, CollectorOutcome::Captured { .. }),
        "the pre-cancelled run never collected HTTP evidence"
    );
    assert!(
        !crate::config::evaluate_policy(&execution.report, &crate::config::PolicyConfig::default())
            .passed,
        "a cancelled partial report must never pass acceptance"
    );
}

#[tokio::test]
async fn opt_in_user_agent_comparison_captures_divergence_and_emits_finding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let body = if req.contains("gptbot") || req.contains("googlebot") {
                "<!doctype html><html><body><main><p>Alternative crawler payload with completely different words about unrelated widgets, catalogues, maritime shipping schedules, ceramic pottery kilns, alpine botanical gardens, timber bridges, astronomical observatories, vintage typewriters, bicycle repair workshops, orchard harvests and regional railway timetables.</p></main></body></html>"
            } else {
                "<!doctype html><html><body><main><h1>Human Browser View</h1><p>Original storefront copy intended solely for interactive desktop visitors exploring seasonal apparel, leather footwear, tailored knitwear, woollen overcoats, minimalist wristwatches, canvas rucksacks, cotton scarves and artisan home furnishings.</p></main></body></html>"
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });

    let base_req = CheckExecutionRequest {
        target: AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap(),
        budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            max_redirects: 2,
            max_response_bytes: 64 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    };

    let default_exec = execute_check_observed(
        &base_req,
        &crate::events::DiagnosticEventSink::noop(),
        &CancellationSignal::never(),
    )
    .await;
    assert!(
        matches!(
            &default_exec.snapshot.user_agent_comparisons,
            CollectorOutcome::Skipped { reason } if reason.contains("--user-agent-comparison")
        ),
        "default run must keep explicit Skipped reason naming opt-in, got {:?}",
        default_exec.snapshot.user_agent_comparisons
    );

    let opted_in_req = CheckExecutionRequest {
        user_agent_comparison: true,
        ..base_req
    };
    let exec = execute_check_observed(
        &opted_in_req,
        &crate::events::DiagnosticEventSink::noop(),
        &CancellationSignal::never(),
    )
    .await;
    match &exec.snapshot.user_agent_comparisons {
        CollectorOutcome::Captured { data } => {
            assert_eq!(data.len(), DEFAULT_USER_AGENT_COMPARISON_PROFILES.len());
            assert!(
                data.iter().any(|c| c.cloaking_suspected),
                "expected divergent UA response to flag cloaking_suspected: {data:?}"
            );
        }
        other => panic!("expected Captured user_agent_comparisons, got {other:?}"),
    }
    let has_ua_finding = exec
        .report
        .analysers
        .iter()
        .flat_map(|a| &a.findings)
        .any(|f| f.title == "Responses differ across declared user-agent profiles");
    assert!(has_ua_finding, "expected ADR 0035 UA divergence finding");
}
