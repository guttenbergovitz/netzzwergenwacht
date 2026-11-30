//! The workbench and the CLI must reach the same diagnosis for the same site, because both run
//! the shared engine in `orchestration`. This guards against a front end growing its own
//! collection, scheduling or analysis path again.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::discovery::canonical::CanonicalCrawl;
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::events::{DiagnosticEventSink, DiagnosticRunMode};
use netzzwergenwacht::orchestration::{
    CheckExecutionRequest, ScanExecutionRequest, execute_check, execute_scan,
};
use netzzwergenwacht::tui::{RunLaunchSpec, execute_diagnostic_run};

async fn spawn_site() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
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
                        "<!doctype html><html lang=\"en\"><head><title>Home Page</title></head><body><h1>Home</h1><a href=\"/about\">About</a></body></html>"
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

fn evidence_dir(label: &str) -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "nzw-shared-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create evidence directory");
    path
}

fn budget() -> ExecutionBudget {
    ExecutionBudget {
        audit_timeout: Duration::from_secs(10),
        http_timeout: Duration::from_secs(2),
        max_redirects: 3,
        max_response_bytes: 64 * 1024,
        max_concurrency: 2,
    }
}

fn spec(target: AuditTarget, mode: DiagnosticRunMode, dir: std::path::PathBuf) -> RunLaunchSpec {
    RunLaunchSpec {
        target,
        mode,
        enable_browser: false,
        enable_axe: false,
        enable_lighthouse: false,
        provider: netzzwergenwacht::config::ProviderKind::OpenAi,
        model: String::new(),
        evidence_dir: dir,
        max_pages: 10,
        max_depth: 2,
    }
}

#[tokio::test]
async fn workbench_scan_reaches_the_cli_scan_diagnosis() {
    let address = spawn_site().await;
    let target = AuditTarget::parse(&format!("http://{address}/"), TargetPolicy::AllowPrivate)
        .expect("fixture target");

    let cli = execute_scan(&ScanExecutionRequest {
        target: target.clone(),
        crawl_budget: CrawlBudget {
            max_pages: 10,
            max_depth: 2,
            max_duration: budget().audit_timeout,
        },
        exec_budget: budget(),
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: evidence_dir("cli"),
    })
    .await;

    let workbench = Box::pin(execute_diagnostic_run(
        spec(
            target,
            DiagnosticRunMode::ReconnaissanceCrawl,
            evidence_dir("tui"),
        ),
        TargetPolicy::AllowPrivate,
        budget(),
        String::new(),
        DiagnosticEventSink::noop(),
    ))
    .await
    .expect("workbench scan");
    let workbench_summary = workbench
        .crawl_summary
        .expect("a reconnaissance run yields a crawl summary");

    let differences =
        CanonicalCrawl::of(&cli.summary).differences(&CanonicalCrawl::of(&workbench_summary));
    assert!(
        differences.is_empty(),
        "workbench and CLI scans diverged:\n{}",
        differences.join("\n")
    );
}

#[tokio::test]
async fn workbench_check_reaches_the_cli_check_findings() {
    let address = spawn_site().await;
    let target = AuditTarget::parse(&format!("http://{address}/"), TargetPolicy::AllowPrivate)
        .expect("fixture target");

    let cli = execute_check(&CheckExecutionRequest {
        target: target.clone(),
        budget: budget(),
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: std::collections::BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
    })
    .await;
    let workbench = Box::pin(execute_diagnostic_run(
        spec(
            target,
            DiagnosticRunMode::DeterministicCheck,
            evidence_dir("tui-check"),
        ),
        TargetPolicy::AllowPrivate,
        budget(),
        String::new(),
        DiagnosticEventSink::noop(),
    ))
    .await
    .expect("workbench check")
    .audit_report
    .expect("a check yields an audit report");

    let identities = |report: &netzzwergenwacht::analysis::AuditReport| {
        report
            .analysers
            .iter()
            .flat_map(|a| {
                a.findings.iter().map(|f| {
                    (
                        f.rule_id.as_str().to_owned(),
                        f.fingerprint.0.clone(),
                        f.severity,
                    )
                })
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert!(
        !identities(&cli).is_empty(),
        "the fixture should produce findings"
    );
    assert_eq!(identities(&cli), identities(&workbench));
    assert_eq!(cli.summary, workbench.summary);
}
