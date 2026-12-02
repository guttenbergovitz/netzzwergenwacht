//! Rendered crawling must find what only exists after JavaScript runs.
//!
//! The fixture's home page is an SPA shell: the link to `/deep` is inserted by a script, so a
//! source-only crawl cannot see it. These tests need a local Chromium and Node.js with `ws`,
//! like the other live browser tests, and run with `--ignored`.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::discovery::canonical::{CanonicalCrawl, without_timing_findings};
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy, CrawlSummary};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::orchestration::{
    ScanExecutionRequest, default_evidence_db_path, execute_scan, persist_crawl_run,
};

const SHELL: &str = "<!doctype html><html lang=\"en\"><head><title>Client App</title></head><body><div id=\"root\"></div><script>document.getElementById('root').innerHTML = '<h1>Welcome to the client application</h1><p>Everything here is rendered by script.</p><a href=\"/deep\">Deep page</a>';</script></body></html>";
const DEEP: &str = "<!doctype html><html lang=\"en\"><head><title>Deep Page</title></head><body><main><h1>Deep</h1><p>Only reachable through a rendered link.</p></main></body></html>";

async fn spawn_spa() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, kind, body) = match path {
                    "/" => ("200 OK", "text/html", SHELL),
                    "/deep" => ("200 OK", "text/html", DEEP),
                    "/robots.txt" => ("200 OK", "text/plain", "User-agent: *\nAllow: /\n"),
                    _ => ("404 Not Found", "text/plain", ""),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}; charset=utf-8\r\nETag: \"{}\"\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len(),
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
        "nzw-spa-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create evidence directory");
    path
}

fn request(
    address: std::net::SocketAddr,
    strategy: CrawlStrategy,
    label: &str,
) -> ScanExecutionRequest {
    ScanExecutionRequest {
        target: AuditTarget::parse(&format!("http://{address}/"), TargetPolicy::AllowPrivate)
            .expect("fixture target"),
        crawl_budget: CrawlBudget {
            max_pages: 10,
            max_depth: 2,
            max_duration: Duration::from_secs(45),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(45),
            http_timeout: Duration::from_secs(5),
            max_redirects: 3,
            max_response_bytes: 128 * 1024,
            max_concurrency: 2,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: evidence_dir(label),
    }
}

fn page_paths(summary: &CrawlSummary) -> BTreeSet<String> {
    summary
        .pages
        .iter()
        .map(|page| {
            url::Url::parse(page.url.as_str())
                .map_or_else(|_| String::new(), |u| u.path().to_owned())
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires local Chromium and Node.js with ws"]
async fn source_crawl_misses_script_links_that_rendered_and_adaptive_crawls_find() {
    let address = spawn_spa().await;

    let http = execute_scan(&request(address, CrawlStrategy::Http, "http")).await;
    assert_eq!(
        page_paths(&http.summary),
        BTreeSet::from(["/".to_owned()]),
        "a source-only crawl cannot see the script-inserted link"
    );

    for strategy in [CrawlStrategy::Rendered, CrawlStrategy::Adaptive] {
        let rendered = execute_scan(&request(address, strategy, "rendered")).await;
        assert_eq!(
            page_paths(&rendered.summary),
            BTreeSet::from(["/".to_owned(), "/deep".to_owned()]),
            "{strategy:?} crawl should follow the rendered link: {:?}",
            rendered.summary.coverage
        );
        assert!(
            rendered.summary.coverage.complete,
            "{strategy:?} crawl of a two-page site should be complete: {:?}",
            rendered.summary.coverage
        );
    }
}

#[tokio::test]
#[ignore = "requires local Chromium and Node.js with ws"]
async fn rendered_crawl_with_cache_reaches_the_cold_diagnosis() {
    let address = spawn_spa().await;
    let mut warm = request(address, CrawlStrategy::Rendered, "warm");
    warm.use_cache = true;

    let first = execute_scan(&warm).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    persist_crawl_run(
        &default_evidence_db_path(Some(&warm.evidence_dir)),
        "spa-first",
        warm.target.as_str(),
        &first.summary,
        now,
        None,
        None,
    )
    .await
    .expect("record first rendered scan");

    let second = execute_scan(&warm).await;
    assert!(
        second.summary.coverage.reused_evidence_urls >= 1,
        "the second rendered crawl should reuse fresh browser evidence: {:?}",
        second.summary.coverage
    );
    let cold = execute_scan(&request(address, CrawlStrategy::Rendered, "cold")).await;
    // Long tasks and similar wall-clock measurements differ between any two browser runs.
    let differences = CanonicalCrawl::of(&without_timing_findings(&cold.summary)).differences(
        &CanonicalCrawl::of(&without_timing_findings(&second.summary)),
    );
    assert!(
        differences.is_empty(),
        "cache-assisted rendered crawl diverged from a cold rendered crawl:\n{}",
        differences.join("\n")
    );
}
