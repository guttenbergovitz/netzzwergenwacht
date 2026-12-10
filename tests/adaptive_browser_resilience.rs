//! The adaptive crawl must never let a hanging browser path starve the pages the
//! source crawl already found.
//!
//! Runs with `--ignored` and `NZW_CHROMIUM_BIN` pointing at a fake Chromium that never
//! offers a `DevTools` endpoint, so the harness hangs the way it does on a runner whose
//! browser cannot start:
//!
//! ```sh
//! printf '#!/bin/sh\nsleep 60\n' > /tmp/nzw-sleeper-chromium && chmod +x /tmp/nzw-sleeper-chromium
//! NZW_CHROMIUM_BIN=/tmp/nzw-sleeper-chromium cargo test --test adaptive_browser_resilience --locked -- --ignored
//! ```
//!
//! It is a separate binary so the fake binary cannot leak into other live browser tests.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::orchestration::{ScanExecutionRequest, execute_scan};

/// The home page is an SPA shell (`id="root"` triggers the browser path) that also
/// links the three standard pages, so a source crawl finds all four and a hanging
/// browser burns budget on the very first page.
const SHELL: &str = "<!doctype html><html lang=\"en\"><head><title>Shop</title><script type=\"module\" src=\"/app.js\"></script></head><body><div id=\"root\"></div><a href=\"/docs\">Docs</a><a href=\"/pricing\">Pricing</a><a href=\"/app\">App</a></body></html>";
const PAGE: &str = "<!doctype html><html lang=\"en\"><head><title>Page</title></head><body><main><h1>Page</h1></main></body></html>";

async fn spawn_shop() -> std::net::SocketAddr {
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
                let known = ["/", "/docs", "/pricing", "/app", "/robots.txt"];
                let body = match path {
                    "/" => SHELL,
                    "/docs" | "/pricing" | "/app" => PAGE,
                    "/robots.txt" => "User-agent: *\nAllow: /\n",
                    _ => "",
                };
                let status = if known.contains(&path) {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    address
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
            max_depth: 4,
            max_duration: Duration::from_secs(10),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(10),
            http_timeout: Duration::from_secs(3),
            max_redirects: 3,
            max_response_bytes: 128 * 1024,
            max_concurrency: 4,
        },
        policy: TargetPolicy::AllowPrivate,
        strategy,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: std::env::temp_dir().join(format!(
            "nzw-hang-{label}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )),
    }
}

#[tokio::test]
#[ignore = "requires Node.js and NZW_CHROMIUM_BIN pointing at a hanging fake Chromium"]
async fn adaptive_crawl_keeps_source_pages_when_the_browser_path_hangs() {
    let fake = std::env::var("NZW_CHROMIUM_BIN")
        .expect("NZW_CHROMIUM_BIN must point at the hanging fake Chromium; see the module docs");
    let contents = std::fs::read_to_string(&fake).expect("read the fake Chromium script");
    assert!(
        contents.contains("sleep"),
        "NZW_CHROMIUM_BIN ({fake}) is a real browser, not the hanging fake; the test would pass for the wrong reason"
    );

    let address = spawn_shop().await;

    let http = execute_scan(&request(address, CrawlStrategy::Http, "http")).await;
    assert_eq!(
        http.summary.pages.len(),
        4,
        "ground truth: the source crawl finds /, /docs, /pricing, /app: {:?}",
        http.summary.coverage
    );

    let adaptive = execute_scan(&request(address, CrawlStrategy::Adaptive, "adaptive")).await;
    assert_eq!(
        adaptive.summary.pages.len(),
        4,
        "a hanging browser must cost the rendered pages only, never the pages the source crawl already has: {:?}",
        adaptive.summary.coverage
    );
}
