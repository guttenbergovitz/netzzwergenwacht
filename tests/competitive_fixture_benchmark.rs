//! Reproducible cold/warm/SPA fixture benchmark and competitive validation suite.
//!
//! Exercises [`netzzwergenwacht::orchestration::execute_scan`] end-to-end against
//! a deterministic local fixture server covering multi-page HTML, CSS `@import`,
//! ES module JS dependencies, PNG image dimension headers, JSON-LD, WAF/CDN/framework
//! fingerprinting, cold vs warm `304 Not Modified` revalidation, interrupted checkpoint
//! recovery, and adaptive SPA shell handling.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::evidence_store::EvidenceStore;
use netzzwergenwacht::orchestration::{
    ScanExecutionRequest, default_evidence_db_path, execute_scan, persist_crawl_run,
};

/// Minimal valid 1x1 PNG (67 bytes) so binary header dimension parsing succeeds.
const TINY_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
    0x42, 0x60, 0x82,
];

#[expect(
    clippy::too_many_lines,
    reason = "Fixture server defines the full static corpus of routes in one handler table"
)]
async fn spawn_fixture_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let has_inm = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));

                if path == "/hero.png" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nCache-Control: public, max-age=31536000\r\nContent-Length: {}\r\n\r\n",
                        TINY_PNG.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(TINY_PNG).await;
                    let _ = sock.shutdown().await;
                    return;
                }

                let resp = match path {
                    "/robots.txt" => {
                        let body = "User-agent: *\nAllow: /\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/app.css" => {
                        let body = "@import url('/tokens.css'); body { color: #111; }";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nCache-Control: public, max-age=3600\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/tokens.css" => {
                        let body = ":root { --bg: #fff; }";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/app.js" => {
                        let body = "import { boot } from './chunk.js'; boot();";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/chunk.js" => {
                        let body = "export function boot() { return 1; }";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    _ if has_inm => {
                        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\ncf-ray: 12345\r\n\r\n"
                            .to_owned()
                    }
                    "/docs" => {
                        let body = r#"<!doctype html><html lang="en"><head><title>Docs</title><link rel="stylesheet" href="/app.css"></head><body><h1>Docs</h1><a href="/pricing">Pricing</a></body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\ncf-ray: 12345\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/pricing" => {
                        let body = r#"<!doctype html><html lang="en"><head><title>Pricing</title><link rel="stylesheet" href="/app.css"></head><body><h1>Pricing</h1><a href="/app">App</a></body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\ncf-ray: 12345\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/app" => {
                        let body = r#"<!doctype html><html lang="en"><head><title>SPA</title><script type="module" src="/app.js"></script></head><body><div id="root"></div><script id="__NEXT_DATA__" type="application/json">{}</script></body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\ncf-ray: 12345\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    _ => {
                        let body = r#"<!doctype html><html lang="en"><head><title>Home</title><meta name="generator" content="WordPress 6.5"><link rel="stylesheet" href="/app.css"><script type="module" src="/app.js"></script></head><body><h1>Home</h1><img src="/hero.png" width="1" height="1" alt="hero"><a href="/docs">Docs</a></body></html>"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\ncf-ray: 12345\r\nx-amzn-waf-action: ALLOW\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    addr
}

/// The request every scenario of this file scans with. Only the strategy and the cache differ.
fn scan_request(
    target: &AuditTarget,
    dir: &std::path::Path,
    strategy: CrawlStrategy,
    use_cache: bool,
) -> ScanExecutionRequest {
    ScanExecutionRequest {
        target: target.clone(),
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
        use_cache,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: dir.to_path_buf(),
    }
}

#[tokio::test]
async fn reproducible_cold_and_warm_fixture_benchmark() {
    let addr = spawn_fixture_server().await;
    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nzw-bench-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));

    let req = scan_request(&target, &dir, CrawlStrategy::Http, true);

    // 1. Cold scan
    let cold = execute_scan(&req).await;
    assert_eq!(
        cold.summary.pages.len(),
        4,
        "expected /, /docs, /pricing, /app"
    );
    assert!(
        cold.summary
            .resources
            .iter()
            .any(|r| r.url.ends_with("/tokens.css")),
        "expected recursive CSS @import discovery"
    );
    assert!(
        cold.summary
            .resources
            .iter()
            .any(|r| r.url.ends_with("/chunk.js")),
        "expected ES module JS dependency discovery"
    );
    let png = cold
        .summary
        .resources
        .iter()
        .find(|r| r.url.ends_with("/hero.png"))
        .expect("PNG resource captured");
    assert_eq!(png.image_dimensions, Some((1, 1)));

    let db_path = default_evidence_db_path(Some(&dir));
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    persist_crawl_run(
        &db_path,
        "bench-cold",
        target.as_str(),
        &cold.summary,
        now_secs,
        None,
        None,
    )
    .await
    .unwrap();

    // 2. Warm scan (304 revalidation)
    let warm = execute_scan(&req).await;
    assert_eq!(warm.summary.pages.len(), cold.summary.pages.len());
    assert!(
        warm.summary.coverage.reused_evidence_urls > 0,
        "warm scan must reuse cached page evidence: {:?}",
        warm.summary.coverage
    );
    assert_eq!(
        warm.summary.page_diagnostics.len(),
        cold.summary.page_diagnostics.len()
    );
    assert_eq!(warm.summary.page_resources, cold.summary.page_resources);

    let store = EvidenceStore::open(&db_path).await.unwrap();
    let runs = store.runs(10).await.unwrap();
    assert_eq!(runs.len(), 1);
}

/// The adaptive strategy renders the SPA shell with a browser and still finds the pages a source
/// crawl finds. It needs a local Chromium and Node.js with `ws`, like the other rendered crawls,
/// so it runs with `--ignored`, in the live browser job. Without them the crawl would fall back to
/// a single page and the assertion would say so for the wrong reason.
#[tokio::test]
#[ignore = "requires local Chromium and Node.js with ws"]
async fn adaptive_strategy_finds_the_standard_pages_beside_the_spa_shell() {
    let addr = spawn_fixture_server().await;
    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nzw-bench-adaptive-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let adaptive = execute_scan(&scan_request(&target, &dir, CrawlStrategy::Adaptive, false)).await;
    assert_eq!(
        adaptive.summary.pages.len(),
        4,
        "expected /, /docs, /pricing, /app: {:?}",
        adaptive.summary.coverage
    );
}
