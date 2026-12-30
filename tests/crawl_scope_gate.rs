//! Acceptance test for the single same-origin crawl scope gate (`netzzwergenwacht-a7v.3.2`).
//!
//! Verifies that when seed origin `A` redirects `302` to cross-origin `B` (which
//! links to `B2` and loads `B`'s subresource `/b.js`), the crawler issues zero
//! requests to `B2` or `/b.js` under both `Adaptive` and `Rendered` strategies.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};

async fn spawn_origin_b() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let escaped = Arc::new(AtomicUsize::new(0));
    let escaped_bg = Arc::clone(&escaped);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let escaped_conn = Arc::clone(&escaped_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/b2.html" || path == "/b.js" {
                    escaped_conn.fetch_add(1, Ordering::SeqCst);
                }
                let (ct, body) = if path == "/b.js" {
                    ("application/javascript", "console.log('b');")
                } else {
                    (
                        "text/html; charset=utf-8",
                        "<!doctype html><html><head><title>Origin B</title><script src=\"/b.js\"></script></head><body><a href=\"/b2.html\">B2</a></body></html>",
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), escaped, handle)
}

async fn spawn_origin_a(redirect_to: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let location = redirect_to.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn cross_origin_redirect_never_crawls_b2_or_b_subresources() {
    for strategy in [CrawlStrategy::Adaptive, CrawlStrategy::Rendered] {
        let (origin_b, escaped_requests, server_b) = spawn_origin_b().await;
        let (origin_a, server_a) = spawn_origin_a(origin_b).await;

        let seed = AuditTarget::parse(&format!("{origin_a}/"), TargetPolicy::AllowPrivate).unwrap();
        let crawl_budget = CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_secs(5),
        };
        let exec_budget = ExecutionBudget {
            audit_timeout: Duration::from_secs(5),
            http_timeout: Duration::from_secs(2),
            ..ExecutionBudget::default()
        };

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let evidence_dir = std::env::temp_dir().join(format!(
            "nzw-crawl-scope-{strategy:?}-{}-{nanos}",
            std::process::id()
        ));
        let req = netzzwergenwacht::orchestration::ScanExecutionRequest {
            target: seed,
            crawl_budget,
            exec_budget,
            policy: TargetPolicy::AllowPrivate,
            strategy,
            rule_selection: netzzwergenwacht::analysis::RuleSelection::default(),
            use_cache: false,
            auto_instruments: false,
            browser_sample: 0,
            check_external: false,
            evidence_dir: evidence_dir.clone(),
        };

        let result = netzzwergenwacht::orchestration::execute_scan(&req).await;
        server_a.abort();
        server_b.abort();
        let _ = std::fs::remove_dir_all(&evidence_dir);

        assert_eq!(
            escaped_requests.load(Ordering::SeqCst),
            0,
            "crawler escaped to cross-origin B2 or /b.js under {strategy:?}"
        );
        assert!(result.summary.pages.len() <= 1);
    }
}
