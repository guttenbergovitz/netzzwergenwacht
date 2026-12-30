use super::acquire::{
    extract_rendered_resources, extract_rendered_same_origin_links, should_render_page,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::analysis::document::DocumentObservations;
use crate::discovery::CrawlBudget;
use crate::discovery::RobotsOutcome;
use crate::domain::TargetPolicy;

/// Crawls with only an observer, the common shape for scheduler tests.
async fn crawl_concurrently(
    seed: AuditTarget,
    crawl_budget: CrawlBudget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    observer: super::super::CrawlObserver<'_>,
) -> CrawlSummary {
    run_crawl(
        super::super::CrawlRequest::new(seed, crawl_budget, exec_budget, policy)
            .with_observer(observer),
    )
    .await
}

struct Fixture {
    addr: std::net::SocketAddr,
    max_concurrent: Arc<AtomicUsize>,
    requested_paths: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn spawn_fixture() -> Fixture {
    spawn_fixture_with_robots(None).await
}

async fn spawn_fixture_with_robots(robots: Option<String>) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let current = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let requested_paths = Arc::new(std::sync::Mutex::new(Vec::new()));

    let current_task = Arc::clone(&current);
    let max_task = Arc::clone(&max_concurrent);
    let paths_task = Arc::clone(&requested_paths);
    let robots = Arc::new(robots);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let current = Arc::clone(&current_task);
            let max_seen = Arc::clone(&max_task);
            let paths = Arc::clone(&paths_task);
            let robots = Arc::clone(&robots);
            tokio::spawn(async move {
                let live = current.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(live, Ordering::SeqCst);
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                if let Ok(mut seen) = paths.lock() {
                    seen.push(path.clone());
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
                let body = if path == "/" {
                    "<html><head><title>Seed</title>\
                     <link rel=\"stylesheet\" href=\"/shared.css\">\
                     <script src=\"/app.js\"></script></head><body>\
                     <a href=\"/a\">A</a><a href=\"/a\">A again</a>\
                     <a href=\"/b\">B</a><a href=\"/c\">C</a>\
                     <img src=\"/logo.png\" alt=\"Logo\"></body></html>"
                        .to_owned()
                } else if path == "/a" {
                    // Deliberately references the same stylesheet as the seed page.
                    "<html><head><title>A</title>\
                     <link rel=\"stylesheet\" href=\"/shared.css\"></head>\
                     <body><a href=\"/\">Home</a></body></html>"
                        .to_owned()
                } else if path == "/shared.css" {
                    "body { color: #111; }".to_owned()
                } else if path == "/app.js" {
                    "window.__nzwFixture = true;".to_owned()
                } else if path == "/logo.png" {
                    "not-really-a-png-but-eight-bytes".to_owned()
                } else if path == "/sitemap.xml" {
                    String::new()
                } else if path == "/robots.txt" {
                    robots.as_deref().unwrap_or_default().to_owned()
                } else {
                    format!("<html><head><title>{path}</title></head><body>ok</body></html>")
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let content_type = if path.eq_ignore_ascii_case("/shared.css") {
                    "text/css"
                } else if path.eq_ignore_ascii_case("/app.js") {
                    "application/javascript"
                } else if path.eq_ignore_ascii_case("/logo.png") {
                    "image/png"
                } else {
                    "text/html"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: max-age=600\r\nETag: \"fixture\"\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
                current.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Fixture {
        addr,
        max_concurrent,
        requested_paths,
    }
}

#[tokio::test]
async fn concurrent_crawl_fetches_each_url_once_and_accounts_for_coverage() {
    let fixture = spawn_fixture().await;
    let seed = AuditTarget::parse(
        &format!("http://{}/", fixture.addr),
        TargetPolicy::AllowPrivate,
    )
    .unwrap();
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 8,
            max_depth: 1,
            max_duration: Duration::from_secs(20),
        },
        ExecutionBudget {
            max_concurrency: 4,
            ..ExecutionBudget::default()
        },
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    let investigated = summary
        .pages
        .iter()
        .filter(|page| page.status == PageCrawlStatus::Investigated)
        .count();
    assert_eq!(investigated, 4, "seed plus three linked pages");
    assert_eq!(summary.coverage.discovered_urls, 4);
    assert_eq!(summary.coverage.analysed_urls, 4);
    assert_eq!(summary.coverage.failed_urls, 0);
    assert!(summary.coverage.complete);
    assert!(!summary.budget_exhausted);

    // `/a` is linked twice. Link extraction deduplicates within a page, so the repeated href
    // never reaches the frontier; the page count proves it was acquired once.
    assert_eq!(
        summary
            .pages
            .iter()
            .filter(|page| page.url.as_str().ends_with("/a"))
            .count(),
        1
    );

    // Deterministic ordering regardless of completion order.
    let urls: Vec<&str> = summary.pages.iter().map(|page| page.url.as_str()).collect();
    let mut sorted = urls.clone();
    sorted.sort_unstable();
    assert_eq!(urls, sorted);

    // Proof that acquisition overlapped rather than running strictly sequentially.
    let peak = fixture.max_concurrent.load(Ordering::SeqCst);
    assert!(
        peak >= 2,
        "expected concurrent acquisitions, observed peak {peak}"
    );
}

#[tokio::test]
async fn unreadable_checkpoint_is_reported_not_treated_as_absent() {
    use std::sync::Mutex;

    let fixture = spawn_fixture().await;
    let seed = AuditTarget::parse(
        &format!("http://{}/", fixture.addr),
        TargetPolicy::AllowPrivate,
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("nzw-corrupt-cp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = crate::evidence_store::EvidenceStore::open(&dir.join("evidence.db"))
        .await
        .unwrap();
    store
        .insert_corrupt_checkpoint_for_test(seed.as_str())
        .await
        .unwrap();

    let events = Mutex::new(Vec::new());
    let record = |event| {
        if let Ok(mut seen) = events.lock() {
            seen.push(event);
        }
    };
    let _ = run_crawl(
        super::super::CrawlRequest::new(
            seed,
            CrawlBudget {
                max_pages: 1,
                max_depth: 0,
                max_duration: Duration::from_secs(20),
            },
            ExecutionBudget::default(),
            TargetPolicy::AllowPrivate,
        )
        .with_checkpoint(&store, None)
        .with_observer(&record),
    )
    .await;

    let observed = events.into_inner().unwrap_or_default();
    assert!(
        observed.iter().any(|event| matches!(
            event,
            super::super::CrawlProgressEvent::InternalError { message }
                if message.contains("failed to load crawl checkpoint")
        )),
        "a corrupt checkpoint must surface as an InternalError event"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn progress_observer_reports_discovery_and_completion_while_crawling() {
    use std::sync::Mutex;

    let fixture = spawn_fixture().await;
    let seed = AuditTarget::parse(
        &format!("http://{}/", fixture.addr),
        TargetPolicy::AllowPrivate,
    )
    .unwrap();
    let events = Mutex::new(Vec::new());
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 8,
            max_depth: 1,
            max_duration: Duration::from_secs(20),
        },
        ExecutionBudget {
            max_concurrency: 4,
            ..ExecutionBudget::default()
        },
        TargetPolicy::AllowPrivate,
        &|event| {
            if let Ok(mut seen) = events.lock() {
                seen.push(event);
            }
        },
    )
    .await;

    let observed = events.into_inner().unwrap_or_default();
    let discovered = observed
        .iter()
        .filter(|event| matches!(event, super::super::CrawlProgressEvent::Discovered { .. }))
        .count();
    let completed: Vec<(usize, usize)> = observed
        .iter()
        .filter_map(|event| match event {
            super::super::CrawlProgressEvent::PageCompleted {
                completed_pages,
                analysed_pages,
                ..
            } => Some((*completed_pages, *analysed_pages)),
            super::super::CrawlProgressEvent::Discovered { .. }
            | super::super::CrawlProgressEvent::InternalError { .. } => None,
        })
        .collect();

    assert_eq!(
        discovered, summary.coverage.discovered_urls,
        "every discovered URL is reported once"
    );
    assert_eq!(
        completed.len(),
        summary.pages.len(),
        "every page that reached a final status is reported"
    );
    assert_eq!(
        completed.iter().map(|(done, _)| *done).max(),
        Some(summary.pages.len()),
        "the last report accounts for the whole population"
    );
    assert!(
        completed.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "completed counts advance monotonically"
    );
}

#[tokio::test]
async fn shared_resources_are_acquired_once_and_reported() {
    let fixture = spawn_fixture().await;
    let seed = AuditTarget::parse(
        &format!("http://{}/", fixture.addr),
        TargetPolicy::AllowPrivate,
    )
    .unwrap();
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 8,
            max_depth: 1,
            max_duration: Duration::from_secs(20),
        },
        ExecutionBudget {
            max_concurrency: 4,
            ..ExecutionBudget::default()
        },
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    // Three distinct resources were referenced; `/shared.css` by two different pages.
    assert_eq!(summary.coverage.resources.discovered_resources, 3);
    assert_eq!(summary.coverage.resources.fetched_resources, 3);
    assert_eq!(summary.coverage.resources.failed_resources, 0);
    assert_eq!(summary.coverage.resources.skipped_resources, 0);
    assert_eq!(summary.resources.len(), 3);

    let css_requests = fixture
        .requested_paths
        .lock()
        .unwrap()
        .iter()
        .filter(|path| path.as_str() == "/shared.css")
        .count();
    assert_eq!(
        css_requests, 1,
        "a resource shared by two pages must be acquired once per crawl"
    );

    let css = summary
        .resources
        .iter()
        .find(|resource| resource.url.ends_with("/shared.css"))
        .expect("stylesheet observation");
    assert_eq!(css.kind, crate::discovery::ResourceKind::Stylesheet);
    assert_eq!(css.status, ResourceStatus::Fetched);
    assert_eq!(css.http_status, Some(200));
    assert_eq!(css.content_type.as_deref(), Some("text/css"));
    assert_eq!(css.byte_len, Some(21));
    assert_eq!(css.etag_present, Some(true));
    assert!(!css.truncated);

    // Observations are ordered by URL, so the report is stable across runs.
    let urls: Vec<&str> = summary
        .resources
        .iter()
        .map(|resource| resource.url.as_str())
        .collect();
    let mut sorted = urls.clone();
    sorted.sort_unstable();
    assert_eq!(urls, sorted);

    // The shared stylesheet is referenced from the seed and from `/a`, so the edge table must
    // record two dependents rather than one reference per acquisition.
    let dependents: Vec<&str> = summary
        .page_resources
        .iter()
        .filter(|edge| edge.resource_url.ends_with("/shared.css"))
        .map(|edge| edge.page_url.as_str())
        .collect();
    assert_eq!(dependents.len(), 2);
    assert!(dependents.iter().any(|page| page.ends_with("/a")));
}

#[tokio::test]
async fn robots_disallow_prevents_acquisition_and_is_accounted_for() {
    let fixture = spawn_fixture_with_robots(Some("User-agent: *\nDisallow: /b\n".to_owned())).await;
    let target = |path: &str| {
        AuditTarget::parse(
            &format!("http://{}{path}", fixture.addr),
            TargetPolicy::AllowPrivate,
        )
        .unwrap()
    };
    let summary = crawl_concurrently(
        target("/"),
        CrawlBudget {
            max_pages: 8,
            max_depth: 1,
            max_duration: Duration::from_secs(20),
        },
        ExecutionBudget {
            max_concurrency: 4,
            ..ExecutionBudget::default()
        },
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    assert_eq!(summary.coverage.robots, RobotsOutcome::Observed);
    assert_eq!(summary.coverage.robots_blocked_urls, 1);
    assert_eq!(
        summary
            .pages
            .iter()
            .filter(|page| page.status == PageCrawlStatus::Investigated)
            .count(),
        3,
        "the seed and the two permitted links"
    );

    // The disallowed URL must never reach the origin.
    let requested = fixture.requested_paths.lock().unwrap().clone();
    assert!(
        !requested.iter().any(|path| path == "/b"),
        "robots-disallowed path was fetched: {requested:?}"
    );
}

#[tokio::test]
async fn redirected_page_resolves_relative_links_against_final_url_and_deduplicates() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requested_paths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let paths_clone = Arc::clone(&requested_paths);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let paths = Arc::clone(&paths_clone);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                paths.lock().unwrap().push(path.clone());

                let response = match path.as_str() {
                    "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/old\">old</a><a href=\"/old-two\">old2</a></body></html>".to_owned(),
                    "/old" | "/old-two" => "HTTP/1.1 301 Moved Permanently\r\nLocation: /new/dir/\r\nConnection: close\r\n\r\n".to_owned(),
                    "/new/dir/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"rel-child\">child</a></body></html>".to_owned(),
                    "/new/dir/rel-child" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body>child page</body></html>".to_owned(),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nnot found".to_owned(),
                };
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let seed = AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 10,
            max_depth: 3,
            max_duration: Duration::from_secs(10),
        },
        ExecutionBudget {
            max_concurrency: 2,
            ..ExecutionBudget::default()
        },
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    let paths = requested_paths.lock().unwrap().clone();
    assert!(
        paths.iter().any(|p| p == "/new/dir/rel-child"),
        "expected relative link to resolve against final_url /new/dir/, got paths: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p == "/rel-child"),
        "relative link resolved against pre-redirect URL /old instead of /new/dir/: {paths:?}"
    );
    let analysed_redirects = summary
        .page_diagnostics
        .iter()
        .filter(|d| {
            (d.url.ends_with("/old") || d.url.ends_with("/old-two"))
                && (d.checks_failed > 0 || d.checks_passed > 0)
        })
        .count();
    assert_eq!(
        analysed_redirects, 1,
        "expected /new/dir/ to be analysed only once across /old and /old-two redirects"
    );
}

#[tokio::test]
async fn bfs_layer_barrier_keeps_depths_deterministic_when_seed_is_slower_than_sitemap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();

                if path == "/" {
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }

                let response = match path.as_str() {
                    "/sitemap.xml" => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nConnection: close\r\n\r\n<urlset><url><loc>http://{addr}/map</loc></url></urlset>"
                    ),
                    "/" | "/map" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/shared\">shared</a></body></html>".to_owned(),
                    "/shared" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/shared/leaf\">leaf</a></body></html>".to_owned(),
                    "/shared/leaf" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body>leaf</body></html>".to_owned(),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nnot found".to_owned(),
                };
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let seed = AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    for _ in 0..3 {
        let summary = crawl_concurrently(
            seed.clone(),
            CrawlBudget {
                max_pages: 10,
                max_depth: 2,
                max_duration: Duration::from_secs(10),
            },
            ExecutionBudget {
                max_concurrency: 4,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        let shared = summary
            .pages
            .iter()
            .find(|p| p.url.as_str().ends_with("/shared"))
            .expect("/shared should be discovered");
        assert_eq!(
            shared.depth, 1,
            "seed must assign /shared depth 1 before depth-2 tasks run"
        );
        assert!(
            summary
                .pages
                .iter()
                .any(|p| p.url.as_str().ends_with("/shared/leaf")),
            "/shared/leaf at depth 2 must always be discovered"
        );
    }
}

/// Scan must feed robots and sitemap evidence to the site-wide rules; before this was
/// wired the evidence was parsed and then discarded, so these findings never appeared.
#[tokio::test]
async fn crawl_reports_ai_crawler_block_and_foreign_sitemap_entries() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let body = match path.as_str() {
                    "/robots.txt" => "User-agent: GPTBot\nDisallow: /\n".to_owned(),
                    "/sitemap.xml" => format!(
                        "<urlset><url><loc>http://{addr}/</loc></url><url><loc>http://evil.example/x</loc></url></urlset>"
                    ),
                    "/" => "<html><body>home</body></html>".to_owned(),
                    _ => String::new(),
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let seed = AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 5,
            max_depth: 2,
            max_duration: Duration::from_secs(10),
        },
        ExecutionBudget::default(),
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    let ids: Vec<&str> = summary
        .graph_results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&"site.robots.ai_crawler_policy"), "{ids:?}");
    assert!(ids.contains(&"site.sitemap.hygiene"), "{ids:?}");
}

async fn spawn_cold_warm_test_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let if_none_match = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("if-none-match:"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_owned());

                let (status, content_type, etag, body) = match path.as_str() {
                    "/" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        Some("\"home\""),
                        "<!doctype html><html><head><title>Home</title></head><body><a href=\"/page1\">P1</a></body></html>".to_owned(),
                    ),
                    "/page1" if if_none_match.as_deref() == Some("\"p1\"") => (
                        "304 Not Modified",
                        "text/html; charset=utf-8",
                        Some("\"p1\""),
                        String::new(),
                    ),
                    "/page1" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        Some("\"p1\""),
                        "<!doctype html><html><head><title>Page 1</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><a href=\"/page2\">P2</a></body></html>".to_owned(),
                    ),
                    "/page2" if if_none_match.as_deref() == Some("\"p2\"") => (
                        "304 Not Modified",
                        "text/html; charset=utf-8",
                        Some("\"p2\""),
                        String::new(),
                    ),
                    "/page2" => (
                        "200 OK",
                        "text/html; charset=utf-8",
                        Some("\"p2\""),
                        "<!doctype html><html><head><title>Page 2</title></head><body>leaf</body></html>".to_owned(),
                    ),
                    "/app.css" => ("200 OK", "text/css", None, "body { color: #111; }".to_owned()),
                    _ => ("404 Not Found", "text/plain", None, String::new()),
                };

                let etag_line = etag.map_or_else(String::new, |tag| format!("ETag: {tag}\r\n"));
                let headers = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{etag_line}Connection: close\r\n\r\n"
                );
                let _ = sock.write_all(headers.as_bytes()).await;
                if !body.is_empty() {
                    let _ = sock.write_all(body.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn cold_and_warm_scans_rehydrate_links_resources_and_findings_on_304() {
    let addr = spawn_cold_warm_test_server().await;

    let seed = AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let crawl_budget = CrawlBudget {
        max_pages: 10,
        max_depth: 3,
        max_duration: Duration::from_secs(10),
    };
    let cold = crawl_concurrently(
        seed.clone(),
        crawl_budget,
        ExecutionBudget::default(),
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;
    assert_eq!(
        cold.pages.len(),
        3,
        "cold crawl should discover /, /page1, /page2"
    );
    assert_eq!(cold.coverage.reused_evidence_urls, 0);

    let mut known_validators = std::collections::BTreeMap::new();
    let mut prior_cache = std::collections::BTreeMap::new();
    for val in &cold.page_validators {
        known_validators.insert(
            val.url.clone(),
            crate::discovery::HttpValidators {
                etag: val.etag.clone(),
                last_modified: val.last_modified.clone(),
            },
        );
        if let Some(cached) = &val.cached_page {
            prior_cache.insert(val.url.clone(), cached.clone());
        } else if let Some(raw) = &val.preencoded_cached_page_json
            && let Some(cached) =
                crate::evidence_store::parse_cached_page_for_application(&val.url, raw)
        {
            prior_cache.insert(val.url.clone(), cached);
        }
    }

    let warm = run_crawl(
        super::super::CrawlRequest::new(
            seed,
            crawl_budget,
            ExecutionBudget::default(),
            TargetPolicy::AllowPrivate,
        )
        .with_cache(&known_validators, &prior_cache),
    )
    .await;

    assert_eq!(warm.coverage.reused_evidence_urls, 2);
    assert_eq!(
        warm.page_validators
            .iter()
            .filter(|v| v.preserve_cached_page)
            .count(),
        2
    );
    assert!(
        warm.page_validators
            .iter()
            .filter(|v| v.preserve_cached_page)
            .all(|v| v.cached_page.is_none()),
        "reused 304 pages must not clone cached_page payloads into memory"
    );
    assert_eq!(warm.pages.len(), cold.pages.len());
    assert_eq!(warm.coverage.analysed_urls, cold.coverage.analysed_urls);
    assert_eq!(warm.page_resources, cold.page_resources);
    assert_eq!(warm.analysis_totals, cold.analysis_totals);
    assert_eq!(warm.systemic_issues.len(), cold.systemic_issues.len());
}

#[test]
fn adaptive_strategy_triggers_on_spa_shell_and_extracts_rendered_links_and_resources() {
    let static_html = format!("<html><body><p>{}</p></body></html>", "word ".repeat(80));
    let static_obs = DocumentObservations::from_html(&static_html);
    assert!(!should_render_page(
        super::super::CrawlStrategy::Http,
        &static_obs,
        &static_html
    ));
    assert!(!should_render_page(
        super::super::CrawlStrategy::Adaptive,
        &static_obs,
        &static_html
    ));
    assert!(should_render_page(
        super::super::CrawlStrategy::Rendered,
        &static_obs,
        &static_html
    ));

    let spa_html =
        r#"<html><body><div id="root"></div><script src="/app.js"></script></body></html>"#;
    let spa_obs = DocumentObservations::from_html(spa_html);
    assert!(should_render_page(
        super::super::CrawlStrategy::Adaptive,
        &spa_obs,
        spa_html
    ));

    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let browser = crate::domain::BrowserEvidence {
        interactive_inventory: Some(
            serde_json::from_value(serde_json::json!({
                "elements": [
                    {
                        "node": 1,
                        "identity": { "path": null, "id": { "status": "absent" } },
                        "tag": "a",
                        "target_link": { "href_origin": "https://example.org", "href_path": "/dashboard", "same_origin": true, "fragment_only": false },
                        "safety_class": "read_only_ui_toggle",
                        "functional_kind": "navigation_menu"
                    },
                    {
                        "node": 2,
                        "identity": { "path": null, "id": { "status": "absent" } },
                        "tag": "a",
                        "target_link": { "href_origin": "https://other.example", "href_path": "/out", "same_origin": false, "fragment_only": false },
                        "safety_class": "read_only_ui_toggle",
                        "functional_kind": "navigation_menu"
                    }
                ],
                "limits": { "max_elements": 256, "discovered_elements": 2, "elements_truncated": false }
            }))
            .expect("valid inventory JSON"),
        ),
        resources: vec![crate::domain::ResourceTimingObs {
            url: "https://example.org/chunk-lazy.js".to_owned(),
            resource_type: "script".to_owned(),
            ..crate::domain::ResourceTimingObs::default()
        }],
        ..crate::domain::BrowserEvidence::default()
    };

    let links = extract_rendered_same_origin_links(&base, &browser, TargetPolicy::PublicOnly);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].as_str(), "https://example.org/dashboard");

    let res = extract_rendered_resources(&base, &browser, TargetPolicy::PublicOnly);
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].url.as_str(), "https://example.org/chunk-lazy.js");
    assert_eq!(res[0].kind, super::super::ResourceKind::Script);
}

#[test]
fn cache_fingerprint_tracks_config_and_browser_freshness_is_independent() {
    let fp_http = super::super::compute_cache_fingerprint(
        TargetPolicy::PublicOnly,
        super::super::CrawlStrategy::Http,
        2,
        64 * 1024,
    );
    let fp_rendered = super::super::compute_cache_fingerprint(
        TargetPolicy::PublicOnly,
        super::super::CrawlStrategy::Rendered,
        2,
        64 * 1024,
    );
    let fp_depth = super::super::compute_cache_fingerprint(
        TargetPolicy::PublicOnly,
        super::super::CrawlStrategy::Http,
        3,
        64 * 1024,
    );
    let fp_cap = super::super::compute_cache_fingerprint(
        TargetPolicy::PublicOnly,
        super::super::CrawlStrategy::Http,
        2,
        512,
    );
    assert_ne!(fp_http, fp_rendered);
    assert_ne!(fp_http, fp_depth);
    assert_ne!(fp_http, fp_cap);

    let mut cached = super::super::CachedPageEvidence {
        rules_version: super::super::CACHE_RULES_VERSION,
        config_fingerprint: fp_http,
        browser_captured_at_unix_secs: None,
        page_type: PageType::Article,
        links: Vec::new(),
        resources: Vec::new(),
        external_resources: 0,
        graph_input: None,
        report: None,
        http_status: Some(200),
        external_links: Vec::new(),
    };
    assert!(!super::super::has_fresh_browser_evidence(
        &cached, 3600, 10_000
    ));
    cached.browser_captured_at_unix_secs = Some(9_000);
    assert!(super::super::has_fresh_browser_evidence(
        &cached, 3600, 10_000
    ));
    assert!(!super::super::has_fresh_browser_evidence(
        &cached, 3600, 20_000
    ));
}

#[test]
fn frontier_leaves_room_to_fill_the_page_budget() {
    // Each page is linked once in a tree, so the frontier must be able to hold the whole
    // discovery wave of a large budget; a fixed 4,096 cap lost half of a 10,000-page tree.
    assert!(frontier_bound(10_000) >= 10_000);
    assert_eq!(frontier_bound(1), 32);
    assert_eq!(frontier_bound(usize::MAX), 262_144);
}

/// Most origins compress CSS and JavaScript. The resource sample must be the decoded text, or
/// every content signal reads compressed bytes: dependencies vanish and random `{`/`}` bytes look
/// like a syntax error.
#[tokio::test]
async fn compressed_stylesheets_are_inspected_as_decoded_text() {
    use std::io::Write as _;

    let css = "@import url(\"/tokens.css\");\n@font-face { font-family: Brand; src: url(\"/brand.woff2\"); font-display: swap; }\nbody { color: #111; }\n/*# sourceMappingURL=site.css.map */\n";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(css.as_bytes()).unwrap();
    let gzipped = Arc::new(encoder.finish().unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let gzipped = Arc::clone(&gzipped);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let (headers, body): (&str, Vec<u8>) = match path.as_str() {
                    "/site.css" => ("Content-Type: text/css\r\nContent-Encoding: gzip", gzipped.to_vec()),
                    "/tokens.css" => ("Content-Type: text/css", b":root { --x: 1; }".to_vec()),
                    "/brand.woff2" => ("Content-Type: font/woff2", b"wOF2".to_vec()),
                    "/site.css.map" => ("Content-Type: application/json", b"{}".to_vec()),
                    "/robots.txt" => ("Content-Type: text/plain", b"User-agent: *\nAllow: /\n".to_vec()),
                    _ => (
                        "Content-Type: text/html",
                        b"<!doctype html><html lang=\"en\"><head><title>Compressed assets</title><link rel=\"stylesheet\" href=\"/site.css\"></head><body><h1>Hi</h1></body></html>".to_vec(),
                    ),
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let seed = AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let summary = crawl_concurrently(
        seed,
        CrawlBudget {
            max_pages: 2,
            max_depth: 1,
            max_duration: Duration::from_secs(20),
        },
        ExecutionBudget::default(),
        TargetPolicy::AllowPrivate,
        &|_event| {},
    )
    .await;

    let urls: Vec<&str> = summary.resources.iter().map(|r| r.url.as_str()).collect();
    assert!(
        urls.iter().any(|u| u.ends_with("/tokens.css")),
        "the @import inside a gzipped stylesheet must be discovered: {urls:?}"
    );
    let site = summary
        .resources
        .iter()
        .find(|r| r.url.ends_with("/site.css"))
        .expect("site.css observed");
    let signals = site
        .content_signals
        .expect("text resource has content signals");
    assert!(!signals.unbalanced_braces, "decoded CSS is balanced");
    assert!(!signals.missing_font_display);
    assert!(
        signals.has_source_map_ref,
        "the trailing source map comment is in the sample"
    );
}

#[test]
fn in_crawl_scope_allows_canonical_aliases_and_rejects_downgrades_or_other_origins() {
    let seed_http = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let seed_https = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();

    assert!(super::in_crawl_scope(
        &seed_http,
        &AuditTarget::parse("https://www.example.org/about", TargetPolicy::PublicOnly).unwrap()
    ));
    assert!(!super::in_crawl_scope(
        &seed_https,
        &AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap()
    ));
    assert!(!super::in_crawl_scope(
        &seed_https,
        &AuditTarget::parse("https://evil.example/", TargetPolicy::PublicOnly).unwrap()
    ));
    assert!(!super::in_crawl_scope(
        &seed_https,
        &AuditTarget::parse("https://example.org:8443/", TargetPolicy::PublicOnly).unwrap()
    ));
}

#[test]
fn rehydrate_page_outcome_filters_cross_origin_links_and_resources() {
    let seed = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let same_link =
        AuditTarget::parse("https://example.org/docs", TargetPolicy::PublicOnly).unwrap();
    let evil_link = AuditTarget::parse("https://evil.example/x", TargetPolicy::PublicOnly).unwrap();
    let same_res =
        AuditTarget::parse("https://example.org/app.js", TargetPolicy::PublicOnly).unwrap();
    let evil_res =
        AuditTarget::parse("https://evil.example/evil.js", TargetPolicy::PublicOnly).unwrap();

    let cached = super::super::CachedPageEvidence {
        rules_version: super::super::CACHE_RULES_VERSION,
        config_fingerprint: 0,
        browser_captured_at_unix_secs: None,
        page_type: super::super::PageType::Unknown,
        http_status: Some(200),
        links: vec![same_link, evil_link],
        resources: vec![
            super::super::resources::ResourceRef {
                url: same_res,
                kind: super::super::ResourceKind::Script,
            },
            super::super::resources::ResourceRef {
                url: evil_res,
                kind: super::super::ResourceKind::Script,
            },
        ],
        external_resources: 0,
        external_links: Vec::new(),
        graph_input: None,
        report: None,
    };

    let outcome = super::acquire::rehydrate_page_outcome(seed, 0, None, None, cached);
    assert_eq!(outcome.links.len(), 1);
    assert_eq!(outcome.links[0].as_str(), "https://example.org/docs");
    assert_eq!(outcome.resources.len(), 1);
    assert_eq!(
        outcome.resources[0].url.as_str(),
        "https://example.org/app.js"
    );
}
