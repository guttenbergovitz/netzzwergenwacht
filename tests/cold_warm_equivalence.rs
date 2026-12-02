//! A scan that reuses cached evidence must reach the same diagnosis as a cold scan of the site
//! as it is *now*.
//!
//! Every scenario runs a cold scan of version 1 of a small fixture site and records it, changes
//! the site (or the cache, or the scan settings), then runs a cache-enabled scan. That result is
//! compared, through [`CanonicalCrawl`], with a cold scan of the changed site in a fresh store.
//! A cache may save work; it must never preserve a stale or missing conclusion.
//!
//! The fixture is an honest origin: its `ETag` is derived from the body and headers, so any
//! change it makes is visible to conditional requests, and it announces `Connection: close`
//! because it closes every connection after one response. An origin that keeps an `ETag` while
//! changing content is out of scope; no client can detect that without downloading.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::discovery::canonical::CanonicalCrawl;
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy, CrawlSummary};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::orchestration::{
    ScanExecutionRequest, default_evidence_db_path, execute_scan, persist_crawl_run,
};

/// One response the fixture can serve.
#[derive(Clone)]
enum Route {
    Page {
        content_type: &'static str,
        body: String,
        headers: Vec<(&'static str, &'static str)>,
    },
    Redirect(&'static str),
}

type Site = BTreeMap<&'static str, Route>;

fn html(title: &str, body: &str) -> Route {
    Route::Page {
        content_type: "text/html",
        body: format!(
            "<!doctype html><html lang=\"en\"><head><title>{title}</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body>{body}</body></html>"
        ),
        headers: Vec::new(),
    }
}

fn version_one() -> Site {
    let mut site = Site::new();
    site.insert(
        "/",
        html(
            "Home Page",
            "<h1>Home</h1><a href=\"/about\">About</a><a href=\"/team\">Team</a>",
        ),
    );
    site.insert("/about", html("About Us", "<h1>About</h1>"));
    site.insert("/team", html("Our Team", "<h1>Team</h1>"));
    site.insert(
        "/app.css",
        Route::Page {
            content_type: "text/css",
            body: "body { color: #111; }".to_owned(),
            headers: Vec::new(),
        },
    );
    site.insert(
        "/robots.txt",
        Route::Page {
            content_type: "text/plain",
            body: "User-agent: *\nAllow: /\n".to_owned(),
            headers: Vec::new(),
        },
    );
    site
}

/// FNV-1a over the representation, so the validator changes whenever the response does.
fn etag(route: &Route) -> String {
    let Route::Page {
        content_type,
        body,
        headers,
    } = route
    else {
        return String::new();
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(content_type.as_bytes());
    feed(body.as_bytes());
    for (name, value) in headers {
        feed(name.as_bytes());
        feed(value.as_bytes());
    }
    format!("\"{hash:016x}\"")
}

struct Fixture {
    address: std::net::SocketAddr,
    site: Arc<Mutex<Site>>,
    not_modified: Arc<AtomicUsize>,
}

impl Fixture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let address = listener.local_addr().expect("fixture address");
        let site = Arc::new(Mutex::new(version_one()));
        let not_modified = Arc::new(AtomicUsize::new(0));
        let (served_site, served_304) = (Arc::clone(&site), Arc::clone(&not_modified));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let site = Arc::clone(&served_site);
                let not_modified = Arc::clone(&served_304);
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let response = respond(&request, &site, &not_modified);
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self {
            address,
            site,
            not_modified,
        }
    }

    fn target(&self) -> AuditTarget {
        AuditTarget::parse(
            &format!("http://{}/", self.address),
            TargetPolicy::AllowPrivate,
        )
        .expect("fixture target")
    }

    fn change(&self, edit: impl FnOnce(&mut Site)) {
        edit(&mut self.site.lock().expect("fixture site lock"));
    }
}

fn respond(request: &str, site: &Mutex<Site>, not_modified: &AtomicUsize) -> String {
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let if_none_match = request.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("if-none-match")
            .then(|| value.trim().to_owned())
    });
    let route = site.lock().ok().and_then(|site| site.get(path).cloned());
    match route {
        None => {
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_owned()
        }
        Some(Route::Redirect(location)) => {
            format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            )
        }
        Some(route @ Route::Page { .. }) => {
            let tag = etag(&route);
            if if_none_match.as_deref() == Some(tag.as_str()) {
                not_modified.fetch_add(1, Ordering::Relaxed);
                return format!(
                    "HTTP/1.1 304 Not Modified\r\nETag: {tag}\r\nConnection: close\r\n\r\n"
                );
            }
            let Route::Page {
                content_type,
                body,
                headers,
            } = route
            else {
                unreachable!("matched as a page above");
            };
            let extra: String = headers
                .iter()
                .fold(String::new(), |mut out, (name, value)| {
                    out.push_str(name);
                    out.push_str(": ");
                    out.push_str(value);
                    out.push_str("\r\n");
                    out
                });
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nETag: {tag}\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        }
    }
}

struct Store(PathBuf);

impl Store {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "nzw-cold-warm-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create evidence directory");
        Self(path)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request(target: AuditTarget, store: &Store, max_pages: usize) -> ScanExecutionRequest {
    ScanExecutionRequest {
        target,
        crawl_budget: CrawlBudget {
            max_pages,
            max_depth: 2,
            max_duration: Duration::from_secs(10),
        },
        exec_budget: ExecutionBudget {
            audit_timeout: Duration::from_secs(10),
            http_timeout: Duration::from_secs(2),
            max_redirects: 3,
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
        evidence_dir: store.0.clone(),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn record(store: &Store, target: &AuditTarget, summary: &CrawlSummary, at: u64) {
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let run_id = format!("run-{}", RUN.fetch_add(1, Ordering::Relaxed));
    persist_crawl_run(
        &default_evidence_db_path(Some(&store.0)),
        &run_id,
        target.as_str(),
        summary,
        at,
        None,
        None,
    )
    .await
    .expect("record scan");
}

/// Runs the scenario's warm scan and a cold reference scan of the same site state, and asserts
/// that both reach the same diagnosis. Returns how many `304` responses the warm scan received
/// and the reference diagnosis.
async fn assert_warm_matches_cold(
    fixture: &Fixture,
    warm_request: &ScanExecutionRequest,
) -> (usize, CanonicalCrawl) {
    let before = fixture.not_modified.load(Ordering::Relaxed);
    let warm = execute_scan(warm_request).await;
    let reused = fixture.not_modified.load(Ordering::Relaxed) - before;

    let cold_store = Store::new("reference");
    let cold_request = ScanExecutionRequest {
        evidence_dir: cold_store.0.clone(),
        use_cache: false,
        ..warm_request.clone()
    };
    let cold = CanonicalCrawl::of(&execute_scan(&cold_request).await.summary);

    let differences = cold.differences(&CanonicalCrawl::of(&warm.summary));
    assert!(
        differences.is_empty(),
        "cache-assisted scan diverged from a cold scan of the same site:\n{}",
        differences.join("\n")
    );
    (reused, cold)
}

/// Records a cold scan of version 1 in `store`, applies `change`, and returns the version 1
/// diagnosis.
async fn prime(
    fixture: &Fixture,
    store: &Store,
    max_pages: usize,
    change: impl FnOnce(&mut Site),
) -> CanonicalCrawl {
    let first = execute_scan(&request(fixture.target(), store, max_pages)).await;
    record(store, &fixture.target(), &first.summary, now_secs()).await;
    fixture.change(change);
    CanonicalCrawl::of(&first.summary)
}

/// A change scenario is only meaningful if the change alters the diagnosis.
fn assert_diagnosis_changed(before: &CanonicalCrawl, after: &CanonicalCrawl) {
    assert!(
        !before.differences(after).is_empty(),
        "the scenario's change did not alter the diagnosis, so it proves nothing"
    );
}

#[tokio::test]
async fn unchanged_site_reuses_evidence_without_changing_the_diagnosis() {
    let fixture = Fixture::start().await;
    let store = Store::new("unchanged");
    prime(&fixture, &store, 10, |_| {}).await;
    let (reused, _) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert!(
        reused >= 1,
        "an unchanged site should be revalidated with 304s"
    );
}

#[tokio::test]
async fn changed_html_is_reacquired() {
    let fixture = Fixture::start().await;
    let store = Store::new("html");
    let before = prime(&fixture, &store, 10, |site| {
        site.insert(
            "/about",
            html("About", "<h1>About</h1><img src=\"/x.png\">"),
        );
    })
    .await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn changed_headers_are_reacquired() {
    let fixture = Fixture::start().await;
    let store = Store::new("headers");
    let before = prime(&fixture, &store, 10, |site| {
        if let Some(Route::Page { headers, .. }) = site.get_mut("/team") {
            headers.push(("Content-Security-Policy", "default-src 'self'"));
            headers.push(("X-Content-Type-Options", "nosniff"));
        }
    })
    .await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn changed_shared_resource_is_reacquired() {
    let fixture = Fixture::start().await;
    let store = Store::new("resource");
    let before = prime(&fixture, &store, 10, |site| {
        site.insert(
            "/app.css",
            Route::Page {
                content_type: "text/css",
                body: "body { color: #111; } @import url(\"/missing.css\");".to_owned(),
                headers: Vec::new(),
            },
        );
    })
    .await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn new_redirect_is_followed() {
    let fixture = Fixture::start().await;
    let store = Store::new("redirect");
    let before = prime(&fixture, &store, 10, |site| {
        site.insert("/about", Route::Redirect("/about-us"));
        site.insert("/about-us", html("About Us", "<h1>About us</h1>"));
    })
    .await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn removed_page_is_not_resurrected_from_cache() {
    let fixture = Fixture::start().await;
    let store = Store::new("removed");
    let before = prime(&fixture, &store, 10, |site| {
        site.remove("/team");
    })
    .await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn changed_rule_selection_is_applied_to_reused_evidence() {
    let fixture = Fixture::start().await;
    let store = Store::new("rules");
    let before = prime(&fixture, &store, 10, |_| {}).await;
    let mut warm = request(fixture.target(), &store, 10);
    warm.rule_selection.exclude.extend([
        "such.meta.description".to_owned(),
        "sec.headers.csp".to_owned(),
    ]);
    let (_, after) = assert_warm_matches_cold(&fixture, &warm).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn changed_page_budget_is_honoured() {
    let fixture = Fixture::start().await;
    let store = Store::new("budget");
    let before = prime(&fixture, &store, 10, |_| {}).await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 2)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn partial_cache_is_completed() {
    let fixture = Fixture::start().await;
    let store = Store::new("partial");
    let before = prime(&fixture, &store, 1, |_| {}).await;
    let (_, after) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_diagnosis_changed(&before, &after);
}

#[tokio::test]
async fn expired_cache_is_not_reused() {
    let fixture = Fixture::start().await;
    let store = Store::new("expired");
    let first = execute_scan(&request(fixture.target(), &store, 10)).await;
    record(
        &store,
        &fixture.target(),
        &first.summary,
        now_secs() - 2 * 86_400,
    )
    .await;
    let (reused, _) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_eq!(
        reused, 0,
        "evidence older than the cache window must not be revalidated"
    );
}

#[tokio::test]
async fn corrupt_cache_falls_back_to_a_cold_scan() {
    let fixture = Fixture::start().await;
    let store = Store::new("corrupt");
    std::fs::write(
        default_evidence_db_path(Some(&store.0)),
        b"this is not a database",
    )
    .expect("write corrupt store");
    let (reused, _) =
        assert_warm_matches_cold(&fixture, &request(fixture.target(), &store, 10)).await;
    assert_eq!(reused, 0);
}

#[tokio::test]
async fn changed_response_size_cap_is_applied() {
    let fixture = Fixture::start().await;
    let store = Store::new("size-cap");
    let before = prime(&fixture, &store, 10, |site| {
        // Large enough that a small cap truncates it.
        site.insert("/team", html("Our Team", &"<p>member</p>".repeat(400)));
    })
    .await;
    let first_after_change = execute_scan(&request(fixture.target(), &store, 10)).await;
    record(
        &store,
        &fixture.target(),
        &first_after_change.summary,
        now_secs(),
    )
    .await;
    let mut capped = request(fixture.target(), &store, 10);
    capped.exec_budget.max_response_bytes = 512;
    let (_, after) = assert_warm_matches_cold(&fixture, &capped).await;
    assert_diagnosis_changed(&before, &after);
}
