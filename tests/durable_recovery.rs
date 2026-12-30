//! Process-level checks for durable crawl recovery.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinHandle;

use netzzwergenwacht::evidence_store::EvidenceStore;

struct TestDirectory(PathBuf);

/// Distinguishes directories created by tests running in parallel: the clock alone can
/// return the same value for two of them.
static NEXT_DIRECTORY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl TestDirectory {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after Unix epoch")
            .as_nanos();
        let sequence = NEXT_DIRECTORY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nzw-durable-recovery-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn spawn_recovery_fixture() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    JoinHandle<()>,
) {
    spawn_fixture_with_latency(Duration::ZERO).await
}

/// Serves the fixture site; `latency` slows every response so a test can interrupt a crawl
/// while it is still running.
async fn spawn_fixture_with_latency(
    latency: Duration,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let page_requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&page_requests);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let counter = std::sync::Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buffer = [0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                tokio::time::sleep(latency).await;
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/" || path.starts_with("/page/") {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }

                let body = if path == "/robots.txt" {
                    "User-agent: *\nAllow: /\n".to_owned()
                } else if path == "/" {
                    let mut links = String::new();
                    for index in 0..100 {
                        let _ = write!(links, "<a href=\"/page/{index:03}\">Page {index}</a>");
                    }
                    format!(
                        "<!doctype html><html lang=\"en\"><head><title>Index</title></head><body>{links}</body></html>"
                    )
                } else if let Some(page) = path.strip_prefix("/page/") {
                    format!(
                        "<!doctype html><html><head><title>Page {page}</title></head><body><h1>Page {page}</h1></body></html>"
                    )
                } else {
                    "not found".to_owned()
                };
                let status = if path == "/robots.txt" || path == "/" || path.starts_with("/page/") {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, page_requests, server)
}

fn scan_process(target: &str, evidence_dir: &Path, max_pages: usize) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nzw"));
    command
        .args([
            "scan",
            target,
            "--allow-private",
            "--max-pages",
            &max_pages.to_string(),
            "--max-depth",
            "1",
            "--audit-timeout-secs",
            "60",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(evidence_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn run_scan(target: &str, evidence_dir: &Path, max_pages: usize) -> serde_json::Value {
    let output = tokio::time::timeout(
        Duration::from_secs(90),
        scan_process(target, evidence_dir, max_pages).output(),
    )
    .await
    .expect("scan process should complete within test bound")
    .expect("scan process should start");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "scan execution failed with {:?}: {}\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan should emit valid JSON");
    assert!(
        report["stored_at"].is_string(),
        "scan report should confirm evidence persistence: {report}"
    );
    report
}

async fn canonical_pages_and_findings(
    store: &EvidenceStore,
) -> (Vec<(String, usize)>, Vec<(String, String, String, String)>) {
    let runs = store.runs(10).await.expect("list stored runs");
    let run = runs.first().expect("completed scan should be stored");
    let pages = store
        .pages(&run.run_id, None, 1_000)
        .await
        .expect("read stored pages")
        .into_iter()
        .map(|page| (page.url, page.depth))
        .collect();
    let findings = store
        .findings(&run.run_id, None, None, 10_000)
        .await
        .expect("read stored findings")
        .into_iter()
        .map(|finding| {
            (
                finding.page_url,
                finding.rule_id,
                format!("{:?}", finding.severity),
                finding.title,
            )
        })
        .collect();
    (pages, findings)
}

#[tokio::test]
async fn process_restart_reacquires_evidence_for_the_uninterrupted_audit() {
    let (address, page_requests, server) = spawn_recovery_fixture().await;
    let target = format!("http://{address}/");
    let directory = TestDirectory::new();
    let baseline_dir = directory.path().join("baseline");
    let recovery_dir = directory.path().join("recovery");
    std::fs::create_dir_all(&baseline_dir).expect("create baseline evidence directory");
    std::fs::create_dir_all(&recovery_dir).expect("create recovery evidence directory");

    let baseline_report = run_scan(&target, &baseline_dir, 120).await;
    assert!(
        baseline_report["coverage"]["analysed_urls"]
            .as_u64()
            .unwrap_or_default()
            >= 100,
        "baseline should analyse the entire fixture: {baseline_report}"
    );

    run_scan(&target, &recovery_dir, 12).await;
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(Some(&recovery_dir));
    let store = EvidenceStore::open(&store_path)
        .await
        .expect("open recovery evidence store");
    let checkpoint = store
        .load_checkpoint(&target)
        .await
        .expect("read partial-scan checkpoint")
        .expect("partial scan should retain recoverable crawl state");
    assert!(
        !checkpoint.frontier_entries.is_empty(),
        "checkpoint should retain pending crawl work"
    );
    drop(store);

    page_requests.store(0, std::sync::atomic::Ordering::SeqCst);
    run_scan(&target, &recovery_dir, 120).await;
    let resumed_page_requests = page_requests.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        resumed_page_requests < 101,
        "resumed scan must reconstruct staged pages instead of re-fetching all 101 (fetched {resumed_page_requests})"
    );

    let baseline_store_path =
        netzzwergenwacht::orchestration::default_evidence_db_path(Some(&baseline_dir));
    let baseline_store = EvidenceStore::open(&baseline_store_path)
        .await
        .expect("open baseline evidence store");
    let baseline = canonical_pages_and_findings(&baseline_store).await;
    let recovery_store = EvidenceStore::open(&store_path)
        .await
        .expect("open recovered evidence store");
    let recovered = canonical_pages_and_findings(&recovery_store).await;

    assert_eq!(
        baseline.0.len(),
        101,
        "uninterrupted fixture should contain seed and 100 child pages"
    );
    assert!(
        !baseline.1.is_empty(),
        "fixture should produce diagnostic findings"
    );
    assert_eq!(
        recovered, baseline,
        "recovered pages and findings should match uninterrupted audit"
    );

    server.abort();
}

/// A scan killed mid-crawl must not poison the store: the next scan completes and matches an
/// uninterrupted audit. The fixture latency keeps the crawl running for several seconds, and
/// the test asserts the process was still alive when it was killed.
#[tokio::test]
async fn forced_kill_mid_crawl_does_not_change_the_recovered_result() {
    let (address, _page_requests, server) =
        spawn_fixture_with_latency(Duration::from_millis(40)).await;
    let target = format!("http://{address}/");
    let directory = TestDirectory::new();
    let baseline_dir = directory.path().join("baseline");
    let killed_dir = directory.path().join("killed");
    std::fs::create_dir_all(&baseline_dir).expect("create baseline evidence directory");
    std::fs::create_dir_all(&killed_dir).expect("create killed evidence directory");

    run_scan(&target, &baseline_dir, 120).await;

    let mut child = scan_process(&target, &killed_dir, 120)
        .spawn()
        .expect("scan process should start");
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        child.try_wait().expect("poll the scan process").is_none(),
        "the scan finished before the kill; raise the fixture latency so the kill lands mid-crawl"
    );
    child.kill().await.expect("kill the running scan");

    run_scan(&target, &killed_dir, 120).await;

    let baseline_store = EvidenceStore::open(
        &netzzwergenwacht::orchestration::default_evidence_db_path(Some(&baseline_dir)),
    )
    .await
    .expect("open baseline evidence store");
    let killed_store = EvidenceStore::open(
        &netzzwergenwacht::orchestration::default_evidence_db_path(Some(&killed_dir)),
    )
    .await
    .expect("open recovered evidence store");
    assert_eq!(
        canonical_pages_and_findings(&killed_store).await,
        canonical_pages_and_findings(&baseline_store).await,
        "a scan resumed after a forced kill should match the uninterrupted audit"
    );
    let checkpoint = killed_store
        .load_checkpoint(&target)
        .await
        .expect("read checkpoint after recovery");
    assert!(
        checkpoint.is_none(),
        "the completed recovery run should clear the checkpoint"
    );

    server.abort();
}
