//! End-to-end CLI acceptance gate integration tests for `nzw scan`.
//!
//! Spawns the compiled `nzw` binary against a controlled local HTTP fixture and
//! verifies that CLI exit codes and JSON `acceptance.outcome` agree across:
//! - passing scans,
//! - confirmed critical defects,
//! - incomplete coverage under `require_complete_coverage = true`,
//! - active scoped waivers vs expired waivers.

use std::fmt::Write as _;
use std::process::Command;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_gate_fixture() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = if path == "/robots.txt" {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n\r\nUser-agent: *\nAllow: /\n"
                        .to_owned()
                } else if path == "/secret" {
                    let fake_key = ["sk", "_live_", "TESTONLY1234567890abcdef"].concat();
                    let body = format!(
                        "<!doctype html><html lang=\"en\"><head><title>Secret</title></head><body>{fake_key}</body></html>"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else if path == "/many" {
                    let mut links = String::new();
                    for index in 0..12 {
                        let _ = write!(links, "<a href=\"/page/{index:02}\">Page {index}</a>");
                    }
                    let body = format!(
                        "<!doctype html><html lang=\"en\"><head><title>Many</title></head><body>{links}</body></html>"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else if path.starts_with("/page/") {
                    let body = format!(
                        "<!doctype html><html><head><title>{path}</title></head><body><p>{path}</p></body></html>"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else if path == "/second" {
                    let body = "<!doctype html><html lang=\"en\"><head><title>Second</title></head><body><h1>Second</h1></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = "<!doctype html><html lang=\"en\"><head><title>Clean</title></head><body><h1>Clean</h1><a href=\"/second\">Second</a></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    addr
}

fn nzw_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nzw")
}

async fn spawn_slow_fixture(
    delay: Duration,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = [0; 2048];
                let _ = socket.read(&mut request).await;
                tokio::time::sleep(delay).await;
                let body =
                    "<!doctype html><html lang=\"en\"><title>Slow</title><body>ok</body></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (address, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "One end-to-end CLI scenario exercises coverage, waiver and domain gates against one fixture"
)]
async fn cli_scan_enforces_domain_wide_gates_coverage_and_waivers() {
    let addr = spawn_gate_fixture().await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-gate-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let evidence_dir = tmp.join("evidence");

    // 1. Clean complete scan passes when threshold is Critical
    let out_clean = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{addr}/"),
            "--allow-private",
            "--no-cache",
            "--no-auto-instruments",
            "--fail-on",
            "critical",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan clean");
    assert_eq!(out_clean.status.code(), Some(0));
    let clean_json: serde_json::Value = serde_json::from_slice(&out_clean.stdout).unwrap();
    assert_eq!(clean_json["acceptance"]["outcome"], "pass");

    // 2. Critical defect fails with exit code 1 and outcome = fail
    let out_crit = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{addr}/secret"),
            "--allow-private",
            "--no-cache",
            "--no-auto-instruments",
            "--fail-on",
            "critical",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan critical");
    assert_eq!(out_crit.status.code(), Some(1));
    let crit_json: serde_json::Value = serde_json::from_slice(&out_crit.stdout).unwrap();
    assert_eq!(crit_json["acceptance"]["outcome"], "fail");
    let page_diagnostics = crit_json["page_diagnostics"]
        .as_array()
        .expect("scan JSON should expose page-level diagnostics");
    let secret_finding = page_diagnostics
        .iter()
        .flat_map(|page| {
            page["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(move |finding| (page, finding))
        })
        .find(|(_, finding)| finding["rule_id"] == "sec.dom.exposed_secrets")
        .expect("secret finding should be visible in scan JSON");
    assert!(
        secret_finding.0["url"]
            .as_str()
            .unwrap()
            .ends_with("/secret")
    );
    assert_ne!(
        secret_finding.1["evidence_refs"].as_array().unwrap().len(),
        0
    );

    let out_text = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{addr}/secret"),
            "--allow-private",
            "--no-cache",
            "--no-auto-instruments",
            "--format",
            "text",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan text report");
    let text_report = String::from_utf8_lossy(&out_text.stdout);
    assert!(text_report.contains("PAGE FINDINGS"));
    assert!(text_report.contains("sec.dom.exposed_secrets"));

    // 3. Incomplete coverage fails strict acceptance profile with exit code 3
    let strict_cfg = tmp.join("strict.toml");
    std::fs::write(
        &strict_cfg,
        "[policy]\nallow_private = true\nfail_on_severity = \"critical\"\nrequire_complete_coverage = true\n",
    )
    .unwrap();
    let out_incomplete = Command::new(nzw_bin())
        .args(["scan", &format!("http://{addr}/"), "--config"])
        .arg(&strict_cfg)
        .args([
            "--no-cache",
            "--no-auto-instruments",
            "--max-pages",
            "1",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan incomplete");
    assert_eq!(
        out_incomplete.status.code(),
        Some(3),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out_incomplete.stdout),
        String::from_utf8_lossy(&out_incomplete.stderr),
    );
    let inc_json: serde_json::Value = serde_json::from_slice(&out_incomplete.stdout).unwrap();
    assert_eq!(inc_json["acceptance"]["outcome"], "insufficient_evidence");

    // 4. Active scoped waiver suppresses matching Critical finding -> exit code 0
    let active_waiver_cfg = tmp.join("waiver-active.toml");
    std::fs::write(
        &active_waiver_cfg,
        format!(
            "[policy]\nallow_private = true\nfail_on_severity = \"critical\"\n\n[[policy.waivers]]\nrule_id = \"sec.dom.exposed_secrets\"\npage_url = \"http://{addr}/secret\"\nreason = \"synthetic test fixture key\"\nexpires_at_unix_secs = 4102444800\n"
        ),
    )
    .unwrap();
    let out_waived = Command::new(nzw_bin())
        .args(["scan", &format!("http://{addr}/secret"), "--config"])
        .arg(&active_waiver_cfg)
        .args([
            "--no-cache",
            "--no-auto-instruments",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan active waiver");
    assert_eq!(out_waived.status.code(), Some(0));
    let waived_json: serde_json::Value = serde_json::from_slice(&out_waived.stdout).unwrap();
    assert_eq!(waived_json["acceptance"]["outcome"], "pass");
    assert_eq!(waived_json["acceptance"]["waived_findings"], 1);

    // 5. Expired waiver does NOT suppress the defect -> exit code 1
    let expired_waiver_cfg = tmp.join("waiver-expired.toml");
    std::fs::write(
        &expired_waiver_cfg,
        format!(
            "[policy]\nallow_private = true\nfail_on_severity = \"critical\"\n\n[[policy.waivers]]\nrule_id = \"sec.dom.exposed_secrets\"\npage_url = \"http://{addr}/secret\"\nreason = \"expired test fixture key\"\nexpires_at_unix_secs = 1000\n"
        ),
    )
    .unwrap();
    let out_expired = Command::new(nzw_bin())
        .args(["scan", &format!("http://{addr}/secret"), "--config"])
        .arg(&expired_waiver_cfg)
        .args([
            "--no-cache",
            "--no-auto-instruments",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&evidence_dir)
        .output()
        .expect("run nzw scan expired waiver");
    assert_eq!(out_expired.status.code(), Some(1));
    let exp_json: serde_json::Value = serde_json::from_slice(&out_expired.stdout).unwrap();
    assert_eq!(exp_json["acceptance"]["outcome"], "fail");
    assert_eq!(exp_json["acceptance"]["waived_findings"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_with_no_page_evidence_cannot_pass_acceptance() {
    let (address, server) = spawn_slow_fixture(Duration::from_secs(2)).await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-deadline-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let output = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{address}/"),
            "--allow-private",
            "--max-pages",
            "5",
            "--max-depth",
            "1",
            "--audit-timeout-secs",
            "1",
            "--no-cache",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&tmp)
        .output()
        .expect("run timed-out nzw scan");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("timed-out scan should still emit its structured report");
    assert_eq!(report["coverage"]["analysed_urls"], 0);
    let expected_outcome = if report["store_error"].is_string() {
        "error"
    } else {
        "insufficient_evidence"
    };
    assert_eq!(
        report["acceptance"]["outcome"], expected_outcome,
        "an audit with no collected page evidence must not pass: {report}"
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "an audit with no collected page evidence must return a non-zero status"
    );
    let path = tmp.join("deadline.md");
    let markdown_output = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{address}/"),
            "--allow-private",
            "--max-pages",
            "5",
            "--max-depth",
            "1",
            "--audit-timeout-secs",
            "1",
            "--no-cache",
            "--no-auto-instruments",
            "--format",
            "markdown",
            "--output",
        ])
        .arg(&path)
        .arg("--evidence-dir")
        .arg(&tmp)
        .output()
        .expect("run timed-out Markdown scan");
    assert_eq!(markdown_output.status.code(), Some(3));
    let markdown = std::fs::read_to_string(path).unwrap();
    assert!(markdown.contains("audit deadline exceeded"));
    assert!(markdown.contains("InsufficientEvidence"));
    assert!(markdown.contains("Crawl coverage is incomplete"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn markdown_report_records_evidence_persistence_error() {
    let address = spawn_gate_fixture().await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-markdown-store-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let invalid_dir = tmp.join("not-a-directory");
    std::fs::write(&invalid_dir, "fixture").unwrap();
    let report_path = tmp.join("report.md");
    let output = Command::new(nzw_bin())
        .args([
            "scan",
            &format!("http://{address}/"),
            "--allow-private",
            "--max-pages",
            "1",
            "--max-depth",
            "0",
            "--no-cache",
            "--no-auto-instruments",
            "--format",
            "markdown",
            "--output",
        ])
        .arg(&report_path)
        .arg("--evidence-dir")
        .arg(&invalid_dir)
        .output()
        .expect("run scan with invalid evidence directory");
    assert_eq!(output.status.code(), Some(2));
    let markdown = std::fs::read_to_string(report_path).unwrap();
    assert!(markdown.contains("Evidence was not stored:"));
    assert!(markdown.contains("evidence persistence failed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_json_keeps_all_page_findings_and_text_reports_the_omitted_count() {
    let address = spawn_gate_fixture().await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-page-findings-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let target = format!("http://{address}/many");
    let json_output = Command::new(nzw_bin())
        .args([
            "scan",
            &target,
            "--allow-private",
            "--max-pages",
            "20",
            "--max-depth",
            "1",
            "--no-cache",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "json",
            "--evidence-dir",
        ])
        .arg(&tmp)
        .output()
        .expect("run JSON page-finding scan");
    let report: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("scan should emit JSON");
    let page_diagnostics = report["page_diagnostics"]
        .as_array()
        .expect("scan JSON should expose page-level diagnostics");
    let finding_count: usize = page_diagnostics
        .iter()
        .map(|page| page["findings"].as_array().map_or(0, Vec::len))
        .sum();
    assert!(
        finding_count > 10,
        "fixture should exercise the text summary cap; got {finding_count}"
    );

    let text_output = Command::new(nzw_bin())
        .args([
            "scan",
            &target,
            "--allow-private",
            "--max-pages",
            "20",
            "--max-depth",
            "1",
            "--no-cache",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "text",
            "--evidence-dir",
        ])
        .arg(&tmp)
        .output()
        .expect("run text page-finding scan");
    let text_report = String::from_utf8_lossy(&text_output.stdout);
    assert!(text_report.contains(&format!("PAGE FINDINGS: {finding_count}")));
    assert!(text_report.contains(&format!(
        "{} more page finding(s) omitted from text; use --format json for all.",
        finding_count - 10
    )));

    assert_markdown_report(&target, &tmp, page_diagnostics, finding_count);
}

fn assert_markdown_report(
    target: &str,
    tmp: &std::path::Path,
    page_diagnostics: &[serde_json::Value],
    finding_count: usize,
) {
    let report_path = tmp.join("report.md");
    let markdown_output = Command::new(nzw_bin())
        .args([
            "scan",
            target,
            "--allow-private",
            "--max-pages",
            "20",
            "--max-depth",
            "1",
            "--no-cache",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "markdown",
            "--output",
        ])
        .arg(&report_path)
        .arg("--evidence-dir")
        .arg(tmp)
        .output()
        .expect("run Markdown page-finding scan");
    assert_eq!(markdown_output.status.code(), Some(1));
    let markdown = std::fs::read_to_string(report_path).expect("Markdown report written on fail");
    assert!(markdown.contains("# Reconnaissance report"));
    assert!(markdown.contains("## Acceptance"));
    assert!(markdown.contains("## Coverage"));
    assert!(markdown.contains("## Page findings"));
    assert!(markdown.contains(&format!("Total page findings: {finding_count}")));
    for page in page_diagnostics {
        let url = page["url"].as_str().unwrap();
        let expected = page["findings"].as_array().unwrap().len();
        assert_eq!(
            markdown.matches(&format!("**Page:** {url}")).count(),
            expected,
            "all occurrences for {url} should be included"
        );
        for finding in page["findings"].as_array().unwrap() {
            assert!(markdown.contains(url), "missing page {url}");
            let rule = finding["rule_id"].as_str().unwrap();
            assert!(
                markdown.contains(&rule.replace('_', "\\_")),
                "missing rule {rule}"
            );
        }
    }
    assert!(markdown.contains("**Evidence references:**"));
    assert!(!markdown.contains("more page finding(s) omitted"));
}

/// `check` fails acceptance, like `scan`, when its evidence cannot be retained, and says why
/// in the JSON report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_fails_when_its_evidence_cannot_be_retained() {
    let address = spawn_gate_fixture().await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-check-store-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    // `check` stores evidence under `.nzw/evidence` in its working directory; a file in the
    // way makes the store impossible to open.
    std::fs::write(tmp.join(".nzw"), "not a directory").unwrap();
    let output = Command::new(nzw_bin())
        .current_dir(&tmp)
        .args([
            "check",
            &format!("http://{address}/"),
            "--allow-private",
            "--format",
            "json",
        ])
        .output()
        .expect("run nzw check");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("check should still emit its report");
    assert!(
        report["store_error"].is_string(),
        "the report must say the evidence was not retained: {report}"
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "lost evidence must fail as an execution error"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consecutive_checks_in_same_second_do_not_collide_in_evidence_store() {
    let address = spawn_gate_fixture().await;
    let tmp = std::env::temp_dir().join(format!(
        "nzw-cli-check-back-to-back-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let target = format!("http://{address}/");

    for attempt in 1..=2 {
        let output = Command::new(nzw_bin())
            .current_dir(&tmp)
            .args(["check", &target, "--allow-private", "--format", "json"])
            .output()
            .expect("run nzw check");
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("valid JSON report");
        assert!(
            report["store_error"].is_null(),
            "attempt {attempt} hit unexpected store_error: {}",
            report["store_error"]
        );
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "attempt {attempt} exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

/// `nzw diff` gates a pipeline on new findings, so a comparison that compared nothing must not
/// look like a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_diff_does_not_pass_when_nothing_could_be_compared() {
    let (address, server) = spawn_slow_fixture(Duration::ZERO).await;
    let tmp = std::env::temp_dir().join(format!("nzw-cli-diff-{}", address.port()));
    std::fs::create_dir_all(&tmp).unwrap();
    let audit = |url: String, file: &str| {
        let output = Command::new(nzw_bin())
            .args(["check", &url, "--allow-private", "--format", "json"])
            .current_dir(&tmp)
            .output()
            .unwrap();
        std::fs::write(tmp.join(file), output.stdout).unwrap();
    };
    audit(format!("http://{address}/"), "up.json");
    audit(format!("http://{address}/other"), "other.json");
    server.abort();
    let _ = server.await;
    audit(format!("http://{address}/"), "down.json");

    let diff = |baseline: &str, current: &str| {
        Command::new(nzw_bin())
            .args(["diff", baseline, current])
            .current_dir(&tmp)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(diff("up.json", "up.json"), Some(0));
    assert_eq!(diff("up.json", "other.json"), Some(2), "different targets");
    assert_eq!(diff("up.json", "down.json"), Some(2), "current run failed");
    assert_eq!(diff("down.json", "up.json"), Some(2), "baseline run failed");
    let _ = std::fs::remove_dir_all(tmp);
}
