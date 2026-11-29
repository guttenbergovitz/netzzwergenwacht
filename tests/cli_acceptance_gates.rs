//! End-to-end CLI acceptance gate integration tests for `nzw scan`.
//!
//! Spawns the compiled `nzw` binary against a controlled local HTTP fixture and
//! verifies that CLI exit codes and JSON `acceptance.outcome` agree across:
//! - passing scans,
//! - confirmed critical defects,
//! - incomplete coverage under `require_complete_coverage = true`,
//! - active scoped waivers vs expired waivers.

use std::process::Command;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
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
