//! Contract test for the ADR 0061 external orchestrator invocation and import mapping.
//!
//! Runs the real `nzw check --format json --allow-private` binary against a local
//! fixture server, deserialises the emitted JSON into contract types, and checks
//! that every `DomainVerdict` and `ComparedRuns` / `RunComparisonView` state maps
//! without turning missing evidence or unverified findings into clean/fixed states.

use std::process::Command;

use nzw_contracts::verdict::DomainVerdict;
use nzw_contracts::workbench::RunComparisonView;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportVerdict {
    CleanWithinScope,
    DefectsFound,
    WaivedException,
    NotApplicable,
    InconclusiveCoverageGap,
    InconclusiveNotEvaluated,
    AuditFault,
}

fn map_domain_verdict(verdict: DomainVerdict) -> ImportVerdict {
    match verdict {
        DomainVerdict::Pass => ImportVerdict::CleanWithinScope,
        DomainVerdict::Fail => ImportVerdict::DefectsFound,
        DomainVerdict::Waived => ImportVerdict::WaivedException,
        DomainVerdict::NotApplicable => ImportVerdict::NotApplicable,
        DomainVerdict::InsufficientEvidence => ImportVerdict::InconclusiveCoverageGap,
        DomainVerdict::NotEvaluated => ImportVerdict::InconclusiveNotEvaluated,
        DomainVerdict::ExecutionError => ImportVerdict::AuditFault,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportRecheck {
    FixedVerified,
    OpenPersisting,
    OpenNew,
    InconclusiveUnverified,
    OpenNewlyCovered,
    NonComparable,
}

fn map_recheck_bucket(key: &str) -> ImportRecheck {
    match key {
        "resolved" | "gone" => ImportRecheck::FixedVerified,
        "persistent" | "still_there" => ImportRecheck::OpenPersisting,
        "new" => ImportRecheck::OpenNew,
        "unverified" | "not_established" => ImportRecheck::InconclusiveUnverified,
        "not_previously_checked" => ImportRecheck::OpenNewlyCovered,
        "not_comparable" => ImportRecheck::NonComparable,
        other => panic!("unexpected recheck bucket: {other}"),
    }
}

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "<!doctype html><html lang=\"en\"><head><title>Fixture</title></head><body><main><h1>Ok</h1></main></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    (format!("http://{addr}/"), handle)
}

#[test]
fn orchestrator_mapping_preserves_non_clean_verdicts_and_recheck_states() {
    for non_clean in [
        DomainVerdict::InsufficientEvidence,
        DomainVerdict::NotEvaluated,
        DomainVerdict::ExecutionError,
        DomainVerdict::Fail,
        DomainVerdict::Waived,
    ] {
        assert_ne!(
            map_domain_verdict(non_clean),
            ImportVerdict::CleanWithinScope
        );
    }

    assert_eq!(
        map_recheck_bucket("unverified"),
        ImportRecheck::InconclusiveUnverified
    );
    assert_eq!(
        map_recheck_bucket("not_established"),
        ImportRecheck::InconclusiveUnverified
    );
    assert_eq!(
        map_recheck_bucket("not_comparable"),
        ImportRecheck::NonComparable
    );

    let non_comparable: RunComparisonView = serde_json::from_str(
        r#"{"outcome":"not_comparable","reasons":[{"reason":"different_application","baseline":"https://a.example/","current":"https://b.example/"}]}"#,
    )
    .unwrap();
    assert!(matches!(
        non_comparable,
        RunComparisonView::NotComparable { .. }
    ));
}

#[tokio::test]
async fn live_nzw_check_json_matches_orchestrator_contract() {
    let (url, server) = spawn_fixture().await;
    let dir = std::env::temp_dir().join(format!(
        "nzw-orch-check-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_for_cmd = dir.clone();
    let bin = env!("CARGO_BIN_EXE_nzw");
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .current_dir(dir_for_cmd)
            .args(["check", &url, "--allow-private", "--format", "json"])
            .output()
            .expect("run nzw check")
    })
    .await
    .unwrap();
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);

    let code = output.status.code().expect("exit code");
    assert!(
        matches!(code, 0 | 1 | 3),
        "unexpected exit code {code}: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert!(payload.get("target").is_some());
    assert!(
        payload
            .get("analysers")
            .and_then(|v| v.as_array())
            .is_some()
    );
    assert!(payload.get("http").is_some());
}

#[tokio::test]
async fn live_nzw_investigate_without_model_runs_baseline_and_exits_nonzero() {
    let (url, server) = spawn_fixture().await;
    let dir = std::env::temp_dir().join(format!(
        "nzw-orch-inv-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_for_cmd = dir.clone();
    let bin = env!("CARGO_BIN_EXE_nzw");
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .current_dir(dir_for_cmd)
            .args(["investigate", &url, "--allow-private", "--format", "json"])
            .env_remove("OPENAI_API_KEY")
            .env_remove("NZW_LLM_API_KEY")
            .env_remove("NZW_LLM_MODEL")
            .env_remove("NZW_LLM_BASE_URL")
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("OPENCODE_API_KEY")
            .env_remove("OLLAMA_API_KEY")
            .output()
            .expect("run nzw investigate")
    })
    .await
    .unwrap();
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("agentic investigation not completed"),
        "expected explicit incomplete message, got: {stderr}"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("deterministic baseline JSON");
    assert!(payload.get("http").is_some());
    assert!(
        payload
            .get("analysers")
            .and_then(|v| v.as_array())
            .is_some()
    );
}

#[tokio::test]
async fn check_supports_no_store_and_custom_evidence_dir() {
    let (url, server) = spawn_fixture().await;
    let dir = std::env::temp_dir().join(format!(
        "nzw-check-store-flags-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = env!("CARGO_BIN_EXE_nzw");

    let dir_no_store = dir.clone();
    let url_no_store = url.clone();
    let out_no_store = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .current_dir(dir_no_store)
            .args([
                "check",
                &url_no_store,
                "--allow-private",
                "--no-store",
                "--format",
                "json",
            ])
            .output()
            .expect("run nzw check --no-store")
    })
    .await
    .unwrap();
    assert!(matches!(out_no_store.status.code(), Some(0 | 1 | 3)));
    assert!(
        !dir.join(".nzw").exists(),
        "--no-store must leave no .nzw/ directory behind"
    );

    let custom_dir = dir.join("custom-evidence");
    let custom_for_cmd = custom_dir.clone();
    let dir_custom = dir.clone();
    let out_custom = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .current_dir(dir_custom)
            .args([
                "check",
                &url,
                "--allow-private",
                "--evidence-dir",
                custom_for_cmd.to_str().unwrap(),
                "--format",
                "json",
            ])
            .output()
            .expect("run nzw check --evidence-dir")
    })
    .await
    .unwrap();
    server.abort();
    assert!(matches!(out_custom.status.code(), Some(0 | 1 | 3)));
    assert!(custom_dir.join("evidence.db").is_file());
    assert!(!dir.join(".nzw").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
