//! Integration test for the labelled corpus benchmark harness (`netzzwergenwacht-yi2.12`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis;
use netzzwergenwacht::benchmark::{
    PageRunObservation, ShadowProposalLog, discover_corpus, load_manifest, render_markdown,
    score_corpus, write_report_atomic,
};
use netzzwergenwacht::collection;
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::investigation::acquisition::{
    AcquisitionRequest, EvidenceQuerySpec, FollowUpBudgetLimits, HttpUrl,
};

fn fixture_body(path: &str) -> (&'static str, &'static str) {
    match path {
        "/healthy.html" => (
            "200 OK",
            include_str!("../fixtures/zwergenpruefstand/healthy.html"),
        ),
        "/a11y.html" => (
            "200 OK",
            include_str!("../fixtures/zwergenpruefstand/a11y.html"),
        ),
        _ => ("404 Not Found", "<html><body>Not found</body></html>"),
    }
}

async fn spawn_pair_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = fixture_body(path);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn benchmark_harness_scores_healthy_and_defective_pair_with_shadow_mode() {
    let manifest_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/zwergenpruefstand/manifest.json");
    let (base_url, server) = spawn_pair_server().await;

    // 1. Dry-run discovery builds clean black-box prompts with zero leakage.
    let plan = discover_corpus(&manifest_path, &base_url).unwrap();
    assert!(plan.page_count >= 2);
    assert!(plan.healthy_control_count >= 1);
    assert!(plan.cases.iter().all(|c| c.leakage_violations.is_empty()));

    // 2. Run deterministic baseline twice on a healthy/defective pair.
    let manifest = load_manifest(&manifest_path).unwrap();
    let mut observations = Vec::new();
    for path in ["/healthy.html", "/a11y.html"] {
        let target =
            AuditTarget::parse(&format!("{base_url}{path}"), TargetPolicy::AllowPrivate).unwrap();
        let start = Instant::now();
        let mut runs_rule_ids = Vec::new();
        for _ in 0..2 {
            let snap = collection::collect_http(
                &target,
                &ExecutionBudget::default(),
                TargetPolicy::AllowPrivate,
            )
            .await;
            let report = analysis::run_all(&snap);
            let rules: BTreeSet<String> = report
                .analysers
                .iter()
                .flat_map(|a| a.findings.iter().map(|f| f.rule_id.to_string()))
                .collect();
            runs_rule_ids.push(rules);
        }
        observations.push(PageRunObservation {
            path: path.to_owned(),
            runs_rule_ids,
            wall_time_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            llm_tokens: None,
            tool_calls: None,
        });
    }
    server.abort();

    // 3. Log shadow-mode follow-up proposals without executing them.
    let mut shadow = ShadowProposalLog::new(FollowUpBudgetLimits {
        max_followup_duration_secs: 60,
        max_acquisitions: 4,
        max_pages: 2,
        max_browser_renders: 1,
        max_llm_tokens: 2_000,
    });
    shadow.record_proposal(AcquisitionRequest::RunDiagnosticQuery {
        query: EvidenceQuerySpec::CompareSourceAndRendered,
    });
    shadow.record_proposal(AcquisitionRequest::RenderPageWithBrowser {
        url: HttpUrl::parse(&format!("{base_url}/a11y.html")).unwrap(),
        with_axe: true,
        with_lighthouse: false,
    });

    let report = score_corpus(&manifest, &observations, shadow.summary());
    assert_eq!(report.pages.len(), 2);
    assert_eq!(report.baseline.repeatability, Some(1.0));
    assert!(report.baseline.true_positives >= 1);
    assert!(!report.shadow.proposals_executed);
    assert!(!report.shadow.hypotheses_mutated);
    assert_eq!(report.shadow.admitted_count, 2);
    assert_ne!(report.limitations, Vec::<String>::new());

    // 4. Atomic JSON + Markdown write.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nzw-bench-harness-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let json_path = dir.join("result.json");
    let md_path = dir.join("result.md");

    let json = serde_json::to_vec_pretty(&report).unwrap();
    let md = render_markdown(&report);
    assert!(md.contains("## Limitations"));
    assert!(md.contains("synthetic localhost"));
    write_report_atomic(&json_path, &json).unwrap();
    write_report_atomic(&md_path, md.as_bytes()).unwrap();
    assert!(json_path.exists());
    assert!(md_path.exists());
    let _ = fs::remove_dir_all(&dir);
}
