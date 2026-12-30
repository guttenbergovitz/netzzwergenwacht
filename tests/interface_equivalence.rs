//! Cross-interface semantic equivalence.
//!
//! ADR 0041: identical evidence and configuration must produce identical diagnostic and
//! acceptance verdicts regardless of the interface used. This runs one fixture site through the
//! library engine, the `nzw` CLI, the MCP server and the Ratatui workbench, reduces each result
//! to the facts every interface exposes, and requires them to agree. An interface that grows its
//! own collection, analysis or verdict logic fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use netzzwergenwacht::analysis::RuleSelection;
use netzzwergenwacht::analysis::assessment::{QualityAssessment, assess_audit_report};
use netzzwergenwacht::discovery::{CrawlBudget, CrawlStrategy};
use netzzwergenwacht::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::events::{DiagnosticEventSink, DiagnosticRunMode};
use netzzwergenwacht::evidence_store::EvidenceStore;
use netzzwergenwacht::mcp::handle_mcp_request_line;
use netzzwergenwacht::orchestration::{
    CheckExecutionRequest, ScanExecutionRequest, default_evidence_db_path, execute_check,
    execute_scan,
};
use netzzwergenwacht::tui::{RunLaunchSpec, execute_diagnostic_run};

/// Bytes served for the oversized page; larger than the default 10 MiB response cap.
const OVERSIZED_BYTES: usize = 10 * 1024 * 1024 + 4096;

async fn spawn_site() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0_u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/" => {
                        "<!doctype html><html lang=\"en\"><head><title>Home Page</title></head><body><h1>Home</h1><a href=\"/about\">About</a><img src=\"/logo.png\"></body></html>"
                            .to_owned()
                    }
                    "/about" => {
                        "<!doctype html><html lang=\"en\"><head><title>About Us</title></head><body><main><h1>About</h1></main></body></html>"
                            .to_owned()
                    }
                    "/oversized" => {
                        let mut page = String::from(
                            "<!doctype html><html lang=\"en\"><head><title>Big</title></head><body>",
                        );
                        page.push_str(&"x".repeat(OVERSIZED_BYTES));
                        page.push_str("</body></html>");
                        page
                    }
                    "/robots.txt" => "User-agent: *\nAllow: /\n".to_owned(),
                    _ => String::new(),
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    address
}

fn scratch_dir(label: &str) -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "nzw-equivalence-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create scratch directory");
    path
}

/// What every interface exposes about a diagnosis, reduced to comparable strings.
///
/// A field that an interface does not expose is left empty or `None` and is not compared. That
/// keeps each comparison honest: it covers only what both sides actually say.
#[derive(Debug, Default, PartialEq, Eq)]
struct Diagnosis {
    overall_verdict: Option<String>,
    domain_verdicts: BTreeMap<String, String>,
    /// `(page, rule, severity, fingerprint)`; absent where an interface prints only rule ids.
    findings: Option<BTreeSet<(String, String, String, String)>>,
    rule_ids: BTreeSet<String>,
    analysed_pages: Option<usize>,
}

fn snake_case(camel: &str) -> String {
    let mut out = String::new();
    for (index, ch) in camel.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn json_string<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value).expect("serialise") {
        Value::String(text) => text,
        other => other.to_string(),
    }
}

fn from_assessment(assessment: &QualityAssessment, diagnosis: &mut Diagnosis) {
    diagnosis.overall_verdict = Some(json_string(&assessment.overall_verdict));
    diagnosis.domain_verdicts = assessment
        .domains
        .iter()
        .map(|d| (json_string(&d.domain), json_string(&d.verdict)))
        .collect();
}

fn from_summary(
    summary: &netzzwergenwacht::discovery::CrawlSummary,
    assessment: &QualityAssessment,
) -> Diagnosis {
    let mut diagnosis = Diagnosis::default();
    from_assessment(assessment, &mut diagnosis);
    let mut findings = BTreeSet::new();
    for page in &summary.page_diagnostics {
        for f in &page.findings {
            findings.insert((
                page.url.clone(),
                f.rule_id.as_str().to_owned(),
                json_string(&f.severity),
                f.fingerprint.0.clone(),
            ));
        }
    }
    for analyser in &summary.graph_results {
        for f in &analyser.findings {
            findings.insert((
                String::new(),
                f.rule_id.as_str().to_owned(),
                json_string(&f.severity),
                f.fingerprint.0.clone(),
            ));
        }
    }
    diagnosis.rule_ids = findings.iter().map(|f| f.1.clone()).collect();
    diagnosis.findings = Some(findings);
    diagnosis.analysed_pages = Some(summary.coverage.analysed_urls);
    diagnosis
}

fn from_audit_report(
    report: &netzzwergenwacht::analysis::AuditReport,
    assessment: Option<&QualityAssessment>,
) -> Diagnosis {
    let mut diagnosis = Diagnosis::default();
    if let Some(assessment) = assessment {
        from_assessment(assessment, &mut diagnosis);
    }
    let findings: BTreeSet<_> = report
        .analysers
        .iter()
        .flat_map(|a| a.findings.iter())
        .map(|f| {
            (
                String::new(),
                f.rule_id.as_str().to_owned(),
                json_string(&f.severity),
                f.fingerprint.0.clone(),
            )
        })
        .collect();
    diagnosis.rule_ids = findings.iter().map(|f| f.1.clone()).collect();
    diagnosis.findings = Some(findings);
    diagnosis
}

/// Reads a finding list out of CLI JSON (`findings` arrays of finding objects).
fn json_findings(findings: Option<&Value>, page: &str) -> Vec<(String, String, String, String)> {
    findings
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|f| {
            (
                page.to_owned(),
                f["rule_id"].as_str().unwrap_or_default().to_owned(),
                f["severity"].as_str().unwrap_or_default().to_owned(),
                f["fingerprint"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

fn from_cli_scan_json(report: &Value) -> Diagnosis {
    let mut diagnosis = Diagnosis {
        overall_verdict: report["quality_assessment"]["overall_verdict"]
            .as_str()
            .map(str::to_owned),
        domain_verdicts: report["quality_assessment"]["domains"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| {
                (
                    d["domain"].as_str().unwrap_or_default().to_owned(),
                    d["verdict"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect(),
        analysed_pages: report["coverage"]["analysed_urls"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok()),
        ..Diagnosis::default()
    };
    let mut findings = BTreeSet::new();
    for page in report["page_diagnostics"].as_array().into_iter().flatten() {
        let url = page["url"].as_str().unwrap_or_default();
        findings.extend(json_findings(Some(&page["findings"]), url));
    }
    for analyser in report["graph_results"].as_array().into_iter().flatten() {
        findings.extend(json_findings(Some(&analyser["findings"]), ""));
    }
    diagnosis.rule_ids = findings.iter().map(|f| f.1.clone()).collect();
    diagnosis.findings = Some(findings);
    diagnosis
}

fn from_cli_check_json(report: &Value) -> Diagnosis {
    let mut findings = BTreeSet::new();
    for analyser in report["analysers"].as_array().into_iter().flatten() {
        findings.extend(json_findings(Some(&analyser["findings"]), ""));
    }
    Diagnosis {
        rule_ids: findings.iter().map(|f| f.1.clone()).collect(),
        findings: Some(findings),
        ..Diagnosis::default()
    }
}

/// Parses the MCP tool's LLM text: overall verdict, coverage and the rule ids it lists.
fn from_llm_text(text: &str) -> Diagnosis {
    let mut diagnosis = Diagnosis::default();
    for line in text.lines() {
        if let Some(verdict) = line.strip_prefix("overall_verdict: ") {
            diagnosis.overall_verdict = Some(snake_case(verdict.trim()));
        } else if let Some(rest) = line.strip_prefix("domain_verdicts: ") {
            diagnosis.domain_verdicts = rest
                .split(", ")
                .filter_map(|pair| pair.split_once('='))
                .map(|(domain, verdict)| (domain.to_owned(), verdict.to_owned()))
                .collect();
        } else if let Some(rest) = line.strip_prefix("coverage: ") {
            diagnosis.analysed_pages = rest
                .split_whitespace()
                .find_map(|part| part.strip_prefix("analysed="))
                .and_then(|n| n.parse().ok());
        } else if let Some(heading) = line.strip_prefix("### ") {
            // Scan groups end with the rule id; audit prompts read `N. [Severity] rule (dwarf)`.
            let rule = if heading.contains(". [") {
                heading
                    .split("] ")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
            } else {
                heading.split_whitespace().last()
            };
            if let Some(rule) = rule {
                diagnosis.rule_ids.insert(rule.to_owned());
            }
        }
    }
    diagnosis
}

async fn mcp_text(tool: &str, arguments: Value) -> String {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments },
    })
    .to_string();
    let reply = handle_mcp_request_line(&request, true)
        .await
        .expect("the MCP server replies to a request with an id");
    let reply: Value = serde_json::from_str(&reply).expect("JSON-RPC reply");
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool reply carries text: {reply}"))
        .to_owned()
}

/// Runs the `nzw` binary in an empty directory, so no local `config.toml` or evidence store
/// leaks in, and returns its standard output.
fn nzw(args: &[&str], dir: &std::path::Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_nzw"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run nzw");
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

/// Compares only what both diagnoses expose.
fn assert_equivalent(reference: &Diagnosis, other: &Diagnosis, label: &str) {
    assert_eq!(other.rule_ids, reference.rule_ids, "{label}: rule ids");
    if let (Some(a), Some(b)) = (&reference.overall_verdict, &other.overall_verdict) {
        assert_eq!(b, a, "{label}: overall verdict");
    }
    if !reference.domain_verdicts.is_empty() && !other.domain_verdicts.is_empty() {
        assert_eq!(
            other.domain_verdicts, reference.domain_verdicts,
            "{label}: domain verdicts"
        );
    }
    if let (Some(a), Some(b)) = (&reference.findings, &other.findings) {
        assert_eq!(b, a, "{label}: findings");
    }
    if let (Some(a), Some(b)) = (reference.analysed_pages, other.analysed_pages) {
        assert_eq!(b, a, "{label}: analysed pages");
    }
}

fn budget() -> ExecutionBudget {
    ExecutionBudget::default()
}

fn spec(target: AuditTarget, mode: DiagnosticRunMode, dir: std::path::PathBuf) -> RunLaunchSpec {
    RunLaunchSpec {
        target,
        mode,
        enable_browser: false,
        enable_axe: false,
        enable_lighthouse: false,
        provider: netzzwergenwacht::config::ProviderKind::OpenAi,
        model: String::new(),
        evidence_dir: dir,
        max_pages: 10,
        max_depth: 2,
    }
}

async fn stored_assessment(dir: &std::path::Path, prefix: &str) -> QualityAssessment {
    let store = EvidenceStore::open(&default_evidence_db_path(Some(dir)))
        .await
        .expect("open the evidence store");
    let runs = store.runs(20).await.expect("list runs");
    let run = runs
        .iter()
        .find(|run| run.run_id.starts_with(prefix))
        .unwrap_or_else(|| panic!("a `{prefix}` run was stored: {runs:?}"));
    store
        .run_verdicts(&run.run_id)
        .await
        .expect("read verdicts")
        .unwrap_or_else(|| panic!("run {} stored its verdicts", run.run_id))
        .assessment
}

/// The Workbench application service records what it ran and reads it back; it must agree.
async fn assert_service_matches(reference: &Diagnosis, url: &str) {
    let workbench = netzzwergenwacht::application::LocalWorkbench::new(
        netzzwergenwacht::application::WorkbenchConfig {
            evidence_dir: scratch_dir("service"),
            budget: budget(),
            policy: netzzwergenwacht::config::PolicyConfig::default(),
        },
    );
    let mut started = workbench
        .start(nzw_contracts::workbench::RunRequest::Scan(
            nzw_contracts::workbench::ScanRequest {
                url: url.to_owned(),
                max_pages: 10,
                max_depth: 2,
                allow_private: true,
            },
        ))
        .expect("the service starts a scan");
    let run = started.run.clone();
    while let Some(event) = started.events.recv().await {
        if matches!(event, nzw_contracts::workbench::RunEvent::Finished { .. }) {
            break;
        }
    }
    let detail = workbench
        .run(&run)
        .await
        .expect("read the run")
        .expect("the run is recorded");
    let verdicts = detail.verdicts.expect("verdicts were recorded");
    assert_eq!(
        Some(json_string(&verdicts.overall)),
        reference.overall_verdict,
        "service overall verdict"
    );
    assert_eq!(
        verdicts
            .domains
            .iter()
            .map(|d| (json_string(&d.domain), json_string(&d.verdict)))
            .collect::<BTreeMap<_, _>>(),
        reference.domain_verdicts,
        "service domain verdicts"
    );
    assert_eq!(Some(detail.coverage.analysed), reference.analysed_pages);
    let served: BTreeSet<_> = workbench
        .findings(
            &run,
            &nzw_contracts::workbench::FindingQuery {
                page_url: None,
                severity: None,
                limit: 1000,
            },
        )
        .await
        .expect("list findings")
        .into_iter()
        .map(|f| (f.page_url, f.rule_id, json_string(&f.severity)))
        .collect();
    let expected: BTreeSet<_> = reference
        .findings
        .iter()
        .flatten()
        // Application-level findings are not attached to a page in the store's page findings.
        .filter(|f| !f.0.is_empty())
        .map(|f| (f.0.clone(), f.1.clone(), f.2.clone()))
        .collect();
    assert_eq!(served, expected, "service findings");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_interface_reaches_the_same_scan_diagnosis() {
    let address = spawn_site().await;
    let url = format!("http://{address}/");
    let target = AuditTarget::parse(&url, TargetPolicy::AllowPrivate).expect("fixture target");

    // Reference: the shared engine, called as a library.
    let live = execute_scan(&ScanExecutionRequest {
        target: target.clone(),
        crawl_budget: CrawlBudget {
            max_pages: 10,
            max_depth: 2,
            max_duration: budget().audit_timeout,
        },
        exec_budget: budget(),
        policy: TargetPolicy::AllowPrivate,
        strategy: CrawlStrategy::Http,
        rule_selection: RuleSelection::default(),
        use_cache: false,
        auto_instruments: false,
        browser_sample: 0,
        check_external: false,
        evidence_dir: scratch_dir("lib"),
    })
    .await;
    let reference = from_summary(&live.summary, &live.quality_assessment);
    assert!(
        !reference.rule_ids.is_empty() && reference.analysed_pages == Some(2),
        "the fixture should yield findings on both pages: {reference:?}"
    );

    // CLI.
    let cli_dir = scratch_dir("cli");
    let cli_store = scratch_dir("cli-store");
    let report: Value = serde_json::from_str(&nzw(
        &[
            "scan",
            &url,
            "--allow-private",
            "--max-pages",
            "10",
            "--max-depth",
            "2",
            "--no-cache",
            "--no-auto-instruments",
            "--strategy",
            "http",
            "--format",
            "json",
            "--evidence-dir",
            cli_store.to_str().expect("UTF-8 path"),
        ],
        &cli_dir,
    ))
    .expect("the CLI prints a JSON scan report");
    assert_equivalent(&reference, &from_cli_scan_json(&report), "CLI scan");

    // MCP.
    let text = mcp_text(
        "nzw_scan_site",
        json!({ "url": url, "max_pages": 10, "max_depth": 2 }),
    )
    .await;
    assert_equivalent(&reference, &from_llm_text(&text), "MCP scan");

    // Ratatui workbench, and the verdicts it stored.
    let tui_dir = scratch_dir("tui");
    let artefacts = Box::pin(execute_diagnostic_run(
        spec(
            target,
            DiagnosticRunMode::ReconnaissanceCrawl,
            tui_dir.clone(),
        ),
        TargetPolicy::AllowPrivate,
        budget(),
        String::new(),
        DiagnosticEventSink::noop(),
    ))
    .await
    .expect("workbench scan");
    let tui_summary = artefacts
        .crawl_summary
        .expect("a reconnaissance run yields a crawl summary");
    let tui_assessment = stored_assessment(&tui_dir, "tui-scan-").await;
    assert_equivalent(
        &reference,
        &from_summary(&tui_summary, &tui_assessment),
        "Ratatui scan",
    );

    assert_service_matches(&reference, &url).await;

    // The CLI stored the verdicts it showed.
    let cli_stored = stored_assessment(&cli_store, "scan-").await;
    let mut stored = Diagnosis::default();
    from_assessment(&cli_stored, &mut stored);
    assert_eq!(
        stored.overall_verdict, reference.overall_verdict,
        "CLI stored overall verdict"
    );
    assert_eq!(
        stored.domain_verdicts, reference.domain_verdicts,
        "CLI stored domain verdicts"
    );
}

async fn check_equivalence(path: &str) {
    let address = spawn_site().await;
    let url = format!("http://{address}{path}");
    let target = AuditTarget::parse(&url, TargetPolicy::AllowPrivate).expect("fixture target");

    // Reference.
    let report = execute_check(&CheckExecutionRequest {
        target: target.clone(),
        budget: budget(),
        policy: TargetPolicy::AllowPrivate,
        caa_doh_endpoint: None,
        requested_instruments: std::collections::BTreeSet::new(),
        auto_instruments: false,
        check_external: false,
        user_agent_comparison: false,
    })
    .await;
    let assessment = assess_audit_report(&report);
    let reference = from_audit_report(&report, Some(&assessment));
    assert!(
        !reference.rule_ids.is_empty(),
        "the fixture should yield findings: {reference:?}"
    );

    // CLI: findings from the JSON report, the verdict from the LLM rendering of the same run.
    let cli_dir = scratch_dir("cli-check");
    let json_report: Value = serde_json::from_str(&nzw(
        &["check", &url, "--allow-private", "--format", "json"],
        &cli_dir,
    ))
    .expect("the CLI prints a JSON audit report");
    assert_equivalent(&reference, &from_cli_check_json(&json_report), "CLI check");
    let llm = nzw(
        &["check", &url, "--allow-private", "--format", "llm"],
        &cli_dir,
    );
    assert_equivalent(&reference, &from_llm_text(&llm), "CLI check verdict");

    // MCP.
    let text = mcp_text(
        "nzw_audit_url",
        json!({ "url": url, "allow_private": true }),
    )
    .await;
    assert_equivalent(&reference, &from_llm_text(&text), "MCP check");

    // Ratatui workbench, and the verdicts it stored.
    let tui_dir = scratch_dir("tui-check");
    let artefacts = Box::pin(execute_diagnostic_run(
        spec(
            target,
            DiagnosticRunMode::DeterministicCheck,
            tui_dir.clone(),
        ),
        TargetPolicy::AllowPrivate,
        budget(),
        String::new(),
        DiagnosticEventSink::noop(),
    ))
    .await
    .expect("workbench check");
    let tui_report = artefacts.audit_report.expect("a check yields a report");
    let tui_assessment = stored_assessment(&tui_dir, "tui-check-").await;
    assert_equivalent(
        &reference,
        &from_audit_report(&tui_report, Some(&tui_assessment)),
        "Ratatui check",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_interface_reaches_the_same_check_diagnosis() {
    Box::pin(check_equivalence("/")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_interface_reaches_the_same_verdict_for_a_truncated_response() {
    // The page exceeds the response cap, so collection is partial. A partial collection must
    // never read as complete in one interface and incomplete in another.
    Box::pin(check_equivalence("/oversized")).await;
}
