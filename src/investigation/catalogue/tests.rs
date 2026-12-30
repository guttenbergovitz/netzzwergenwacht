use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rig_core::tool::{Tool, ToolEmbedding};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::brigade::DwarfId;
use crate::discovery::{CrawlBudget, CrawlCoverage, CrawlSummary};
use crate::domain::{
    AuditTarget, AxeEvidence, BrowserEvidence, CollectorOutcome, EvidenceSnapshot, ExecutionBudget,
    LighthouseMetrics, TargetPolicy,
};
use crate::investigation::{
    CollectFuture, DiagnosticBackend, InvestigationBudget, InvestigationBudget as BudgetT,
};

use super::dispatch::invoke_standalone;
use super::embedder::{FEATURE_HASH_DIMS, fnv1a64};
use super::*;

#[test]
fn catalogue_has_at_least_40_unique_tools_in_five_families() {
    let cat = ToolCatalogue::builtin();
    assert!(cat.entries().len() >= 40, "got {}", cat.entries().len());
    let families: BTreeSet<_> = cat.entries().iter().map(|e| e.family).collect();
    assert_eq!(families.len(), 5);
    let ids: BTreeSet<_> = cat.entries().iter().map(|e| e.tool_id.as_str()).collect();
    assert_eq!(ids.len(), cat.entries().len(), "tool_ids must be unique");
}

#[test]
fn feature_hash_vectors_are_deterministic_and_normalised() {
    use embedder::feature_hash_vector;
    let a = feature_hash_vector("security headers TLS CSP", FEATURE_HASH_DIMS);
    let b = feature_hash_vector("security headers TLS CSP", FEATURE_HASH_DIMS);
    assert_eq!(a, b);
    let norm: f64 = a.iter().map(|v| v * v).sum::<f64>().sqrt();
    assert!((norm - 1.0).abs() < 1e-9, "unit norm expected, got {norm}");
    let empty = feature_hash_vector("", FEATURE_HASH_DIMS);
    assert!(empty.iter().any(|v| *v != 0.0));
}

fn permissive_availability() -> AvailabilityContext {
    AvailabilityContext {
        policy_allows_network: true,
        available_instruments: ["chromium", "axe", "lighthouse"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        ..AvailabilityContext::default()
    }
}

#[tokio::test]
async fn security_query_retrieves_security_tools_in_top_k() {
    let cat = ToolCatalogue::builtin();
    let out = cat
        .search(
            &SearchToolsArgs {
                query: "TLS security headers CSP HTTPS cookies certificate posture".to_owned(),
                domain: None,
                safety_tier: None,
                top_k: Some(5),
                include_schemas: Some(true),
            },
            &permissive_availability(),
        )
        .await
        .expect("search succeeds offline");
    assert!(!out.fallback_ranking);
    assert_eq!(out.results.len(), 5);
    let security_hits = out
        .results
        .iter()
        .filter(|c| {
            let e = cat.entry(&c.tool_id).expect("card references known tool");
            e.dwarf_id == DwarfId::Sicherheits
        })
        .count();
    assert!(
        security_hits >= 2,
        "expected security tools in top-5: {out:?}"
    );
    for card in &out.results {
        let schema = card
            .parameters_schema
            .as_ref()
            .expect("include_schemas true");
        assert!(schema.get("type").is_some(), "valid JSON schema object");
    }
}

#[tokio::test]
async fn domain_and_safety_tier_filters_narrow_results_and_top_k_is_capped() {
    let cat = ToolCatalogue::builtin();
    let out = cat
        .search(
            &SearchToolsArgs {
                query: "query check evidence".to_owned(),
                domain: Some("Sicherheits".to_owned()),
                safety_tier: Some(SafetyTier::L0),
                top_k: Some(50),
                include_schemas: Some(false),
            },
            &permissive_availability(),
        )
        .await
        .expect("filtered search");
    assert!(out.results.len() <= 10, "hard cap 10 applies: {out:?}");
    assert_ne!(out.results.len(), 0);
    for card in &out.results {
        assert_eq!(
            cat.entry(&card.tool_id).expect("known").dwarf_id,
            DwarfId::Sicherheits
        );
        assert_eq!(card.safety_tier, SafetyTier::L0);
        assert!(card.parameters_schema.is_none());
    }

    let invalid_domain = cat
        .search(
            &SearchToolsArgs {
                query: "security".to_owned(),
                domain: Some("not_a_dwarf".to_owned()),
                safety_tier: None,
                top_k: None,
                include_schemas: None,
            },
            &permissive_availability(),
        )
        .await;
    assert!(matches!(
        invalid_domain,
        Err(ToolCatalogueError::InvalidArguments { .. })
    ));
}

#[test]
fn availability_cards_report_honest_reasons_for_missing_capabilities() {
    let cat = ToolCatalogue::builtin();
    let avail = AvailabilityContext {
        available_instruments: BTreeSet::new(),
        policy_allows_network: true,
        patrol_memory_dir_configured: false,
        baseline_report_present: false,
        allowed_read_roots_configured: false,
    };
    let axe = cat
        .describe(
            &DescribeToolArgs {
                tool_id: "inspect_rendered_accessibility".to_owned(),
            },
            &avail,
        )
        .expect("axe entry exists");
    assert!(!axe.available_now);
    assert!(
        axe.unavailable_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("instrument_missing"))
    );

    let l3 = cat
        .describe(
            &DescribeToolArgs {
                tool_id: "propose_active_access_probe".to_owned(),
            },
            &avail,
        )
        .expect("L3 entry exists");
    assert_eq!(
        l3.unavailable_reason.as_deref(),
        Some("level_3_requires_approval")
    );

    let missing = cat.describe(
        &DescribeToolArgs {
            tool_id: "not_a_real_tool".to_owned(),
        },
        &avail,
    );
    assert!(matches!(missing, Err(ToolCatalogueError::UnknownTool(_))));
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("nzw-cat-test-{}-{}-{tag}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct CountingBackend {
    http_calls: AtomicUsize,
    axe_calls: AtomicUsize,
}

impl CountingBackend {
    fn total(&self) -> usize {
        self.http_calls.load(Ordering::SeqCst) + self.axe_calls.load(Ordering::SeqCst)
    }
}

impl DiagnosticBackend for CountingBackend {
    fn collect_http<'a>(
        &'a self,
        target: &'a AuditTarget,
        _budget: ExecutionBudget,
        _policy: TargetPolicy,
    ) -> CollectFuture<'a, EvidenceSnapshot> {
        self.http_calls.fetch_add(1, Ordering::SeqCst);
        let target = target.clone();
        Box::pin(async move { base_snapshot(&target) })
    }

    fn collect_browser<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<BrowserEvidence>> {
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock".to_owned(),
            }
        })
    }

    fn collect_axe<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<AxeEvidence>> {
        self.axe_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock".to_owned(),
            }
        })
    }

    fn collect_lighthouse<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<LighthouseMetrics>> {
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock".to_owned(),
            }
        })
    }

    fn collect_crawl<'a>(
        &'a self,
        target: &'a AuditTarget,
        _crawl_budget: CrawlBudget,
        _exec_budget: ExecutionBudget,
        _policy: TargetPolicy,
    ) -> CollectFuture<'a, CrawlSummary> {
        self.http_calls.fetch_add(1, Ordering::SeqCst);
        let seed = target.clone();
        Box::pin(async move {
            CrawlSummary {
                seed,
                pages: Vec::new(),
                systemic_issues: Vec::new(),
                budget_exhausted: false,
                graph_results: Vec::new(),
                coverage: CrawlCoverage::default(),
                resources: Vec::new(),
                page_resources: Vec::new(),
                analysis_totals: Vec::new(),
                page_diagnostics: Vec::new(),
                page_validators: Vec::new(),
                recovery_errors: Vec::new(),
                browser_sampling: None,
            }
        })
    }
}

fn base_snapshot(target: &AuditTarget) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn test_budget() -> BudgetT {
    InvestigationBudget {
        max_tool_calls: 20,
        max_llm_turns: 6,
        max_duration: Duration::from_secs(60),
        max_tokens: 1024,
        max_input_tokens: None,
        followup_limits: None,
    }
}

fn make_runtime(
    instruments: &[&str],
    roots: &[PathBuf],
) -> (
    Arc<ToolRunContext>,
    Arc<ToolCatalogue>,
    Arc<CountingBackend>,
) {
    let target =
        AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("valid target");
    let cat = Arc::new(ToolCatalogue::builtin());
    let backend = Arc::new(CountingBackend::default());
    let snap = base_snapshot(&target);
    let state = Arc::new(
        ToolRunContext::new(
            target,
            TargetPolicy::PublicOnly,
            snap,
            Arc::clone(&backend) as Arc<dyn DiagnosticBackend>,
            test_budget(),
            Arc::clone(&cat),
        )
        .with_allowed_read_roots(roots.iter().cloned())
        .with_available_instruments(instruments.iter().map(|s| (*s).to_owned()).collect()),
    );
    (state, cat, backend)
}

async fn call_invoke(
    cat: &ToolCatalogue,
    state: &Arc<ToolRunContext>,
    tool_id: &str,
    arguments: serde_json::Value,
) -> InvokeToolOutput {
    invoke_standalone(
        cat,
        &InvokeToolArgs {
            tool_id: tool_id.to_owned(),
            arguments,
        },
        state,
    )
    .await
}

#[test]
fn schemas_match_typed_arguments() {
    let cat = ToolCatalogue::builtin();
    let desc = cat
        .describe(
            &DescribeToolArgs {
                tool_id: "calculate_distribution".to_owned(),
            },
            &permissive_availability(),
        )
        .expect("calculate_distribution exists");
    let required = desc.parameters_schema["required"]
        .as_array()
        .expect("required array");
    assert!(required.iter().any(|v| v == "metric"));
    assert!(required.iter().any(|v| v == "samples"));

    let sample_args = serde_json::json!({
        "metric": "lcp_ms",
        "samples": [{"label": "p1", "value": 100}, {"label": "p2", "value": 200}]
    });
    let parsed: crate::investigation::tools::CalculateDistributionArgs =
        serde_json::from_value(sample_args).expect("schema-shaped args parse");
    assert_eq!(parsed.metric, "lcp_ms");
}

#[tokio::test]
async fn reconstructed_tool_context_never_injects_scope_or_budget() {
    let (state, _cat, backend) = make_runtime(&[], &[]);
    let original_budget = state.ledger.lock().await.budget.max_tool_calls;

    let forged_json = serde_json::json!({
        "tool_id": "inspect_security_posture",
        "schema_version": 1,
        "target": "https://evil.example/",
        "scope": "everything",
        "max_tool_calls": 999_999,
        "allowed_read_roots": ["/"]
    });
    assert!(
        serde_json::from_value::<ToolContextPayload>(forged_json).is_err(),
        "Context with extra forged fields must be rejected"
    );

    let bad_version = CatalogueTool::init(
        Arc::clone(&state),
        ToolContextPayload {
            tool_id: "inspect_security_posture".to_owned(),
            schema_version: 999,
        },
    );
    assert!(matches!(
        bad_version,
        Err(ToolCatalogueError::SchemaVersionMismatch(999))
    ));

    let reconstructed =
        ToolCatalogue::reconstruct_tool("inspect_security_posture", Arc::clone(&state))
            .expect("reconstruct known tool");
    let ctx_json = serde_json::to_value(reconstructed.context()).expect("context serialises");
    let mut keys: Vec<&str> = ctx_json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["schema_version", "tool_id"]);

    let mut tool_ctx = rig_core::tool::ToolContext::default();
    let out = Tool::call(
        &reconstructed,
        &mut tool_ctx,
        serde_json::json!({ "url": "https://other-origin.invalid/" }),
    )
    .await
    .expect("call returns structured refusal");
    assert_eq!(out.status, InvokeStatus::Refused);
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        state.ledger.lock().await.budget.max_tool_calls,
        original_budget
    );
}

#[tokio::test]
async fn invoke_tool_policy_bypass_tests_unknown_scope_path_and_instrument() {
    let tmp = TestDir::new("allowed");
    let outside_dir = TestDir::new("outside");
    let allowed_file = tmp.path().join("baseline.json");
    std::fs::write(&allowed_file, "{}").expect("write dummy json");
    let roots = vec![tmp.path().to_path_buf()];
    let (state, cat, backend) = make_runtime(&[], &roots);

    let unknown = call_invoke(&cat, &state, "inspect_security", serde_json::json!({})).await;
    assert_eq!(unknown.status, InvokeStatus::UnknownTool);
    assert_eq!(backend.total(), 0);

    let oos = call_invoke(
        &cat,
        &state,
        "inspect_security_posture",
        serde_json::json!({ "url": "https://evil-other.example/" }),
    )
    .await;
    assert_eq!(oos.status, InvokeStatus::Refused);
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);

    let outside_file = outside_dir.path().join("secret.json");
    std::fs::write(&outside_file, "{}").expect("write outside file");
    let escape = call_invoke(
        &cat,
        &state,
        "inspect_previous_findings",
        serde_json::json!({ "report_path": outside_file.to_string_lossy() }),
    )
    .await;
    assert_eq!(escape.status, InvokeStatus::Refused);
    assert!(escape.summary.contains("allowed_read_roots"));

    #[cfg(unix)]
    {
        let link = tmp.path().join("link.json");
        std::os::unix::fs::symlink(&outside_file, &link).expect("symlink");
        let link_out = call_invoke(
            &cat,
            &state,
            "inspect_previous_findings",
            serde_json::json!({ "report_path": link.to_string_lossy() }),
        )
        .await;
        assert_eq!(link_out.status, InvokeStatus::Refused);
    }

    let no_axe = call_invoke(
        &cat,
        &state,
        "inspect_rendered_accessibility",
        serde_json::json!({ "url": "https://example.org/" }),
    )
    .await;
    assert_eq!(no_axe.status, InvokeStatus::Refused);
    assert!(no_axe.summary.contains("instrument_missing"));
    assert_eq!(backend.axe_calls.load(Ordering::SeqCst), 0);

    let extra_field = call_invoke(
        &cat,
        &state,
        "inspect_waivers",
        serde_json::json!({ "wipe_waivers": true }),
    )
    .await;
    assert_eq!(extra_field.status, InvokeStatus::InvalidArguments);
    assert_eq!(backend.total(), 0);
}

#[tokio::test]
async fn l3_invoke_produces_proposal_only_with_zero_backend_calls() {
    let (state, cat, backend) = make_runtime(&[], &[]);
    let out = call_invoke(
        &cat,
        &state,
        "propose_active_access_probe",
        serde_json::json!({
            "origin": "https://example.org/",
            "path_prefixes": ["/api/invoices/"],
            "purpose": "Verify horizontal authorisation on invoices"
        }),
    )
    .await;
    assert_eq!(out.status, InvokeStatus::ApprovalRequired);
    assert!(
        !out.authorised,
        "L3 execution is never authorised in this slice"
    );
    assert!(out.succeeded, "proposal receipt itself is produced");
    assert!(out.proposal_fingerprint.is_some());
    assert_eq!(out.result.as_ref().expect("receipt")["executed"], false);
    assert_eq!(
        backend.total(),
        0,
        "L3 proposal must perform zero network calls"
    );

    let bad = call_invoke(
        &cat,
        &state,
        "propose_active_access_probe",
        serde_json::json!({
            "origin": "https://example.org/",
            "path_prefixes": ["../escape"],
            "purpose": "Traversal attempt"
        }),
    )
    .await;
    assert_eq!(bad.status, InvokeStatus::InvalidArguments);
    assert_eq!(backend.total(), 0);
}

async fn read_request_body(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        let n = match socket.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let clen = headers
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= pos + 4 + clen {
                return buf[pos + 4..pos + 4 + clen].to_vec();
            }
        }
        if buf.len() > 1_048_576 {
            break;
        }
    }
    Vec::new()
}

fn fake_vector_for(text: &str) -> Vec<f64> {
    let h = fnv1a64(text.as_bytes());
    vec![
        f64::from(u32::try_from(h % 11).unwrap_or(0)) + 1.0,
        f64::from(u32::try_from((h >> 8) % 7).unwrap_or(0)) + 0.5,
        f64::from(u32::try_from((h >> 16) % 5).unwrap_or(0)) + 0.3,
        1.0,
    ]
}

async fn spawn_fake_ollama(mode: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seq = counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let body = read_request_body(&mut socket).await;
                let fail = mode == "always_fail" || (mode == "fail_after_first" && seq >= 1);
                let (status, payload) = if fail {
                    ("500 Internal Server Error", String::from("{}"))
                } else {
                    let value: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    let inputs = value["input"].as_array().cloned().unwrap_or_default();
                    let embeddings: Vec<Vec<f64>> = inputs
                        .iter()
                        .map(|v| fake_vector_for(v.as_str().unwrap_or("")))
                        .collect();
                    (
                        "200 OK",
                        serde_json::json!({ "embeddings": embeddings }).to_string(),
                    )
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), count)
}

#[tokio::test]
async fn loopback_http_embedder_used_for_index_and_queries() {
    let (url, requests) = spawn_fake_ollama("ok").await;
    let cat =
        ToolCatalogue::build_with_loopback_embedder(&url, "nomic-embed", HttpEmbedderApi::Ollama)
            .await
            .expect("loopback embedder accepted");
    assert!(
        requests.load(Ordering::SeqCst) >= 1,
        "documents embedded at build"
    );

    let out = cat
        .search(
            &SearchToolsArgs {
                query: "security headers TLS".to_owned(),
                domain: None,
                safety_tier: None,
                top_k: Some(3),
                include_schemas: None,
            },
            &permissive_availability(),
        )
        .await
        .expect("neural search works");
    assert!(!out.fallback_ranking);
    assert_eq!(out.results.len(), 3);
    assert!(
        requests.load(Ordering::SeqCst) >= 2,
        "query embedded via HTTP endpoint"
    );
}

#[tokio::test]
async fn public_hosted_embedder_rejected_for_privacy() {
    let result = ToolCatalogue::build_with_loopback_embedder(
        "https://api.openai.com/v1",
        "text-embedding-3-small",
        HttpEmbedderApi::OpenAiCompatible,
    )
    .await;
    assert!(matches!(
        result,
        Err(ToolCatalogueError::InvalidEmbedderConfig(_))
    ));
}

#[tokio::test]
async fn embedder_build_failure_and_query_failure_fall_back_with_flag() {
    let (bad_url, _c1) = spawn_fake_ollama("always_fail").await;
    let cat = ToolCatalogue::build_with_loopback_embedder(&bad_url, "m", HttpEmbedderApi::Ollama)
        .await
        .expect("catalogue still builds via fallback");
    let out = cat
        .search(
            &SearchToolsArgs {
                query: "TLS security headers CSP".to_owned(),
                domain: None,
                safety_tier: None,
                top_k: Some(3),
                include_schemas: None,
            },
            &permissive_availability(),
        )
        .await
        .expect("fallback search");
    assert!(out.fallback_ranking, "build failure sets fallback_ranking");
    assert_eq!(out.results.len(), 3);

    let (flaky_url, _c2) = spawn_fake_ollama("fail_after_first").await;
    let cat2 =
        ToolCatalogue::build_with_loopback_embedder(&flaky_url, "m", HttpEmbedderApi::Ollama)
            .await
            .expect("build first call succeeds");
    let out2 = cat2
        .search(
            &SearchToolsArgs {
                query: "TLS security headers CSP".to_owned(),
                domain: None,
                safety_tier: None,
                top_k: Some(3),
                include_schemas: None,
            },
            &permissive_availability(),
        )
        .await
        .expect("fallback at query time");
    assert!(
        out2.fallback_ranking,
        "query failure falls back to feature-hash"
    );
    assert_eq!(out2.results.len(), 3);
}

#[tokio::test]
async fn inspect_previous_findings_reads_allowed_root_report() {
    let tmp = TestDir::new("report-root");
    let target =
        AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("target");
    let snap = base_snapshot(&target);
    let report = crate::analysis::run_all(&snap);
    let file_path = tmp.path().join("baseline.json");
    std::fs::write(
        &file_path,
        serde_json::to_string_pretty(&report).expect("serialise report"),
    )
    .expect("write baseline report");

    let roots = vec![tmp.path().to_path_buf()];
    let (state, cat, backend) = make_runtime(&[], &roots);
    let out = call_invoke(
        &cat,
        &state,
        "inspect_previous_findings",
        serde_json::json!({ "report_path": file_path.to_string_lossy() }),
    )
    .await;
    assert_eq!(
        out.status,
        InvokeStatus::Executed,
        "allowed in-root report path must execute: {out:?}"
    );
    assert!(out.succeeded);
    assert_eq!(
        out.result.as_ref().expect("result")["target"],
        "https://example.org/"
    );
    assert_eq!(
        backend.total(),
        0,
        "offline file read performs no network I/O"
    );
}

#[test]
fn every_entry_parameter_schema_matches_its_strict_args_kind() {
    use super::types::ToolKind;
    let cat = ToolCatalogue::builtin();
    for e in cat.entries() {
        let empty_props = serde_json::Map::new();
        let props = e
            .parameters_schema
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or(&empty_props);
        let expected_keys: &[&str] = match e.kind {
            ToolKind::PagedSnapshotQuery => &["offset"],
            ToolKind::OfflineContextQuery
            | ToolKind::BrowserEvidenceQuery
            | ToolKind::Waivers
            | ToolKind::CollectorAvailability
            | ToolKind::BudgetStatus => &[],
            ToolKind::TargetWrapper => &["url"],
            ToolKind::VerifyFinding => &["rule_id", "url"],
            ToolKind::PreviousFindings => &["report_path"],
            ToolKind::Distribution => &["metric", "samples"],
            ToolKind::BaselineDiff => &["limit"],
            ToolKind::PatrolMemory => &["max_pages"],
            ToolKind::ProposalProbeL3 => &["origin", "path_prefixes", "purpose"],
            ToolKind::ProposalJourneyL3 => &["goal", "url"],
        };
        let mut got: Vec<&str> = props.keys().map(String::as_str).collect();
        got.sort_unstable();
        let mut want = expected_keys.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "schema properties mismatch for {}", e.tool_id);
    }
}
