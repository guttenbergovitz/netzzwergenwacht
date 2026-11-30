//! Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` server.
//!
//! Exposes deterministic `NetzZwergenWacht` validation, single-URL audit, and
//! bounded site-scan tools over line-delimited JSON-RPC on `stdin`/`stdout`.

use std::io::{BufRead as _, Write as _};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::analysis::assessment::{assess_crawl_summary, assess_from_analysers};
use crate::discovery::{CrawlBudget, PageCrawlStatus, ResourceKind};
use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, Severity, TargetPolicy};
use crate::evidence_store::EvidenceStore;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    /// Protocol version; absent values are tolerated, other versions are rejected.
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

/// Runs the blocking line-delimited MCP `stdio` loop until EOF.
///
/// `allow_private` is fixed at server startup (`nzw mcp --allow-private`) and
/// cannot be escalated by MCP tool callers.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `stdin` or writing to `stdout` fails.
pub async fn run_stdio_server(allow_private: bool) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_mcp_request_line(trimmed, allow_private).await {
            stdout.write_all(reply.as_bytes())?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 request line under the server's fixed `allow_private` policy.
pub async fn handle_mcp_request_line(line: &str, allow_private: bool) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(req) => req,
        Err(err) => {
            return serde_json::to_string(&JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("Parse error: {err}"),
                }),
            })
            .ok();
        }
    };

    // Notifications omit `id` and expect no reply.
    let id = req.id?;

    if req
        .jsonrpc
        .as_deref()
        .is_some_and(|version| version != "2.0")
    {
        return serde_json::to_string(&err_response(
            id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"".to_owned(),
        ))
        .ok();
    }

    let response = match req.method.as_str() {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "netzzwergenwacht",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => ok_response(id, json!({})),
        "tools/list" => ok_response(id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => handle_tool_call(id, &req.params, allow_private).await,
        other => err_response(id, -32601, format!("Method not found: {other}")),
    };
    serde_json::to_string(&response).ok()
}

fn ok_response(id: Value, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    }
}

fn err_response(id: Value, code: i64, message: String) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError { code, message }),
    }
}

fn mcp_tool_definitions() -> Value {
    let mut defs = mcp_live_tool_definitions();
    defs.extend(mcp_store_tool_definitions());
    Value::Array(defs)
}

fn mcp_live_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "nzw_validate_url",
            "description": "Validate a target URL against NetzZwergenWacht SSRF and target policies without performing network I/O.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "nzw_audit_url",
            "description": "Run a bounded deterministic audit on a single URL and return prioritised LLM fix prompts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "nzw_scan_site",
            "description": "Run a bounded same-origin site scan and return grouped fix prompts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "max_pages": { "type": "integer", "default": 10 },
                    "max_depth": { "type": "integer", "default": 2 }
                },
                "required": ["url"]
            }
        }),
    ]
}

fn mcp_store_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "nzw_list_runs",
            "description": "List recent persisted crawl/audit runs from the local EvidenceStore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "db_path": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 }
                }
            }
        }),
        json!({
            "name": "nzw_query_findings",
            "description": "Query persisted findings for a run_id from EvidenceStore, optionally filtered by page_url or min_severity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "page_url": { "type": "string" },
                    "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                    "db_path": { "type": "string" },
                    "limit": { "type": "integer", "default": 25 }
                },
                "required": ["run_id"]
            }
        }),
        json!({
            "name": "nzw_query_pages",
            "description": "Query persisted crawled pages for a run_id from EvidenceStore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "status": { "type": "string" },
                    "db_path": { "type": "string" },
                    "limit": { "type": "integer", "default": 25 }
                },
                "required": ["run_id"]
            }
        }),
        json!({
            "name": "nzw_query_resources",
            "description": "Query persisted subresources for a run_id from EvidenceStore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["script", "stylesheet", "image"] },
                    "db_path": { "type": "string" },
                    "limit": { "type": "integer", "default": 25 }
                },
                "required": ["run_id"]
            }
        }),
        json!({
            "name": "nzw_query_systemic_issues",
            "description": "Query systemic defect clusters for a run_id from EvidenceStore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "db_path": { "type": "string" },
                    "limit": { "type": "integer", "default": 25 }
                },
                "required": ["run_id"]
            }
        }),
        json!({
            "name": "nzw_query_graph_results",
            "description": "Query cross-page ApplicationGraph analyser results for a run_id from EvidenceStore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": { "type": "string" },
                    "db_path": { "type": "string" }
                },
                "required": ["run_id"]
            }
        }),
    ]
}

fn tool_error_response(id: Value, message: &str) -> JsonRpcResponse {
    ok_response(
        id,
        json!({
            "isError": true,
            "content": [{ "type": "text", "text": message }]
        }),
    )
}

async fn handle_tool_call(id: Value, params: &Value, allow_private: bool) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return err_response(id, -32602, "Missing tool `name`".to_owned());
    };
    let args = params.get("arguments").unwrap_or(&Value::Null);

    if matches!(
        name,
        "nzw_list_runs"
            | "nzw_query_findings"
            | "nzw_query_pages"
            | "nzw_query_resources"
            | "nzw_query_systemic_issues"
            | "nzw_query_graph_results"
    ) {
        return handle_store_tool_call(id, name, args).await;
    }

    let policy = if allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };
    let Some(raw_url) = args.get("url").and_then(Value::as_str) else {
        return err_response(id, -32602, "Missing required argument `url`".to_owned());
    };

    let target = match AuditTarget::parse(raw_url, policy) {
        Ok(t) => t,
        Err(err) => return tool_error_response(id, &format!("invalid target: {err}")),
    };

    match name {
        "nzw_validate_url" => ok_response(
            id,
            json!({
                "content": [{ "type": "text", "text": format!("valid: {}", target.as_str()) }]
            }),
        ),
        "nzw_audit_url" => {
            // Same audit engine and deadline as `nzw check`, without optional instruments.
            let report =
                crate::orchestration::execute_check(&crate::orchestration::CheckExecutionRequest {
                    target: target.clone(),
                    budget: ExecutionBudget::default(),
                    policy,
                    caa_doh_endpoint: None,
                    requested_instruments: std::collections::BTreeSet::new(),
                    auto_instruments: false,
                    check_external: false,
                })
                .await;
            let http_ok = matches!(
                report.http,
                CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
            );
            let assessment = assess_from_analysers(&report.analysers, http_ok, Vec::new());
            let text = crate::report_llm::render_audit_llm(&report, &assessment);
            ok_response(id, json!({ "content": [{ "type": "text", "text": text }] }))
        }
        "nzw_scan_site" => {
            let max_pages = args
                .get("max_pages")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(10)
                .clamp(1, 50);
            let max_depth = args
                .get("max_depth")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(2)
                .min(4);
            let exec_budget = ExecutionBudget::default();
            // Same scan engine and deadline as `nzw scan`. Without the cache nothing is read
            // from or written to disk, so the tool stays side-effect free.
            let summary =
                crate::orchestration::execute_scan(&crate::orchestration::ScanExecutionRequest {
                    target: target.clone(),
                    crawl_budget: CrawlBudget {
                        max_pages,
                        max_depth,
                        max_duration: exec_budget.audit_timeout,
                    },
                    exec_budget,
                    policy,
                    strategy: crate::discovery::CrawlStrategy::Http,
                    rule_selection: crate::analysis::RuleSelection::default(),
                    use_cache: false,
                    auto_instruments: false,
                    browser_sample: 0,
                    check_external: false,
                    evidence_dir: std::path::PathBuf::new(),
                })
                .await
                .summary;
            let assessment = assess_crawl_summary(&summary);
            let text = crate::report_llm::render_scan_llm(target.as_str(), &summary, &assessment);
            ok_response(id, json!({ "content": [{ "type": "text", "text": text }] }))
        }
        other => err_response(id, -32601, format!("Unknown tool: {other}")),
    }
}

async fn handle_store_tool_call(id: Value, name: &str, args: &Value) -> JsonRpcResponse {
    let db_path = args
        .get("db_path")
        .and_then(Value::as_str)
        .unwrap_or(".nzw/evidence/evidence.db");
    let path = Path::new(db_path);
    if !path.exists() {
        return tool_error_response(id, &format!("evidence database not found: {db_path}"));
    }
    let store = match EvidenceStore::open(path).await {
        Ok(store) => store,
        Err(err) => return tool_error_response(id, &format!("failed to open store: {err}")),
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(25)
        .clamp(1, 100);

    if name == "nzw_list_runs" {
        return match store.runs(limit).await {
            Ok(runs) => json_text_response(id, &runs),
            Err(err) => tool_error_response(id, &format!("store error: {err}")),
        };
    }

    let Some(run_id) = args.get("run_id").and_then(Value::as_str) else {
        return err_response(id, -32602, "Missing required argument `run_id`".to_owned());
    };

    match name {
        "nzw_query_findings" => {
            let page_url = args.get("page_url").and_then(Value::as_str);
            let min_sev = args
                .get("min_severity")
                .and_then(Value::as_str)
                .and_then(parse_severity);
            match store.findings(run_id, page_url, min_sev, limit).await {
                Ok(rows) => json_text_response(id, &rows),
                Err(err) => tool_error_response(id, &format!("store error: {err}")),
            }
        }
        "nzw_query_pages" => {
            let status = args
                .get("status")
                .and_then(Value::as_str)
                .and_then(parse_page_status);
            match store.pages(run_id, status, limit).await {
                Ok(rows) => json_text_response(id, &rows),
                Err(err) => tool_error_response(id, &format!("store error: {err}")),
            }
        }
        "nzw_query_resources" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .and_then(parse_resource_kind);
            match store.resources(run_id, kind, limit).await {
                Ok(rows) => json_text_response(id, &rows),
                Err(err) => tool_error_response(id, &format!("store error: {err}")),
            }
        }
        "nzw_query_systemic_issues" => match store.systemic_issues(run_id, limit).await {
            Ok(rows) => json_text_response(id, &rows),
            Err(err) => tool_error_response(id, &format!("store error: {err}")),
        },
        "nzw_query_graph_results" => match store.graph_results(run_id).await {
            Ok(rows) => json_text_response(id, &rows),
            Err(err) => tool_error_response(id, &format!("store error: {err}")),
        },
        other => err_response(id, -32601, format!("Unknown tool: {other}")),
    }
}

fn json_text_response<T: Serialize>(id: Value, value: &T) -> JsonRpcResponse {
    match serde_json::to_string_pretty(value) {
        Ok(text) => ok_response(id, json!({ "content": [{ "type": "text", "text": text }] })),
        Err(err) => tool_error_response(id, &format!("failed to serialise response: {err}")),
    }
}

fn parse_severity(raw: &str) -> Option<Severity> {
    match raw.to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

fn parse_page_status(raw: &str) -> Option<PageCrawlStatus> {
    match raw.to_ascii_lowercase().as_str() {
        "investigated" => Some(PageCrawlStatus::Investigated),
        "partially_investigated" => Some(PageCrawlStatus::PartiallyInvestigated),
        "reused_evidence" => Some(PageCrawlStatus::ReusedEvidence),
        "skipped_budget" => Some(PageCrawlStatus::SkippedBudget),
        "excluded" => Some(PageCrawlStatus::Excluded),
        "unreachable" => Some(PageCrawlStatus::Unreachable),
        "unknown" => Some(PageCrawlStatus::Unknown),
        _ => None,
    }
}

fn parse_resource_kind(raw: &str) -> Option<ResourceKind> {
    match raw.to_ascii_lowercase().as_str() {
        "script" => Some(ResourceKind::Script),
        "stylesheet" => Some(ResourceKind::Stylesheet),
        "image" => Some(ResourceKind::Image),
        "font" => Some(ResourceKind::Font),
        "manifest" => Some(ResourceKind::Manifest),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_declaring_another_protocol_version_are_rejected() {
        let reply = handle_mcp_request_line(
            r#"{"jsonrpc":"1.0","id":7,"method":"ping","params":{}}"#,
            false,
        )
        .await
        .unwrap();
        let value: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(value["error"]["code"], -32600);

        let tolerated = handle_mcp_request_line(r#"{"id":8,"method":"ping","params":{}}"#, false)
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&tolerated).unwrap();
        assert!(value.get("error").is_none());
    }

    #[tokio::test]
    async fn mcp_server_handles_initialize_tools_list_and_validate_call() {
        let init = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            false,
        )
        .await
        .expect("init reply");
        assert!(init.contains("protocolVersion"));
        assert!(init.contains("netzzwergenwacht"));

        let list = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            false,
        )
        .await
        .expect("tools/list reply");
        assert!(list.contains("nzw_validate_url"));
        assert!(list.contains("nzw_audit_url"));
        assert!(list.contains("nzw_scan_site"));
        assert!(!list.contains("allow_private"));

        // Even if an untrusted caller passes allow_private: true, server policy stays PublicOnly.
        let blocked = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nzw_validate_url","arguments":{"url":"http://127.0.0.1/","allow_private":true}}}"#,
            false,
        )
        .await
        .expect("blocked reply");
        assert!(blocked.contains("\"isError\":true"));

        let call = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nzw_validate_url","arguments":{"url":"https://example.com/"}}}"#,
            false,
        )
        .await
        .expect("tools/call reply");
        assert!(call.contains("valid: https://example.com/"));

        let notif = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
            false,
        )
        .await;
        assert!(notif.is_none());
    }

    #[tokio::test]
    async fn mcp_store_tools_list_and_query_persisted_runs() {
        let list = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}"#,
            false,
        )
        .await
        .expect("tools/list");
        for expected in [
            "nzw_list_runs",
            "nzw_query_findings",
            "nzw_query_pages",
            "nzw_query_resources",
            "nzw_query_systemic_issues",
            "nzw_query_graph_results",
        ] {
            assert!(list.contains(expected), "missing {expected} in {list}");
        }

        let dir = std::env::temp_dir().join(format!("nzw-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("evidence.db");
        let store = EvidenceStore::open(&db_path).await.expect("open store");
        drop(store);

        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "nzw_list_runs",
                "arguments": { "db_path": db_path.to_string_lossy() }
            }
        });
        let reply = handle_mcp_request_line(&req.to_string(), false)
            .await
            .expect("runs reply");
        assert!(reply.contains("\"content\""), "unexpected reply: {reply}");
        assert!(
            !reply.contains("\"isError\":true"),
            "unexpected error reply: {reply}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
