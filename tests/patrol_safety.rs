//! Patrol integrity and opt-in AI safety regressions (external audit C-16 and C-06).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netzzwergenwacht::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::intelligence::{LlmBudget, LlmFuture, LlmProvider};
use netzzwergenwacht::investigation::LiveDiagnosticBackend;
use netzzwergenwacht::patrol::memory::ApplicationMemory;
use netzzwergenwacht::patrol::{PatrolBudget, run_patrol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct SpyLlm {
    calls: AtomicUsize,
}

impl LlmProvider for SpyLlm {
    fn model_name(&self) -> &'static str {
        "spy-patrol-llm"
    }

    fn complete<'a>(
        &'a self,
        _system: &'a str,
        _user: &'a str,
        _budget: LlmBudget,
    ) -> LlmFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(r#"{"ready_to_conclude":true,"conclusion":"spy recorded"}"#.to_owned())
        })
    }
}

async fn spawn_site(fail_all: Arc<AtomicBool>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            if fail_all.load(Ordering::SeqCst) {
                continue;
            }
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path.starts_with("/robots.txt") {
                    let body = "User-agent: *\nAllow: /\n";
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                    return;
                }
                let body = "<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Same Title</title><meta name=\"description\" content=\"Identical description across pages\"></head><body><main><h1>Same H1</h1><p>Identical body copy for duplicate cluster anomaly.</p><a href=\"/\">home</a><a href=\"/two\">two</a><a href=\"/three\">three</a></main></body></html>";
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "nzw-patrol-safety-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

fn read_memory(dir: &Path) -> ApplicationMemory {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            && name != "catalog.index.json"
        {
            let raw = std::fs::read_to_string(&path).unwrap();
            return serde_json::from_str(&raw).unwrap();
        }
    }
    panic!("no patrol memory file in {dir:?}");
}

fn http_status(report: &netzzwergenwacht::analysis::AuditReport) -> Option<u16> {
    match &report.http {
        CollectorOutcome::Captured { data } => Some(data.status_code),
        _ => None,
    }
}

fn fast_budget() -> ExecutionBudget {
    ExecutionBudget {
        audit_timeout: Duration::from_secs(15),
        http_timeout: Duration::from_secs(3),
        ..ExecutionBudget::default()
    }
}

#[tokio::test]
async fn failed_patrol_is_never_quiet_and_keeps_healthy_reports() {
    let fail_all = Arc::new(AtomicBool::new(false));
    let (base, handle) = spawn_site(Arc::clone(&fail_all)).await;
    let mem_dir = temp_dir("failed-mem");
    let seed = AuditTarget::parse(&format!("{base}/"), TargetPolicy::AllowPrivate).unwrap();
    let backend: Arc<dyn netzzwergenwacht::investigation::DiagnosticBackend> =
        Arc::new(LiveDiagnosticBackend);

    let p1 = Box::pin(run_patrol(
        seed.clone(),
        TargetPolicy::AllowPrivate,
        fast_budget(),
        PatrolBudget::default(),
        Some(&mem_dir),
        None,
        Arc::clone(&backend),
    ))
    .await;
    assert!(p1.execution_succeeded, "first healthy patrol must succeed");

    let mem1 = read_memory(&mem_dir);
    assert_eq!(
        mem1.baseline_report.as_ref().and_then(http_status),
        Some(200)
    );
    assert_eq!(mem1.latest_report.as_ref().and_then(http_status), Some(200));

    // Server now closes every connection without answering, simulating dead origin sessions.
    fail_all.store(true, Ordering::SeqCst);
    let spy = SpyLlm {
        calls: AtomicUsize::new(0),
    };
    let p2 = Box::pin(run_patrol(
        seed,
        TargetPolicy::AllowPrivate,
        fast_budget(),
        PatrolBudget::default(),
        Some(&mem_dir),
        Some(&spy),
        backend,
    ))
    .await;
    handle.abort();

    assert!(
        !p2.execution_succeeded,
        "patrol against dead origin must fail execution"
    );
    assert!(
        !p2.is_quiet_patrol,
        "a failed fetch must never produce is_quiet_patrol=true"
    );
    assert_eq!(spy.calls.load(Ordering::SeqCst), 0);

    let mem2 = read_memory(&mem_dir);
    assert_eq!(
        mem2.baseline_report.as_ref().and_then(http_status),
        Some(200),
        "failed run overwrote healthy baseline report"
    );
    assert_eq!(
        mem2.latest_report.as_ref().and_then(http_status),
        Some(200),
        "failed run overwrote latest healthy report"
    );
    for (url, page) in &mem2.page_records {
        if mem1.page_records.contains_key(url) {
            assert_eq!(
                page.latest_report.as_ref().and_then(http_status),
                Some(200),
                "failed page fetch replaced prior healthy page report for {url}"
            );
            assert_eq!(
                page.healthy_streak, 0,
                "failed fetch must not extend healthy streak"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&mem_dir);
}

#[tokio::test]
async fn default_patrol_budget_never_uses_supplied_llm_but_opt_in_does() {
    let fail_all = Arc::new(AtomicBool::new(false));
    let (base, _handle) = spawn_site(fail_all).await;
    let seed = AuditTarget::parse(&format!("{base}/"), TargetPolicy::AllowPrivate).unwrap();
    let backend: Arc<dyn netzzwergenwacht::investigation::DiagnosticBackend> =
        Arc::new(LiveDiagnosticBackend);

    assert!(!PatrolBudget::default().allow_ai_escalation);
    let spy_off = SpyLlm {
        calls: AtomicUsize::new(0),
    };
    let p_default = Box::pin(run_patrol(
        seed.clone(),
        TargetPolicy::AllowPrivate,
        fast_budget(),
        PatrolBudget::default(),
        None,
        Some(&spy_off),
        Arc::clone(&backend),
    ))
    .await;
    assert_eq!(
        spy_off.calls.load(Ordering::SeqCst),
        0,
        "default patrol budget must not call an available LLM"
    );
    assert_eq!(p_default.resource_ledger.llm_requests, 0);

    let spy_on = SpyLlm {
        calls: AtomicUsize::new(0),
    };
    let opt_in = PatrolBudget {
        allow_ai_escalation: true,
        ..PatrolBudget::default()
    };
    let p_opt = Box::pin(run_patrol(
        seed,
        TargetPolicy::AllowPrivate,
        fast_budget(),
        opt_in,
        None,
        Some(&spy_on),
        backend,
    ))
    .await;
    assert!(
        !p_opt.anomalies.is_empty(),
        "fixture with duplicate titles/meta must raise anomalies"
    );
    assert!(
        spy_on.calls.load(Ordering::SeqCst) > 0,
        "explicit allow_ai_escalation opt-in must permit specialist calls"
    );
}

async fn spawn_llm_sink() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let body = r#"{"id":"x","object":"chat.completion","created":1,"model":"mock","choices":[{"index":0,"message":{"role":"assistant","content":"{\"ready_to_conclude\":true,\"conclusion\":\"ok\"}"},"finish_reason":"stop"}]}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn cli_patrol_needs_ai_flag_even_with_configured_llm_route() {
    let fail_all = Arc::new(AtomicBool::new(false));
    let (base, _site_handle) = spawn_site(fail_all).await;
    let (llm_addr, llm_hits) = spawn_llm_sink().await;
    let mem_dir = temp_dir("cli-ai-mem");
    let cfg_path = mem_dir.join("config.toml");
    std::fs::create_dir_all(&mem_dir).unwrap();
    std::fs::write(
        &cfg_path,
        format!(
            "[models.default]\nprovider = \"openai\"\nmodel = \"gpt-test-ambient\"\nbase_url = \"http://{llm_addr}/v1\"\napi_key_env = \"NZW_LLM_API_KEY\"\n"
        ),
    )
    .unwrap();
    let mem_default = mem_dir.join("m-default");
    let mem_ai = mem_dir.join("m-ai");
    std::fs::create_dir_all(&mem_default).unwrap();
    std::fs::create_dir_all(&mem_ai).unwrap();

    let run_cli = |ai_flag: bool| {
        let dir = if ai_flag { &mem_ai } else { &mem_default };
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_nzw"));
        cmd.current_dir(dir);
        cmd.arg("patrol")
            .arg(&base)
            .arg("--max-pages")
            .arg("4")
            .arg("--allow-private")
            .arg("--memory-dir")
            .arg(dir.join("memory"))
            .arg("--config")
            .arg(&cfg_path)
            .env("NZW_LLM_API_KEY", "ambient-test-key");
        if ai_flag {
            cmd.arg("--ai");
        }
        cmd
    };

    let out_default = run_cli(false).output().await.unwrap();
    assert_eq!(
        llm_hits.load(Ordering::SeqCst),
        0,
        "configured LLM route without --ai must not reach the LLM endpoint"
    );
    assert!(
        out_default.status.success() || out_default.status.code() == Some(1),
        "default patrol exit {:?}, stderr: {}",
        out_default.status.code(),
        String::from_utf8_lossy(&out_default.stderr)
    );

    let out_ai = run_cli(true).output().await.unwrap();
    assert!(
        out_ai.status.success() || out_ai.status.code() == Some(1),
        "--ai patrol exit {:?}, stderr: {}",
        out_ai.status.code(),
        String::from_utf8_lossy(&out_ai.stderr)
    );
    assert!(
        llm_hits.load(Ordering::SeqCst) > 0,
        "explicit --ai flag must allow LLM escalation requests"
    );

    let _ = std::fs::remove_dir_all(&mem_dir);
}

#[tokio::test]
async fn patrol_specialist_keeps_page_titles_out_of_system_prompt_and_frames_user_data() {
    use std::sync::Mutex;
    struct RecLlm {
        systems: Mutex<Vec<String>>,
        users: Mutex<Vec<String>>,
    }
    impl LlmProvider for RecLlm {
        fn model_name(&self) -> &'static str {
            "rec-patrol-llm"
        }
        fn complete<'a>(&'a self, system: &'a str, user: &'a str, _b: LlmBudget) -> LlmFuture<'a> {
            self.systems.lock().unwrap().push(system.to_owned());
            self.users.lock().unwrap().push(user.to_owned());
            if system.contains("specialist member of Die Zwergenbrigade") {
                Box::pin(async move {
                    Ok(r#"{"confirmed_observations":[],"evidence_refs":[],"remaining_uncertainty":"u","requested_tool":null,"recommendation":"r"}"#.to_owned())
                })
            } else {
                Box::pin(async move {
                    Ok(r#"{"ready_to_conclude":true,"conclusion":"done"}"#.to_owned())
                })
            }
        }
    }

    let fail_all = Arc::new(AtomicBool::new(false));
    let (base, _h) = spawn_site(fail_all).await;
    let seed = AuditTarget::parse(&format!("{base}/"), TargetPolicy::AllowPrivate).unwrap();
    let backend: Arc<dyn netzzwergenwacht::investigation::DiagnosticBackend> =
        Arc::new(LiveDiagnosticBackend);
    let llm = RecLlm {
        systems: Mutex::new(Vec::new()),
        users: Mutex::new(Vec::new()),
    };
    let budget = PatrolBudget {
        allow_ai_escalation: true,
        ..PatrolBudget::default()
    };
    let _ = Box::pin(run_patrol(
        seed,
        TargetPolicy::AllowPrivate,
        fast_budget(),
        budget,
        None,
        Some(&llm),
        backend,
    ))
    .await;

    let systems = llm.systems.lock().unwrap();
    let users = llm.users.lock().unwrap();
    let spec_idx: Vec<usize> = systems
        .iter()
        .enumerate()
        .filter(|(_, s)| s.contains("specialist member of Die Zwergenbrigade"))
        .map(|(i, _)| i)
        .collect();
    assert!(!spec_idx.is_empty(), "expected specialist LLM calls");
    for &i in &spec_idx {
        assert!(
            !systems[i].contains("Same Title") && !systems[i].contains("Same H1"),
            "page-derived text leaked into specialist system prompt: {}",
            systems[i]
        );
        // ADR 0052 replaced static `<untrusted_audit_evidence>` tags with per-run
        // nonce-framed `<evidence-{token}>...</evidence-{token}>` delimiters.
        assert!(
            users[i].contains("<evidence-") && users[i].contains("</evidence-"),
            "specialist user message must be wrapped in a nonce-framed envelope: {}",
            users[i]
        );
        assert_eq!(
            users[i].matches("<evidence-").count(),
            1,
            "specialist user message must have exactly one opening envelope"
        );
        assert_eq!(
            users[i].matches("</evidence-").count(),
            1,
            "specialist user message must have exactly one closing envelope"
        );
        assert!(
            !users[i].contains("</untrusted_audit_evidence>"),
            "legacy static closer must not appear"
        );
    }
}
