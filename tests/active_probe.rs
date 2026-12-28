//! Access control probes against a local application with a deliberate defect (ADR 0051).
//!
//! The fixture serves one invoice each for Alice and Bob. Its behaviour decides whether a foreign
//! invoice is returned, refused, or answered in a way that must not lead to a conclusion.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use netzzwergenwacht::domain::{CheckStatus, ExecutionBudget, TargetPolicy};
use netzzwergenwacht::probe::evaluate::{Actor, InconclusiveReason, ProbeOutcome};
use netzzwergenwacht::probe::plan::{IdentityName, ProbePlan};
use netzzwergenwacht::probe::{self, ProbeReport, default_budget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ALICE_TOKEN: &str = "Bearer alice-s3cr3t";
const BOB_TOKEN: &str = "Bearer bob-s3cr3t";
const ALICE_MARKER: &str = "Alice Test Ltd";
const BOB_MARKER: &str = "Bob Test Ltd";

#[derive(Clone, Copy)]
enum Behaviour {
    /// Any signed-in identity reads any invoice.
    MissingOwnerCheck,
    /// Nobody needs to sign in.
    MissingSignIn,
    /// Only the owner reads an invoice.
    Corrected,
    /// A refusal is a page with status 200.
    AlwaysOk,
    /// A refusal is a redirect to another origin.
    RedirectTo(SocketAddr),
    /// The defect shows once and then disappears.
    DefectOnlyOnce,
}

fn answer(behaviour: Behaviour, request: &str, foreign_reads: &AtomicUsize) -> String {
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    let caller = request.lines().find_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case("authorization")
            .then_some(value.trim())
    });
    let (owner, invoice) = match path {
        "/invoices/1001" => (ALICE_TOKEN, ALICE_MARKER),
        "/invoices/2001" => (BOB_TOKEN, BOB_MARKER),
        _ => return response("404 Not Found", "", "no such invoice"),
    };
    let signed_in = matches!(caller, Some(ALICE_TOKEN | BOB_TOKEN));
    let allowed = caller == Some(owner)
        || match behaviour {
            Behaviour::MissingOwnerCheck => signed_in,
            Behaviour::MissingSignIn => true,
            Behaviour::DefectOnlyOnce => {
                signed_in && foreign_reads.fetch_add(1, Ordering::SeqCst) == 0
            }
            _ => false,
        };
    if allowed {
        return response("200 OK", "", &format!("{}{invoice}", " ".repeat(512)));
    }
    match behaviour {
        Behaviour::AlwaysOk => response("200 OK", "", "please sign in"),
        Behaviour::RedirectTo(addr) => response(
            "302 Found",
            &format!("Location: http://{addr}/sign-in\r\n"),
            "",
        ),
        _ if signed_in => response("403 Forbidden", "", "not yours"),
        _ => response("401 Unauthorized", "", "sign in"),
    }
}

fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn spawn(behaviour: Behaviour) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let foreign_reads = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let foreign_reads = Arc::clone(&foreign_reads);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let reply = answer(behaviour, &request, &foreign_reads);
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

fn file(addr: SocketAddr) -> String {
    format!(
        r#"
[scope]
origin = "http://{addr}"
path_prefixes = ["/invoices"]

[identities.alice]
header = "Authorization"
value_env = "NZW_TEST_PROBE_ALICE"

[identities.bob]
header = "Authorization"
value_env = "NZW_TEST_PROBE_BOB"

[[probes]]
id = "invoice-read"
owner = "alice"
other = "bob"
resource = {{ path = "/invoices/1001", marker = "{ALICE_MARKER}" }}
other_resource = {{ path = "/invoices/2001", marker = "{BOB_MARKER}" }}
missing_path = "/invoices/9999"
"#
    )
}

async fn run_with(addr: SocketAddr, bob: &str, budget: &ExecutionBudget) -> ProbeReport {
    let policy = TargetPolicy::AllowPrivate;
    let plan = ProbePlan::parse(&file(addr), policy).unwrap();
    let credentials = plan
        .resolve_credentials(|name| {
            Some(if name.ends_with("ALICE") {
                ALICE_TOKEN.to_owned()
            } else {
                bob.to_owned()
            })
        })
        .unwrap();
    probe::run(&plan, &credentials, budget, policy)
        .await
        .unwrap()
}

async fn run(behaviour: Behaviour) -> ProbeReport {
    run_with(spawn(behaviour).await, BOB_TOKEN, &default_budget()).await
}

fn inconclusive(reason: InconclusiveReason) -> ProbeOutcome {
    ProbeOutcome::Inconclusive { reason }
}

fn bob() -> Actor {
    Actor::Identity(IdentityName::new("bob").unwrap())
}

#[tokio::test]
async fn a_missing_owner_check_is_a_violation_by_the_other_identity() {
    let report = run(Behaviour::MissingOwnerCheck).await;

    let probe = &report.probes[0];
    assert_eq!(
        probe.outcome,
        ProbeOutcome::Violated {
            readers: vec![bob()]
        }
    );
    assert_eq!(probe.passes.len(), 2, "a violation needs a second pass");

    let [finding] = report.analyser.findings.as_slice() else {
        panic!("one finding expected: {:?}", report.analyser.findings);
    };
    assert_eq!(finding.rule_id.as_str(), "sec.access.cross_identity_read");
    assert_eq!(finding.evidence_refs.len(), 5);
    assert!(matches!(
        report.analyser.checks.as_slice(),
        [CheckStatus::Failed { .. }, CheckStatus::Passed { .. }]
    ));
}

#[tokio::test]
async fn a_missing_sign_in_is_a_violation_by_everyone() {
    let report = run(Behaviour::MissingSignIn).await;
    assert_eq!(
        report.probes[0].outcome,
        ProbeOutcome::Violated {
            readers: vec![bob(), Actor::Anonymous]
        }
    );
    assert_eq!(report.analyser.findings.len(), 2);
}

#[tokio::test]
async fn the_corrected_application_is_enforced() {
    let report = run(Behaviour::Corrected).await;
    assert_eq!(report.probes[0].outcome, ProbeOutcome::Enforced);
    assert_eq!(report.analyser.findings, []);
    assert!(
        report
            .analyser
            .checks
            .iter()
            .all(|check| matches!(check, CheckStatus::Passed { .. }))
    );
}

#[tokio::test]
async fn a_dead_session_does_not_look_like_a_refusal() {
    let addr = spawn(Behaviour::Corrected).await;
    let report = run_with(addr, "Bearer expired", &default_budget()).await;
    let probe = &report.probes[0];
    assert_eq!(
        probe.outcome,
        inconclusive(InconclusiveReason::OtherCannotReadOwn)
    );
    assert_eq!(
        probe.passes[0].len(),
        3,
        "no attempt follows failed controls"
    );
    assert!(
        report
            .analyser
            .checks
            .iter()
            .all(|check| matches!(check, CheckStatus::Unavailable { .. }))
    );
}

#[tokio::test]
async fn a_page_that_always_returns_200_is_inconclusive() {
    let report = run(Behaviour::AlwaysOk).await;
    assert_eq!(
        report.probes[0].outcome,
        inconclusive(InconclusiveReason::AnswerNotClear)
    );
}

#[tokio::test]
async fn a_truncated_body_is_inconclusive() {
    let addr = spawn(Behaviour::Corrected).await;
    let budget = ExecutionBudget {
        max_response_bytes: 64,
        ..default_budget()
    };
    let report = run_with(addr, BOB_TOKEN, &budget).await;
    assert_eq!(
        report.probes[0].outcome,
        inconclusive(InconclusiveReason::OwnerCannotRead)
    );
}

#[tokio::test]
async fn a_violation_that_does_not_repeat_is_inconclusive() {
    let report = run(Behaviour::DefectOnlyOnce).await;
    assert_eq!(
        report.probes[0].outcome,
        inconclusive(InconclusiveReason::NotReproduced)
    );
    assert_eq!(report.analyser.findings, []);
}

#[tokio::test]
async fn a_redirect_is_not_followed_to_another_origin() {
    let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let report = run(Behaviour::RedirectTo(elsewhere.local_addr().unwrap())).await;
    assert_eq!(
        report.probes[0].outcome,
        inconclusive(InconclusiveReason::AnswerNotClear)
    );
    let contacted =
        tokio::time::timeout(std::time::Duration::from_millis(100), elsewhere.accept()).await;
    assert!(contacted.is_err(), "the other origin received a connection");
}

#[tokio::test]
async fn an_exhausted_budget_is_inconclusive() {
    // Accepts connections in the backlog and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let budget = ExecutionBudget {
        audit_timeout: std::time::Duration::from_millis(200),
        ..default_budget()
    };
    let report = run_with(silent.local_addr().unwrap(), BOB_TOKEN, &budget).await;
    assert_eq!(
        report.probes[0].outcome,
        inconclusive(InconclusiveReason::OwnerCannotRead)
    );
}

#[tokio::test]
async fn the_report_holds_no_credential_and_no_content() {
    let report = run(Behaviour::MissingSignIn).await;
    let json = serde_json::to_string(&report).unwrap();
    for hidden in ["s3cr3t", ALICE_MARKER, BOB_MARKER] {
        assert!(!json.contains(hidden), "the report contains `{hidden}`");
    }
}

/// Runs the binary and returns its exit code with everything it printed.
async fn nzw(addr: SocketAddr, name: &str, extra: &[&str], bob: Option<&str>) -> (i32, String) {
    let path = std::env::temp_dir().join(format!("nzw-probe-{}-{name}.toml", std::process::id()));
    std::fs::write(&path, file(addr)).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_nzw"));
    command
        .arg("probe")
        .arg(&path)
        .args(extra)
        .env("NZW_TEST_PROBE_ALICE", ALICE_TOKEN)
        .env_remove("NZW_TEST_PROBE_BOB");
    if let Some(bob) = bob {
        command.env("NZW_TEST_PROBE_BOB", bob);
    }
    let output = command.output().await.unwrap();
    std::fs::remove_file(&path).unwrap();
    let printed = [output.stdout, output.stderr].concat();
    (
        output.status.code().unwrap(),
        String::from_utf8(printed).unwrap(),
    )
}

#[tokio::test]
async fn the_command_maps_outcomes_to_exit_codes() {
    let private = &["--allow-private"][..];
    let defect = spawn(Behaviour::MissingOwnerCheck).await;
    let corrected = spawn(Behaviour::Corrected).await;

    for (addr, name, extra, bob, code, text) in [
        (defect, "defect", private, Some(BOB_TOKEN), 1, "VIOLATED"),
        (corrected, "fixed", private, Some(BOB_TOKEN), 0, "ENFORCED"),
        (
            corrected,
            "expired",
            private,
            Some("Bearer expired-s3cr3t"),
            3,
            "INCONCLUSIVE",
        ),
        (corrected, "unset", private, None, 2, "NZW_TEST_PROBE_BOB"),
        (corrected, "public", &[], Some(BOB_TOKEN), 2, "refused"),
    ] {
        let (found, printed) = nzw(addr, name, extra, bob).await;
        assert_eq!(found, code, "{name}: {printed}");
        assert!(printed.contains(text), "{name}: {printed}");
        assert!(!printed.contains("s3cr3t"), "{name} prints a credential");
    }
}
