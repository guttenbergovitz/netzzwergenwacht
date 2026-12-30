use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::cancellation::CancellationSignal;
use crate::discovery::{CrawlBudget, CrawlCoverage, CrawlSummary};
use crate::domain::{
    AuditTarget, AxeEvidence, BrowserEvidence, CollectorOutcome, EvidenceSnapshot, ExecutionBudget,
    HttpEvidence, Measurement, MeasurementUnit, TargetPolicy,
};
use crate::investigation::acquisition::{
    AcquisitionRequest, AcquisitionScheduler, EvidenceQuerySpec, ExecutionContext,
    FollowUpBudgetLimits, HttpUrl, IntentOrigin, IntentState, RejectionReason, SteeringAction,
    TransitionError, ValidationContext,
};
use crate::investigation::{CollectFuture, DiagnosticBackend, InvestigationBudget, SafetyTier};

use super::*;

#[test]
fn failure_loop_stops_after_three_identical_errors_and_resets_on_other_outcomes() {
    let args = json!({"url": "https://example.org/a"});
    let mut g = FailureLoopGuard::default();
    assert!(g.record("fetch_http", &args, Some("timeout")).is_none());
    assert!(g.record("fetch_http", &args, Some("timeout")).is_none());
    let third = g.record("fetch_http", &args, Some("timeout"));
    assert!(third.is_some_and(|s| s.kind == LoopGuardKind::FailureLoop));
    assert!(g.check("fetch_http", &args).is_some());

    let mut reset_by_success = FailureLoopGuard::default();
    for _ in 0..2 {
        assert!(
            reset_by_success
                .record("fetch_http", &args, Some("timeout"))
                .is_none()
        );
    }
    assert!(reset_by_success.record("fetch_http", &args, None).is_none());
    assert!(g_record_two_timeouts_stay_open(
        &mut reset_by_success,
        &args
    ));

    let mut changed_class = FailureLoopGuard::default();
    assert!(
        changed_class
            .record("fetch_http", &args, Some("timeout"))
            .is_none()
    );
    assert!(
        changed_class
            .record("fetch_http", &args, Some("timeout"))
            .is_none()
    );
    assert!(
        changed_class
            .record("fetch_http", &args, Some("tls_error"))
            .is_none()
    );
    assert!(changed_class.check("fetch_http", &args).is_none());
}

fn g_record_two_timeouts_stay_open(g: &mut FailureLoopGuard, args: &Value) -> bool {
    g.record("fetch_http", args, Some("timeout")).is_none()
        && g.record("fetch_http", args, Some("timeout")).is_none()
}

#[test]
fn poll_loop_stops_delayed_identical_reads_only() {
    let mut guards = LoopGuards::default();
    let args = json!({"url": "https://example.org/status"});
    let sem = json!({"status": "pending"});
    let input = |sleep: bool| ToolOutcomeInput {
        tool_id: "fetch_http",
        args: &args,
        error_class: None,
        semantic: Some(&sem),
        branch_key: "poll-branch",
        had_sleep_before: sleep,
        is_pollable_read: true,
    };
    assert_eq!(
        guards.record_tool_outcome(&input(false)),
        LoopGuardOutcome::Continue
    );
    assert_eq!(
        guards.record_tool_outcome(&input(true)),
        LoopGuardOutcome::Continue
    );
    match guards.record_tool_outcome(&input(true)) {
        LoopGuardOutcome::StopLoop(stop) => assert_eq!(stop.kind, LoopGuardKind::PollLoop),
        other => panic!("expected poll loop stop, got {other:?}"),
    }
    assert!(guards.check_tool("fetch_http", &args).is_some());

    let mut unslept = LoopGuards::default();
    for _ in 0..4 {
        if let LoopGuardOutcome::StopLoop(s) = unslept.record_tool_outcome(&ToolOutcomeInput {
            had_sleep_before: false,
            ..input(false)
        }) {
            panic!("unexpected guard stop without sleeps: {s:?}");
        }
    }
}

#[test]
fn semantic_fingerprints_ignore_volatile_tokens_and_keep_visible_changes() {
    let a = json!({
        "status": 200,
        "csrf_token": "aaa",
        "nonce": "n-1",
        "timestamp": 1_700_000_000,
        "form": {"type": "hidden", "name": "csrf", "value": "hidden-a"},
        "items": [1, 2],
    });
    let b = json!({
        "timestamp": 1_800_000_999,
        "status": 200,
        "csrf_token": "bbb",
        "nonce": "n-2",
        "form": {"value": "hidden-b", "name": "csrf", "type": "hidden"},
        "items": [1, 2],
    });
    assert_eq!(
        semantic_fingerprint_json(&a),
        semantic_fingerprint_json(&b),
        "CSRF/nonce/timestamp/hidden input changes must not alter semantic fingerprint"
    );
    let c = json!({"status": 200, "items": [1, 3]});
    assert_ne!(semantic_fingerprint_json(&a), semantic_fingerprint_json(&c));

    let h1 = r#"<html><head><meta name="csrf-token" content="tok-1"></head>
        <body><input type="hidden" name="csrf" value="AAA">  <h1>Invoices</h1></body></html>"#;
    let h2 = r#"<html><head><meta name="csrf-token" content="tok-2"></head>
        <body><input type="hidden" name="csrf" value="BBB"> <h1>Invoices</h1></body></html>"#;
    let h3 = h2.replace("Invoices", "Settings");
    assert_eq!(semantic_fingerprint_html(h1), semantic_fingerprint_html(h2));
    assert_ne!(
        semantic_fingerprint_html(h1),
        semantic_fingerprint_html(&h3)
    );
}

#[test]
fn stagnation_guard_warns_at_5_and_15_and_exhausts_at_30() {
    let mut g = StagnationGuard::default();
    let fp = semantic_fingerprint_json(&json!({"same": true}));
    for n in 1..30u32 {
        let verdict = g.record("branch-a", &fp);
        match n {
            5 => assert_eq!(verdict, StagnationVerdict::Warn { tier: 1, count: 5 }),
            15 => assert_eq!(verdict, StagnationVerdict::Warn { tier: 2, count: 15 }),
            _ => assert_eq!(
                verdict,
                StagnationVerdict::Continue,
                "no threshold fire expected at count {n}"
            ),
        }
    }
    assert_eq!(
        g.record("branch-a", &fp),
        StagnationVerdict::ExhaustStagnant { count: 30 }
    );
    assert_eq!(
        g.record("branch-a", &fp),
        StagnationVerdict::AlreadyExhausted
    );
}

#[derive(Default)]
struct RecordingBackend {
    http_calls: AtomicUsize,
    urls: Mutex<Vec<String>>,
}

impl DiagnosticBackend for RecordingBackend {
    fn collect_http<'a>(
        &'a self,
        target: &'a AuditTarget,
        _budget: ExecutionBudget,
        _policy: TargetPolicy,
    ) -> CollectFuture<'a, EvidenceSnapshot> {
        self.http_calls.fetch_add(1, Ordering::SeqCst);
        self.urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(target.as_str().to_owned());
        let mut snap = base_snap(target);
        snap.http = CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: target.as_str().to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 5,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 32,
                body_truncated: false,
                body_text: "<html><body>ok</body></html>".to_owned(),
            },
        };
        Box::pin(async move { snap })
    }

    fn collect_browser<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<BrowserEvidence>> {
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock browser".to_owned(),
            }
        })
    }

    fn collect_axe<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<AxeEvidence>> {
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock axe".to_owned(),
            }
        })
    }

    fn collect_lighthouse<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<crate::domain::LighthouseMetrics>> {
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock lh".to_owned(),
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

fn base_snap(target: &AuditTarget) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Skipped {
            reason: "none".to_owned(),
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn test_budget() -> InvestigationBudget {
    InvestigationBudget {
        max_duration: Duration::from_secs(600),
        max_tool_calls: 12,
        max_llm_turns: 12,
        ..InvestigationBudget::default()
    }
}

fn test_followup_limits() -> FollowUpBudgetLimits {
    FollowUpBudgetLimits {
        max_followup_duration_secs: 300,
        max_acquisitions: 6,
        max_pages: 6,
        max_browser_renders: 3,
        max_llm_tokens: 10_000,
    }
}

fn vctx_for(url: &str, policy: TargetPolicy, instruments: &[&str]) -> ValidationContext {
    let target = AuditTarget::parse(url, policy).expect("valid mission target");
    ValidationContext {
        policy,
        scope: crate::domain::InvestigationScope::for_target(&target, policy),
        allowed_path_prefixes: vec!["/".to_owned()],
        available_instruments: instruments.iter().map(|s| (*s).to_owned()).collect(),
        snapshot_present: true,
        baseline_report_present: false,
    }
}

fn probe_spec(origin: &str, prefixes: &[&str]) -> ApprovalSpec {
    ApprovalSpec {
        action_type: ApprovalActionType::ActiveProbe,
        method: "GET".to_owned(),
        origin: origin.to_owned(),
        path_prefixes: prefixes.iter().map(|s| (*s).to_owned()).collect(),
        probe_file_diff: None,
        estimated_requests: 4,
        max_duration_secs: 30,
    }
}

fn exec_ctx<'a>(
    policy: TargetPolicy,
    snap: &'a EvidenceSnapshot,
    backend: &Arc<RecordingBackend>,
) -> ExecutionContext<'a> {
    ExecutionContext {
        backend: Arc::clone(backend) as Arc<dyn DiagnosticBackend>,
        policy,
        snapshot: snap,
        current_report: None,
        baseline_report: None,
        cancel: CancellationSignal::never(),
        branch_key: Some("hyp-test".to_owned()),
    }
}

#[tokio::test]
async fn l3_blocks_with_approval_request_while_l0_and_l1_proceed() {
    let policy = TargetPolicy::PublicOnly;
    let target = AuditTarget::parse("https://example.org/", policy).expect("target");
    let snap = base_snap(&target);
    let backend = Arc::new(RecordingBackend::default());
    let now = Instant::now();
    let mut s = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let vctx = vctx_for("https://example.org/", policy, &[]);

    let l3_id = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::RequestL3Approval {
            spec: probe_spec("https://example.org", &["/api/invoices"]),
            context_note: Some("please let me check invoices".to_owned()),
        },
        "verify cross-account read",
        50,
        Vec::new(),
    );
    let l0_id = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::RunDiagnosticQuery {
            query: EvidenceQuerySpec::QueryTlsAndCaa,
        },
        "offline TLS check",
        10,
        Vec::new(),
    );
    let l1_id = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::FetchHttpObservation {
            url: HttpUrl::parse("https://example.org/health").expect("url"),
        },
        "recheck public health",
        20,
        Vec::new(),
    );

    assert_eq!(
        s.validate_and_authorise(&l3_id, &vctx, now)
            .expect("l3 adm"),
        IntentState::Blocked
    );
    let approval = s.pending_approval_for(&l3_id).expect("pending approval");
    assert_eq!(approval.spec_sha256.len(), 64);
    assert!(
        approval
            .scope_diff
            .requested_path_prefixes
            .contains(&"/api/invoices".to_owned())
    );

    assert_eq!(
        s.validate_and_authorise(&l0_id, &vctx, now)
            .expect("l0 adm"),
        IntentState::Authorised
    );
    assert_eq!(
        s.validate_and_authorise(&l1_id, &vctx, now)
            .expect("l1 adm"),
        IntentState::Authorised
    );

    let ver = s.intent(&l3_id).expect("l3").content_version();
    let unblock = SteeringAction::Unblock {
        intent_id: l3_id.clone(),
        expected_version: ver,
    };
    assert_eq!(
        s.apply_steering(&unblock),
        Err(TransitionError::L3ApprovalRequired)
    );

    let mut ectx = exec_ctx(policy, &snap, &backend);
    let first = s.run_next(&vctx, &mut ectx).await;
    let second = s.run_next(&vctx, &mut ectx).await;
    assert!(first.is_some_and(|o| o.state == IntentState::Satisfied));
    assert!(second.is_some_and(|o| o.state == IntentState::Satisfied));
    assert!(s.run_next(&vctx, &mut ectx).await.is_none());
    assert_eq!(s.intent(&l3_id).expect("l3").state(), IntentState::Blocked);
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 1);
    assert_eq!(s.deep_budget().used_acquisitions(), 0);

    let base_req = ApprovalRequest::new(
        "i-1",
        None,
        &probe_spec("https://example.org", &["/api/invoices"]),
        "https://example.org:443",
        Some("note A"),
        100,
    )
    .expect("req a");
    let other_note = ApprovalRequest::new(
        "i-1",
        None,
        &probe_spec("https://example.org", &["/api/invoices"]),
        "https://example.org:443",
        Some("totally different appeal text"),
        200,
    )
    .expect("req b");
    assert_eq!(base_req.spec_sha256, other_note.spec_sha256);
}

#[tokio::test]
async fn exact_approval_authorises_and_executes_only_approved_prefixes() {
    let policy = TargetPolicy::PublicOnly;
    let target = AuditTarget::parse("https://example.org/", policy).expect("target");
    let snap = base_snap(&target);
    let backend = Arc::new(RecordingBackend::default());
    let now = Instant::now();
    let mut s = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let vctx = vctx_for("https://example.org/", policy, &[]);

    let l3_id = s.propose(
        IntentOrigin::Human,
        AcquisitionRequest::RequestL3Approval {
            spec: probe_spec("https://example.org", &["/api/invoices"]),
            context_note: None,
        },
        "probe",
        10,
        Vec::new(),
    );
    s.validate_and_authorise(&l3_id, &vctx, now)
        .expect("block l3");
    let appr = s.pending_approval_for(&l3_id).expect("appr").clone();

    let decision = s
        .submit_operator_decision(
            &appr.approval_id,
            "alice",
            DecisionOutcome::Approved,
            Some("approved window".to_owned()),
            1_700_000_123,
            policy,
        )
        .expect("decision");
    assert_eq!(decision.actor_principal, "alice");
    assert_eq!(decision.decided_at_unix_secs, 1_700_000_123);
    assert_eq!(decision.approved_spec_sha256, appr.spec_sha256);
    assert_eq!(
        s.intent(&l3_id).expect("i").state(),
        IntentState::Authorised
    );

    let mut ectx = exec_ctx(policy, &snap, &backend);
    let obs = s
        .execute_approved_l3(&l3_id, &decision, &mut ectx)
        .await
        .expect("approved execution");
    assert_eq!(obs.state, IntentState::Satisfied);
    assert_eq!(s.intent(&l3_id).expect("i").state(), IntentState::Satisfied);
    let urls = backend
        .urls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(urls.len(), 1);
    assert!(
        urls.iter()
            .all(|u| u.starts_with("https://example.org/api/invoices"))
    );

    let forged_hash = OperatorDecision {
        approved_spec_sha256: "0".repeat(64),
        ..decision.clone()
    };
    assert_eq!(
        verify_decision_for_request(&appr, &forged_hash),
        Err(ApprovalError::DecisionMismatch)
    );

    let mismatched_decision = OperatorDecision {
        approval_id: "appr-different".to_owned(),
        approved_spec_sha256: "a".repeat(64),
        ..decision.clone()
    };
    assert_eq!(
        verify_decision_for_request(&appr, &mismatched_decision),
        Err(ApprovalError::DecisionMismatch)
    );
    let mut wrong_intent = decision.clone();
    wrong_intent.intent_id = "acq-other".to_owned();
    assert_eq!(
        verify_decision_for_request(&appr, &wrong_intent),
        Err(ApprovalError::DecisionMismatch)
    );

    let mut tampered = appr.clone();
    tampered.spec.method = "GET".to_owned();
    tampered.spec.estimated_requests = 999;
    assert_eq!(
        verify_decision_for_request(&tampered, &decision),
        Err(ApprovalError::SpecIntegrityFailure)
    );

    let outside_target = AuditTarget::parse("https://example.org/admin/panel", policy).expect("t");
    assert_eq!(
        verify_approved_target(&appr, &decision, policy, &outside_target),
        Err(ApprovalError::OutsideApprovedScope)
    );

    let roundtrip: OperatorDecision =
        serde_json::from_str(&serde_json::to_string(&decision).expect("ser")).expect("de");
    assert_eq!(roundtrip, decision);
}

#[tokio::test]
async fn send_time_target_policy_recheck_blocks_previously_approved_private_origin() {
    let policy = TargetPolicy::AllowPrivate;
    let target = AuditTarget::parse("http://127.0.0.1:8080/", policy).expect("local target");
    let snap = base_snap(&target);
    let backend = Arc::new(RecordingBackend::default());
    let now = Instant::now();
    let mut s = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let vctx = vctx_for("http://127.0.0.1:8080/", policy, &[]);

    let l3_id = s.propose(
        IntentOrigin::Human,
        AcquisitionRequest::RequestL3Approval {
            spec: probe_spec("http://127.0.0.1:8080", &["/api/invoices"]),
            context_note: None,
        },
        "local probe",
        10,
        Vec::new(),
    );
    assert_eq!(
        s.validate_and_authorise(&l3_id, &vctx, now).expect("block"),
        IntentState::Blocked
    );
    let appr = s.pending_approval_for(&l3_id).expect("appr").clone();
    let decision = s
        .submit_operator_decision(
            &appr.approval_id,
            "bob",
            DecisionOutcome::Approved,
            None,
            1_700_000_200,
            TargetPolicy::AllowPrivate,
        )
        .expect("approved under AllowPrivate");
    assert_eq!(
        s.intent(&l3_id).expect("i").state(),
        IntentState::Authorised
    );

    let private_target = AuditTarget::parse(
        "http://127.0.0.1:8080/api/invoices",
        TargetPolicy::AllowPrivate,
    )
    .expect("private parsed");
    assert!(matches!(
        verify_approved_target(&appr, &decision, TargetPolicy::PublicOnly, &private_target),
        Err(ApprovalError::PolicyRefused(_))
    ));

    let mut ectx = exec_ctx(TargetPolicy::PublicOnly, &snap, &backend);
    let res = s.execute_approved_l3(&l3_id, &decision, &mut ectx).await;
    assert!(matches!(res, Err(ApprovalError::PolicyRefused(_))));
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);
    assert_ne!(s.intent(&l3_id).expect("i").state(), IntentState::Satisfied);
}

#[tokio::test]
async fn rejection_cancellation_and_mutating_journey_never_auto_execute() {
    let policy = TargetPolicy::PublicOnly;
    let target = AuditTarget::parse("https://example.org/", policy).expect("target");
    let snap = base_snap(&target);
    let backend = Arc::new(RecordingBackend::default());
    let now = Instant::now();
    let vctx = vctx_for("https://example.org/", policy, &[]);

    let mut s_rej = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let id_rej = propose_l3(
        &mut s_rej,
        probe_spec("https://example.org", &["/a"]),
        policy,
        &vctx,
    );
    let appr_rej = s_rej.pending_approval_for(&id_rej).expect("p").clone();
    s_rej
        .submit_operator_decision(
            &appr_rej.approval_id,
            "carol",
            DecisionOutcome::Rejected,
            None,
            1_700_000_300,
            policy,
        )
        .expect("rejected decision");
    assert_eq!(
        s_rej.intent(&id_rej).expect("i").state(),
        IntentState::Rejected
    );
    assert_eq!(
        s_rej.intent(&id_rej).expect("i").rejection_reason,
        Some(RejectionReason::OperatorRejected)
    );

    let mut s_cancel = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let id_cancel = propose_l3(
        &mut s_cancel,
        probe_spec("https://example.org", &["/b"]),
        policy,
        &vctx,
    );
    let appr_cancel = s_cancel
        .pending_approval_for(&id_cancel)
        .expect("p")
        .clone();
    assert_eq!(s_cancel.cancel_pending_approvals(), 1);
    assert_eq!(
        s_cancel.intent(&id_cancel).expect("i").state(),
        IntentState::Cancelled
    );
    assert_eq!(
        s_cancel.submit_operator_decision(
            &appr_cancel.approval_id,
            "dave",
            DecisionOutcome::Approved,
            None,
            1_700_000_301,
            policy,
        ),
        Err(ApprovalError::RequestCancelled)
    );

    let mut spec = probe_spec("https://example.org", &["/checkout"]);
    spec.action_type = ApprovalActionType::MutatingJourney;
    spec.method = "POST".to_owned();
    let mut s_mut = AcquisitionScheduler::new(&test_budget(), test_followup_limits(), now);
    let id_mut = propose_l3(&mut s_mut, spec, policy, &vctx);
    let appr_mut = s_mut.pending_approval_for(&id_mut).expect("p").clone();
    let dec_mut = s_mut
        .submit_operator_decision(
            &appr_mut.approval_id,
            "erin",
            DecisionOutcome::Approved,
            None,
            1_700_000_302,
            policy,
        )
        .expect("approved mutating");
    let mut ectx = exec_ctx(policy, &snap, &backend);
    assert!(matches!(
        s_mut
            .execute_approved_l3(&id_mut, &dec_mut, &mut ectx)
            .await,
        Err(ApprovalError::DedicatedEngineRequired(_))
    ));
    assert_eq!(
        s_mut.intent(&id_mut).expect("i").state(),
        IntentState::Authorised
    );
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);
}

fn propose_l3(
    s: &mut AcquisitionScheduler,
    spec: ApprovalSpec,
    _policy: TargetPolicy,
    vctx: &ValidationContext,
) -> String {
    let id = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::RequestL3Approval {
            spec,
            context_note: None,
        },
        "l3 request",
        10,
        Vec::new(),
    );
    assert_eq!(
        s.validate_and_authorise(&id, vctx, Instant::now())
            .expect("adm"),
        IntentState::Blocked
    );
    id
}

#[tokio::test]
async fn deep_budget_exhaustion_does_not_starve_l0_or_l1() {
    let policy = TargetPolicy::PublicOnly;
    let target = AuditTarget::parse("https://example.org/", policy).expect("target");
    let snap = base_snap(&target);
    let backend = Arc::new(RecordingBackend::default());
    let now = Instant::now();
    let mut budget = test_budget();
    budget.max_tool_calls = 1;
    let mut s = AcquisitionScheduler::new(&budget, test_followup_limits(), now);
    let vctx = vctx_for("https://example.org/", policy, &["chromium"]);

    let mk_render = |path: &str| AcquisitionRequest::RenderPageWithBrowser {
        url: HttpUrl::parse(&format!("https://example.org{path}")).expect("url"),
        with_axe: false,
        with_lighthouse: false,
    };
    let l2_first = s.propose(
        IntentOrigin::Kommandant,
        mk_render("/a"),
        "l2 1",
        5,
        Vec::new(),
    );
    assert_eq!(
        s.validate_and_authorise(&l2_first, &vctx, now)
            .expect("l2 1"),
        IntentState::Authorised
    );
    let mut ectx = exec_ctx(policy, &snap, &backend);
    assert!(s.run_intent(&l2_first, &vctx, &mut ectx).await.is_some());

    let l2_second = s.propose(
        IntentOrigin::Kommandant,
        mk_render("/b"),
        "l2 2",
        5,
        Vec::new(),
    );
    assert_eq!(
        s.validate_and_authorise(&l2_second, &vctx, now)
            .expect("l2 2"),
        IntentState::Exhausted
    );
    assert_eq!(
        s.intent(&l2_second)
            .expect("i")
            .exhaustion_reason
            .as_deref(),
        Some("deep_budget")
    );

    let l0 = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::RunDiagnosticQuery {
            query: EvidenceQuerySpec::QuerySecurityPosture,
        },
        "offline",
        1,
        Vec::new(),
    );
    let l1 = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::FetchHttpObservation {
            url: HttpUrl::parse("https://example.org/c").expect("url"),
        },
        "http",
        1,
        Vec::new(),
    );
    assert_eq!(
        s.validate_and_authorise(&l0, &vctx, now).expect("l0"),
        IntentState::Authorised
    );
    assert_eq!(
        s.validate_and_authorise(&l1, &vctx, now).expect("l1"),
        IntentState::Authorised
    );
    assert!(s.run_intent(&l0, &vctx, &mut ectx).await.is_some());
    assert!(s.run_intent(&l1, &vctx, &mut ectx).await.is_some());
    assert_eq!(s.intent(&l0).expect("l0").rung, SafetyTier::L0);
    assert_eq!(
        s.intent(&l1).expect("l1").budget_class,
        BudgetClass::FollowUp
    );
}
