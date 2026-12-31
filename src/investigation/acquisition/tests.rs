use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::cancellation::CancellationSignal;
use crate::discovery::{CrawlBudget, CrawlCoverage, CrawlSummary};
use crate::domain::{
    AuditTarget, AxeEvidence, BrowserEvidence, CollectorOutcome, EvidenceSnapshot, ExecutionBudget,
    HttpEvidence, Measurement, MeasurementUnit, TargetPolicy,
};
use crate::investigation::{
    CollectFuture, DiagnosticBackend, InvestigationBudget, InvestigationBudget as BudgetT,
};

use super::*;

#[test]
fn serde_rejects_unknown_fields_invalid_urls_and_unlisted_tools() {
    let bad_requests = [
        json!({"type": "fetch_http_observation", "url": "https://example.org/", "shell": "id"}),
        json!({"type": "fetch_http_observation", "url": "not-a-url"}),
        json!({"type": "fetch_http_observation", "url": "file:///etc/passwd"}),
        json!({"type": "fetch_http_observation", "url": "javascript:alert(1)"}),
        json!({"type": "fetch_http_observation", "url": "https://user:pw@example.org/"}),
        json!({"type": "nzw_probe", "url": "https://example.org/"}),
        json!({"type": "run_diagnostic_query", "query": {"tool": "nzw_probe"}}),
        json!({"type": "run_diagnostic_query", "query": {"tool": "query_tls_and_caa", "extra": 1}}),
        json!({"type": "compare_with_retained_run", "baseline_run_id": "run1", "path": "/tmp/x"}),
        json!({
            "type": "render_page_with_browser",
            "url": "https://example.org/",
            "script": "alert(1)"
        }),
    ];
    for bad in bad_requests {
        assert!(
            serde_json::from_value::<AcquisitionRequest>(bad.clone()).is_err(),
            "must reject invalid request: {bad}"
        );
    }

    let valid = json!({
        "type": "run_diagnostic_query",
        "query": {"tool": "query_tls_and_caa"}
    });
    let parsed: AcquisitionRequest = serde_json::from_value(valid).expect("valid query parses");
    assert!(matches!(
        parsed,
        AcquisitionRequest::RunDiagnosticQuery {
            query: EvidenceQuerySpec::QueryTlsAndCaa
        }
    ));
    let schema = serde_json::to_value(schemars::schema_for!(AcquisitionRequest)).expect("schema");
    assert!(
        schema.get("oneOf").is_some(),
        "tagged union schema uses oneOf: {schema}"
    );
}

#[test]
fn every_query_spec_maps_into_offline_allowlist() {
    let all: Vec<EvidenceQuerySpec> = vec![
        EvidenceQuerySpec::QueryBrowserTimeline { offset: 0 },
        EvidenceQuerySpec::QueryRequestChains { offset: 0 },
        EvidenceQuerySpec::QueryRenderedContent { offset: 0 },
        EvidenceQuerySpec::QueryFailedDependencies,
        EvidenceQuerySpec::CompareSourceAndRendered,
        EvidenceQuerySpec::QueryInteractiveElements,
        EvidenceQuerySpec::QueryApplicationState,
        EvidenceQuerySpec::QueryInteractionTrace,
        EvidenceQuerySpec::QueryElementGeometry,
        EvidenceQuerySpec::QueryAccessibilityNodes,
        EvidenceQuerySpec::QueryStorageAndCookies,
        EvidenceQuerySpec::QueryThirdPartyOrigins,
        EvidenceQuerySpec::QuerySecurityPosture,
        EvidenceQuerySpec::QuerySecurityChallenge,
        EvidenceQuerySpec::QueryPerformanceAttribution,
        EvidenceQuerySpec::QueryMediaAndFonts,
        EvidenceQuerySpec::QueryIndexabilityAuthority,
        EvidenceQuerySpec::QueryStructuredData,
        EvidenceQuerySpec::QueryResponsiveComparison,
        EvidenceQuerySpec::QueryLinkGraph,
        EvidenceQuerySpec::QueryVisualArtifacts,
        EvidenceQuerySpec::QueryServiceWorkerLifecycle,
        EvidenceQuerySpec::QueryTlsAndCaa,
    ];
    let ids: BTreeSet<&str> = all.iter().map(EvidenceQuerySpec::tool_id).collect();
    let expected: BTreeSet<&str> = crate::investigation::model::OFFLINE_QUERY_TOOLS
        .iter()
        .copied()
        .collect();
    assert_eq!(
        ids, expected,
        "query specs must be 1:1 with the 23 offline query tools"
    );
}

#[derive(Default)]
struct MockBackend {
    http_calls: AtomicUsize,
    browser_calls: AtomicUsize,
}

impl DiagnosticBackend for MockBackend {
    fn collect_http<'a>(
        &'a self,
        target: &'a AuditTarget,
        _budget: ExecutionBudget,
        _policy: TargetPolicy,
    ) -> CollectFuture<'a, EvidenceSnapshot> {
        self.http_calls.fetch_add(1, Ordering::SeqCst);
        let target = target.clone();
        Box::pin(async move {
            let mut snap = base_snap(&target);
            snap.http = CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: target.as_str().to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 12,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 60,
                    body_truncated: false,
                    body_text: "<html><title>T</title></html>".to_owned(),
                },
            };
            snap
        })
    }

    fn collect_browser<'a>(
        &'a self,
        _target: &'a AuditTarget,
        _timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<BrowserEvidence>> {
        self.browser_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            CollectorOutcome::Skipped {
                reason: "mock browser unavailable".to_owned(),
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
                reason: "mock".to_owned(),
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
            reason: "not fetched".to_owned(),
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn vctx(policy: TargetPolicy, mission: &AuditTarget, instruments: &[&str]) -> ValidationContext {
    ValidationContext {
        policy,
        scope: crate::domain::InvestigationScope::for_target(mission, policy),
        allowed_path_prefixes: vec!["/".to_owned()],
        available_instruments: instruments.iter().map(|s| (*s).to_owned()).collect(),
        snapshot_present: true,
        baseline_report_present: true,
    }
}

fn tiny_followup_limits() -> FollowUpBudgetLimits {
    FollowUpBudgetLimits {
        max_followup_duration_secs: 120,
        max_acquisitions: 2,
        max_pages: 2,
        max_browser_renders: 2,
        max_llm_tokens: 2000,
    }
}

fn small_budget() -> BudgetT {
    InvestigationBudget {
        max_tool_calls: 10,
        max_llm_turns: 10,
        max_duration: Duration::from_secs(120),
        max_tokens: 1000,
        max_input_tokens: None,
        followup_limits: Some(tiny_followup_limits()),
    }
}

fn req_fetch(path: &str) -> AcquisitionRequest {
    AcquisitionRequest::FetchHttpObservation {
        url: HttpUrl::parse(&format!("https://example.org{path}")).expect("valid URL"),
    }
}

#[tokio::test]
async fn policy_and_scope_rejections_happen_without_any_network_traffic() {
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("t");
    let backend = Arc::new(MockBackend::default());
    let snap = base_snap(&target);
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);
    let vctx_pub = vctx(TargetPolicy::PublicOnly, &target, &[]);

    // Private IP blocked by TargetPolicy.
    let priv_url = AcquisitionRequest::FetchHttpObservation {
        url: HttpUrl::parse("http://127.0.0.1:9/").expect("valid URL syntax"),
    };
    let id1 = s.propose(
        IntentOrigin::Kommandant,
        priv_url,
        "try private",
        10,
        vec![],
    );
    assert_eq!(
        s.validate_and_authorise(&id1, &vctx_pub, now)
            .expect("transition"),
        IntentState::Rejected
    );
    assert_eq!(
        s.intent(&id1).expect("i").rejection_reason,
        Some(RejectionReason::TargetPolicy)
    );

    // Out-of-scope public origin blocked by mission InvestigationScope.
    let cross = AcquisitionRequest::FetchHttpObservation {
        url: HttpUrl::parse("https://evil-other.example/").expect("valid URL"),
    };
    let id2 = s.propose(IntentOrigin::Kommandant, cross, "cross origin", 10, vec![]);
    assert_eq!(
        s.validate_and_authorise(&id2, &vctx_pub, now)
            .expect("transition"),
        IntentState::Rejected
    );
    assert_eq!(
        s.intent(&id2).expect("i").rejection_reason,
        Some(RejectionReason::OutsideScope)
    );

    // Missing instruments refused pre-execution.
    let render = AcquisitionRequest::RenderPageWithBrowser {
        url: HttpUrl::parse("https://example.org/page").expect("url"),
        with_axe: true,
        with_lighthouse: false,
    };
    let id3 = s.propose(
        IntentOrigin::Kommandant,
        render,
        "render with axe",
        10,
        vec![],
    );
    assert_eq!(
        s.validate_and_authorise(&id3, &vctx_pub, now)
            .expect("transition"),
        IntentState::Rejected
    );
    assert_eq!(
        s.intent(&id3).expect("i").rejection_reason,
        Some(RejectionReason::InstrumentUnavailable)
    );

    // Unsafe baseline reference rejected.
    let bad_ref = AcquisitionRequest::CompareWithRetainedRun {
        baseline_run_id: "../outside.json".to_owned(),
        max_pages: Some(5),
    };
    let id4 = s.propose(IntentOrigin::Kommandant, bad_ref, "bad ref", 10, vec![]);
    assert_eq!(
        s.validate_and_authorise(&id4, &vctx_pub, now)
            .expect("transition"),
        IntentState::Rejected
    );

    assert!(
        s.run_next(&vctx_pub, &mut exec_ctx(&target, &snap, &backend))
            .await
            .is_none()
    );
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.browser_calls.load(Ordering::SeqCst), 0);
}

fn exec_ctx<'a>(
    target: &AuditTarget,
    snap: &'a EvidenceSnapshot,
    backend: &Arc<MockBackend>,
) -> ExecutionContext<'a> {
    let _ = target;
    ExecutionContext {
        backend: Arc::clone(backend) as Arc<dyn DiagnosticBackend>,
        policy: TargetPolicy::PublicOnly,
        snapshot: snap,
        current_report: None,
        baseline_report: None,
        cancel: CancellationSignal::never(),
        branch_key: None,
    }
}

#[tokio::test]
async fn dual_budget_runs_two_followups_exhausts_third_and_never_touches_baseline() {
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("t");
    let backend = Arc::new(MockBackend::default());
    let snap = base_snap(&target);
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);

    // Deterministic baseline spends its own budget first.
    s.record_baseline_spend(Duration::from_secs(8), 5);
    let base_before = s.budget_snapshot(now);
    assert_eq!(base_before.baseline_pages_processed, 5);
    assert_eq!(base_before.baseline_used_duration_ms, 8000);

    let vctx_pub = vctx(TargetPolicy::PublicOnly, &target, &[]);
    let mut ids = Vec::new();
    for path in ["/p1", "/p2", "/p3"] {
        let id = s.propose(
            IntentOrigin::Kommandant,
            req_fetch(path),
            "model proposal",
            10,
            vec![],
        );
        assert_eq!(
            s.validate_and_authorise(&id, &vctx_pub, now).expect("ok"),
            IntentState::Authorised,
            "admission happens before execution; caps enforced at run time"
        );
        ids.push(id);
    }

    for _ in 0..3 {
        let _ = s
            .run_next(&vctx_pub, &mut exec_ctx(&target, &snap, &backend))
            .await;
    }

    assert_eq!(
        s.intent(&ids[0]).expect("i").state(),
        IntentState::Satisfied
    );
    assert_eq!(
        s.intent(&ids[1]).expect("i").state(),
        IntentState::Satisfied
    );
    assert_eq!(
        s.intent(&ids[2]).expect("i").state(),
        IntentState::Exhausted
    );
    assert_eq!(
        backend.http_calls.load(Ordering::SeqCst),
        2,
        "third fetch must never send packets"
    );

    let after = s.budget_snapshot(now);
    assert_eq!(after.used_acquisitions, 2);
    assert_eq!(
        after.baseline_pages_processed, 5,
        "baseline pool never reduced by follow-ups"
    );
    assert_eq!(after.baseline_used_duration_ms, 8000);
}

#[tokio::test]
async fn operator_steering_reorders_and_cancels_queued_without_touching_baseline_or_version_conflict()
 {
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("t");
    let backend = Arc::new(MockBackend::default());
    let snap = base_snap(&target);
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);
    s.record_baseline_spend(Duration::from_secs(4), 3);
    let vctx_pub = vctx(TargetPolicy::PublicOnly, &target, &[]);

    let a = s.propose(IntentOrigin::Kommandant, req_fetch("/a"), "A", 50, vec![]);
    let b = s.propose(IntentOrigin::Kommandant, req_fetch("/b"), "B", 50, vec![]);
    s.validate_and_authorise(&a, &vctx_pub, now).expect("a");
    s.validate_and_authorise(&b, &vctx_pub, now).expect("b");

    // Stale version steering rejected non-destructively.
    let stale = s.apply_steering(&SteeringAction::Reprioritise {
        intent_id: b.clone(),
        priority: 999,
        expected_version: 999,
    });
    assert!(matches!(
        stale,
        Err(TransitionError::VersionConflict { .. })
    ));
    assert_eq!(s.intent(&b).expect("b").priority, 50);

    // Real reorder via current content_version.
    let bv = s.intent(&b).expect("b").content_version();
    s.apply_steering(&SteeringAction::Reprioritise {
        intent_id: b.clone(),
        priority: 200,
        expected_version: bv,
    })
    .expect("reorder ok");
    assert_eq!(
        next_authorised_priority_order(s.intents())
            .first()
            .map(|i| i.intent_id.as_str()),
        Some(b.as_str()),
        "higher priority intent runs first"
    );

    // Pause B: skipped from priority order while keeping Authorised state; Resume restores it.
    let bv_pause = s.intent(&b).expect("b").content_version();
    s.apply_steering(&SteeringAction::Pause {
        intent_id: b.clone(),
        expected_version: bv_pause,
    })
    .expect("pause ok");
    assert!(s.intent(&b).expect("b").paused);
    assert_eq!(s.intent(&b).expect("b").state(), IntentState::Authorised);
    assert_eq!(
        next_authorised_priority_order(s.intents())
            .first()
            .map(|i| i.intent_id.as_str()),
        Some(a.as_str()),
        "paused B must be skipped"
    );
    let bv_resume = s.intent(&b).expect("b").content_version();
    s.apply_steering(&SteeringAction::Resume {
        intent_id: b.clone(),
        expected_version: bv_resume,
    })
    .expect("resume ok");
    assert!(!s.intent(&b).expect("b").paused);
    assert_eq!(
        next_authorised_priority_order(s.intents())
            .first()
            .map(|i| i.intent_id.as_str()),
        Some(b.as_str()),
        "resumed B returns to head of queue"
    );

    // Cancel queued B, then run A; baseline untouched.
    let bv2 = s.intent(&b).expect("b").content_version();
    s.apply_steering(&SteeringAction::Cancel {
        intent_id: b.clone(),
        expected_version: bv2,
    })
    .expect("cancel ok");
    assert_eq!(s.intent(&b).expect("b").state(), IntentState::Cancelled);

    let obs = s
        .run_next(&vctx_pub, &mut exec_ctx(&target, &snap, &backend))
        .await;
    assert!(obs.is_some_and(|o| o.state == IntentState::Satisfied));
    assert_eq!(s.intent(&a).expect("a").state(), IntentState::Satisfied);

    let snap_budget = s.budget_snapshot(now);
    assert_eq!(snap_budget.baseline_pages_processed, 3);
    assert_eq!(snap_budget.baseline_used_duration_ms, 4000);

    // Steering on terminal intent refused.
    let av = s.intent(&a).expect("a").content_version();
    assert!(matches!(
        s.apply_steering(&SteeringAction::Cancel {
            intent_id: a,
            expected_version: av,
        }),
        Err(TransitionError::AlreadyTerminal(_))
    ));
}

#[test]
fn lifecycle_matrix_and_model_cannot_jump_to_satisfied() {
    assert!(can_transition(IntentState::Running, IntentState::Satisfied));
    assert!(!can_transition(
        IntentState::Proposed,
        IntentState::Satisfied
    ));
    assert!(!can_transition(
        IntentState::Authorised,
        IntentState::Satisfied
    ));
    assert!(!can_transition(
        IntentState::Rejected,
        IntentState::Authorised
    ));
    assert!(!can_transition(
        IntentState::Exhausted,
        IntentState::Authorised
    ));
}

#[test]
fn quiet_wake_fingerprint_skips_unchanged_second_wake() {
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);
    assert!(s.should_wake_planner(&[], &[]), "first wake happens");
    assert!(
        !s.should_wake_planner(&[], &[]),
        "unchanged fingerprint skips second wake"
    );

    // Non-terminal model proposal alone does not change wake fingerprint.
    let pid = s.propose(
        IntentOrigin::Kommandant,
        req_fetch("/work"),
        "queued",
        50,
        vec![],
    );
    assert!(
        !s.should_wake_planner(&[], &[]),
        "new non-terminal intent does not self-wake"
    );

    // New EvidenceRef wakes planner.
    let refs = vec![crate::domain::EvidenceRef::new(
        crate::domain::EvidenceSource::HttpStatus,
        "http 200",
    )];
    assert!(
        s.should_wake_planner(&refs, &[]),
        "new EvidenceRef wakes planner"
    );
    assert!(
        !s.should_wake_planner(&refs, &[]),
        "same EvidenceRef set skips wake"
    );

    // Terminal intent outcome (Cancelled via steering) and steering revision wake planner.
    let pv = s.intent(&pid).expect("i").content_version();
    s.apply_steering(&SteeringAction::Cancel {
        intent_id: pid,
        expected_version: pv,
    })
    .expect("steer cancel ok");
    assert!(
        s.should_wake_planner(&refs, &[]),
        "terminal intent outcome + steering wakes planner"
    );
    assert!(
        !s.should_wake_planner(&refs, &[]),
        "unchanged after wake skips again"
    );
}

#[tokio::test]
async fn offline_query_diff_and_cancellation_and_path_prefix() {
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("t");
    let backend = Arc::new(MockBackend::default());
    let snap = base_snap(&target);
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);
    let baseline = crate::analysis::run_all(&snap);

    let mut vctx_offline = vctx(TargetPolicy::PublicOnly, &target, &[]);
    vctx_offline.allowed_path_prefixes = vec!["/app/".to_owned()];

    // Path outside allowed_path_prefixes rejected before network.
    let outside_path = s.propose(
        IntentOrigin::Kommandant,
        req_fetch("/admin"),
        "outside path",
        10,
        vec![],
    );
    assert_eq!(
        s.validate_and_authorise(&outside_path, &vctx_offline, now)
            .expect("ok"),
        IntentState::Rejected
    );
    assert_eq!(
        s.intent(&outside_path).expect("i").rejection_reason,
        Some(RejectionReason::PathOutsideScope)
    );

    // Offline RunDiagnosticQuery runs over retained snapshot with zero network.
    vctx_offline.allowed_path_prefixes = vec!["/".to_owned()];
    let q = AcquisitionRequest::RunDiagnosticQuery {
        query: EvidenceQuerySpec::QueryTlsAndCaa,
    };
    let qid = s.propose(IntentOrigin::Kommandant, q, "check tls", 10, vec![]);
    assert_eq!(
        s.validate_and_authorise(&qid, &vctx_offline, now)
            .expect("ok"),
        IntentState::Authorised
    );
    let qobs = {
        let mut ectx = ExecutionContext {
            backend: Arc::clone(&backend) as Arc<dyn DiagnosticBackend>,
            policy: TargetPolicy::PublicOnly,
            snapshot: &snap,
            current_report: Some(&baseline),
            baseline_report: Some(&baseline),
            cancel: CancellationSignal::never(),
            branch_key: None,
        };
        s.run_intent(&qid, &vctx_offline, &mut ectx).await
    };
    assert!(qobs.is_some_and(|o| o.state == IntentState::Satisfied));
    assert_eq!(backend.http_calls.load(Ordering::SeqCst), 0);

    // CompareWithRetainedRun uses orchestrator baseline and produces real diff JSON.
    let cid = s.propose(
        IntentOrigin::Kommandant,
        AcquisitionRequest::CompareWithRetainedRun {
            baseline_run_id: "run-baseline-1".to_owned(),
            max_pages: Some(5),
        },
        "compare",
        10,
        vec![],
    );
    assert_eq!(
        s.validate_and_authorise(&cid, &vctx_offline, now)
            .expect("ok"),
        IntentState::Authorised
    );
    let cobs = {
        let mut ectx = ExecutionContext {
            backend: Arc::clone(&backend) as Arc<dyn DiagnosticBackend>,
            policy: TargetPolicy::PublicOnly,
            snapshot: &snap,
            current_report: Some(&baseline),
            baseline_report: Some(&baseline),
            cancel: CancellationSignal::never(),
            branch_key: None,
        };
        s.run_intent(&cid, &vctx_offline, &mut ectx).await
    };
    assert!(cobs.is_some_and(|o| o.state == IntentState::Satisfied));
}

#[tokio::test]
async fn pre_cancelled_signal_cancels_running_intent_without_failing_baseline() {
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("t");
    let backend = Arc::new(MockBackend::default());
    let snap = base_snap(&target);
    let now = std::time::Instant::now();
    let mut s = AcquisitionScheduler::new(&small_budget(), tiny_followup_limits(), now);
    let vctx_pub = vctx(TargetPolicy::PublicOnly, &target, &[]);
    let id = s.propose(
        IntentOrigin::Human,
        req_fetch("/cancel"),
        "cancel me",
        10,
        vec![],
    );
    assert_eq!(
        s.validate_and_authorise(&id, &vctx_pub, now).expect("ok"),
        IntentState::Authorised
    );

    let (handle, signal) = CancellationSignal::channel();
    handle.cancel();
    let mut ectx = ExecutionContext {
        backend: Arc::clone(&backend) as Arc<dyn DiagnosticBackend>,
        policy: TargetPolicy::PublicOnly,
        snapshot: &snap,
        current_report: None,
        baseline_report: None,
        cancel: signal,
        branch_key: None,
    };
    let obs = s.run_intent(&id, &vctx_pub, &mut ectx).await;
    assert_eq!(s.intent(&id).expect("i").state(), IntentState::Cancelled);
    assert!(obs.is_some_and(|o| o.state == IntentState::Cancelled));
}

#[test]
fn llm_token_pool_and_shared_deadline_are_enforced() {
    use std::time::Instant as StdInstant;
    let budget = small_budget();
    let now = StdInstant::now();
    let mut dual = super::budget::DualBudget::new(
        &budget,
        tiny_followup_limits(),
        now + Duration::from_secs(10),
    );
    assert!(dual.reserve_llm_tokens(now, 1500));
    assert!(
        !dual.reserve_llm_tokens(now, 600),
        "exceeds remaining token pool"
    );
    assert!(
        dual.reserve_llm_tokens(now, 500),
        "remaining 500 still fits"
    );
    // Shared deadline beats remaining follow-up pool.
    assert!(
        dual.check_followup(now + Duration::from_secs(11), &req_fetch("/x").estimate())
            .is_some()
    );
}

#[test]
fn remaining_followup_time_respects_followup_duration_pool_and_spend() {
    let now = std::time::Instant::now();
    let budget = InvestigationBudget {
        max_duration: Duration::from_secs(120),
        ..InvestigationBudget::default()
    };
    let limits = FollowUpBudgetLimits {
        max_followup_duration_secs: 5,
        ..tiny_followup_limits()
    };
    let mut dual = super::budget::DualBudget::new(&budget, limits, now + Duration::from_secs(120));
    assert_eq!(dual.remaining_followup_time(now), Duration::from_secs(5));
    dual.record_followup_spend(Duration::from_secs(3), 0, 0);
    assert_eq!(dual.remaining_followup_time(now), Duration::from_secs(2));
    dual.record_followup_spend(Duration::from_secs(4), 0, 0);
    assert_eq!(dual.remaining_followup_time(now), Duration::ZERO);
}
