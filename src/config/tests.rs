use super::*;
use crate::analysis;
use crate::domain::{AuditTarget, EvidenceSnapshot, HttpEvidence, Measurement, MeasurementUnit};

#[test]
fn parses_toml_config_and_maps_budget() {
    let raw = r#"
[budget]
http_timeout_secs = 10
max_concurrency = 2

[policy]
fail_on_severity = "high"
max_critical = 0
allow_private = true
external_link_checks = true
"#;
    let cfg: AppConfig = toml::from_str(raw).unwrap();
    let budget = cfg.execution_budget();
    assert_eq!(budget.http_timeout, Duration::from_secs(10));
    assert_eq!(budget.max_concurrency, 2);
    assert_eq!(cfg.policy.fail_on_severity, Some(Severity::High));
    assert_eq!(cfg.target_policy(), TargetPolicy::AllowPrivate);
    assert!(cfg.policy.external_link_checks);
}

#[test]
fn policy_gate_respects_fail_on_severity_threshold() {
    let target = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "http://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "http".to_owned(),
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = analysis::run_all(&snap);

    // HTTP target produces High finding (sec.transport.https), no Critical findings.
    let crit_only = PolicyConfig {
        fail_on_severity: Some(Severity::Critical),
        ..PolicyConfig::default()
    };
    assert!(evaluate_policy(&report, &crit_only).passed);

    let high_gate = PolicyConfig {
        fail_on_severity: Some(Severity::High),
        ..PolicyConfig::default()
    };
    assert!(!evaluate_policy(&report, &high_gate).passed);
}

#[test]
fn policy_gate_enforces_required_level2_collectors() {
    let target = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "http://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "http".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "not enabled".to_owned(),
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = analysis::run_all(&snap);
    let gate = PolicyConfig {
        fail_on_severity: Some(Severity::Critical),
        require_collectors: vec!["browser".to_owned()],
        ..PolicyConfig::default()
    };
    let eval = evaluate_policy(&report, &gate);
    assert!(!eval.passed);
    assert!(
        eval.violations
            .iter()
            .any(|v| v.contains("required collector `browser` did not capture evidence"))
    );
}

#[test]
fn model_routing_resolves_per_dwarf_then_role_then_default() {
    let raw = r#"
[models.default]
provider = "openai"
model = "gpt-4o-mini"

[models.kommandant]
provider = "anthropic"
model = "claude-3-5-sonnet-latest"

[models.dwarfs.inhalts]
provider = "ollama"
model = "llama3.2"
"#;
    let cfg: AppConfig = toml::from_str(raw).unwrap();
    assert_eq!(
        cfg.models.resolve_for_dwarf(DwarfId::Kommandant).model,
        "claude-3-5-sonnet-latest"
    );
    assert_eq!(
        cfg.models.resolve_for_dwarf(DwarfId::Inhalts).provider,
        ProviderKind::Ollama
    );
    assert_eq!(
        cfg.models.resolve_for_dwarf(DwarfId::Leistungs).model,
        "gpt-4o-mini"
    );
}

#[test]
fn waivers_suppress_findings_until_expiry_and_coverage_gates_enforce_completeness() {
    let target = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "http://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "http".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "not enabled".to_owned(),
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = analysis::run_all(&snap);

    // Active waiver suppresses `sec.transport.https`
    let active_policy = PolicyConfig {
        fail_on_severity: Some(Severity::High),
        waivers: vec![FindingWaiver {
            rule_id: "sec.transport.https".to_owned(),
            fingerprint: None,
            application: Some("http://example.org/".to_owned()),
            page_url: None,
            reason: "staging HTTP test".to_owned(),
            expires_at_unix_secs: 2_000_000_000,
        }],
        ..PolicyConfig::default()
    };
    let active_eval = evaluate_policy_at(&report, &active_policy, 1_700_000_000);
    assert!(active_eval.passed, "{:?}", active_eval.violations);
    assert_eq!(active_eval.waived_findings, 1);
    assert_eq!(active_eval.expired_waivers.len(), 0);

    // Expired waiver does NOT suppress the High finding
    let expired_eval = evaluate_policy_at(&report, &active_policy, 2_100_000_000);
    assert!(!expired_eval.passed);
    assert_eq!(expired_eval.waived_findings, 0);
    assert_eq!(expired_eval.expired_waivers.len(), 1);

    // Coverage-aware gate fails when skipped checks exceed threshold
    let coverage_policy = PolicyConfig {
        fail_on_severity: Some(Severity::Critical),
        max_skipped_checks: Some(0),
        ..PolicyConfig::default()
    };
    let coverage_eval = evaluate_policy_at(&report, &coverage_policy, 1_700_000_000);
    assert!(!coverage_eval.passed);
    assert!(
        coverage_eval
            .violations
            .iter()
            .any(|v| v.contains("max_skipped_checks"))
    );
}

#[test]
fn lost_evidence_is_an_execution_error() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snapshot = crate::domain::EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        external_links: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        user_agent_comparisons: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
    };
    let mut report = crate::analysis::run_all(&snapshot);
    report.store_error = Some("disk full".to_owned());
    let eval = evaluate_policy_at(&report, &PolicyConfig::default(), 0);
    assert_eq!(eval.outcome, AcceptanceOutcome::Error);
    assert!(
        eval.violations
            .iter()
            .any(|v| v == "evidence persistence failed: disk full"),
        "{:?}",
        eval.violations
    );
}

const SEED: &str = "https://example.org/";

fn page_finding(rule: &str, page: &str) -> crate::discovery::PageFinding {
    let rule_id = crate::domain::RuleId::new(rule.to_owned());
    crate::discovery::PageFinding {
        fingerprint: crate::domain::FindingFingerprint::compute(page, &rule_id, ""),
        rule_id,
        dwarf_id: crate::brigade::DwarfId::Sicherheits,
        severity: Severity::High,
        confidence: crate::domain::Confidence::High,
        title: format!("{rule} on {page}"),
        summary: String::new(),
        remediation: None,
        evidence_refs: Vec::new(),
    }
}

fn page(
    url: &str,
    findings: Vec<crate::discovery::PageFinding>,
) -> crate::discovery::PageDiagnostics {
    crate::discovery::PageDiagnostics {
        url: url.to_owned(),
        http_status: Some(200),
        page_type: crate::discovery::PageType::Unknown,
        status: crate::discovery::PageCrawlStatus::Investigated,
        checks_passed: 0,
        checks_failed: findings.len(),
        checks_skipped: 0,
        checks_unavailable: 0,
        findings,
        external_links: Vec::new(),
    }
}

/// A complete two-page crawl with one High finding per page and one application-level
/// (graph) High finding, all with the same rule id so only scope tells them apart.
fn crawl_with_page_and_graph_findings() -> crate::discovery::CrawlSummary {
    const RULE: &str = "sec.transport.https";
    let about = "https://example.org/about";
    let rule_id = crate::domain::RuleId::new(RULE.to_owned());
    let graph_finding = crate::domain::Finding {
        fingerprint: crate::domain::FindingFingerprint::compute(SEED, &rule_id, "graph"),
        rule_id,
        category: crate::domain::FindingCategory::Security,
        evidence_level: crate::domain::EvidenceLevel::Source,
        kind: crate::domain::FindingKind::Deterministic,
        severity: Severity::High,
        confidence: crate::domain::Confidence::High,
        title: "site-wide".to_owned(),
        summary: String::new(),
        evidence_refs: Vec::new(),
        remediation: None,
    };
    crate::discovery::CrawlSummary {
        seed: AuditTarget::parse(SEED, TargetPolicy::PublicOnly).unwrap(),
        pages: Vec::new(),
        systemic_issues: Vec::new(),
        budget_exhausted: false,
        graph_results: vec![crate::domain::AnalyserResult {
            dwarf_id: crate::brigade::DwarfId::Sicherheits,
            findings: vec![graph_finding],
            checks: Vec::new(),
        }],
        coverage: crate::discovery::CrawlCoverage {
            discovered_urls: 2,
            fetched_urls: 2,
            analysed_urls: 2,
            complete: true,
            ..crate::discovery::CrawlCoverage::default()
        },
        resources: Vec::new(),
        page_resources: Vec::new(),
        analysis_totals: Vec::new(),
        page_diagnostics: vec![
            page(SEED, vec![page_finding(RULE, SEED)]),
            page(about, vec![page_finding(RULE, about)]),
        ],
        page_validators: Vec::new(),
        recovery_errors: Vec::new(),
        browser_sampling: None,
    }
}

fn waiver(fingerprint: Option<String>, page_url: Option<&str>) -> FindingWaiver {
    FindingWaiver {
        rule_id: "sec.transport.https".to_owned(),
        fingerprint,
        application: None,
        page_url: page_url.map(str::to_owned),
        reason: "accepted risk".to_owned(),
        expires_at_unix_secs: i64::MAX,
    }
}

fn crawl_eval(waivers: Vec<FindingWaiver>) -> PolicyEvaluation {
    let policy = PolicyConfig {
        fail_on_severity: Some(Severity::High),
        waivers,
        ..PolicyConfig::default()
    };
    evaluate_crawl_policy_at(
        &crawl_with_page_and_graph_findings(),
        &policy,
        false,
        None,
        0,
    )
}

#[test]
fn fingerprint_waiver_covers_exactly_one_page_finding() {
    let summary = crawl_with_page_and_graph_findings();
    let about_fp = summary.page_diagnostics[1].findings[0]
        .fingerprint
        .0
        .clone();
    assert!(!about_fp.is_empty(), "page findings must carry an identity");
    let eval = crawl_eval(vec![waiver(Some(about_fp), None)]);
    assert_eq!(eval.waived_findings, 1);
    assert_eq!(eval.outcome, AcceptanceOutcome::Fail);
}

#[test]
fn each_waived_finding_is_recorded_with_the_waiver_that_covered_it() {
    let summary = crawl_with_page_and_graph_findings();
    let about = &summary.page_diagnostics[1];
    let about_fp = about.findings[0].fingerprint.0.clone();
    let mut covering = waiver(Some(about_fp.clone()), None);
    covering.reason = "vendor fix scheduled".to_owned();
    covering.expires_at_unix_secs = 4_000_000_000;
    let eval = crawl_eval(vec![covering]);

    assert_eq!(
        eval.waived.len(),
        eval.waived_findings,
        "one entry per finding"
    );
    let entry = &eval.waived[0];
    assert_eq!(entry.fingerprint, about_fp);
    assert_eq!(entry.page_url.as_deref(), Some(about.url.as_str()));
    assert_eq!(entry.rule_id, "sec.transport.https");
    assert_eq!(entry.reason, "vendor fix scheduled");
    assert_eq!(entry.expires_at_unix_secs, 4_000_000_000);
}

#[test]
fn an_application_level_finding_is_recorded_without_a_page() {
    let summary = crawl_with_page_and_graph_findings();
    let graph_fp = summary.graph_results[0].findings[0].fingerprint.0.clone();
    let eval = crawl_eval(vec![waiver(Some(graph_fp.clone()), None)]);
    assert_eq!(eval.waived.len(), 1);
    assert_eq!(eval.waived[0].page_url, None);
    assert_eq!(eval.waived[0].fingerprint, graph_fp);
}

#[test]
fn page_scoped_waiver_for_the_seed_does_not_cover_application_findings() {
    // Before graph findings had their own scope they were attributed to the seed URL, so a
    // waiver for the seed page silently waived site-wide findings too.
    let eval = crawl_eval(vec![waiver(None, Some(SEED))]);
    assert_eq!(eval.waived_findings, 1, "only the seed page finding");
    assert_eq!(eval.outcome, AcceptanceOutcome::Fail);
}

#[test]
fn graph_findings_can_be_waived_by_their_own_fingerprint() {
    let summary = crawl_with_page_and_graph_findings();
    let graph_fp = summary.graph_results[0].findings[0].fingerprint.0.clone();
    let about_fp = summary.page_diagnostics[1].findings[0]
        .fingerprint
        .0
        .clone();
    let eval = crawl_eval(vec![
        waiver(Some(graph_fp), None),
        waiver(Some(about_fp), None),
        waiver(None, Some(SEED)),
    ]);
    assert_eq!(eval.waived_findings, 3);
    assert_eq!(
        eval.outcome,
        AcceptanceOutcome::Pass,
        "{:?}",
        eval.violations
    );
}

#[test]
fn outcome_precedence_is_error_then_fail_then_insufficient_evidence() {
    let policy = PolicyConfig {
        fail_on_severity: Some(Severity::High),
        ..PolicyConfig::default()
    };
    let summary = crawl_with_page_and_graph_findings();
    // Findings plus a lost store: the run cannot vouch for anything.
    let lost = evaluate_crawl_policy_at(&summary, &policy, false, Some("disk full"), 0);
    assert_eq!(lost.outcome, AcceptanceOutcome::Error);
    // Findings plus a deadline: confirmed defects outrank missing coverage.
    let late = evaluate_crawl_policy_at(&summary, &policy, true, None, 0);
    assert_eq!(late.outcome, AcceptanceOutcome::Fail);
    // No findings but a deadline: incomplete evidence never passes.
    let mut clean = summary;
    clean
        .page_diagnostics
        .iter_mut()
        .for_each(|p| p.findings.clear());
    clean.graph_results.clear();
    let clean_late = evaluate_crawl_policy_at(&clean, &policy, true, None, 0);
    assert_eq!(clean_late.outcome, AcceptanceOutcome::InsufficientEvidence);
}

#[test]
fn zero_page_deadline_yields_insufficient_evidence_while_seed_failure_errors() {
    let policy = PolicyConfig::default();
    let mut summary = crawl_with_page_and_graph_findings();
    summary.page_diagnostics.clear();
    summary.graph_results.clear();
    summary.coverage.analysed_urls = 0;
    summary.coverage.failed_urls = 1;

    let failed_seed = evaluate_crawl_policy_at(&summary, &policy, false, None, 0);
    assert_eq!(failed_seed.outcome, AcceptanceOutcome::Error);

    let timed_out = evaluate_crawl_policy_at(&summary, &policy, true, None, 0);
    assert_eq!(timed_out.outcome, AcceptanceOutcome::InsufficientEvidence);
}

#[test]
fn a_cancelled_report_never_passes_acceptance() {
    let target = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "http://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "http".to_owned(),
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let mut report = analysis::run_all(&snap);
    let crit_only = PolicyConfig {
        fail_on_severity: Some(Severity::Critical),
        ..PolicyConfig::default()
    };
    assert!(
        evaluate_policy(&report, &crit_only).passed,
        "baseline: the clean report passes"
    );

    report.cancelled = true;
    let eval = evaluate_policy(&report, &crit_only);
    assert!(!eval.passed, "a cancelled run never passes");
    assert_eq!(eval.outcome, AcceptanceOutcome::Error);
    assert!(
        eval.violations.iter().any(|v| v.contains("cancelled")),
        "the violation names the cause: {:?}",
        eval.violations
    );
}

#[test]
fn legacy_policy_evaluation_without_outcome_never_defaults_to_pass_when_failed() {
    let failed: crate::config::PolicyEvaluation =
        serde_json::from_str(r#"{"passed": false, "violations": ["policy gate failed"]}"#)
            .expect("legacy failed policy evaluation deserialises");
    assert_eq!(failed.outcome, crate::config::AcceptanceOutcome::Fail);
    assert!(!failed.passed);

    let passed: crate::config::PolicyEvaluation =
        serde_json::from_str(r#"{"passed": true, "violations": []}"#)
            .expect("legacy passing policy evaluation deserialises");
    assert_eq!(passed.outcome, crate::config::AcceptanceOutcome::Pass);
    assert!(passed.passed);

    let explicit: crate::config::PolicyEvaluation = serde_json::from_str(
        r#"{"outcome": "insufficient_evidence", "passed": false, "violations": []}"#,
    )
    .expect("explicit outcome preserved");
    assert_eq!(
        explicit.outcome,
        crate::config::AcceptanceOutcome::InsufficientEvidence
    );
    assert_ne!(
        crate::config::AcceptanceOutcome::default(),
        crate::config::AcceptanceOutcome::Pass
    );
}

#[test]
fn unavailable_http_collection_fails_policy_gate_by_default() {
    use crate::domain::{AuditTarget, CollectorOutcome, EvidenceSnapshot, TargetPolicy};
    let target =
        AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("valid target");
    let snapshot = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1,
        http: CollectorOutcome::Unavailable {
            reason: "HTTP transport capability unavailable".to_owned(),
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = crate::analysis::run_all(&snapshot);
    let eval = crate::config::evaluate_policy(&report, &crate::config::PolicyConfig::default());
    assert_eq!(
        eval.outcome,
        crate::config::AcceptanceOutcome::InsufficientEvidence
    );
    assert!(!eval.passed);
    assert!(eval.violations.iter().any(|v| v.contains("unavailable")));
}

#[test]
fn embedder_config_defaults_offline_accepts_loopback_and_rejects_public_or_missing_model() {
    let default_cfg: AppConfig = toml::from_str("").unwrap();
    assert_eq!(default_cfg.embedder.base_url, None);
    assert!(default_cfg.validate().is_ok());

    let loopback_ollama: AppConfig = toml::from_str(
        r#"
        [embedder]
        base_url = "http://127.0.0.1:11434"
        model = "nomic-embed-text"
        api = "ollama"
        "#,
    )
    .unwrap();
    assert!(loopback_ollama.validate().is_ok());

    let loopback_openai: AppConfig = toml::from_str(
        r#"
        [embedder]
        base_url = "http://localhost:8080"
        model = "bge-small"
        api = "open_ai_compatible"
        "#,
    )
    .unwrap();
    assert!(loopback_openai.validate().is_ok());

    let public_host: AppConfig = toml::from_str(
        r#"
        [embedder]
        base_url = "https://api.openai.com"
        model = "text-embedding-3-small"
        api = "open_ai_compatible"
        "#,
    )
    .unwrap();
    assert!(
        public_host
            .validate()
            .unwrap_err()
            .to_string()
            .contains("embedder.base_url")
    );

    let missing_model: AppConfig = toml::from_str(
        r#"
        [embedder]
        base_url = "http://127.0.0.1:11434"
        "#,
    )
    .unwrap();
    assert!(
        missing_model
            .validate()
            .unwrap_err()
            .to_string()
            .contains("embedder.model")
    );
}

#[test]
fn working_directory_config_cannot_silently_enable_allow_private() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nzw-cwd-ssrf-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("nzw.toml");
    std::fs::write(&path, "[policy]\nallow_private = true\n").unwrap();

    let cwd_discovery = ConfigDiscovery {
        explicit: None,
        environment: None,
        working_directory: dir.clone(),
        user_config: None,
    };
    assert!(
        cwd_discovery
            .resolve()
            .unwrap_err()
            .to_string()
            .contains("policy.allow_private")
    );

    let explicit_discovery = ConfigDiscovery {
        explicit: Some(path),
        environment: None,
        working_directory: dir.clone(),
        user_config: None,
    };
    assert!(explicit_discovery.resolve().is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn budget_validation_enforces_response_size_upper_ceiling() {
    let mut cfg = AppConfig::default();
    cfg.budget.max_response_bytes = Some(crate::domain::ExecutionBudget::MAX_RESPONSE_BYTES + 1);
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("budget.max_response_bytes"));

    cfg.budget.max_response_bytes = Some(crate::domain::ExecutionBudget::MAX_RESPONSE_BYTES);
    assert!(cfg.validate().is_ok());
}

#[test]
fn finding_waiver_rejects_unknown_fields() {
    let raw = r#"
rule_id = "sec.headers.hsts"
reason = "accepted risk"
expires_at_unix_secs = 1900000000
typo_field = true
"#;
    assert!(toml::from_str::<FindingWaiver>(raw).is_err());
}

#[test]
fn crawl_policy_fails_with_error_when_recovery_errors_are_present() {
    let mut crawl = crawl_with_page_and_graph_findings();
    crawl
        .recovery_errors
        .push("failed to persist crawl checkpoint: disk full".to_owned());

    let eval = evaluate_crawl_policy(&crawl, &PolicyConfig::default(), false, None);
    assert_eq!(eval.outcome, AcceptanceOutcome::Error);
    assert!(!eval.passed);
    assert!(
        eval.violations
            .iter()
            .any(|v| v.contains("checkpoint/recovery"))
    );
}
