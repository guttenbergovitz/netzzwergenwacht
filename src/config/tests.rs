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
