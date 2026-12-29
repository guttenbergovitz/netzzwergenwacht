#[test]
fn rule_id_serialises_as_a_plain_string_and_compares_with_text() {
    let id = RuleId::new("sec.headers.csp");
    assert_eq!(serde_json::to_string(&id).unwrap(), "\"sec.headers.csp\"");
    let back: RuleId = serde_json::from_str("\"sec.headers.csp\"").unwrap();
    assert_eq!(back, id);
    assert_eq!(id, "sec.headers.csp");
    assert_eq!(id.to_string(), "sec.headers.csp");
    assert_eq!(RuleId::new(String::from("a.b.c")).as_str(), "a.b.c");
}

use super::*;

#[test]
fn parse_valid_https_target() {
    let target =
        AuditTarget::parse("https://Example.COM/path?x=1", TargetPolicy::PublicOnly).unwrap();
    assert_eq!(target.scheme(), TargetScheme::Https);
    assert_eq!(target.host(), "example.com");
    assert_eq!(target.port(), 443);
    assert_eq!(target.as_str(), "https://example.com/path?x=1");
}

#[test]
fn reject_invalid_scheme_credentials_or_empty_host() {
    assert_eq!(
        AuditTarget::parse("", TargetPolicy::PublicOnly),
        Err(TargetError::Empty)
    );
    assert_eq!(
        AuditTarget::parse("ftp://example.com", TargetPolicy::PublicOnly),
        Err(TargetError::UnsupportedScheme)
    );
    assert_eq!(
        AuditTarget::parse("https://user:pass@example.com", TargetPolicy::PublicOnly),
        Err(TargetError::EmbeddedCredentials)
    );
    assert!(matches!(
        AuditTarget::parse("https://:443/path", TargetPolicy::PublicOnly),
        Err(TargetError::InvalidUrl(_))
    ));
}

#[test]
fn deserialise_rejects_invalid_audit_target() {
    let bad_json =
        r#"{"url":"ftp://evil.example/","scheme":"https","host":"evil.example","port":443}"#;
    let res: Result<AuditTarget, _> = serde_json::from_str(bad_json);
    assert!(res.is_err());

    let creds_json = r#"{"url":"https://user:pw@example.com/","scheme":"https","host":"example.com","port":443}"#;
    let res_creds: Result<AuditTarget, _> = serde_json::from_str(creds_json);
    assert!(res_creds.is_err());
}

#[test]
fn public_only_blocks_private_loopback_and_link_local_ips() {
    let forbidden = [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://172.16.5.4/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[64:ff9b:1::1]/",
    ];

    for raw in forbidden {
        let err = AuditTarget::parse(raw, TargetPolicy::PublicOnly).unwrap_err();
        assert!(
            matches!(err, TargetError::ForbiddenIp(_)),
            "expected ForbiddenIp for {raw}, got {err:?}"
        );
        assert!(
            AuditTarget::parse(raw, TargetPolicy::AllowPrivate).is_ok(),
            "AllowPrivate should permit {raw}"
        );
    }
}

#[test]
fn measurement_keeps_failures_distinct_from_zero() {
    let ok: Measurement<u64> = Measurement::Measured {
        value: 0,
        unit: MeasurementUnit::Count,
    };
    let failed: Measurement<u64> = Measurement::Failed {
        error: "timeout".to_owned(),
    };
    assert_ne!(ok, failed);
}

#[test]
fn fingerprint_is_deterministic_and_host_scoped() {
    assert_ne!(
        FindingFingerprint::compute("example.com", &RuleId::new("r1"), "d1"),
        FindingFingerprint::compute("example.org", &RuleId::new("r1"), "d1")
    );
    assert_eq!(
        FindingFingerprint::compute("example.com", &RuleId::new("r1"), "d1"),
        FindingFingerprint::compute("example.com", &RuleId::new("r1"), "d1")
    );
}

#[test]
fn default_execution_budget_is_bounded() {
    let budget = ExecutionBudget::default();
    assert!(budget.max_concurrency > 0);
    assert!(budget.max_response_bytes > 0);
    assert!(budget.http_timeout > Duration::ZERO);
    assert!(budget.audit_timeout >= budget.http_timeout);
}

#[test]
fn ssrf_guard_blocks_extended_reserved_ipv4_and_ipv6_ranges() {
    let blocked = [
        "198.18.0.1",
        "198.19.255.254",
        "240.0.0.1",
        "64:ff9b::1",
        "64:ff9b:1::1",
        "64:ff9b:1:abcd:1234:5678:9abc:def0",
        "2002:7f00:1::1",
        "fec0::1",
    ];
    for raw in blocked {
        let ip: IpAddr = raw.parse().expect("ip");
        assert!(is_forbidden_ip(ip), "expected {raw} to be blocked");
    }
    assert!(!is_forbidden_ip("64:ff9b:2::1".parse().expect("ip")));
    assert!(!is_forbidden_ip("93.184.216.34".parse().expect("ip")));
}

#[test]
fn check_tally_counts_statuses_without_collapsing_skipped_or_unavailable() {
    let checks = [
        CheckStatus::passed("r1", EvidenceLevel::Source),
        CheckStatus::failed("r2", EvidenceLevel::Source),
        CheckStatus::skipped("r3", EvidenceLevel::Source, "n/a".to_owned()),
        CheckStatus::unavailable("r4", EvidenceLevel::Source, "offline".to_owned()),
    ];
    let tally: CheckTally = checks.iter().collect();
    assert_eq!(tally.passed, 1);
    assert_eq!(tally.failed, 1);
    assert_eq!(tally.skipped, 1);
    assert_eq!(tally.unavailable, 1);
    assert_eq!(tally.evaluated(), 2);
    assert_eq!(tally.total(), 4);
}

#[test]
fn findings_without_an_executed_check_are_reported() {
    let finding = |rule: &'static str| Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule),
        category: FindingCategory::Semantics,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: "t".to_owned(),
        summary: "s".to_owned(),
        evidence_refs: Vec::new(),
        remediation: None,
    };
    let result = AnalyserResult {
        dwarf_id: crate::brigade::DwarfId::Struktur,
        findings: vec![
            finding("a.b.failed"),
            finding("a.b.passed"),
            finding("a.b.skipped"),
            finding("a.b.none"),
        ],
        checks: vec![
            CheckStatus::failed("a.b.failed", EvidenceLevel::Source),
            CheckStatus::passed("a.b.passed", EvidenceLevel::Source),
            CheckStatus::skipped("a.b.skipped", EvidenceLevel::Source, "no evidence"),
        ],
    };
    assert_eq!(
        result.findings_without_executed_check(),
        vec![&RuleId::new("a.b.none"), &RuleId::new("a.b.skipped")]
    );
}

#[test]
fn renamed_visual_artefact_fields_keep_their_wire_names() {
    let evidence = BrowserEvidence {
        visual_artefacts: Some(VisualArtefactEvidence::default()),
        ..BrowserEvidence::default()
    };
    let json = serde_json::to_value(&evidence).unwrap();
    assert!(json.get("visual_artifacts").is_some());
    assert!(json.get("visual_artefacts").is_none());

    let back: BrowserEvidence = serde_json::from_value(json).unwrap();
    assert!(back.visual_artefacts.is_some());
}

#[test]
fn redacted_url_preserves_non_sensitive_query_and_removes_fragment() {
    let url = crate::domain::redacted_url("https://example.org/p?token=SECRET&view=full#frag");
    assert!(!url.contains("SECRET"));
    assert!(!url.contains("frag"));
    assert!(url.contains("view=full"), "{url}");
    assert!(url.contains("token=redacted"), "{url}");

    let clean = "https://example.org/p?page=2&view=full";
    assert_eq!(crate::domain::redacted_url(clean), clean);
    assert_eq!(
        crate::domain::redact_set_cookie_value("sid=abc123"),
        "sid=<redacted>"
    );
}
