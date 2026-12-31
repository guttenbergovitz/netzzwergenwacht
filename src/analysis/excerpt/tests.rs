use super::*;
use crate::brigade::DwarfId;
use crate::domain::{
    AuditTarget, CaaLookupOutcome, Confidence, EvidenceLevel, Finding, FindingFingerprint,
    FindingKind, HttpHeader, LighthouseMetrics, MeasurementUnit, RuleId, Severity, TargetPolicy,
    TlsEvidence,
};

fn sample_snapshot(html: &str, headers: Vec<HttpHeader>) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers,
                elapsed_ms: Measurement::Measured {
                    value: 42,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: html.len(),
                body_truncated: false,
                body_text: html.to_owned(),
            },
        },
        tls: CollectorOutcome::Captured {
            data: TlsEvidence {
                subject: "CN=example.com".to_owned(),
                issuer: "CN=Example CA".to_owned(),
                not_before_unix_secs: None,
                not_after_unix_secs: 1_800_000_000,
                days_until_expiry: 14,
                san_entries: vec!["example.com".to_owned()],
                public_key_algorithm: None,
                signature_algorithm: None,
                self_signed: false,
                caa_records: Vec::new(),
                caa_query_succeeded: true,
                caa_lookup_outcome: CaaLookupOutcome::NoRecordsObserved,
                caa_doh_endpoint: None,
                protocol_version: None,
                negotiated_cipher: None,
                dns_elapsed_ms: None,
                handshake_completed: false,
                probe_provenance: None,
            },
        },
        browser: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        lighthouse: CollectorOutcome::Captured {
            data: LighthouseMetrics {
                lighthouse_version: "12.0.0".to_owned(),
                lcp_ms: Measurement::Measured {
                    value: 4200,
                    unit: MeasurementUnit::Milliseconds,
                },
                cls_milli: Measurement::Measured {
                    value: 150,
                    unit: MeasurementUnit::Count,
                },
                fcp_ms: Measurement::Measured {
                    value: 1200,
                    unit: MeasurementUnit::Milliseconds,
                },
                tbt_ms: Measurement::Measured {
                    value: 450,
                    unit: MeasurementUnit::Milliseconds,
                },
                performance_score: Some(54),
                provenance: None,
            },
        },
        axe: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn make_finding(rule_id: &str, title: &str, source: EvidenceSource, detail: &str) -> Finding {
    Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id.to_owned()),
        category: crate::domain::FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: title.to_owned(),
        summary: title.to_owned(),
        evidence_refs: vec![EvidenceRef::new(source, detail)],
        remediation: Some("Remediate.".to_owned()),
    }
}

#[test]
fn enriches_html_img_missing_alt_with_exact_line_and_column() {
    let html = "<!doctype html>\n<html>\n  <body>\n    <img src=\"/hero.webp\" class=\"banner\">\n  </body>\n</html>";
    let snapshot = sample_snapshot(html, Vec::new());
    let mut analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        findings: vec![make_finding(
            "zugaenglichkeits.img.missing_alt",
            "Image missing alt attribute",
            EvidenceSource::HttpBody,
            "1 image missing alt",
        )],
        checks: Vec::new(),
    }];

    enrich_evidence_excerpts(&snapshot, &mut analysers);

    let excerpt = analysers[0].findings[0].evidence_refs[0]
        .excerpt
        .as_ref()
        .expect("excerpt should be attached");
    assert_eq!(excerpt.line, Some(4));
    assert_eq!(excerpt.column, Some(5));
    assert_eq!(excerpt.snippet, "<img src=\"/hero.webp\" class=\"banner\">");
    assert_eq!(excerpt.highlight_start, Some(0));
    assert_eq!(excerpt.highlight_len, Some(excerpt.snippet.len()));
}

#[test]
fn enriches_missing_security_header_with_synthetic_response_line() {
    let snapshot = sample_snapshot("<html></html>", Vec::new());
    let mut analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        findings: vec![make_finding(
            "sicherheits.headers.missing_hsts",
            "Missing Strict-Transport-Security header",
            EvidenceSource::HttpHeaders,
            "strict-transport-security header absent",
        )],
        checks: Vec::new(),
    }];

    enrich_evidence_excerpts(&snapshot, &mut analysers);

    let excerpt = analysers[0].findings[0].evidence_refs[0]
        .excerpt
        .as_ref()
        .expect("header excerpt should be attached");
    assert!(excerpt.snippet.contains("strict-transport-security"));
    assert!(excerpt.highlight_start.is_some());
}

#[test]
fn enriches_timing_tls_browser_lighthouse_and_visual_sources() {
    let snapshot = sample_snapshot(
        "<html><body><script src=\"/app.js\"></script></body></html>",
        Vec::new(),
    );
    let mut analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Netz,
        findings: vec![
            make_finding(
                "netz.http.slow_ttfb",
                "Slow HTTP response",
                EvidenceSource::HttpTiming,
                "elapsed=42ms",
            ),
            make_finding(
                "sicherheits.tls.expiring_soon",
                "Certificate expiring soon",
                EvidenceSource::TlsCertificate,
                "14 days remaining",
            ),
            make_finding(
                "browser.console.error",
                "Uncaught console error",
                EvidenceSource::BrowserRuntime,
                "TypeError: Cannot read properties of undefined",
            ),
            make_finding(
                "leistungs.lighthouse.poor_lcp",
                "Poor LCP",
                EvidenceSource::LighthouseReport,
                "lcp_ms=4200",
            ),
            make_finding(
                "gestaltungs.layout.horizontal_overflow",
                "Horizontal overflow",
                EvidenceSource::VisualLayout,
                "scrollWidth=1420 > innerWidth=1280",
            ),
            make_finding(
                "leistungs.js.render_blocking",
                "Render-blocking script",
                EvidenceSource::HttpBody,
                "<script src=\"/app.js\">",
            ),
        ],
        checks: Vec::new(),
    }];

    enrich_evidence_excerpts(&snapshot, &mut analysers);

    for (idx, f) in analysers[0].findings.iter().enumerate() {
        let excerpt = f.evidence_refs[0]
            .excerpt
            .as_ref()
            .unwrap_or_else(|| panic!("finding {idx} ({}) missing excerpt", f.rule_id.as_str()));
        assert_ne!(excerpt.snippet, "");
        assert!(excerpt.highlight_start.is_some());
        assert!(excerpt.highlight_len.is_some());
    }
}

#[test]
fn find_tag_or_needle_span_handles_multibyte_utf8_needle() {
    let html = "<p>Καλώς ήρθατε στο παράδειγμα</p>";
    let span = find_tag_or_needle_span(html, "στο").expect("span should match");
    assert_eq!(span.start_byte, 0);
    assert_eq!(span.end_byte, 3);
}
