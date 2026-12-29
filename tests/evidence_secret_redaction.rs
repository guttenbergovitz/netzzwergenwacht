//! Persisted reports and the evidence store never retain Set-Cookie values, raw bodies
//! or URL query secrets on disk (ADR 0021, ADR 0028, audit B1/B2).

use netzzwergenwacht::analysis;
use netzzwergenwacht::domain::{
    AuditTarget, CollectorOutcome, EvidenceSnapshot, HttpEvidence, HttpHeader, Measurement,
    MeasurementUnit, TargetPolicy, TlsEvidence,
};
use netzzwergenwacht::evidence_store::EvidenceStore;

fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[tokio::test]
async fn disk_store_and_serialized_records_keep_no_cookie_body_or_url_secrets() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nzw-secret-redaction-{stamp}"));
    let db_path = dir.join("evidence.db");

    let policy = TargetPolicy::AllowPrivate;
    let target = AuditTarget::parse(
        "http://127.0.0.1:8080/invoices/1001?token=DISK_URL_SECRET&view=full",
        policy,
    )
    .unwrap();
    let snapshot = EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: target.as_str().to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "set-cookie".to_owned(),
                    value: "session_id=DISK_COOKIE_SECRET; Path=/; SameSite=None".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html><body>Private invoice body</body></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::<TlsEvidence>::Skipped {
            reason: "http".to_owned(),
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };

    let mut report = analysis::run_all(&snapshot);
    analysis::excerpt::enrich_evidence_excerpts(&snapshot, &mut report.analysers);
    assert!(
        report.analysers.iter().any(|a| !a.findings.is_empty()),
        "fixture must produce findings so evidence references are stored"
    );

    let store = EvidenceStore::open(&db_path).await.expect("open store");
    store
        .record_audit_report("run-secret", "app-secret", &report, 1_700_000_100, None)
        .await
        .expect("record report");

    let runs = store.runs(10).await.expect("read runs");
    let findings = store
        .findings("run-secret", None, None, 500)
        .await
        .expect("read findings");
    assert!(!runs.is_empty() && !findings.is_empty());

    let json = serde_json::to_string(&(runs, findings)).expect("serialise records");
    assert!(!json.contains("DISK_COOKIE_SECRET"), "{json}");
    assert!(!json.contains("DISK_URL_SECRET"), "{json}");

    drop(store);
    let bytes = std::fs::read(&db_path).expect("read raw store file");
    assert!(
        !contains_bytes(&bytes, "DISK_COOKIE_SECRET"),
        "raw Turso file contains the cookie secret value"
    );
    assert!(
        !contains_bytes(&bytes, "DISK_URL_SECRET"),
        "raw Turso file contains the URL query token"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
