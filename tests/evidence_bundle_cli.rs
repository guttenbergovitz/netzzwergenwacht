//! End-to-end CLI tests for `nzw evidence verify` (ADR 0059).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use netzzwergenwacht::evidence_bundle::{
    BundleInputEntry, BundleMetadata, ClaimEvidenceLink, ClaimKind, EntryKind, VerifyLimits,
    export_bundle_atomic,
};

fn unique_test_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nzw-evidence-cli-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn export_sample(dir: &std::path::Path) -> (PathBuf, String) {
    let path = dir.join("sample.zip");
    let metadata = BundleMetadata {
        exporter_version: "0.4.1-alpha.1",
        rule_set_version: "298",
        created_at_unix_secs: 1_767_000_000,
        run_id: "cli-run-1",
        snapshot_id: "cli-snap-1",
    };
    let entries = [
        BundleInputEntry {
            path: "evidence/report.json",
            media_type: "application/json",
            bytes: br#"{"summary":"public report","findings":0}"#,
            kind: EntryKind::Report,
        },
        BundleInputEntry {
            path: "evidence/probe.json",
            media_type: "application/json",
            bytes: br#"{"origin":"https://example.test","probes":[]}"#,
            kind: EntryKind::ProbeSummary,
        },
    ];
    let links = [ClaimEvidenceLink {
        claim_kind: ClaimKind::Finding,
        claim_id: "f-1".to_owned(),
        evidence_refs: vec!["HttpHeaders:server".to_owned()],
        bundle_paths: vec!["evidence/report.json".to_owned()],
    }];
    let summary =
        export_bundle_atomic(&path, &metadata, &entries, &links, &VerifyLimits::default()).unwrap();
    (path, summary.sha256)
}

#[test]
fn cli_reports_matched_absent_require_digest_mismatch_and_usage_errors() {
    let dir = unique_test_dir("exits");
    let (bundle, sha256) = export_sample(&dir);
    let bin = env!("CARGO_BIN_EXE_nzw");

    // 1. Valid bundle + matching external digest -> exit 0, JSON matched.
    let ok = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(&bundle)
        .args(["--sha256", &sha256, "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(json["internal_consistency"], "pass");
    assert_eq!(json["external_digest"], "matched");

    // 2. Valid bundle without --sha256 -> exit 0 with explicit warning in text mode.
    let absent = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert_eq!(absent.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&absent.stdout);
    assert!(stdout.contains("External digest: absent"));
    assert!(stdout.contains("internal consistency only; no independent digest supplied"));

    // 3. Valid bundle without --sha256 + --require-external-digest -> exit 3.
    let required = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(&bundle)
        .arg("--require-external-digest")
        .output()
        .unwrap();
    assert_eq!(required.status.code(), Some(3));

    // 4. Mismatched --sha256 -> exit 1.
    let bad_sha = "0".repeat(64);
    let mismatch = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(&bundle)
        .args(["--sha256", &bad_sha, "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(1));
    let mismatch_json: serde_json::Value = serde_json::from_slice(&mismatch.stdout).unwrap();
    assert_eq!(mismatch_json["internal_consistency"], "pass");
    assert_eq!(mismatch_json["external_digest"], "mismatched");

    // 5. Invalid --sha256 format -> exit 2.
    let bad_arg = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(&bundle)
        .args(["--sha256", "not-a-digest"])
        .output()
        .unwrap();
    assert_eq!(bad_arg.status.code(), Some(2));

    // 6. Missing file -> exit 2.
    let missing = Command::new(bin)
        .args(["evidence", "verify"])
        .arg(dir.join("does-not-exist.zip"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
