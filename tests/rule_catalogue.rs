//! Guards the diagnostic rule catalogue against drift.
//!
//! Rule identifiers are declared as `RULE_*` string constants next to the analyser that emits
//! them. This test treats those declarations as the catalogue: it proves the identifiers are
//! unique and well formed, that analysers only emit declared identifiers, and that the count
//! published in `docs/roadmap.md` matches the code.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use netzzwergenwacht::analysis;
use netzzwergenwacht::domain::{
    AuditTarget, CheckStatus, CollectorOutcome, EvidenceSnapshot, HttpEvidence, HttpHeader,
    Measurement, MeasurementUnit, TargetPolicy,
};

/// Rule families, one per identifier prefix.
const FAMILIES: &[&str] = &[
    "netz", "sec", "perf", "str", "a11y", "such", "inh", "vis", "browser", "func", "adblock",
    "graph", "site",
];

fn collect_sources(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(fs::read_to_string(&path).unwrap());
        }
    }
}

/// Every string value assigned to a `const RULE_*: &str` in `src/`, with duplicates preserved.
fn declared_rule_ids() -> Vec<String> {
    let mut sources = Vec::new();
    collect_sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut sources,
    );
    let mut ids = Vec::new();
    for source in &sources {
        for line in source.lines() {
            let line = line.trim_start();
            let Some(rest) = line
                .strip_prefix("pub const RULE_")
                .or_else(|| line.strip_prefix("pub(crate) const RULE_"))
                .or_else(|| line.strip_prefix("pub(super) const RULE_"))
                .or_else(|| line.strip_prefix("const RULE_"))
            else {
                continue;
            };
            if let Some((_, value)) = rest.split_once(": &str = \"")
                && let Some((id, _)) = value.split_once('"')
            {
                ids.push(id.to_owned());
            }
        }
    }
    ids
}

#[test]
fn rule_ids_are_unique_and_well_formed() {
    let ids = declared_rule_ids();
    let unique: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(
        unique.len(),
        ids.len(),
        "duplicate rule identifiers declared"
    );

    for id in &ids {
        let parts: Vec<&str> = id.split('.').collect();
        assert!(
            parts.len() >= 3,
            "`{id}` must have the shape family.area.name"
        );
        assert!(FAMILIES.contains(&parts[0]), "`{id}` has an unknown family");
        assert!(
            parts.iter().all(|p| !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')),
            "`{id}` must use lower-case ASCII, digits and underscores"
        );
    }
}

#[test]
fn documented_rule_count_matches_the_code() {
    let count = declared_rule_ids().len();
    let roadmap =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/roadmap.md")).unwrap();
    let claim = format!("**{count} registered diagnostic rules**");
    assert!(
        roadmap.contains(&claim),
        "docs/roadmap.md must state `{claim}`; update it when rules are added or removed"
    );
}

#[test]
fn analysers_emit_only_declared_rule_ids() {
    let declared: BTreeSet<String> = declared_rule_ids().into_iter().collect();
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let html = format!(
        "<!doctype html><html lang=\"en-GB\"><head><title>Catalogue</title></head>\
         <body><main><h1>Catalogue</h1><p>{}</p></main></body></html>",
        vec!["word"; 120].join(" ")
    );
    let snapshot = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-type".to_owned(),
                    value: "text/html; charset=utf-8".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 42,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: html.len(),
                body_truncated: false,
                body_text: html,
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };

    let report = analysis::run_all(&snapshot);
    let mut emitted = BTreeSet::new();
    for analyser in &report.analysers {
        emitted.extend(analyser.findings.iter().map(|f| f.rule_id.to_string()));
        for check in &analyser.checks {
            let (CheckStatus::Passed { rule_id, .. }
            | CheckStatus::Failed { rule_id, .. }
            | CheckStatus::Skipped { rule_id, .. }
            | CheckStatus::Unavailable { rule_id, .. }) = check;
            emitted.insert(rule_id.to_string());
        }
    }
    assert!(!emitted.is_empty());
    let undeclared: Vec<&String> = emitted.difference(&declared).collect();
    assert!(
        undeclared.is_empty(),
        "analysers emitted identifiers with no RULE_* declaration: {undeclared:?}"
    );
}

/// A rule the engine declares must belong to a theme, so a new group of rules cannot reach a
/// reader as an unexplained "Other" (ADR 0046).
#[test]
fn every_declared_rule_belongs_to_a_theme() {
    use netzzwergenwacht::analysis::themes::theme_for_rule;
    use nzw_contracts::theme::Theme;

    let unplaced: Vec<String> = declared_rule_ids()
        .into_iter()
        .filter(|id| theme_for_rule(id) == Theme::Other)
        .collect();
    assert!(
        unplaced.is_empty(),
        "add the group of these rules to analysis::themes::theme_for_rule: {unplaced:?}"
    );
}

/// Every theme is used by at least one declared rule, so none is a label nothing can reach.
#[test]
fn every_theme_holds_at_least_one_declared_rule() {
    use netzzwergenwacht::analysis::themes::theme_for_rule;
    use nzw_contracts::theme::Theme;

    let used: BTreeSet<Theme> = declared_rule_ids()
        .iter()
        .map(|id| theme_for_rule(id))
        .collect();
    let empty: Vec<_> = Theme::ALL
        .into_iter()
        .filter(|t| *t != Theme::Other && !used.contains(t))
        .map(Theme::label)
        .collect();
    assert!(empty.is_empty(), "themes no rule reaches: {empty:?}");
}
