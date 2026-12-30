//! Completeness invariant tests ensuring analysers never omit declared checks silently (`netzzwergenwacht-a7v.1.3`).

use std::collections::BTreeSet;

use netzzwergenwacht::analysis::{performance, visual};
use netzzwergenwacht::domain::{
    AuditTarget, BrowserEvidence, CheckStatus, CollectorOutcome, EvidenceSnapshot, HttpEvidence,
    Measurement, MeasurementUnit, TargetPolicy,
};

fn emitted_rule_ids(checks: &[CheckStatus]) -> BTreeSet<&str> {
    checks
        .iter()
        .map(|check| {
            let (CheckStatus::Passed { rule_id, .. }
            | CheckStatus::Failed { rule_id, .. }
            | CheckStatus::Skipped { rule_id, .. }
            | CheckStatus::Unavailable { rule_id, .. }) = check;
            rule_id.as_str()
        })
        .collect()
}

fn base_snapshot(
    http: CollectorOutcome<HttpEvidence>,
    browser: CollectorOutcome<BrowserEvidence>,
) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 1_700_000_000,
        http,
        tls: CollectorOutcome::default(),
        browser,
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn captured_http() -> CollectorOutcome<HttpEvidence> {
    CollectorOutcome::Captured {
        data: HttpEvidence {
            final_url: "https://example.org/".to_owned(),
            status_code: 200,
            redirect_chain: Vec::new(),
            headers: Vec::new(),
            elapsed_ms: Measurement::Measured {
                value: 25,
                unit: MeasurementUnit::Milliseconds,
            },
            body_bytes: 64,
            body_truncated: false,
            body_text: "<!doctype html><html><head><title>T</title></head><body></body></html>"
                .to_owned(),
        },
    }
}

#[test]
fn visual_and_performance_emit_every_declared_rule_across_snapshot_matrix() {
    let snapshots = vec![
        (
            "failed_http",
            base_snapshot(
                CollectorOutcome::Failed {
                    error: "dns error".to_owned(),
                },
                CollectorOutcome::Skipped {
                    reason: "http failed".to_owned(),
                },
            ),
        ),
        (
            "no_browser_skipped",
            base_snapshot(
                captured_http(),
                CollectorOutcome::Skipped {
                    reason: "disabled".to_owned(),
                },
            ),
        ),
        (
            "no_browser_unavailable",
            base_snapshot(
                captured_http(),
                CollectorOutcome::Unavailable {
                    reason: "missing chromium".to_owned(),
                },
            ),
        ),
        (
            "empty_browser_captured",
            base_snapshot(
                captured_http(),
                CollectorOutcome::Captured {
                    data: BrowserEvidence::default(),
                },
            ),
        ),
    ];

    for (label, snap) in &snapshots {
        let vis = visual::analyse(snap);
        let vis_ids = emitted_rule_ids(&vis.checks);
        let missing_vis: Vec<&&str> = visual::ALL_RULES
            .iter()
            .filter(|id| !vis_ids.contains(*id))
            .collect();
        assert_eq!(
            missing_vis,
            Vec::<&&str>::new(),
            "visual omitted declared checks for {label}"
        );

        let perf = performance::analyse(snap);
        let perf_ids = emitted_rule_ids(&perf.checks);
        let missing_perf: Vec<&&str> = performance::ALL_RUNTIME_RULES
            .iter()
            .filter(|id| !perf_ids.contains(*id))
            .collect();
        assert_eq!(
            missing_perf,
            Vec::<&&str>::new(),
            "performance omitted runtime checks for {label}"
        );
    }
}

#[test]
fn empty_application_graph_emits_unavailable_checks_for_all_graph_and_site_rules() {
    use netzzwergenwacht::analysis::{graph, site_rules};

    let empty = graph::ApplicationGraph::from_pages(&[], false);
    let results = graph::analyse(&empty);
    let checks: Vec<CheckStatus> = results.into_iter().flat_map(|r| r.checks).collect();
    let ids = emitted_rule_ids(&checks);

    let missing_graph: Vec<&&str> = graph::ALL_GRAPH_RULES
        .iter()
        .filter(|id| !ids.contains(*id))
        .collect();
    assert_eq!(missing_graph, Vec::<&&str>::new());

    let site_ids = site_rules::SiteRuleRegistry::with_default_rules().rule_ids();
    let missing_site: Vec<&&str> = site_ids.iter().filter(|id| !ids.contains(*id)).collect();
    assert_eq!(missing_site, Vec::<&&str>::new());
    assert!(
        checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Unavailable { .. }))
    );
}
