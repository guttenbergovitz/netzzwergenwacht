use super::render;
use crate::tui::state::{AppState, Read, RunBrowse, RunsLevel, WorkbenchView};
use nzw_contracts::finding::{Confidence, Severity};
use nzw_contracts::theme::Theme;
use nzw_contracts::verdict::{DomainVerdict, QualityDomain};
use nzw_contracts::workbench::{
    CoverageView, EvidenceView, ExcerptView, FindingView, RunDetailView, RunRef, RunSummaryView,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn screen(state: &AppState) -> String {
    let mut terminal = Terminal::new(TestBackend::new(140, 34)).expect("terminal");
    terminal.draw(|frame| render(frame, state)).expect("draw");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn run(id: &str, application: &str, at: u64, overall: Option<DomainVerdict>) -> RunSummaryView {
    RunSummaryView {
        run: RunRef(id.to_owned()),
        application: application.to_owned(),
        seed_url: format!("{application}/"),
        recorded_at_unix_secs: at,
        complete: false,
        discovered_urls: 48,
        overall,
        acceptance: None,
    }
}

fn finding(rule: &str, page: &str, severity: Severity) -> FindingView {
    FindingView {
        page_url: page.to_owned(),
        finding_index: 0,
        domain: QualityDomain::SurfaceSecurity,
        theme: Theme::SecurityHeaders,
        rule_id: rule.to_owned(),
        dwarf: "SicherheitsZwerg".to_owned(),
        severity,
        confidence: Confidence::High,
        title: format!("{rule} title"),
        summary: "Observed in the response.".to_owned(),
        remediation: Some("Send the header.".to_owned()),
        evidence: vec![EvidenceView {
            source: "response header".to_owned(),
            detail: "content-security-policy: absent".to_owned(),
            excerpt: Some(ExcerptView {
                location: "https://x.test/cart".to_owned(),
                line: Some(14),
                column: Some(5),
                snippet: "<meta http-equiv=\"refresh\">".to_owned(),
                highlight: None,
                label: None,
                help: None,
            }),
        }],
        waiver: None,
        lifecycle_state: None,
    }
}

fn state_with_sites() -> AppState {
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::Runs;
    state.runs.sites_read(
        Ok(vec![
            run(
                "z1",
                "https://z.test",
                1_700_000_900,
                Some(DomainVerdict::Pass),
            ),
            run(
                "x2",
                "https://x.test",
                1_700_000_800,
                Some(DomainVerdict::Fail),
            ),
            run("x1", "https://x.test", 1_700_000_600, None),
        ]),
        100,
    );
    state
}

#[test]
fn the_sites_are_listed_with_their_runs_dates_and_results_in_words() {
    let text = screen(&state_with_sites());
    assert!(text.contains("SITES (2)"), "{text}");
    assert!(
        text.contains("https://z.test  1 run  latest 2023-11-14 22:28 UTC  Passed"),
        "{text}"
    );
    assert!(
        text.contains("https://x.test  2 runs  latest 2023-11-14 22:26 UTC  Failed"),
        "{text}"
    );
    assert!(
        text.contains("0:Runs") || text.contains("0:Run"),
        "the view is in the navigation: {text}"
    );
}

#[test]
fn a_site_opens_its_runs_and_only_its_own() {
    let mut state = state_with_sites();
    state.runs.move_by(1);
    state.runs.go_down();
    let text = screen(&state);
    assert!(text.contains("RUNS OF https://x.test"), "{text}");
    assert!(text.contains("Failed  48 URL(s)  x2"), "{text}");
    assert!(text.contains("No verdict  48 URL(s)  x1"), "{text}");
    assert!(!text.contains("  z1"), "a run of another site: {text}");
    assert!(text.contains("did not finish"), "{text}");
}

#[test]
fn the_findings_of_a_run_show_their_severity_in_words_and_the_evidence_with_its_excerpt() {
    let mut state = state_with_sites();
    state.runs.move_by(1);
    state.runs.go_down();
    state.runs.go_down();
    let detail = RunDetailView {
        summary: run(
            "x2",
            "https://x.test",
            1_700_000_800,
            Some(DomainVerdict::Fail),
        ),
        coverage: CoverageView {
            discovered: 48,
            fetched: 40,
            analysed: 36,
            failed: 0,
            skipped_budget: 8,
            cancelled: 0,
            robots_blocked: 0,
            complete: false,
            budget_exhausted: true,
            deadline_reached: None,
            cancelled_by_request: None,
        },
        verdicts: None,
    };
    state.runs.run_read(Ok(Some(Box::new(RunBrowse::new(
        detail,
        vec![
            finding("sec.low", "https://x.test/b", Severity::Low),
            finding("sec.csp", "https://x.test/cart", Severity::Critical),
        ],
        true,
    )))));
    let text = screen(&state);
    assert!(text.contains("FINDINGS (2)"), "{text}");
    assert!(text.contains("RUN x2"), "{text}");
    assert!(
        text.contains("36 of 48 discovered pages analysed, crawl did not finish"),
        "{text}"
    );
    assert!(
        text.contains("the run holds more findings than were read"),
        "{text}"
    );
    let crit = text.find("sec.csp").expect("critical first");
    let low = text.find("sec.low").expect("low second");
    assert!(crit < low, "{text}");
    assert!(text.contains("content-security-policy: absent"), "{text}");
    assert!(text.contains("at https://x.test/cart:14:5"), "{text}");
    assert!(text.contains("Send the header."), "{text}");
}

#[test]
fn a_store_that_could_not_be_read_or_holds_nothing_claims_nothing() {
    let mut failed = AppState::default();
    failed.launcher.open = false;
    failed.active_view = WorkbenchView::Runs;
    failed.runs.sites_read(Err("disk".to_owned()), 100);
    let text = screen(&failed);
    assert!(
        text.contains("could not be read, so nothing is known about earlier runs: disk"),
        "{text}"
    );

    let mut empty = AppState::default();
    empty.launcher.open = false;
    empty.active_view = WorkbenchView::Runs;
    empty.runs.sites_read(Ok(Vec::new()), 100);
    assert!(screen(&empty).contains("Nothing was recorded yet"));

    let mut reading = AppState::default();
    reading.launcher.open = false;
    reading.active_view = WorkbenchView::Runs;
    reading.runs.start_reading_sites();
    assert!(screen(&reading).contains("Reading the evidence store"));

    let mut gone = state_with_sites();
    gone.runs.level = RunsLevel::Findings;
    gone.runs.run_read(Ok(None));
    assert!(matches!(gone.runs.opened, Read::Failed(_)));
    assert!(
        screen(&gone)
            .contains("The run could not be read: The run is not in the evidence store any more.")
    );
}

#[test]
fn text_from_the_audited_application_cannot_break_the_screen() {
    let mut state = state_with_sites();
    state.runs.go_down();
    let mut hostile = finding(
        "sec.csp",
        "https://x.test/\u{1b}[2J\u{202e}evil",
        Severity::High,
    );
    hostile.title = "\u{1b}]0;owned\u{7}title".to_owned();
    state.runs.level = RunsLevel::Findings;
    let detail = RunDetailView {
        summary: run("z1", "https://z.test", 1, None),
        coverage: CoverageView {
            discovered: 1,
            fetched: 1,
            analysed: 1,
            failed: 0,
            skipped_budget: 0,
            cancelled: 0,
            robots_blocked: 0,
            complete: true,
            budget_exhausted: false,
            deadline_reached: None,
            cancelled_by_request: None,
        },
        verdicts: None,
    };
    state.runs.run_read(Ok(Some(Box::new(RunBrowse::new(
        detail,
        vec![hostile],
        false,
    )))));
    let text = screen(&state);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}') && !text.contains('\u{7}'),
        "{text:?}"
    );
}

#[test]
fn finding_detail_shows_persisted_lifecycle_state_when_recorded() {
    let mut state = state_with_sites();
    state.runs.go_down();
    let mut tracked = finding("sec.hsts", "https://z.test/", Severity::Medium);
    tracked.lifecycle_state = Some(nzw_contracts::finding::FindingLifecycleStatus::Verified);
    state.runs.level = RunsLevel::Findings;
    let detail = RunDetailView {
        summary: run("z1", "https://z.test", 1, None),
        coverage: CoverageView {
            discovered: 1,
            fetched: 1,
            analysed: 1,
            failed: 0,
            skipped_budget: 0,
            cancelled: 0,
            robots_blocked: 0,
            complete: true,
            budget_exhausted: false,
            deadline_reached: None,
            cancelled_by_request: None,
        },
        verdicts: None,
    };
    state.runs.run_read(Ok(Some(Box::new(RunBrowse::new(
        detail,
        vec![tracked],
        false,
    )))));
    let text = screen(&state);
    assert!(text.contains("Lifecycle:  Verified"), "{text}");
}
