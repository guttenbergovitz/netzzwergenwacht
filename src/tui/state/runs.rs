//! State of the Runs view (`0`): the audited sites, the runs of one site and the findings of one
//! run, read from the evidence store.
//!
//! The view reads the same views as the desktop Workbench. Everything here is a pure projection
//! of what was read: moving about, going down a level and back up. Reading is an effect the
//! reducer asks for and the runtime performs.

use nzw_contracts::sites::{SiteView, sites};
use nzw_contracts::workbench::{FindingView, RunDetailView, RunRef, RunSummaryView};

/// How far down the operator has gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunsLevel {
    /// The list of audited sites.
    #[default]
    Sites,
    /// The runs of one site.
    Runs,
    /// The findings of one run.
    Findings,
}

/// Something read from the store, or not yet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Read<T> {
    /// Nothing was asked for.
    #[default]
    NotAsked,
    /// The read is under way.
    Reading,
    /// The read failed. Nothing is claimed about what the store holds.
    Failed(String),
    /// What was read.
    Ready(T),
}

/// A run read in full: what the engine recorded, and its findings worst first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunBrowse {
    /// The run, its verdicts and its coverage.
    pub detail: RunDetailView,
    /// The findings that were read, worst first.
    pub findings: Vec<FindingView>,
    /// Whether the run holds more findings than were read.
    pub truncated: bool,
}

impl RunBrowse {
    /// Arranges what was read. Findings come worst first, then by page and rule, so the same
    /// run always lists in the same order.
    #[must_use]
    pub fn new(detail: RunDetailView, mut findings: Vec<FindingView>, truncated: bool) -> Self {
        findings.sort_by(|a, b| {
            (
                std::cmp::Reverse(a.severity),
                &a.page_url,
                &a.rule_id,
                a.finding_index,
            )
                .cmp(&(
                    std::cmp::Reverse(b.severity),
                    &b.page_url,
                    &b.rule_id,
                    b.finding_index,
                ))
        });
        Self {
            detail,
            findings,
            truncated,
        }
    }
}

/// Everything the Runs view remembers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunsState {
    /// The level the operator is on.
    pub level: RunsLevel,
    /// The audited sites, newest run first.
    pub sites: Read<Vec<SiteView>>,
    /// Whether the store held more runs than were read.
    pub cut: bool,
    /// The selected site.
    pub site: usize,
    /// The selected run of that site.
    pub run: usize,
    /// The run that was opened, and the run it was asked for.
    pub opened: Read<RunBrowse>,
    /// The selected finding of the opened run.
    pub finding: usize,
    /// How far the detail pane is scrolled.
    pub scroll: u16,
}

fn step(index: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    index
        .saturating_add_signed(delta)
        .min(len.saturating_sub(1))
}

impl RunsState {
    /// The store is being read for the list of sites.
    pub fn start_reading_sites(&mut self) {
        self.sites = Read::Reading;
    }

    /// Takes the runs the store listed, newest first. The selection stays where it was when the
    /// site is still there.
    pub fn sites_read(&mut self, result: Result<Vec<RunSummaryView>, String>, read_limit: usize) {
        match result {
            Err(reason) => self.sites = Read::Failed(reason),
            Ok(runs) => {
                self.cut = runs.len() >= read_limit;
                let before = self.current_site().map(|s| s.application.clone());
                let grouped = sites(&runs);
                let kept = before
                    .as_deref()
                    .and_then(|app| grouped.iter().position(|s| s.application == app));
                self.site = kept.unwrap_or(0);
                self.run = 0;
                if kept.is_none() {
                    self.level = RunsLevel::Sites;
                }
                self.sites = Read::Ready(grouped);
            }
        }
    }

    /// Takes the run that was read for the finding level.
    pub fn run_read(&mut self, result: Result<Option<Box<RunBrowse>>, String>) {
        self.finding = 0;
        self.scroll = 0;
        self.opened = match result {
            Err(reason) => Read::Failed(reason),
            Ok(None) => Read::Failed("The run is not in the evidence store any more.".to_owned()),
            Ok(Some(browse)) => Read::Ready(*browse),
        };
    }

    /// The sites that were read, or none.
    #[must_use]
    pub fn site_list(&self) -> &[SiteView] {
        match &self.sites {
            Read::Ready(list) => list,
            _ => &[],
        }
    }

    /// The selected site.
    #[must_use]
    pub fn current_site(&self) -> Option<&SiteView> {
        self.site_list().get(self.site)
    }

    /// The selected run of the selected site.
    #[must_use]
    pub fn current_run(&self) -> Option<&RunSummaryView> {
        self.current_site().and_then(|s| s.runs.get(self.run))
    }

    /// The findings of the opened run, or none.
    #[must_use]
    pub fn findings(&self) -> &[FindingView] {
        match &self.opened {
            Read::Ready(browse) => &browse.findings,
            _ => &[],
        }
    }

    /// The selected finding of the opened run.
    #[must_use]
    pub fn current_finding(&self) -> Option<&FindingView> {
        self.findings().get(self.finding)
    }

    /// Moves the selection of the current level by `delta`.
    pub fn move_by(&mut self, delta: isize) {
        match self.level {
            RunsLevel::Sites => {
                let next = step(self.site, self.site_list().len(), delta);
                if next != self.site {
                    self.site = next;
                    self.run = 0;
                }
            }
            RunsLevel::Runs => {
                let len = self.current_site().map_or(0, |s| s.runs.len());
                self.run = step(self.run, len, delta);
            }
            RunsLevel::Findings => {
                let next = step(self.finding, self.findings().len(), delta);
                if next != self.finding {
                    self.finding = next;
                    self.scroll = 0;
                }
            }
        }
    }

    /// Goes to the first or the last entry of the current level.
    pub fn move_to_edge(&mut self, last: bool) {
        self.move_by(if last { isize::MAX } else { isize::MIN });
    }

    /// Goes one level down. Returns the run to read when the findings level was reached.
    pub fn go_down(&mut self) -> Option<RunRef> {
        match self.level {
            RunsLevel::Sites if self.current_site().is_some() => {
                self.level = RunsLevel::Runs;
                self.run = 0;
                None
            }
            RunsLevel::Runs => {
                let run = self.current_run()?.run.clone();
                self.level = RunsLevel::Findings;
                self.opened = Read::Reading;
                self.finding = 0;
                self.scroll = 0;
                Some(run)
            }
            _ => None,
        }
    }

    /// Goes one level up. Returns whether there was a level to leave.
    pub fn go_up(&mut self) -> bool {
        match self.level {
            RunsLevel::Sites => false,
            RunsLevel::Runs => {
                self.level = RunsLevel::Sites;
                true
            }
            RunsLevel::Findings => {
                self.level = RunsLevel::Runs;
                self.opened = Read::NotAsked;
                true
            }
        }
    }

    /// Scrolls the detail pane.
    pub fn scroll_detail(&mut self, down: bool) {
        const STEP: u16 = 3;
        self.scroll = if down {
            self.scroll.saturating_add(STEP)
        } else {
            self.scroll.saturating_sub(STEP)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::theme::Theme;
    use nzw_contracts::verdict::QualityDomain;
    use nzw_contracts::workbench::CoverageView;

    fn run(id: &str, application: &str, at: u64) -> RunSummaryView {
        RunSummaryView {
            run: RunRef(id.to_owned()),
            application: application.to_owned(),
            seed_url: format!("{application}/"),
            recorded_at_unix_secs: at,
            complete: true,
            discovered_urls: 3,
            overall: None,
            acceptance: None,
        }
    }

    fn listed() -> Vec<RunSummaryView> {
        vec![
            run("z2", "https://z.test", 90),
            run("x2", "https://x.test", 80),
            run("x1", "https://x.test", 60),
        ]
    }

    fn finding(rule: &str, page: &str, severity: Severity) -> FindingView {
        FindingView {
            page_url: page.to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme: Theme::Other,
            rule_id: rule.to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence: Confidence::High,
            title: String::new(),
            summary: String::new(),
            remediation: None,
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn detail() -> RunDetailView {
        RunDetailView {
            summary: run("x2", "https://x.test", 80),
            coverage: CoverageView {
                discovered: 3,
                fetched: 3,
                analysed: 3,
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
        }
    }

    fn ready() -> RunsState {
        let mut state = RunsState::default();
        state.sites_read(Ok(listed()), 100);
        state
    }

    #[test]
    fn sites_are_listed_once_with_the_newest_first_and_a_full_read_is_said_to_be_cut() {
        let state = ready();
        let apps: Vec<_> = state
            .site_list()
            .iter()
            .map(|s| s.application.as_str())
            .collect();
        assert_eq!(apps, ["https://z.test", "https://x.test"]);
        assert!(!state.cut);
        let mut cut = RunsState::default();
        cut.sites_read(Ok(listed()), 3);
        assert!(
            cut.cut,
            "as many runs as the limit: older ones may be missing"
        );
    }

    #[test]
    fn the_operator_goes_down_a_level_at_a_time_and_back_up() {
        let mut state = ready();
        assert_eq!(state.level, RunsLevel::Sites);
        state.move_by(1);
        assert_eq!(
            state.go_down(),
            None,
            "a site opens its runs, nothing is read"
        );
        assert_eq!(state.level, RunsLevel::Runs);
        assert_eq!(state.current_run().map(|r| r.run.as_str()), Some("x2"));
        state.move_by(1);
        assert_eq!(state.current_run().map(|r| r.run.as_str()), Some("x1"));
        assert_eq!(state.go_down(), Some(RunRef("x1".to_owned())));
        assert_eq!(state.level, RunsLevel::Findings);
        assert_eq!(state.opened, Read::Reading);
        assert!(state.go_up());
        assert_eq!(state.level, RunsLevel::Runs);
        assert!(state.go_up());
        assert!(!state.go_up(), "nothing above the list of sites");
    }

    #[test]
    fn the_runs_of_one_site_are_never_mixed_with_another() {
        let mut state = ready();
        state.go_down();
        let runs: Vec<_> = state
            .current_site()
            .expect("site")
            .runs
            .iter()
            .map(|r| r.run.as_str())
            .collect();
        assert_eq!(runs, ["z2"]);
        state.go_up();
        state.move_by(1);
        state.go_down();
        let runs: Vec<_> = state
            .current_site()
            .expect("site")
            .runs
            .iter()
            .map(|r| r.run.as_str())
            .collect();
        assert_eq!(runs, ["x2", "x1"]);
    }

    #[test]
    fn selections_stay_inside_their_lists_and_a_new_site_starts_at_its_newest_run() {
        let mut state = ready();
        state.move_by(10);
        assert_eq!(state.site, 1);
        state.move_by(-10);
        assert_eq!(state.site, 0);
        state.move_to_edge(true);
        assert_eq!(state.site, 1);
        state.go_down();
        state.move_to_edge(true);
        assert_eq!(state.run, 1);
        state.move_to_edge(false);
        assert_eq!(state.run, 0);
        let empty = RunsState::default();
        assert_eq!((empty.site, empty.run, empty.finding), (0, 0, 0));
        let mut none = RunsState::default();
        none.move_by(1);
        assert_eq!(
            none.go_down(),
            None,
            "nothing to open before anything is read"
        );
    }

    #[test]
    fn findings_of_a_run_are_listed_worst_first_and_the_selection_resets_with_a_new_run() {
        let browse = RunBrowse::new(
            detail(),
            vec![
                finding("b.low", "https://x.test/a", Severity::Low),
                finding("a.crit", "https://x.test/z", Severity::Critical),
                finding("a.crit", "https://x.test/b", Severity::Critical),
            ],
            false,
        );
        let order: Vec<_> = browse
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.page_url.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                ("a.crit", "https://x.test/b"),
                ("a.crit", "https://x.test/z"),
                ("b.low", "https://x.test/a")
            ]
        );
        let mut state = ready();
        state.level = RunsLevel::Findings;
        state.run_read(Ok(Some(Box::new(browse))));
        state.move_by(2);
        state.scroll_detail(true);
        assert_eq!((state.finding, state.scroll), (2, 3));
        state.move_by(-1);
        assert_eq!(state.scroll, 0, "a new finding starts at the top");
        state.run_read(Ok(None));
        assert!(
            matches!(state.opened, Read::Failed(_)),
            "a run that is gone is not an empty run"
        );
        assert_eq!(state.findings().len(), 0);
    }

    #[test]
    fn a_failed_read_claims_nothing_and_a_refresh_keeps_the_selected_site_when_it_is_still_there() {
        let mut state = ready();
        state.move_by(1);
        state.sites_read(Ok(listed()), 100);
        assert_eq!(state.site, 1, "the site chosen before is still chosen");
        state.sites_read(Err("disk".to_owned()), 100);
        assert_eq!(state.sites, Read::Failed("disk".to_owned()));
        assert_eq!(state.site_list().len(), 0);
        state.sites_read(Ok(listed()), 100);
        state.move_by(1);
        state.go_down();
        state.sites_read(Ok(vec![run("z2", "https://z.test", 90)]), 100);
        assert_eq!(
            state.level,
            RunsLevel::Sites,
            "the site is gone, so the level is too"
        );
        assert_eq!(state.site, 0);
    }
}
