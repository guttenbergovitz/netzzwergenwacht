//! The audited sites and the runs of each.
//!
//! A run belongs to the application it audited, so runs of different sites are never listed
//! together or offered for comparison. The grouping only arranges the runs the store listed. It
//! reads nothing new and decides nothing about a run.

use serde::{Deserialize, Serialize};

use crate::workbench::RunSummaryView;

/// How many of the newest runs an interface reads to build the list of sites. A store that holds
/// more is said to be cut, because an older run of any site may be left out.
pub const RUNS_READ: usize = 100;

/// One audited application and its runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteView {
    /// The application, as the runs record it.
    pub application: String,
    /// Its runs, newest first, in the order the store listed them.
    pub runs: Vec<RunSummaryView>,
}

impl SiteView {
    /// The newest run of the site. A site always has at least one.
    #[must_use]
    pub fn latest(&self) -> Option<&RunSummaryView> {
        self.runs.first()
    }
}

/// Groups `runs`, which the store lists newest first, by application.
///
/// Sites come in the order of their newest run, and each site keeps its runs in the order given.
/// That order, and not the timestamp, says which run is newer, because runs recorded within one
/// second share a timestamp (ADR 0047).
#[must_use]
pub fn sites(runs: &[RunSummaryView]) -> Vec<SiteView> {
    let mut sites: Vec<SiteView> = Vec::new();
    for run in runs {
        match sites.iter_mut().find(|s| s.application == run.application) {
            Some(site) => site.runs.push(run.clone()),
            None => sites.push(SiteView {
                application: run.application.clone(),
                runs: vec![run.clone()],
            }),
        }
    }
    sites
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::DomainVerdict;
    use crate::workbench::RunRef;

    fn run(id: &str, application: &str, at: u64, overall: Option<DomainVerdict>) -> RunSummaryView {
        RunSummaryView {
            run: RunRef(id.to_owned()),
            application: application.to_owned(),
            seed_url: format!("{application}/"),
            recorded_at_unix_secs: at,
            complete: true,
            discovered_urls: 3,
            overall,
            acceptance: None,
        }
    }

    fn ids(site: &SiteView) -> Vec<&str> {
        site.runs.iter().map(|r| r.run.as_str()).collect()
    }

    #[test]
    fn runs_are_grouped_by_site_without_mixing_and_sites_follow_their_newest_run() {
        let listed = [
            run("z2", "https://z.test", 90, Some(DomainVerdict::Pass)),
            run("x2", "https://x.test", 80, Some(DomainVerdict::Fail)),
            run("y1", "https://y.test", 70, None),
            run("x1", "https://x.test", 60, Some(DomainVerdict::Pass)),
            run("z1", "https://z.test", 50, Some(DomainVerdict::Fail)),
        ];
        let grouped = sites(&listed);
        let apps: Vec<_> = grouped.iter().map(|s| s.application.as_str()).collect();
        assert_eq!(apps, ["https://z.test", "https://x.test", "https://y.test"]);
        assert_eq!(ids(&grouped[0]), ["z2", "z1"]);
        assert_eq!(ids(&grouped[1]), ["x2", "x1"]);
        assert_eq!(ids(&grouped[2]), ["y1"]);
        let all: usize = grouped.iter().map(|s| s.runs.len()).sum();
        assert_eq!(all, listed.len(), "no run is lost or listed twice");
        assert!(
            grouped
                .iter()
                .all(|s| s.runs.iter().all(|r| r.application == s.application))
        );
        assert_eq!(grouped[1].latest().map(|r| r.run.as_str()), Some("x2"));
    }

    #[test]
    fn the_order_of_the_store_and_not_the_timestamp_says_which_run_is_newer() {
        // Two runs recorded in the same second: the store listed `b` first, so it is the newer.
        let listed = [
            run("b", "https://x.test", 100, None),
            run("a", "https://x.test", 100, None),
        ];
        let grouped = sites(&listed);
        assert_eq!(ids(&grouped[0]), ["b", "a"]);
    }

    #[test]
    fn nothing_listed_gives_no_site() {
        assert_eq!(sites(&[]).len(), 0);
    }
}
