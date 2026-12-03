//! The trend of comparable runs up to a run.
//!
//! Runs share a line only when they audited the same application from the same seed under the
//! same page and depth bounds, the rules the comparison uses. A run that crawled less has fewer
//! findings for that reason, so each point keeps its coverage and the screen can say so.

use nzw_contracts::trend::{SkippedRuns, TrendPoint, TrendView, VerdictCounts};
use nzw_contracts::workbench::{CrawlBounds, NotComparable, RunRef};

use super::comparison::{AuditIdentity, identity_reasons};
use crate::evidence_store::StoredTrendBasis;

fn identity(basis: &StoredTrendBasis) -> AuditIdentity<'_> {
    AuditIdentity {
        application: &basis.run.application,
        seed: &basis.run.seed_url,
        bounds: CrawlBounds {
            max_pages: basis.max_pages,
            max_depth: basis.max_depth,
        },
    }
}

fn point(basis: &StoredTrendBasis) -> TrendPoint {
    TrendPoint {
        run: RunRef(basis.run.run_id.clone()),
        recorded_at_unix_secs: basis.run.recorded_at_unix_secs,
        findings: basis.findings,
        verdicts: basis.verdicts.as_ref().map(|verdicts| {
            let mut counts = VerdictCounts::default();
            for verdict in verdicts {
                counts.add(*verdict);
            }
            counts
        }),
        analysed: basis.analysed,
        discovered: basis.discovered,
        complete: basis.complete,
    }
}

/// Builds the trend leading up to `anchor` from `earlier`, the runs recorded before it, oldest
/// first.
///
/// The order is the order the store recorded them in, not their timestamps, which have a
/// resolution of one second and tie for runs recorded close together. A run is skipped for the
/// first way it differs from the anchor, the application before the seed before the bounds, so
/// each skipped run is counted once.
pub(super) fn assemble(
    anchor: &StoredTrendBasis,
    earlier: &[StoredTrendBasis],
    limit: usize,
) -> TrendView {
    let mut skipped = SkippedRuns::default();
    let mut comparable = Vec::new();
    for run in earlier {
        match identity_reasons(&identity(run), &identity(anchor)).first() {
            Some(NotComparable::DifferentApplication { .. }) => skipped.different_application += 1,
            Some(NotComparable::DifferentSeed { .. }) => skipped.different_seed += 1,
            Some(_) => skipped.different_bounds += 1,
            None => comparable.push(point(run)),
        }
    }
    comparable.push(point(anchor));
    let comparable_total = comparable.len();
    let points = comparable.split_off(comparable_total.saturating_sub(limit));
    TrendView {
        anchor: RunRef(anchor.run.run_id.clone()),
        points,
        comparable_total,
        skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;
    use crate::evidence_store::StoredRun;
    use nzw_contracts::trend::SeverityCounts;
    use nzw_contracts::verdict::DomainVerdict;

    fn basis(id: &str, at: u64) -> StoredTrendBasis {
        StoredTrendBasis {
            run: StoredRun {
                run_id: id.to_owned(),
                application: "https://x.test".to_owned(),
                seed_url: "https://x.test/".to_owned(),
                recorded_at_unix_secs: at,
                complete: true,
                discovered_urls: 5,
            },
            max_pages: 50,
            max_depth: 2,
            findings: SeverityCounts::default(),
            verdicts: None,
            analysed: 5,
            discovered: 5,
            complete: true,
        }
    }

    fn ids(view: &TrendView) -> Vec<&str> {
        view.points.iter().map(|p| p.run.as_str()).collect()
    }

    #[test]
    fn the_earlier_runs_keep_the_order_the_store_gave_them_and_the_anchor_comes_last() {
        let anchor = basis("b", 20);
        // The same second for all: only the order they were recorded in tells them apart.
        let earlier = [basis("z", 20), basis("a", 20), basis("m", 20)];
        let view = assemble(&anchor, &earlier, 12);
        assert_eq!(ids(&view), ["z", "a", "m", "b"]);
        assert_eq!(view.comparable_total, 4);
        assert_eq!(view.skipped, SkippedRuns::default());
        assert_eq!(view.anchor.as_str(), "b");
    }

    #[test]
    fn a_run_that_audited_something_else_is_skipped_once_for_the_first_difference() {
        let anchor = basis("anchor", 100);
        let mut other_app = basis("app", 10);
        other_app.run.application = "https://other.test".to_owned();
        other_app.run.seed_url = "https://other.test/".to_owned();
        let mut other_seed = basis("seed", 11);
        other_seed.run.seed_url = "https://x.test/shop".to_owned();
        let mut other_bounds = basis("bounds", 12);
        other_bounds.max_pages = 10;
        let mut both = basis("both", 13);
        both.run.seed_url = "https://x.test/shop".to_owned();
        both.max_depth = 9;
        let view = assemble(&anchor, &[other_app, other_seed, other_bounds, both], 12);
        assert_eq!(ids(&view), ["anchor"]);
        assert_eq!(
            view.skipped,
            SkippedRuns {
                different_application: 1,
                different_seed: 2,
                different_bounds: 1
            }
        );
    }

    #[test]
    fn only_the_latest_runs_are_shown_and_the_total_says_how_many_there_are() {
        let anchor = basis("r20", 20);
        let earlier: Vec<_> = (1..20).map(|n| basis(&format!("r{n:02}"), n)).collect();
        let view = assemble(&anchor, &earlier, 5);
        assert_eq!(ids(&view), ["r16", "r17", "r18", "r19", "r20"]);
        assert_eq!(view.comparable_total, 20);
    }

    #[test]
    fn a_point_keeps_the_counts_the_coverage_and_the_absence_of_verdicts() {
        let mut anchor = basis("a", 1);
        anchor.findings.add(Severity::High);
        anchor.findings.add(Severity::High);
        anchor.verdicts = Some(vec![
            DomainVerdict::Pass,
            DomainVerdict::NotEvaluated,
            DomainVerdict::NotEvaluated,
        ]);
        anchor.complete = false;
        anchor.analysed = 3;
        let mut bare = basis("b", 2);
        bare.verdicts = None;
        let view = assemble(&bare, &[anchor], 12);
        let first = &view.points[0];
        assert_eq!(first.findings.high, 2);
        assert_eq!(
            first.verdicts.map(|v| (v.passed, v.not_evaluated)),
            Some((1, 2))
        );
        assert_eq!(
            (first.analysed, first.discovered, first.complete),
            (3, 5, false)
        );
        assert_eq!(
            view.points[1].verdicts, None,
            "no verdicts is not zero domains"
        );
    }

    #[test]
    fn a_lone_run_is_a_trend_of_one_and_says_so_through_its_total() {
        let view = assemble(&basis("only", 1), &[], 12);
        assert_eq!((view.points.len(), view.comparable_total), (1, 1));
    }
}
