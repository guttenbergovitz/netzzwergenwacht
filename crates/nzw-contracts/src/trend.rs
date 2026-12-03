//! The trend of comparable runs over time.
//!
//! A trend is a list of facts the engine recorded for runs that audited the same thing the same
//! way: how many findings of each severity, and how many domains had each verdict. It is not a
//! score and it predicts nothing (ADR 0041, ADR 0047).

use serde::{Deserialize, Serialize};

use crate::finding::Severity;
use crate::verdict::DomainVerdict;
use crate::workbench::RunRef;

/// The most runs one trend shows.
pub const TREND_RUNS: usize = 12;

/// The most recent runs the engine looks through to find comparable ones.
pub const TREND_SCAN_RUNS: usize = 200;

/// Findings of a run by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Critical findings.
    pub critical: usize,
    /// High findings.
    pub high: usize,
    /// Medium findings.
    pub medium: usize,
    /// Low findings.
    pub low: usize,
    /// Informational findings.
    pub info: usize,
}

impl SeverityCounts {
    /// The count for one severity.
    #[must_use]
    pub const fn of(&self, severity: Severity) -> usize {
        match severity {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }

    /// Adds one finding of this severity.
    pub const fn add(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }

    /// All findings.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }
}

/// Domains of a run by the verdict the engine gave them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerdictCounts {
    /// Passed.
    pub passed: usize,
    /// Failed.
    pub failed: usize,
    /// Insufficient evidence.
    pub insufficient_evidence: usize,
    /// Not evaluated.
    pub not_evaluated: usize,
    /// Execution error.
    pub execution_error: usize,
    /// Not applicable.
    pub not_applicable: usize,
    /// Waived.
    pub waived: usize,
}

impl VerdictCounts {
    /// The count for one verdict.
    #[must_use]
    pub const fn of(&self, verdict: DomainVerdict) -> usize {
        match verdict {
            DomainVerdict::Pass => self.passed,
            DomainVerdict::Fail => self.failed,
            DomainVerdict::InsufficientEvidence => self.insufficient_evidence,
            DomainVerdict::NotEvaluated => self.not_evaluated,
            DomainVerdict::ExecutionError => self.execution_error,
            DomainVerdict::NotApplicable => self.not_applicable,
            DomainVerdict::Waived => self.waived,
        }
    }

    /// Adds one domain with this verdict.
    pub const fn add(&mut self, verdict: DomainVerdict) {
        match verdict {
            DomainVerdict::Pass => self.passed += 1,
            DomainVerdict::Fail => self.failed += 1,
            DomainVerdict::InsufficientEvidence => self.insufficient_evidence += 1,
            DomainVerdict::NotEvaluated => self.not_evaluated += 1,
            DomainVerdict::ExecutionError => self.execution_error += 1,
            DomainVerdict::NotApplicable => self.not_applicable += 1,
            DomainVerdict::Waived => self.waived += 1,
        }
    }

    /// All domains counted.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.passed
            + self.failed
            + self.insufficient_evidence
            + self.not_evaluated
            + self.execution_error
            + self.not_applicable
            + self.waived
    }
}

/// One run in a trend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendPoint {
    /// The run.
    pub run: RunRef,
    /// When it was recorded, in Unix seconds.
    pub recorded_at_unix_secs: u64,
    /// Its findings by severity.
    pub findings: SeverityCounts,
    /// Its domains by verdict. `None` when the run was recorded without verdicts, which is not
    /// the same as no domain.
    pub verdicts: Option<VerdictCounts>,
    /// Pages analysed.
    pub analysed: usize,
    /// Pages discovered.
    pub discovered: usize,
    /// Whether the crawl acquired everything it discovered. A run that did not has fewer
    /// findings for that reason, which a reader of the trend must be able to see.
    pub complete: bool,
}

/// Runs left out of a trend because they did not audit the same thing the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SkippedRuns {
    /// Runs of another application.
    pub different_application: usize,
    /// Runs of the same application from another seed.
    pub different_seed: usize,
    /// Runs under other page or depth bounds.
    pub different_bounds: usize,
}

impl SkippedRuns {
    /// All runs left out.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.different_application + self.different_seed + self.different_bounds
    }
}

/// The trend leading up to a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendView {
    /// The run the trend leads up to.
    pub anchor: RunRef,
    /// The latest comparable runs recorded at or before the anchor, oldest first.
    pub points: Vec<TrendPoint>,
    /// How many comparable runs there are up to the anchor, which may be more than are shown.
    pub comparable_total: usize,
    /// The runs that were looked at and left out, by reason.
    pub skipped: SkippedRuns,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_counts_add_up_and_each_severity_is_its_own() {
        let mut counts = SeverityCounts::default();
        for severity in [
            Severity::High,
            Severity::High,
            Severity::Info,
            Severity::Critical,
        ] {
            counts.add(severity);
        }
        assert_eq!((counts.high, counts.info, counts.critical), (2, 1, 1));
        assert_eq!(counts.total(), 4);
        assert_eq!(counts.of(Severity::High), 2);
        assert_eq!(counts.of(Severity::Low), 0);
    }

    #[test]
    fn verdict_counts_keep_every_verdict_apart() {
        let mut counts = VerdictCounts::default();
        for verdict in [
            DomainVerdict::Pass,
            DomainVerdict::NotEvaluated,
            DomainVerdict::NotEvaluated,
            DomainVerdict::ExecutionError,
            DomainVerdict::Waived,
        ] {
            counts.add(verdict);
        }
        assert_eq!(counts.of(DomainVerdict::NotEvaluated), 2);
        assert_eq!(counts.of(DomainVerdict::Fail), 0);
        assert_eq!(counts.total(), 5);
    }

    #[test]
    fn skipped_runs_are_counted_by_reason() {
        let skipped = SkippedRuns {
            different_application: 2,
            different_seed: 0,
            different_bounds: 1,
        };
        assert_eq!(skipped.total(), 3);
    }
}
