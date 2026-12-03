//! The business summary of a run: a few sentences built from facts the engine recorded.
//!
//! Each line pairs a sentence with the fact it states, so a reader can check the sentence and a
//! test can check the pair. The engine writes the lines from templates (ADR 0048). No model
//! writes them, and an interface only shows them.

use serde::{Deserialize, Serialize};

use crate::workbench::RunRef;

/// What a line of the summary is about. The variants are in the order the lines are written,
/// so what could not be established comes before anything good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryTopic {
    /// The run recorded no verdict.
    NoVerdict,
    /// The crawl did not analyse every page it found.
    PartialCrawl,
    /// The run holds more findings than were read.
    TruncatedFindings,
    /// Domains in which no check ran.
    NotEvaluated,
    /// Domains in which collecting evidence failed.
    ExecutionError,
    /// Domains in which the evidence was not enough to judge.
    InsufficientEvidence,
    /// Checks that could not run.
    ChecksUnavailable,
    /// Domains that failed.
    Failing,
    /// No domain failed in the checks that ran.
    NoneFailed,
    /// Automated accessibility checks are not proof of conformance.
    Accessibility,
    /// A domain's verdict changed since the previous comparable run.
    Change,
    /// A change cannot be reported because a crawl was partial.
    ChangeNotReported,
    /// The theme to start with.
    StartWith,
}

impl SummaryTopic {
    /// Whether the line says what could not be established, as opposed to what was.
    #[must_use]
    pub const fn is_gap(self) -> bool {
        matches!(
            self,
            Self::NoVerdict
                | Self::PartialCrawl
                | Self::TruncatedFindings
                | Self::NotEvaluated
                | Self::ExecutionError
                | Self::InsufficientEvidence
                | Self::ChecksUnavailable
        )
    }
}

/// One sentence and the fact it states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryLine {
    /// What the sentence is about.
    pub topic: SummaryTopic,
    /// The sentence a reader sees.
    pub text: String,
    /// The recorded fact the sentence states, in the words of the engine.
    pub fact: String,
}

/// The summary of one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryView {
    /// The run the summary is about.
    pub run: RunRef,
    /// The lines in the order they are read. The same facts give the same lines.
    pub lines: Vec<SummaryLine>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_could_not_be_established_is_ordered_before_the_rest() {
        let topics = [
            SummaryTopic::NoVerdict,
            SummaryTopic::PartialCrawl,
            SummaryTopic::TruncatedFindings,
            SummaryTopic::NotEvaluated,
            SummaryTopic::ExecutionError,
            SummaryTopic::InsufficientEvidence,
            SummaryTopic::ChecksUnavailable,
            SummaryTopic::Failing,
            SummaryTopic::NoneFailed,
            SummaryTopic::Accessibility,
            SummaryTopic::Change,
            SummaryTopic::ChangeNotReported,
            SummaryTopic::StartWith,
        ];
        assert!(topics.windows(2).all(|pair| pair[0] < pair[1]));
        let gaps = topics.iter().filter(|t| t.is_gap()).count();
        assert_eq!(gaps, 7);
        assert!(topics[..gaps].iter().all(|t| t.is_gap()));
        assert!(topics[gaps..].iter().all(|t| !t.is_gap()));
    }
}
