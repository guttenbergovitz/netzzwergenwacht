//! Requests and results of exporting a recorded run.

use serde::{Deserialize, Serialize};

use crate::filter::FindingFilter;
use crate::workbench::RunRef;

/// The file format of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Findings, one per row, for a spreadsheet.
    Csv,
    /// The run in full, for a tool.
    Json,
    /// A document for people, printable to PDF.
    Html,
    /// Markdown that gives an AI agent the context of the run (ADR 0049).
    AgentMarkdown,
    /// Grouped systemic remediation batches ready for an agency, Jira or coding agent.
    HandoffMarkdown,
}

impl ExportFormat {
    /// Every format, in the order a control lists them.
    pub const ALL: [Self; 5] = [
        Self::Csv,
        Self::Json,
        Self::Html,
        Self::AgentMarkdown,
        Self::HandoffMarkdown,
    ];

    /// The words for the format.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Csv => "CSV (spreadsheet)",
            Self::Json => "JSON (for tools)",
            Self::Html => "HTML report",
            Self::AgentMarkdown => "Markdown for an AI agent",
            Self::HandoffMarkdown => "Handoff batches (agency / Jira)",
        }
    }

    /// The file extension, without a dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Html => "html",
            Self::AgentMarkdown | Self::HandoffMarkdown => "md",
        }
    }
}

/// What an export holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ExportScope {
    /// Every finding of the run, as far as it was read.
    WholeRun,
    /// Only the findings the filter lets through, as the Findings screen shows them.
    Filtered(FindingFilter),
}

/// The most findings an export holds, and the most the Findings screen reads. A run with more
/// is cut and says so.
pub const EXPORT_FINDINGS: usize = 2_000;

/// A request to export one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRequest {
    /// The run.
    pub run: RunRef,
    /// The file format.
    pub format: ExportFormat,
    /// What the file holds.
    pub scope: ExportScope,
}

/// A file ready to be written. Nothing has been written when the service returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFile {
    /// A safe name to offer, without any path.
    pub file_name: String,
    /// The media type.
    pub mime: &'static str,
    /// The content.
    pub bytes: Vec<u8>,
    /// How many findings the file holds.
    pub findings: usize,
    /// How many findings the run has, as far as it was read.
    pub of: usize,
    /// Whether the run holds more findings than were read.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_format_has_its_own_words_and_extension() {
        let labels: std::collections::BTreeSet<_> =
            ExportFormat::ALL.map(ExportFormat::label).into();
        let extensions: std::collections::BTreeSet<_> =
            ExportFormat::ALL.map(ExportFormat::extension).into();
        assert_eq!((labels.len(), extensions.len()), (5, 4));
    }

    #[test]
    fn a_request_round_trips_with_its_scope_named_on_the_wire() {
        let request = ExportRequest {
            run: RunRef("run-1".to_owned()),
            format: ExportFormat::Csv,
            scope: ExportScope::Filtered(FindingFilter::default()),
        };
        let json = serde_json::to_value(&request).expect("serialise");
        assert_eq!(json["scope"]["scope"], "filtered");
        assert_eq!(
            serde_json::from_value::<ExportRequest>(json).expect("deserialise"),
            request
        );
    }
}
