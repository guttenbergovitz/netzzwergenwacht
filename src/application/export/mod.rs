//! Export of a recorded run: the findings, as a file an operator can pass on.
//!
//! Every file is built from the same views the screens show and computes nothing of its own
//! (ADR 0045). The service returns bytes and a suggested name; writing them is up to the host.

mod agent;
mod csv;
mod handoff;
mod header;
mod html;
mod json;

use nzw_contracts::export::{ExportFile, ExportFormat, ExportRequest, ExportScope};
use nzw_contracts::summary::SummaryView;
use nzw_contracts::workbench::{FindingView, RunDetailView};

use self::header::{ExportFacts, file_name};
use super::{FindingsRead, ServiceError};

/// Builds the file for `request` from a run and the findings read from it.
///
/// A filter that restricts nothing is a whole-run export, and is named so. `summary` is the
/// summary of the whole run, which the agent format states; the others ignore it.
pub(super) fn build(
    request: &ExportRequest,
    detail: &RunDetailView,
    read: &FindingsRead,
    summary: Option<&SummaryView>,
) -> Result<ExportFile, ServiceError> {
    let (selected, filters): (Vec<&FindingView>, String) = match &request.scope {
        ExportScope::WholeRun => (read.findings.iter().collect(), String::new()),
        ExportScope::Filtered(filter) => (
            read.findings.iter().filter(|f| filter.admits(f)).collect(),
            filter.describe(),
        ),
    };
    let facts = ExportFacts::new(
        &detail.summary,
        selected.len(),
        read.findings.len(),
        filters,
        read.truncated,
        read.waivers_recorded,
    );
    let (mime, bytes) = match request.format {
        ExportFormat::Csv => (
            "text/csv; charset=utf-8",
            csv::render(&facts, &selected).into_bytes(),
        ),
        ExportFormat::Json => (
            "application/json",
            json::render(&facts, detail, &selected)
                .map_err(|error| ServiceError::Export(error.to_string()))?,
        ),
        ExportFormat::Html => (
            "text/html; charset=utf-8",
            html::render(&facts, detail, &selected).into_bytes(),
        ),
        ExportFormat::AgentMarkdown => (
            "text/markdown; charset=utf-8",
            agent::render(&facts, detail, summary, &selected).into_bytes(),
        ),
        ExportFormat::HandoffMarkdown => (
            "text/markdown; charset=utf-8",
            handoff::render(&facts, &selected).into_bytes(),
        ),
    };
    Ok(ExportFile {
        file_name: file_name(request.run.as_str(), facts.is_filtered(), request.format),
        mime,
        bytes,
        findings: facts.shown,
        of: facts.total,
        truncated: facts.truncated,
    })
}

/// The map of a run for an agent, as Markdown. It states the whole run, so it takes the facts of
/// an unfiltered export.
pub(super) fn agent_map(
    detail: &RunDetailView,
    read: &FindingsRead,
    summary: &SummaryView,
    page: &super::agent::IssuePage,
) -> String {
    let facts = ExportFacts::new(
        &detail.summary,
        read.findings.len(),
        read.findings.len(),
        String::new(),
        read.truncated,
        read.waivers_recorded,
    );
    agent::render_map(&facts, detail, Some(summary), page)
}
