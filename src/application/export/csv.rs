//! Findings as rows of a spreadsheet.
//!
//! A spreadsheet reads every row as data, so the file has no header block. What the other
//! formats say about the run in a header, each row says in its own columns. A cell that begins
//! with a character a spreadsheet takes for a formula is neutralised, because the text of a
//! finding comes from the audited application.

use nzw_contracts::time::format_utc;
use nzw_contracts::workbench::FindingView;

use super::header::ExportFacts;

/// The columns, in order.
pub(super) const HEADER: [&str; 17] = [
    "run",
    "recorded_utc",
    "scope",
    "run_cut",
    "severity",
    "confidence",
    "domain",
    "rule",
    "page",
    "finding",
    "title",
    "summary",
    "remediation",
    "waived",
    "waiver_reason",
    "waiver_ends_utc",
    "evidence_sources",
];

/// Prefixes a cell that a spreadsheet would evaluate, so it is shown as text.
fn cell(text: &str) -> String {
    match text.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{text}"),
        _ => text.to_owned(),
    }
}

/// Quotes a field per RFC 4180 when it holds a comma, a quote or a line break.
fn quote(text: &str) -> String {
    if text.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_owned()
    }
}

fn field(text: &str) -> String {
    quote(&cell(text))
}

fn waived(facts: &ExportFacts, finding: &FindingView) -> &'static str {
    match (&finding.waiver, facts.waivers_recorded) {
        (Some(_), _) => "yes",
        (None, true) => "no",
        (None, false) => "unknown",
    }
}

fn row(facts: &ExportFacts, finding: &FindingView) -> String {
    let waiver = finding.waiver.as_ref();
    let ends = waiver
        .and_then(|w| u64::try_from(w.expires_at_unix_secs).ok())
        .map_or_else(String::new, format_utc);
    let sources = finding
        .evidence
        .iter()
        .map(|e| e.source.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let cells = [
        facts.run.as_str().to_owned(),
        facts.recorded_utc.clone(),
        facts.scope_sentence(),
        if facts.truncated { "yes" } else { "no" }.to_owned(),
        finding.severity.label().to_owned(),
        finding.confidence.label().to_owned(),
        finding.domain.label().to_owned(),
        finding.rule_id.clone(),
        finding.page_url.clone(),
        format!("{}#{}", finding.page_url, finding.finding_index),
        finding.title.clone(),
        finding.summary.clone(),
        finding.remediation.clone().unwrap_or_default(),
        waived(facts, finding).to_owned(),
        waiver.map_or_else(String::new, |w| w.reason.clone()),
        ends,
        sources,
    ];
    cells.iter().map(|c| field(c)).collect::<Vec<_>>().join(",")
}

/// The CSV text for these findings, with `\r\n` line endings.
pub(super) fn render(facts: &ExportFacts, findings: &[&FindingView]) -> String {
    let mut out = HEADER.join(",");
    out.push_str("\r\n");
    for finding in findings {
        out.push_str(&row(facts, finding));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::verdict::QualityDomain;
    use nzw_contracts::workbench::{EvidenceView, WaiverView};

    fn sample(title: &str) -> FindingView {
        FindingView {
            theme: nzw_contracts::theme::Theme::Other,
            page_url: "https://x.test/a".to_owned(),
            finding_index: 2,
            domain: QualityDomain::SurfaceSecurity,
            rule_id: "sec.csp".to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            title: title.to_owned(),
            summary: "No policy, \"none\".".to_owned(),
            remediation: None,
            evidence: vec![
                EvidenceView {
                    source: "http_headers".to_owned(),
                    detail: "d".to_owned(),
                    excerpt: None,
                },
                EvidenceView {
                    source: "http_status".to_owned(),
                    detail: "d".to_owned(),
                    excerpt: None,
                },
            ],
            waiver: None,
            lifecycle_state: None,
        }
    }

    /// A small RFC 4180 reader, so the tests read the file the way a spreadsheet does.
    fn parse(csv: &str) -> Vec<Vec<String>> {
        let (mut rows, mut row, mut field) = (Vec::new(), Vec::new(), String::new());
        let (mut quoted, mut chars) = (false, csv.chars().peekable());
        while let Some(c) = chars.next() {
            match (quoted, c) {
                (true, '"') if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                (true, '"') => quoted = false,
                (false, '"') => quoted = true,
                (false, ',') => row.push(std::mem::take(&mut field)),
                (false, '\r') if chars.peek() == Some(&'\n') => {
                    chars.next();
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                (_, c) => field.push(c),
            }
        }
        rows
    }

    fn column(name: &str) -> usize {
        HEADER
            .iter()
            .position(|h| *h == name)
            .expect("a documented column")
    }

    #[test]
    fn a_cell_that_starts_like_a_formula_is_neutralised() {
        for lead in ['=', '+', '-', '@', '\t', '\r'] {
            assert_eq!(cell(&format!("{lead}SUM(A1)")), format!("'{lead}SUM(A1)"));
        }
        assert_eq!(cell("plain"), "plain");
        assert_eq!(cell(""), "");
    }

    #[test]
    fn quotes_commas_and_line_breaks_are_quoted_per_rfc_4180() {
        assert_eq!(quote("a,b"), "\"a,b\"");
        assert_eq!(quote("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(quote("two\nlines"), "\"two\nlines\"");
        assert_eq!(quote("plain"), "plain");
    }

    #[test]
    fn one_row_per_finding_under_the_documented_header() {
        let (a, b) = (sample("A"), sample("B"));
        let csv = render(&ExportFacts::for_tests(2, 2, ""), &[&a, &b]);
        assert!(csv.ends_with("\r\n"));
        let rows = parse(&csv);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], HEADER);
        assert!(rows.iter().all(|r| r.len() == HEADER.len()));
        let row = &rows[1];
        assert_eq!(row[column("run")], "run-1");
        assert_eq!(row[column("severity")], "High");
        assert_eq!(row[column("domain")], "Surface Security");
        assert_eq!(row[column("finding")], "https://x.test/a#2");
        assert_eq!(row[column("summary")], "No policy, \"none\".");
        assert_eq!(row[column("evidence_sources")], "http_headers; http_status");
        assert_eq!(row[column("scope")], "All 2 findings");
        assert_eq!(row[column("run_cut")], "no");
    }

    #[test]
    fn a_title_that_is_a_formula_is_not_one_when_the_file_is_read() {
        let hostile = sample("=HYPERLINK(\"http://evil.test\")");
        let csv = render(&ExportFacts::for_tests(1, 1, ""), &[&hostile]);
        let rows = parse(&csv);
        assert_eq!(
            rows[1][column("title")],
            "'=HYPERLINK(\"http://evil.test\")"
        );
    }

    #[test]
    fn waivers_are_yes_no_or_unknown_when_the_run_did_not_record_them() {
        let mut waived_finding = sample("w");
        waived_finding.waiver = Some(WaiverView {
            reason: "accepted, for now".to_owned(),
            expires_at_unix_secs: 1_700_000_000,
        });
        let plain = sample("p");
        let facts = ExportFacts::for_tests(2, 2, "");
        let rows = parse(&render(&facts, &[&waived_finding, &plain]));
        assert_eq!(rows[1][column("waived")], "yes");
        assert_eq!(rows[1][column("waiver_reason")], "accepted, for now");
        assert_eq!(rows[1][column("waiver_ends_utc")], "2023-11-14 22:13 UTC");
        assert_eq!(rows[2][column("waived")], "no");
        let mut unrecorded = facts;
        unrecorded.waivers_recorded = false;
        let rows = parse(&render(&unrecorded, &[&plain]));
        assert_eq!(rows[1][column("waived")], "unknown");
    }

    #[test]
    fn the_scope_and_a_cut_run_are_in_every_row() {
        let finding = sample("f");
        let mut facts = ExportFacts::for_tests(61, 1, "severity High");
        facts.truncated = true;
        let rows = parse(&render(&facts, &[&finding]));
        assert_eq!(
            rows[1][column("scope")],
            "1 of 61 findings. Filters: severity High"
        );
        assert_eq!(rows[1][column("run_cut")], "yes");
    }
}
