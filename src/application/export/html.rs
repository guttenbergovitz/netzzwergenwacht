//! The run as one HTML file, for people.
//!
//! The report is self-contained: no script, no external resource, no font to fetch. It is
//! readable in a browser and prints to PDF. Everything that comes from the audited application is
//! cleaned of control and bidirectional characters and then escaped, and the report says what it
//! cannot say before it says what it found.

use std::fmt::Write as _;

use nzw_contracts::finding::Severity;
use nzw_contracts::workbench::{
    EvidenceView, ExcerptView, FindingView, RunDetailView, VerdictsView,
};

use super::header::ExportFacts;
use crate::tui::sanitize::{sanitize_line, sanitize_multiline};

const STYLE: &str = "\
:root{color-scheme:light dark;}\
body{font:15px/1.5 system-ui,-apple-system,\"Segoe UI\",sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;}\
h1{font-size:1.5rem;}h2{font-size:1.2rem;margin-top:2rem;}h3{font-size:1rem;margin:0 0 .25rem;}\
dl{display:grid;grid-template-columns:max-content 1fr;gap:.15rem 1rem;margin:0 0 1rem;}dt{opacity:.7;}dd{margin:0;}\
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem;}\
pre{margin:.25rem 0;padding:.5rem;overflow-x:auto;border:1px solid;border-color:#8884;}\
table{border-collapse:collapse;width:100%;}th,td{text-align:left;padding:.25rem .5rem;border-bottom:1px solid #8884;}\
.notice{padding:.25rem .75rem;border-left:4px solid #c80;}\
.finding{padding:.5rem 0;border-bottom:1px solid #8884;}\
@media print{.finding{break-inside:avoid;}}";

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// Escapes text for an HTML element or a double-quoted attribute.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// A line of outside text, cleaned and escaped.
fn line(text: &str) -> String {
    escape(&sanitize_line(text, 2_000))
}

/// A paragraph of outside text, cleaned and escaped.
fn block(text: &str) -> String {
    escape(&sanitize_multiline(text, 4_096))
}

fn facts_section(out: &mut String, facts: &ExportFacts) {
    let _ = write!(
        out,
        "<h1>NetzZwergenWacht report</h1><dl>\
         <dt>Run</dt><dd><code>{}</code></dd>\
         <dt>Application</dt><dd><code>{}</code></dd>\
         <dt>Seed</dt><dd><code>{}</code></dd>\
         <dt>Recorded</dt><dd>{}</dd>\
         <dt>This report holds</dt><dd>{}</dd></dl>",
        line(facts.run.as_str()),
        line(&facts.application),
        line(&facts.seed),
        escape(&facts.recorded_utc),
        escape(&facts.scope_sentence()),
    );
    for notice in facts.notices() {
        let _ = write!(out, "<p class=\"notice\">{}</p>", escape(notice));
    }
}

fn verdicts_section(out: &mut String, verdicts: Option<&VerdictsView>) {
    out.push_str("<h2>Where the product stands</h2>");
    let Some(verdicts) = verdicts else {
        out.push_str(
            "<p>This run was recorded without verdicts, and none is computed afterwards.</p>",
        );
        return;
    };
    let _ = write!(
        out,
        "<dl><dt>Overall</dt><dd>{}</dd>",
        escape(verdicts.overall.label())
    );
    if let Some(acceptance) = &verdicts.acceptance {
        let _ = write!(
            out,
            "<dt>Policy outcome</dt><dd>{}</dd>",
            escape(acceptance.outcome.label())
        );
    }
    out.push_str("</dl>");
    for (title, items) in [
        ("Blockers", &verdicts.blockers),
        ("What could not be established", &verdicts.limitations),
    ] {
        if !items.is_empty() {
            let _ = write!(out, "<h3>{title}</h3><ul>");
            for item in items {
                let _ = write!(out, "<li>{}</li>", line(item));
            }
            out.push_str("</ul>");
        }
    }
    out.push_str(
        "<table><caption>Quality domains</caption><thead><tr><th>Domain</th><th>Verdict</th>\
         <th>Critical or high</th><th>Medium</th><th>Low or info</th><th>Checks not run</th>\
         <th>Why</th></tr></thead><tbody>",
    );
    for domain in &verdicts.domains {
        let _ = write!(
            out,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape(domain.domain.label()),
            escape(domain.verdict.label()),
            domain.critical_high,
            domain.medium,
            domain.low_info,
            domain.checks_unavailable,
            line(&domain.rationale),
        );
    }
    out.push_str(
        "</tbody></table><p>Automated accessibility checks do not prove conformance with WCAG or \
         the European Accessibility Act.</p>",
    );
}

fn coverage_section(out: &mut String, detail: &RunDetailView) {
    let coverage = &detail.coverage;
    let _ = write!(
        out,
        "<h2>Coverage</h2><dl>\
         <dt>Analysed</dt><dd>{} of {} discovered</dd>\
         <dt>Failed</dt><dd>{}</dd>\
         <dt>Skipped by a bound</dt><dd>{}</dd>\
         <dt>Refused by robots.txt</dt><dd>{}</dd>\
         <dt>Ended</dt><dd>{}</dd></dl>",
        coverage.analysed,
        coverage.discovered,
        coverage.failed,
        coverage.skipped_budget,
        coverage.robots_blocked,
        escape(coverage.stop_cause()),
    );
}

fn excerpt(out: &mut String, excerpt: &ExcerptView) {
    let position = match (excerpt.line, excerpt.column) {
        (Some(line), Some(column)) => format!("{}:{line}:{column}", excerpt.location),
        (Some(line), None) => format!("{}:{line}", excerpt.location),
        _ => excerpt.location.clone(),
    };
    let _ = write!(
        out,
        "<pre><code>{}\n{}",
        line(&position),
        escape(&sanitize_line(&excerpt.snippet, 240))
    );
    if let Some(highlight) = excerpt.highlight {
        let _ = write!(
            out,
            "\n{}{}",
            " ".repeat(highlight.start),
            "^".repeat(highlight.len.max(1))
        );
        if let Some(label) = &excerpt.label {
            let _ = write!(out, " {}", line(label));
        }
    }
    out.push_str("</code></pre>");
    if let Some(help) = &excerpt.help {
        let _ = write!(out, "<p>{}</p>", line(help));
    }
}

fn evidence(out: &mut String, item: &EvidenceView) {
    let _ = write!(
        out,
        "<li><code>{}</code>: {}",
        line(&item.source),
        block(&item.detail)
    );
    if let Some(shown) = &item.excerpt {
        excerpt(out, shown);
    }
    out.push_str("</li>");
}

fn finding_article(out: &mut String, facts: &ExportFacts, finding: &FindingView) {
    let _ = write!(
        out,
        "<article class=\"finding\"><h3>{}</h3><dl>\
         <dt>Rule</dt><dd><code>{}</code></dd>\
         <dt>Page</dt><dd><code>{}</code></dd>\
         <dt>Domain</dt><dd>{}</dd>\
         <dt>Confidence</dt><dd>{}</dd>\
         <dt>Raised by</dt><dd>{}</dd>\
         <dt>Identity</dt><dd><code>{}#{}</code></dd></dl>",
        line(&finding.title),
        line(&finding.rule_id),
        line(&finding.page_url),
        escape(finding.domain.label()),
        escape(finding.confidence.label()),
        line(&finding.dwarf),
        line(&finding.page_url),
        finding.finding_index,
    );
    match (&finding.waiver, facts.waivers_recorded) {
        (Some(waiver), _) => {
            let _ = write!(
                out,
                "<p class=\"notice\">Waived: {}</p>",
                line(&waiver.reason)
            );
        }
        (None, false) => {
            out.push_str("<p>Whether a waiver covers this finding was not recorded.</p>");
        }
        (None, true) => {}
    }
    if !finding.summary.is_empty() {
        let _ = write!(out, "<p>{}</p>", block(&finding.summary));
    }
    if let Some(remediation) = &finding.remediation {
        let _ = write!(
            out,
            "<p><strong>Remediation.</strong> {}</p>",
            block(remediation)
        );
    }
    if finding.evidence.is_empty() {
        out.push_str("<p>No evidence reference was recorded with this finding.</p>");
    } else {
        out.push_str("<ul>");
        for item in &finding.evidence {
            evidence(out, item);
        }
        out.push_str("</ul>");
    }
    out.push_str("</article>");
}

fn findings_section(out: &mut String, facts: &ExportFacts, findings: &[&FindingView]) {
    out.push_str("<h2>Findings</h2>");
    if findings.is_empty() {
        out.push_str("<p>This report holds no findings.</p>");
        return;
    }
    for severity in SEVERITIES {
        let group: Vec<_> = findings.iter().filter(|f| f.severity == severity).collect();
        if group.is_empty() {
            continue;
        }
        let _ = write!(out, "<h2>{} ({})</h2>", severity.label(), group.len());
        for finding in group {
            finding_article(out, facts, finding);
        }
    }
}

/// The HTML document for these findings.
pub(super) fn render(
    facts: &ExportFacts,
    detail: &RunDetailView,
    findings: &[&FindingView],
) -> String {
    let mut out = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    );
    let _ = write!(
        out,
        "<title>NetzZwergenWacht report {}</title><style>{STYLE}</style></head><body>",
        line(facts.run.as_str())
    );
    facts_section(&mut out, facts);
    verdicts_section(&mut out, detail.verdicts.as_ref());
    coverage_section(&mut out, detail);
    findings_section(&mut out, facts, findings);
    out.push_str(
        "<p>This report holds what the engine recorded for the run. It is not a statement of \
         legal compliance.</p></body></html>",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::super::json::fixtures::{detail, finding};
    use super::*;
    use nzw_contracts::workbench::HighlightView;

    #[test]
    fn hostile_text_is_escaped_and_the_report_holds_no_script_or_external_resource() {
        let mut hostile = finding("sec.csp", Severity::High);
        hostile.title = "<script>alert(1)</script>".to_owned();
        hostile.evidence = vec![EvidenceView {
            source: "http_body".to_owned(),
            detail: "<img src=x onerror=alert(1)>".to_owned(),
            excerpt: Some(ExcerptView {
                location: "https://x.test/".to_owned(),
                line: Some(1),
                column: None,
                snippet: "<b onclick=\"x\">".to_owned(),
                highlight: Some(HighlightView { start: 1, len: 1 }),
                label: Some("<i>label</i>".to_owned()),
                help: None,
            }),
        }];
        let html = render(&ExportFacts::for_tests(1, 1, ""), &detail(), &[&hostile]);
        assert!(!html.contains("<script"), "{html}");
        assert!(
            html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "{html}"
        );
        assert!(!html.contains("<img"), "{html}");
        assert!(!html.contains("<b onclick"), "{html}");
        for external in ["<link", "src=\"", "@import", "url(", "<iframe", "<object"] {
            assert!(!html.contains(external), "{external}: {html}");
        }
    }

    #[test]
    fn a_bidirectional_override_in_page_text_does_not_reach_the_report() {
        let mut spoof = finding("r", Severity::Low);
        spoof.title = "safe\u{202E}evil".to_owned();
        let html = render(&ExportFacts::for_tests(1, 1, ""), &detail(), &[&spoof]);
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("safeevil"));
    }

    #[test]
    fn the_report_says_its_scope_and_when_it_is_cut_before_any_finding() {
        let mut facts = ExportFacts::for_tests(61, 12, "severity High");
        facts.truncated = true;
        let one = finding("r", Severity::High);
        let html = render(&facts, &detail(), &[&one]);
        assert!(
            html.contains("12 of 61 findings. Filters: severity High"),
            "{html}"
        );
        let notice = html
            .find("more findings than were read")
            .expect("the notice");
        let first_finding = html.find("<article").expect("a finding");
        assert!(notice < first_finding, "gaps come before findings");
    }

    #[test]
    fn a_run_without_verdicts_says_so_and_never_computes_one() {
        let html = render(&ExportFacts::for_tests(0, 0, ""), &detail(), &[]);
        assert!(html.contains("recorded without verdicts, and none is computed afterwards"));
        assert!(html.contains("This report holds no findings."));
    }

    #[test]
    fn verdicts_are_words_a_domain_that_was_not_evaluated_says_so_and_accessibility_is_caveated() {
        use nzw_contracts::verdict::{DomainVerdict, QualityDomain};
        use nzw_contracts::workbench::{DomainView, VerdictsView};
        let mut run = detail();
        run.verdicts = Some(VerdictsView {
            overall: DomainVerdict::Fail,
            domains: vec![DomainView {
                domain: QualityDomain::Accessibility,
                verdict: DomainVerdict::NotEvaluated,
                critical_high: 0,
                medium: 0,
                low_info: 0,
                checks_unavailable: 3,
                rationale: "None of this domain's checks was evaluated.".to_owned(),
            }],
            blockers: vec!["Surface Security: 2 critical/high finding(s)".to_owned()],
            limitations: vec!["Bounded crawl covered 4/5 discovered URL(s).".to_owned()],
            acceptance: None,
        });
        let html = render(&ExportFacts::for_tests(0, 0, ""), &run, &[]);
        assert!(html.contains("<dt>Overall</dt><dd>Failed</dd>"), "{html}");
        assert!(html.contains("<td>Not evaluated</td>"), "{html}");
        assert!(html.contains("Bounded crawl covered 4/5"), "{html}");
        assert!(
            html.contains("do not prove conformance with WCAG"),
            "{html}"
        );
    }

    #[test]
    fn findings_are_grouped_by_severity_most_severe_first() {
        let (low, critical, high) = (
            finding("low.rule", Severity::Low),
            finding("crit.rule", Severity::Critical),
            finding("high.rule", Severity::High),
        );
        let html = render(
            &ExportFacts::for_tests(3, 3, ""),
            &detail(),
            &[&low, &critical, &high],
        );
        let at = |needle: &str| html.find(needle).expect(needle);
        assert!(at("<h2>Critical (1)</h2>") < at("<h2>High (1)</h2>"));
        assert!(at("<h2>High (1)</h2>") < at("<h2>Low (1)</h2>"));
    }

    #[test]
    fn a_waived_finding_and_an_unrecorded_waiver_are_each_stated() {
        use nzw_contracts::workbench::WaiverView;
        let mut waived = finding("w", Severity::Medium);
        waived.waiver = Some(WaiverView {
            reason: "vendor fix scheduled".to_owned(),
            expires_at_unix_secs: 1,
        });
        let html = render(&ExportFacts::for_tests(1, 1, ""), &detail(), &[&waived]);
        assert!(html.contains("Waived: vendor fix scheduled"), "{html}");
        let plain = finding("p", Severity::Medium);
        let mut facts = ExportFacts::for_tests(1, 1, "");
        facts.waivers_recorded = false;
        let html = render(&facts, &detail(), &[&plain]);
        assert!(
            html.contains("Whether a waiver covers this finding was not recorded."),
            "{html}"
        );
    }
}
