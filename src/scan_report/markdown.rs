//! Shareable scan reports based only on the captured scan result.

use std::fmt::Write as _;

use super::ScanReport;

fn text(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '\n' | '\r' | '\t' => escaped.push(' '),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '&' => escaped.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '#' | '!' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            c if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
                {}
            c => escaped.push(c),
        }
    }
    escaped
}

/// Renders a shareable Markdown report. Every untrusted string is escaped, so captured page
/// content cannot create Markdown or HTML structure.
#[must_use]
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    render_overview(&mut out, report);
    render_assessment(&mut out, report);
    render_site_findings(&mut out, report);
    render_resources(&mut out, report);
    render_page_findings(&mut out, report);
    out
}

fn render_overview(out: &mut String, report: &ScanReport) {
    let coverage = &report.coverage;
    let (unique_issues, raw_findings) = report.finding_cluster_summary();
    let _ = writeln!(
        out,
        "# Reconnaissance report\n\n**Target:** {}  \n**Run:** {}\n\n## Summary\n\nQuality assessment: **{}**. Acceptance: **{:?}**. Unique issues: **{}** (from {} raw finding(s)). Analysed {} of {} discovered URLs; crawl complete: **{}**.\n\nThis report describes automated observations, not proof of accessibility or legal compliance.",
        text(&report.application),
        text(&report.run_id),
        report.quality_assessment.overall_verdict.badge(),
        report.acceptance.outcome,
        unique_issues,
        raw_findings,
        coverage.analysed_urls,
        coverage.discovered_urls,
        if coverage.complete { "yes" } else { "no" },
    );
}

fn render_assessment(out: &mut String, report: &ScanReport) {
    let coverage = &report.coverage;
    let _ = writeln!(
        out,
        "\n## Acceptance\n\n**{:?}**",
        report.acceptance.outcome
    );
    for violation in &report.acceptance.violations {
        let _ = writeln!(out, "- {}", text(violation));
    }
    let _ = writeln!(
        out,
        "\n## Coverage\n\n| Measure | Observed |\n| --- | ---: |\n| Discovered URLs | {} |\n| Fetched | {} |\n| Analysed | {} |\n| Failed | {} |\n| Skipped by budget | {} |\n| Cancelled | {} |\n| Blocked by robots | {} |\n| Reused evidence | {} |\n| Unknown outcome | {} |\n| Queue rejections | {} |\n| Duplicate offers | {} |\n\nRobots file: **{}**. Bounds: {} pages, depth {}. Complete: **{}**.",
        coverage.discovered_urls,
        coverage.fetched_urls,
        coverage.analysed_urls,
        coverage.failed_urls,
        coverage.skipped_budget_urls,
        coverage.cancelled_urls,
        coverage.robots_blocked_urls,
        coverage.reused_evidence_urls,
        coverage.unknown_urls,
        coverage.queue_rejections,
        coverage.duplicate_offers,
        coverage.robots.label(),
        coverage.max_pages,
        coverage.max_depth,
        if coverage.complete { "yes" } else { "no" },
    );
    if let Some(sampling) = &report.browser_sampling {
        let _ = writeln!(
            out,
            "\n### Browser sampling\n\n| Measure | Observed |\n| --- | ---: |\n| Representative sampled | {} |\n| Anomaly-driven sampled | {} |\n| Not deeply inspected | {} |\n| Budget exhausted | {} |\n| App-wide rate valid | {} |",
            sampling.representative_sampled.len(),
            sampling.anomaly_sampled.len(),
            sampling.not_deeply_inspected.len(),
            if sampling.budget_exhausted {
                "yes"
            } else {
                "no"
            },
            if sampling.can_derive_application_rate(crate::discovery::SampleOrigin::Representative)
            {
                "yes"
            } else {
                "no"
            },
        );
    }
    let _ = writeln!(
        out,
        "\n## Quality assessment\n\n| Domain | Verdict | Explanation |\n| --- | --- | --- |"
    );
    for domain in &report.quality_assessment.domains {
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            domain.domain.label(),
            domain.verdict.badge(),
            text(&domain.rationale)
        );
    }
    let _ = writeln!(out, "\n## Priorities\n");
    if report.quality_assessment.fix_first.is_empty() {
        let _ = writeln!(out, "No prioritised items were reported.");
    }
    for item in &report.quality_assessment.fix_first {
        let _ = writeln!(
            out,
            "### {}. {} — {}\n\n**Severity:** {:?}; **scope:** {:?}; **affected pages:** {} ({}%).\n\n{}\n",
            item.rank,
            text(&item.rule_id),
            text(&item.title),
            item.severity,
            item.scope,
            item.affected_pages,
            item.affected_page_pct,
            text(&item.verification_hint)
        );
    }
}

fn render_site_findings(out: &mut String, report: &ScanReport) {
    let _ = writeln!(out, "\n## Systemic issues\n");
    if report.systemic_issues.is_empty() {
        let _ = writeln!(out, "No systemic issues were reported.");
    }
    for issue in &report.systemic_issues {
        let _ = writeln!(
            out,
            "- **{}** ({:?}, {:?}; {} pages): {}",
            text(issue.rule_id.as_str()),
            issue.severity,
            issue.classification,
            issue.affected_urls.len(),
            text(&issue.summary)
        );
    }
    let _ = writeln!(out, "\n## Site-wide findings\n");
    let graph_count: usize = report
        .graph_results
        .iter()
        .map(|result| result.findings.len())
        .sum();
    if graph_count == 0 {
        let _ = writeln!(out, "No site-wide findings were reported.");
    }
    for finding in report
        .graph_results
        .iter()
        .flat_map(|result| &result.findings)
    {
        let _ = writeln!(
            out,
            "### {} — {}\n\n**Severity:** {:?}; **confidence:** {:?}.\n\n{}\n",
            text(finding.rule_id.as_str()),
            text(&finding.title),
            finding.severity,
            finding.confidence,
            text(&finding.summary)
        );
        if let Some(remediation) = &finding.remediation {
            let _ = writeln!(out, "**Remediation:** {}\n", text(remediation));
        }
        for evidence in &finding.evidence_refs {
            let _ = writeln!(
                out,
                "- Evidence ({:?}): {}",
                evidence.source,
                text(&evidence.detail)
            );
        }
    }
}

fn render_resources(out: &mut String, report: &ScanReport) {
    let coverage = &report.coverage;
    let rc = &coverage.resources;
    let _ = writeln!(
        out,
        "\n## Resources\n\nDiscovered: {}; fetched: {}; failed: {}; skipped: {}; cancelled: {}; truncated: {}; external references not fetched: {}. Resource bound: {}.\n",
        rc.discovered_resources,
        rc.fetched_resources,
        rc.failed_resources,
        rc.skipped_resources,
        rc.cancelled_resources,
        rc.truncated_resources,
        rc.external_refused,
        rc.max_resources
    );
    if !report.resources.is_empty() {
        let _ = writeln!(
            out,
            "| URL | Type | Status | Bytes | Details |\n| --- | --- | --- | ---: | --- |"
        );
        for resource in &report.resources {
            let bytes = resource
                .byte_len
                .map_or_else(|| "Unavailable".to_owned(), |v| v.to_string());
            let detail = resource.error.as_deref().map_or_else(
                || {
                    if resource.truncated {
                        "Truncated".to_owned()
                    } else {
                        String::new()
                    }
                },
                text,
            );
            let _ = writeln!(
                out,
                "| {} | {:?} | {:?} | {} | {} |",
                text(&resource.url),
                resource.kind,
                resource.status,
                bytes,
                detail
            );
        }
    }
    let _ = writeln!(out, "\n## Limitations and evidence\n");
    if !coverage.complete {
        let _ = writeln!(
            out,
            "- Crawl coverage is incomplete; unexamined pages are not assessed."
        );
    }
    for limitation in &report.quality_assessment.limitations {
        let _ = writeln!(out, "- {}", text(limitation));
    }
    match (&report.stored_at, &report.store_error) {
        (Some(path), _) => {
            let _ = writeln!(
                out,
                "- Evidence store: {}. References describe captured evidence; retention of each artefact is not guaranteed by this report.",
                text(path)
            );
        }
        (None, Some(error)) => {
            let _ = writeln!(out, "- Evidence was not stored: {}.", text(error));
        }
        (None, None) => {
            let _ = writeln!(out, "- Evidence was not stored.");
        }
    }
}

fn render_page_findings(out: &mut String, report: &ScanReport) {
    let mut findings: Vec<_> = report
        .page_diagnostics
        .iter()
        .flat_map(|page| {
            page.findings
                .iter()
                .map(move |finding| (page.url.as_str(), finding))
        })
        .collect();
    findings.sort_by(|(url_a, a), (url_b, b)| {
        a.rule_id
            .as_str()
            .cmp(b.rule_id.as_str())
            .then_with(|| url_a.cmp(url_b))
            .then_with(|| a.title.cmp(&b.title))
    });
    let _ = writeln!(
        out,
        "\n## Page findings\n\nTotal page findings: {}\n",
        findings.len()
    );
    if findings.is_empty() {
        let _ = writeln!(
            out,
            "No page findings were reported; this does not establish that no issues exist."
        );
    }
    let mut previous_rule = None;
    for (url, finding) in findings {
        if previous_rule != Some(finding.rule_id.as_str()) {
            let _ = writeln!(out, "### {}\n", text(finding.rule_id.as_str()));
            previous_rule = Some(finding.rule_id.as_str());
        }
        let _ = writeln!(
            out,
            "#### {}\n\n**Page:** {}  \n**Severity:** {:?}  \n**Confidence:** {:?}\n\n{}",
            text(&finding.title),
            text(url),
            finding.severity,
            finding.confidence,
            text(&finding.summary)
        );
        if let Some(remediation) = &finding.remediation {
            let _ = writeln!(out, "\n**Remediation:** {}", text(remediation));
        }
        if finding.evidence_refs.is_empty() {
            let _ = writeln!(out, "\n**Evidence references:** unavailable");
        } else {
            let _ = writeln!(out, "\n**Evidence references:**");
            for evidence in &finding.evidence_refs {
                let _ = writeln!(out, "- {:?}: {}", evidence.source, text(&evidence.detail));
            }
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::text;

    #[test]
    fn untrusted_text_cannot_create_markdown_or_html_structure() {
        assert_eq!(
            text("hello | <script>\n# bad \u{1b}\u{202e}*x*"),
            "hello \\| &lt;script&gt; \\# bad \\*x\\*"
        );
    }
}
