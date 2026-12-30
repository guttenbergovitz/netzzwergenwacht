//! CI/CD and utility export formatters (`JUnit` XML, GitHub Actions annotations,
//! `sitemap.xml`, and `llms.txt` / Markdown index).

use std::fmt::Write as _;

use crate::analysis::AuditReport;
use crate::discovery::{CrawlSummary, PageCrawlStatus};
use crate::domain::{CheckStatus, Finding, Severity};

/// Renders a single-URL [`AuditReport`] as `JUnit` XML without policy filtering.
#[must_use]
pub fn render_audit_junit(report: &AuditReport) -> String {
    render_audit_junit_with_policy(report, None, &[])
}

/// Renders a single-URL [`AuditReport`] as `JUnit` XML aligned with the policy gate.
///
/// Failed checks whose findings are all waived or strictly below `fail_on_severity`
/// are emitted as `<skipped/>` rather than `<failure/>`, so a passing gate (`exit 0`)
/// produces `failures="0"` in CI.
#[must_use]
pub fn render_audit_junit_with_policy(
    report: &AuditReport,
    fail_on_severity: Option<Severity>,
    waived_fingerprints: &[&str],
) -> String {
    let mut tests = 0usize;
    let mut failures = 0usize;
    let mut skipped = 0usize;
    let mut cases = String::new();

    for analyser in &report.analysers {
        let dwarf = analyser.dwarf_id.display_name();
        for check in &analyser.checks {
            tests += 1;
            match check {
                CheckStatus::Passed { rule_id, .. } => {
                    let _ = writeln!(
                        cases,
                        "    <testcase classname=\"{}\" name=\"{}\"/>",
                        xml_escape(dwarf),
                        xml_escape(rule_id.as_str())
                    );
                }
                CheckStatus::Failed { rule_id, .. } => {
                    let matching: Vec<&Finding> = analyser
                        .findings
                        .iter()
                        .filter(|f| f.rule_id == *rule_id)
                        .collect();
                    let blocking = matching.iter().copied().find(|f| {
                        !waived_fingerprints.contains(&f.fingerprint.0.as_str())
                            && fail_on_severity.is_none_or(|min| f.severity >= min)
                    });
                    if let Some(finding) = blocking {
                        failures += 1;
                        let _ = writeln!(
                            cases,
                            "    <testcase classname=\"{}\" name=\"{}\">\n      <failure message=\"{}\" type=\"failure\"/>\n    </testcase>",
                            xml_escape(dwarf),
                            xml_escape(rule_id.as_str()),
                            xml_escape(&finding.title)
                        );
                    } else if matching.is_empty() && fail_on_severity.is_none() {
                        failures += 1;
                        let _ = writeln!(
                            cases,
                            "    <testcase classname=\"{}\" name=\"{}\">\n      <failure message=\"check failed\" type=\"failure\"/>\n    </testcase>",
                            xml_escape(dwarf),
                            xml_escape(rule_id.as_str())
                        );
                    } else {
                        skipped += 1;
                        let _ = writeln!(
                            cases,
                            "    <testcase classname=\"{}\" name=\"{}\">\n      <skipped message=\"waived or below --fail-on threshold\"/>\n    </testcase>",
                            xml_escape(dwarf),
                            xml_escape(rule_id.as_str())
                        );
                    }
                }
                CheckStatus::Skipped {
                    rule_id, reason, ..
                }
                | CheckStatus::Unavailable {
                    rule_id, reason, ..
                } => {
                    skipped += 1;
                    let _ = writeln!(
                        cases,
                        "    <testcase classname=\"{}\" name=\"{}\">\n      <skipped message=\"{}\"/>\n    </testcase>",
                        xml_escape(dwarf),
                        xml_escape(rule_id.as_str()),
                        xml_escape(reason)
                    );
                }
            }
        }
    }

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n  <testsuite name=\"{}\" tests=\"{tests}\" failures=\"{failures}\" skipped=\"{skipped}\">\n{cases}  </testsuite>\n</testsuites>\n",
        xml_escape(report.target.as_str())
    )
}

/// Renders a [`CrawlSummary`] as `JUnit` XML without policy filtering.
#[must_use]
pub fn render_scan_junit(summary: &CrawlSummary) -> String {
    render_scan_junit_with_policy(summary, None, &[])
}

fn write_junit_finding_case(
    cases: &mut String,
    classname: &str,
    rule_id: &str,
    summary: &str,
    severity: Severity,
    blocking: bool,
) -> (usize, usize) {
    if blocking {
        let _ = writeln!(
            cases,
            "    <testcase classname=\"{}\" name=\"{}\">\n      <failure message=\"{}\" type=\"{}\"/>\n    </testcase>",
            xml_escape(classname),
            xml_escape(rule_id),
            xml_escape(summary),
            xml_escape(&format!("{severity:?}"))
        );
        (1, 0)
    } else {
        let _ = writeln!(
            cases,
            "    <testcase classname=\"{}\" name=\"{}\">\n      <skipped message=\"waived or below --fail-on threshold\"/>\n    </testcase>",
            xml_escape(classname),
            xml_escape(rule_id)
        );
        (0, 1)
    }
}

/// Renders a [`CrawlSummary`] as `JUnit` XML aligned with the policy gate.
///
/// Findings that are waived or strictly below `fail_on_severity` are emitted as
/// `<skipped/>` rather than `<failure/>`.
#[must_use]
pub fn render_scan_junit_with_policy(
    summary: &CrawlSummary,
    fail_on_severity: Option<Severity>,
    waived_fingerprints: &[&str],
) -> String {
    let mut tests = 0usize;
    let mut failures = 0usize;
    let mut skipped = 0usize;
    let mut cases = String::new();
    let is_blocking = |severity: Severity, fingerprint: Option<&str>| {
        let waived = fingerprint.is_some_and(|fp| waived_fingerprints.contains(&fp));
        !waived && fail_on_severity.is_none_or(|min| severity >= min)
    };

    for issue in &summary.systemic_issues {
        tests += 1;
        let (f, s) = write_junit_finding_case(
            &mut cases,
            "systemic",
            issue.rule_id.as_str(),
            &issue.summary,
            issue.severity,
            is_blocking(issue.severity, None),
        );
        failures += f;
        skipped += s;
    }
    for analyser in &summary.graph_results {
        for finding in &analyser.findings {
            tests += 1;
            let (f, s) = write_junit_finding_case(
                &mut cases,
                "graph",
                finding.rule_id.as_str(),
                &finding.title,
                finding.severity,
                is_blocking(finding.severity, Some(finding.fingerprint.0.as_str())),
            );
            failures += f;
            skipped += s;
        }
    }
    for page in &summary.page_diagnostics {
        for finding in &page.findings {
            tests += 1;
            let (f, s) = write_junit_finding_case(
                &mut cases,
                &page.url,
                finding.rule_id.as_str(),
                &finding.title,
                finding.severity,
                is_blocking(finding.severity, Some(finding.fingerprint.0.as_str())),
            );
            failures += f;
            skipped += s;
        }
        let not_evaluated = page.checks_skipped.saturating_add(page.checks_unavailable);
        if not_evaluated > 0 {
            tests += 1;
            skipped += 1;
            let _ = writeln!(
                cases,
                "    <testcase classname=\"{}\" name=\"unevaluated_checks\">\n      <skipped message=\"{} skipped, {} unavailable check(s)\"/>\n    </testcase>",
                xml_escape(&page.url),
                page.checks_skipped,
                page.checks_unavailable
            );
        }
    }
    if tests == 0 {
        tests = 1;
        if summary.coverage.complete && summary.coverage.analysed_urls > 0 {
            let _ = writeln!(
                cases,
                "    <testcase classname=\"scan\" name=\"crawl_summary\"/>"
            );
        } else {
            skipped = 1;
            let _ = writeln!(
                cases,
                "    <testcase classname=\"scan\" name=\"crawl_summary\">\n      <skipped message=\"incomplete or empty crawl; no checks established a pass\"/>\n    </testcase>"
            );
        }
    }

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n  <testsuite name=\"{}\" tests=\"{tests}\" failures=\"{failures}\" skipped=\"{skipped}\">\n{cases}  </testsuite>\n</testsuites>\n",
        xml_escape(summary.seed.as_str())
    )
}

/// Renders an empty `JUnit` XML wrapper when a subcommand has no test cases.
#[must_use]
pub fn empty_junit() -> &'static str {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites/>\n"
}

/// Renders a single-URL [`AuditReport`] as GitHub Actions workflow annotations.
#[must_use]
pub fn render_audit_github_annotations(report: &AuditReport) -> String {
    let mut out = String::new();
    for analyser in &report.analysers {
        for finding in &analyser.findings {
            write_github_annotation(&mut out, finding, report.target.as_str());
        }
    }
    out
}

/// Renders a [`CrawlSummary`] as GitHub Actions workflow annotations.
#[must_use]
pub fn render_scan_github_annotations(summary: &CrawlSummary) -> String {
    let mut out = String::new();
    for issue in &summary.systemic_issues {
        let level = github_level(issue.severity);
        let title = gh_prop_escape(&format!(
            "[{}] {:?}",
            issue.rule_id.as_str(),
            issue.classification
        ));
        let msg = gh_msg_escape(&format!(
            "{} ({} page(s)): {}",
            summary.seed.as_str(),
            issue.affected_urls.len(),
            issue.summary
        ));
        let _ = writeln!(out, "::{level} title={title}::{msg}");
    }
    for analyser in &summary.graph_results {
        for finding in &analyser.findings {
            write_github_annotation(&mut out, finding, summary.seed.as_str());
        }
    }
    out
}

/// Renders investigated/reused pages from [`CrawlSummary`] as a Sitemaps.org `sitemap.xml`.
#[must_use]
pub fn render_scan_sitemap_xml(summary: &CrawlSummary) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for page in &summary.pages {
        if matches!(
            page.status,
            PageCrawlStatus::Investigated | PageCrawlStatus::ReusedEvidence
        ) {
            let _ = writeln!(
                out,
                "  <url><loc>{}</loc></url>",
                xml_escape(page.url.as_str())
            );
        }
    }
    out.push_str("</urlset>\n");
    out
}

/// Renders a clean `llms.txt` / Markdown page index from [`CrawlSummary`].
#[must_use]
pub fn render_scan_llms_txt(summary: &CrawlSummary) -> String {
    let host = url::Url::parse(summary.seed.as_str())
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| summary.seed.as_str().to_owned());
    let mut out = format!(
        "# {host}\n\n> Discovered same-origin index from {}.\n\n## Pages\n",
        summary.seed.as_str()
    );
    for page in &summary.pages {
        if matches!(
            page.status,
            PageCrawlStatus::Investigated | PageCrawlStatus::ReusedEvidence
        ) {
            let _ = writeln!(out, "- [{}]({})", page.url.as_str(), page.url.as_str());
        }
    }
    out
}

fn write_github_annotation(out: &mut String, finding: &Finding, target: &str) {
    let level = github_level(finding.severity);
    let title = gh_prop_escape(&format!("[{}] {}", finding.rule_id.as_str(), finding.title));
    let msg = gh_msg_escape(&format!("{target}: {}", finding.summary));
    let _ = writeln!(out, "::{level} title={title}::{msg}");
}

const fn github_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info => "notice",
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn gh_prop_escape(input: &str) -> String {
    input
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn gh_msg_escape(input: &str) -> String {
    input
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{CrawlCoverage, CrawlSummary, DiscoveredPage, PageType};
    use crate::domain::{
        AuditTarget, CollectorOutcome, EvidenceSnapshot, HttpEvidence, Measurement,
        MeasurementUnit, TargetPolicy,
    };

    #[test]
    fn renders_junit_github_sitemap_and_llms_txt() {
        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target: target.clone(),
            captured_at_unix_secs: 1_700_000_000,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "https://example.org/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 15,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 64,
                    body_truncated: false,
                    body_text: "<html><body><p>Hello</p></body></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "http".to_owned(),
            },
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let report = crate::analysis::run_all(&snap);

        let junit = render_audit_junit(&report);
        assert!(junit.contains("<testsuites>"));
        assert!(junit.contains("sec.headers.hsts"));

        let gh = render_audit_github_annotations(&report);
        assert!(gh.contains("title=["));

        let summary = CrawlSummary {
            seed: target.clone(),
            pages: vec![DiscoveredPage {
                url: target,
                depth: 0,
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
            }],
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        };

        let sitemap = render_scan_sitemap_xml(&summary);
        assert!(sitemap.contains("<url><loc>https://example.org/</loc></url>"));

        let llms = render_scan_llms_txt(&summary);
        assert!(llms.contains("# example.org"));
        assert!(llms.contains("- [https://example.org/](https://example.org/)"));

        let incomplete_junit = render_scan_junit(&summary);
        assert!(incomplete_junit.contains("skipped=\"1\""));
        assert!(incomplete_junit.contains("<skipped message="));
    }

    #[test]
    fn scan_junit_includes_page_findings_and_real_skip_counts() {
        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let summary = CrawlSummary {
            seed: target.clone(),
            pages: vec![DiscoveredPage {
                url: target,
                depth: 0,
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
            }],
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage {
                discovered_urls: 1,
                fetched_urls: 1,
                analysed_urls: 1,
                complete: true,
                ..CrawlCoverage::default()
            },
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_diagnostics: vec![crate::discovery::PageDiagnostics {
                url: "https://example.org/".to_owned(),
                http_status: Some(200),
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
                checks_passed: 3,
                checks_failed: 1,
                checks_skipped: 1,
                checks_unavailable: 2,
                findings: vec![crate::discovery::PageFinding {
                    fingerprint: crate::domain::FindingFingerprint::default(),
                    rule_id: crate::domain::RuleId::new("sec.headers.hsts"),
                    dwarf_id: crate::brigade::DwarfId::Sicherheits,
                    severity: Severity::High,
                    confidence: crate::domain::Confidence::High,
                    title: "Missing HSTS".to_owned(),
                    summary: "No Strict-Transport-Security header".to_owned(),
                    evidence_refs: Vec::new(),
                    remediation: None,
                }],
                external_links: Vec::new(),
            }],
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        };

        let xml = render_scan_junit(&summary);
        assert!(xml.contains("tests=\"2\" failures=\"1\" skipped=\"1\""));
        assert!(xml.contains("name=\"sec.headers.hsts\""));
        assert!(xml.contains("1 skipped, 2 unavailable check(s)"));

        let filtered = render_scan_junit_with_policy(&summary, Some(Severity::Critical), &[]);
        assert!(filtered.contains("failures=\"0\""));
        assert!(filtered.contains("<skipped message=\"waived or below --fail-on threshold\"/>"));

        let fp = summary.page_diagnostics[0].findings[0]
            .fingerprint
            .0
            .as_str();
        let waived = render_scan_junit_with_policy(&summary, Some(Severity::Low), &[fp]);
        assert!(waived.contains("failures=\"0\""));
    }
}
