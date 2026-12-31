//! Grouped remediation handoff batches in Markdown for agencies, PMs and issue trackers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use nzw_contracts::finding::Severity;
use nzw_contracts::workbench::FindingView;

use super::header::ExportFacts;

struct BatchGroup<'a> {
    rule_id: &'a str,
    highest_severity: Severity,
    title: &'a str,
    domain: &'static str,
    remediation: Option<&'a str>,
    finding_count: usize,
    pages: BTreeSet<&'a str>,
}

fn format_acceptance_check(seed: &str, rule_id: &str, samples: &[&str]) -> String {
    if samples.is_empty() {
        return format!("nzw verify --baseline <BASELINE_REPORT> {seed} --rule {rule_id}");
    }
    samples
        .iter()
        .map(|url| format!("nzw verify --baseline <BASELINE_REPORT> {url} --rule {rule_id}"))
        .collect::<Vec<_>>()
        .join(" && ")
}

/// Renders filtered findings as grouped Markdown ticket batches with executable `nzw verify`
/// acceptance commands.
pub(super) fn render(facts: &ExportFacts, selected: &[&FindingView]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Remediation Handoff — {}", facts.application);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Run**: `{}` ({})",
        facts.run.as_str(),
        facts.recorded_utc
    );
    let _ = writeln!(out, "- **Seed**: `{}`", facts.seed);
    let _ = writeln!(
        out,
        "- **Findings included**: {} of {}",
        facts.shown, facts.total
    );
    if !facts.filters.is_empty() {
        let _ = writeln!(out, "- **Active filters**: {}", facts.filters);
    }
    if facts.truncated {
        let _ = writeln!(
            out,
            "- **Note**: the stored run holds more findings than were read."
        );
    }
    let _ = writeln!(out);

    let mut groups: BTreeMap<&str, BatchGroup<'_>> = BTreeMap::new();
    for f in selected {
        let entry = groups
            .entry(f.rule_id.as_str())
            .or_insert_with(|| BatchGroup {
                rule_id: f.rule_id.as_str(),
                highest_severity: f.severity,
                title: f.title.as_str(),
                domain: f.domain.label(),
                remediation: f.remediation.as_deref(),
                finding_count: 0,
                pages: BTreeSet::new(),
            });
        entry.finding_count += 1;
        entry.pages.insert(f.page_url.as_str());
        if f.severity > entry.highest_severity {
            entry.highest_severity = f.severity;
        }
        if entry.remediation.is_none() && f.remediation.is_some() {
            entry.remediation = f.remediation.as_deref();
        }
    }

    let mut ordered: Vec<BatchGroup<'_>> = groups.into_values().collect();
    ordered.sort_by(|a, b| {
        b.highest_severity
            .cmp(&a.highest_severity)
            .then_with(|| b.pages.len().cmp(&a.pages.len()))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    let _ = writeln!(
        out,
        "**{} systemic batch(es)** collapsed from **{} raw finding(s)**.",
        ordered.len(),
        selected.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> Automated accessibility checks do not prove full WCAG or EU Accessibility Act conformance."
    );
    let _ = writeln!(out);

    for (idx, group) in ordered.iter().enumerate() {
        let _ = writeln!(
            out,
            "## {}. [{}] `{}` — {} page(s) ({} finding(s))",
            idx + 1,
            group.highest_severity.label().to_ascii_uppercase(),
            group.rule_id,
            group.pages.len(),
            group.finding_count
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Issue**: {}", group.title);
        let _ = writeln!(out, "- **Domain**: {}", group.domain);
        let samples: Vec<&str> = group.pages.iter().copied().take(5).collect();
        let _ = writeln!(out, "- **Sample pages**: {}", samples.join(", "));
        if let Some(hint) = group.remediation {
            let _ = writeln!(out, "- **Expected fix**: {hint}");
        }
        let verify_cmd = format_acceptance_check(&facts.seed, group.rule_id, &samples);
        let _ = writeln!(out, "- **Acceptance check**: `{verify_cmd}`");
        if group.pages.len() > samples.len() {
            let _ = writeln!(
                out,
                "- **Full multi-page confirmation**: {} affected page(s) exceed the {} sample check(s) above; re-run `nzw scan {}` to confirm every affected route.",
                group.pages.len(),
                samples.len(),
                facts.seed
            );
        }
        let _ = writeln!(out);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::Confidence;
    use nzw_contracts::verdict::QualityDomain;
    use nzw_contracts::workbench::RunRef;

    #[test]
    fn groups_findings_into_batches_with_executable_verify_command() {
        let facts = ExportFacts {
            run: RunRef("run-1".to_owned()),
            application: "example.org".to_owned(),
            seed: "https://example.org/".to_owned(),
            recorded_utc: "2026-12-31 15:00 UTC".to_owned(),
            shown: 2,
            total: 2,
            filters: String::new(),
            truncated: false,
            waivers_recorded: false,
        };
        let f1 = FindingView {
            page_url: "https://example.org/a".to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme: nzw_contracts::theme::Theme::Other,
            rule_id: "sec.headers.csp".to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Missing CSP".to_owned(),
            summary: "No CSP header".to_owned(),
            remediation: Some("Send Content-Security-Policy.".to_owned()),
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        };
        let mut f2 = f1.clone();
        f2.page_url = "https://example.org/b".to_owned();
        let md = render(&facts, &[&f1, &f2]);
        assert!(md.contains("1 systemic batch(es)"));
        assert!(md.contains("2 page(s) (2 finding(s))"));
        assert!(md.contains(
            "nzw verify --baseline <BASELINE_REPORT> https://example.org/a --rule sec.headers.csp && nzw verify --baseline <BASELINE_REPORT> https://example.org/b --rule sec.headers.csp"
        ));
    }
}
