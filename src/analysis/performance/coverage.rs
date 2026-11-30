//! Code coverage and CPU profile checks.

use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, RuleId, Severity,
};

use super::{
    RULE_CSS_UNUSED_COVERAGE, RULE_JS_CPU_BUDGET, RULE_JS_CPU_HOTSPOT, RULE_JS_UNUSED_COVERAGE,
};

pub(super) fn check_runtime_code_coverage(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };
    let Some(cov) = data.coverage.as_ref() else {
        for rule in [RULE_JS_UNUSED_COVERAGE, RULE_CSS_UNUSED_COVERAGE] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "CDP JS/CSS coverage telemetry unavailable".to_owned(),
            });
        }
        return;
    };

    evaluate_unused_coverage(
        RULE_JS_UNUSED_COVERAGE,
        "JavaScript",
        cov.js_total_bytes,
        cov.js_used_bytes,
        &cov.top_unused_scripts,
        32_768,
        60,
        Severity::Medium,
        "Code-split route bundles, tree-shake unused exports, and defer non-critical scripts.",
        findings,
        checks,
    );
    evaluate_unused_coverage(
        RULE_CSS_UNUSED_COVERAGE,
        "CSS",
        cov.css_total_bytes,
        cov.css_used_bytes,
        &cov.top_unused_stylesheets,
        16_384,
        75,
        Severity::Low,
        "Purge unused CSS rules per route and inline critical above-the-fold styles.",
        findings,
        checks,
    );
}

/// Computes exact disjoint executed byte/character count from nested CDP coverage ranges `(start, end, count)`.
#[must_use]
pub fn disjoint_used_bytes(ranges: &[(u64, u64, u64)]) -> u64 {
    let mut sorted: Vec<(u64, u64, u64)> =
        ranges.iter().copied().filter(|(s, e, _)| e > s).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0))));

    let mut stack: Vec<(u64, u64, u64)> = Vec::new();
    let mut pos = 0_u64;
    let mut used = 0_u64;

    for (start, end, count) in sorted {
        while let Some(&(_, top_end, top_count)) = stack.last() {
            if top_end > start {
                break;
            }
            stack.pop();
            if top_end > pos {
                if top_count > 0 {
                    used += top_end - pos;
                }
                pos = top_end;
            }
        }
        if let Some(&(_, _, top_count)) = stack.last()
            && start > pos
        {
            if top_count > 0 {
                used += start - pos;
            }
            pos = start;
        } else if start > pos {
            pos = start;
        }
        stack.push((start, end, count));
    }

    while let Some((_, top_end, top_count)) = stack.pop() {
        if top_end > pos {
            if top_count > 0 {
                used += top_end - pos;
            }
            pos = top_end;
        }
    }
    used
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_unused_coverage(
    rule_id: &'static str,
    label: &str,
    total_bytes: u64,
    used_bytes: u64,
    top_resources: &[crate::domain::ResourceCoverageEntry],
    min_bytes: u64,
    threshold_pct: u64,
    severity: Severity,
    remediation: &str,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if total_bytes < min_bytes {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(rule_id.to_owned()),
            evidence_level: EvidenceLevel::Rendered,
            reason: format!(
                "sampled {label} source volume below {} KiB threshold",
                min_bytes / 1024
            ),
        });
        return;
    }
    let unused = total_bytes.saturating_sub(used_bytes);
    let unused_pct = unused.saturating_mul(100) / total_bytes;
    if unused_pct < threshold_pct {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(rule_id),
            evidence_level: EvidenceLevel::Rendered,
        });
        return;
    }
    let tag = label.to_ascii_lowercase();
    let top_detail = top_resources.first().map_or_default(|r| {
        format!(
            " Top contributor: `{}` ({} / {} source bytes unused).",
            r.url,
            r.total_bytes.saturating_sub(r.used_bytes),
            r.total_bytes
        )
    });
    let mut evidence_refs = vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!("{tag}_used={used_bytes};{tag}_total={total_bytes}"),
    )];
    for entry in top_resources.iter().take(3) {
        evidence_refs.push(EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!(
                "{tag}_resource={};unused={};total={}",
                entry.url,
                entry.total_bytes.saturating_sub(entry.used_bytes),
                entry.total_bytes
            ),
        ));
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Rendered,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!("High unused {label} ratio during initial load ({unused_pct}%)"),
        summary: format!(
            "CDP coverage observed {unused} of {total_bytes} uncompressed {label} source bytes unused during initial load ({unused_pct}%).{top_detail}"
        ),
        evidence_refs,
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(rule_id),
        evidence_level: EvidenceLevel::Rendered,
    });
}

pub(super) fn check_runtime_cpu_profile(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) = browser
    else {
        return;
    };
    let Some(cpu) = data.cpu_profile.as_ref() else {
        for rule in [RULE_JS_CPU_BUDGET, RULE_JS_CPU_HOTSPOT] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "CDP CPU profile telemetry unavailable".to_owned(),
            });
        }
        return;
    };

    if cpu.script_eval_ms > 1_500 {
        let top_note = cpu
            .top_cpu_scripts
            .first()
            .map_or_default(|s| format!(" Top script: `{}` ({} ms).", s.url, s.self_ms));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_JS_CPU_BUDGET),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("High JavaScript CPU execution time ({} ms)", cpu.script_eval_ms),
            summary: format!(
                "CDP CPU sampler attributed {} ms to script execution during initial load (> 1,500 ms budget).{top_note}",
                cpu.script_eval_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("script_eval_ms={};total_sampled_ms={}", cpu.script_eval_ms, cpu.total_sampled_ms),
            )],
            remediation: Some(
                "Reduce main-thread script execution by code-splitting, deferring non-critical JS, and offloading heavy work."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_JS_CPU_BUDGET),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_JS_CPU_BUDGET),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    let hotspots: Vec<&crate::domain::CpuScriptSample> = cpu
        .top_cpu_scripts
        .iter()
        .filter(|s| s.self_ms >= 500)
        .collect();
    if hotspots.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_JS_CPU_HOTSPOT),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        let top = hotspots[0];
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_JS_CPU_HOTSPOT),
            category: FindingCategory::Performance,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Single-script CPU hotspot `{}` ({} ms)", top.url, top.self_ms),
            summary: format!(
                "{} script(s) consumed >= 500 ms of self CPU time during load (worst: `{}` at {} ms).",
                hotspots.len(),
                top.url,
                top.self_ms
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("hotspot_script={};self_ms={}", top.url, top.self_ms),
            )],
            remediation: Some(
                "Profile and optimise hot functions or split heavy third-party/application bundles."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_JS_CPU_HOTSPOT),
            evidence_level: EvidenceLevel::Rendered,
        });
    }
}
