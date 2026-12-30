//! Lossless compact serialisation of `AuditReport::analysers[*].checks` inside
//! [`super::CachedPageEvidence`].
//!
//! Full JSON objects for ~219 `CheckStatus` entries cost ~24 KiB per cached page because field
//! names and identical skip/unavailable reasons repeat on every entry. Storing each check as a
//! short tuple referencing a deduplicated per-page reason table cuts cached check bytes sharply
//! while preserving every `RuleId`, `EvidenceLevel` and reason verbatim.

use crate::analysis::{AuditReport, AuditSummary, Level2CollectorStatus, rendered_history};
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, AuditTarget, CheckStatus, CollectorOutcome, EvidenceLevel, Finding,
    HttpEvidence, RuleId,
};
use crate::intelligence::AiSynthesis;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Serialize)]
struct CompactReportRef<'a> {
    schema_version: &'a str,
    target: &'a AuditTarget,
    captured_at_unix_secs: u64,
    http: &'a CollectorOutcome<HttpEvidence>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    level2_collectors: &'a [Level2CollectorStatus],
    #[serde(skip_serializing_if = "Option::is_none")]
    rendered_history: Option<&'a rendered_history::RenderedHistoryEvidence>,
    analysers: Vec<CompactAnalyserRef<'a>>,
    summary: &'a AuditSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai_synthesis: Option<&'a AiSynthesis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    store_error: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cancelled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    check_reasons: Vec<&'a str>,
}

#[derive(Serialize)]
struct CompactAnalyserRef<'a> {
    dwarf_id: DwarfId,
    findings: &'a [Finding],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    compact_checks: Vec<CompactCheck<'a>>,
}

#[derive(Deserialize)]
struct CompactReportOwned {
    schema_version: String,
    #[serde(deserialize_with = "crate::domain::deserialize_recorded_target")]
    target: AuditTarget,
    captured_at_unix_secs: u64,
    http: CollectorOutcome<HttpEvidence>,
    #[serde(default)]
    level2_collectors: Vec<Level2CollectorStatus>,
    #[serde(default)]
    rendered_history: Option<rendered_history::RenderedHistoryEvidence>,
    analysers: Vec<CompactAnalyserOwned>,
    summary: AuditSummary,
    #[serde(default)]
    ai_synthesis: Option<AiSynthesis>,
    #[serde(default)]
    store_error: Option<String>,
    #[serde(default)]
    cancelled: bool,
    #[serde(default)]
    check_reasons: Vec<String>,
}

#[derive(Deserialize)]
struct CompactAnalyserOwned {
    dwarf_id: DwarfId,
    #[serde(default)]
    findings: Vec<Finding>,
    #[serde(default)]
    compact_checks: Vec<CompactCheckOwned>,
    #[serde(default)]
    checks: Vec<CheckStatus>,
}

#[derive(Serialize)]
struct CompactCheck<'a>(
    &'a str,
    u8,
    u8,
    #[serde(skip_serializing_if = "Option::is_none")] Option<usize>,
);

#[derive(Deserialize)]
struct CompactCheckOwned(String, u8, u8, #[serde(default)] Option<usize>);

const STATUS_PASSED: u8 = 0;
const STATUS_FAILED: u8 = 1;
const STATUS_SKIPPED: u8 = 2;
const STATUS_UNAVAILABLE: u8 = 3;

const LEVEL_SOURCE: u8 = 0;
const LEVEL_RENDERED: u8 = 1;
const LEVEL_BEHAVIOURAL: u8 = 2;

const fn encode_level(level: EvidenceLevel) -> u8 {
    match level {
        EvidenceLevel::Source => LEVEL_SOURCE,
        EvidenceLevel::Rendered => LEVEL_RENDERED,
        EvidenceLevel::Behavioural => LEVEL_BEHAVIOURAL,
    }
}

const fn decode_level(code: u8) -> Option<EvidenceLevel> {
    match code {
        LEVEL_SOURCE => Some(EvidenceLevel::Source),
        LEVEL_RENDERED => Some(EvidenceLevel::Rendered),
        LEVEL_BEHAVIOURAL => Some(EvidenceLevel::Behavioural),
        _ => None,
    }
}

fn intern_reason<'a>(
    reason: &'a str,
    table: &mut Vec<&'a str>,
    lookup: &mut HashMap<&'a str, usize>,
) -> usize {
    if let Some(&idx) = lookup.get(reason) {
        return idx;
    }
    let idx = table.len();
    table.push(reason);
    lookup.insert(reason, idx);
    idx
}

pub(super) mod option_report {
    use super::{
        AnalyserResult, Arc, AuditReport, CheckStatus, CompactAnalyserOwned, CompactAnalyserRef,
        CompactCheck, CompactReportOwned, CompactReportRef, Deserializer, HashMap, RuleId,
        STATUS_FAILED, STATUS_PASSED, STATUS_SKIPPED, STATUS_UNAVAILABLE, Serialize, Serializer,
        decode_level, encode_level, intern_reason,
    };
    use serde::Deserialize;

    #[expect(
        clippy::ref_option,
        reason = "serde(with) passes a reference to the Option<Arc<AuditReport>> field"
    )]
    pub(in crate::discovery) fn serialize<S: Serializer>(
        value: &Option<Arc<AuditReport>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let Some(report) = value.as_deref() else {
            return serializer.serialize_none();
        };
        let mut check_reasons: Vec<&str> = Vec::new();
        let mut lookup: HashMap<&str, usize> = HashMap::new();
        let analysers = report
            .analysers
            .iter()
            .map(|a| {
                let compact_checks = a
                    .checks
                    .iter()
                    .map(|check| match check {
                        CheckStatus::Passed {
                            rule_id,
                            evidence_level,
                        } => CompactCheck(
                            rule_id.as_str(),
                            STATUS_PASSED,
                            encode_level(*evidence_level),
                            None,
                        ),
                        CheckStatus::Failed {
                            rule_id,
                            evidence_level,
                        } => CompactCheck(
                            rule_id.as_str(),
                            STATUS_FAILED,
                            encode_level(*evidence_level),
                            None,
                        ),
                        CheckStatus::Skipped {
                            rule_id,
                            evidence_level,
                            reason,
                        } => CompactCheck(
                            rule_id.as_str(),
                            STATUS_SKIPPED,
                            encode_level(*evidence_level),
                            Some(intern_reason(reason, &mut check_reasons, &mut lookup)),
                        ),
                        CheckStatus::Unavailable {
                            rule_id,
                            evidence_level,
                            reason,
                        } => CompactCheck(
                            rule_id.as_str(),
                            STATUS_UNAVAILABLE,
                            encode_level(*evidence_level),
                            Some(intern_reason(reason, &mut check_reasons, &mut lookup)),
                        ),
                    })
                    .collect();
                CompactAnalyserRef {
                    dwarf_id: a.dwarf_id,
                    findings: &a.findings,
                    compact_checks,
                }
            })
            .collect();
        let envelope = CompactReportRef {
            schema_version: &report.schema_version,
            target: &report.target,
            captured_at_unix_secs: report.captured_at_unix_secs,
            http: &report.http,
            level2_collectors: &report.level2_collectors,
            rendered_history: report.rendered_history.as_ref(),
            analysers,
            summary: &report.summary,
            ai_synthesis: report.ai_synthesis.as_ref(),
            store_error: report.store_error.as_deref(),
            cancelled: report.cancelled,
            check_reasons,
        };
        Some(envelope).serialize(serializer)
    }

    pub(in crate::discovery) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<AuditReport>>, D::Error> {
        let Some(raw) = Option::<CompactReportOwned>::deserialize(deserializer)? else {
            return Ok(None);
        };
        let mut analysers = Vec::with_capacity(raw.analysers.len());
        for CompactAnalyserOwned {
            dwarf_id,
            findings,
            compact_checks,
            checks: legacy_checks,
        } in raw.analysers
        {
            let checks = if compact_checks.is_empty() {
                legacy_checks
            } else {
                let mut decoded = Vec::with_capacity(compact_checks.len());
                for item in compact_checks {
                    let level = decode_level(item.2).ok_or_else(|| {
                        serde::de::Error::custom(format!(
                            "invalid compact evidence_level code {}",
                            item.2
                        ))
                    })?;
                    let rule_id = RuleId::new(item.0);
                    let status = match item.1 {
                        STATUS_PASSED => CheckStatus::Passed {
                            rule_id,
                            evidence_level: level,
                        },
                        STATUS_FAILED => CheckStatus::Failed {
                            rule_id,
                            evidence_level: level,
                        },
                        STATUS_SKIPPED => {
                            let reason = item
                                .3
                                .and_then(|idx| raw.check_reasons.get(idx))
                                .cloned()
                                .unwrap_or_default();
                            CheckStatus::Skipped {
                                rule_id,
                                evidence_level: level,
                                reason,
                            }
                        }
                        STATUS_UNAVAILABLE => {
                            let reason = item
                                .3
                                .and_then(|idx| raw.check_reasons.get(idx))
                                .cloned()
                                .unwrap_or_default();
                            CheckStatus::Unavailable {
                                rule_id,
                                evidence_level: level,
                                reason,
                            }
                        }
                        other => {
                            return Err(serde::de::Error::custom(format!(
                                "invalid compact check status code {other}"
                            )));
                        }
                    };
                    decoded.push(status);
                }
                decoded
            };
            analysers.push(AnalyserResult {
                dwarf_id,
                findings,
                checks,
            });
        }
        Ok(Some(Arc::new(AuditReport {
            schema_version: raw.schema_version,
            target: raw.target,
            captured_at_unix_secs: raw.captured_at_unix_secs,
            http: raw.http,
            level2_collectors: raw.level2_collectors,
            rendered_history: raw.rendered_history,
            analysers,
            summary: raw.summary,
            ai_synthesis: raw.ai_synthesis,
            store_error: raw.store_error,
            cancelled: raw.cancelled,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{CACHE_RULES_VERSION, CachedPageEvidence, PageType};
    use crate::domain::TargetPolicy;

    #[test]
    fn compact_checks_roundtrip_losslessly_and_shrink_payload() {
        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let reason = "no browser evidence captured during this audit";
        let mut checks = Vec::new();
        for idx in 0..200 {
            checks.push(match idx % 4 {
                0 => CheckStatus::Passed {
                    rule_id: RuleId::new(format!("sec.rule.item_{idx}")),
                    evidence_level: EvidenceLevel::Source,
                },
                1 => CheckStatus::Failed {
                    rule_id: RuleId::new(format!("perf.rule.item_{idx}")),
                    evidence_level: EvidenceLevel::Rendered,
                },
                2 => CheckStatus::Skipped {
                    rule_id: RuleId::new(format!("a11y.rule.item_{idx}")),
                    evidence_level: EvidenceLevel::Rendered,
                    reason: reason.to_owned(),
                },
                _ => CheckStatus::Unavailable {
                    rule_id: RuleId::new(format!("browser.rule.item_{idx}")),
                    evidence_level: EvidenceLevel::Behavioural,
                    reason: reason.to_owned(),
                },
            });
        }
        let report = Arc::new(AuditReport {
            schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
            target,
            captured_at_unix_secs: 1_700_000_000,
            http: CollectorOutcome::default(),
            level2_collectors: Vec::new(),
            rendered_history: None,
            analysers: vec![AnalyserResult {
                dwarf_id: DwarfId::Sicherheits,
                findings: Vec::new(),
                checks,
            }],
            summary: AuditSummary::default(),
            ai_synthesis: None,
            store_error: None,
            cancelled: false,
        });
        let cached = CachedPageEvidence {
            rules_version: CACHE_RULES_VERSION,
            config_fingerprint: 42,
            browser_captured_at_unix_secs: None,
            page_type: PageType::Article,
            links: Vec::new(),
            resources: Vec::new(),
            external_resources: 0,
            graph_input: None,
            report: Some(Arc::clone(&report)),
            http_status: Some(200),
            external_links: Vec::new(),
        };

        let verbose_len = serde_json::to_string(report.as_ref()).unwrap().len();
        let compact_json = serde_json::to_string(&cached).unwrap();
        let decoded: CachedPageEvidence = serde_json::from_str(&compact_json).unwrap();
        assert_eq!(decoded.report.as_deref(), Some(report.as_ref()));
        assert!(
            compact_json.len() * 2 < verbose_len,
            "expected >50% reduction: compact={} verbose={verbose_len}",
            compact_json.len()
        );
    }
}
