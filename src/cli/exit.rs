//! Mapping of audit outcomes to process exit codes.

use netzzwergenwacht::analysis::AuditReport;
use netzzwergenwacht::config::{self, PolicyEvaluation};
use netzzwergenwacht::domain::CollectorOutcome;
use std::process::ExitCode;

use super::args::{
    EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK,
};

pub(crate) fn exit_code_for_acceptance(outcome: config::AcceptanceOutcome) -> ExitCode {
    match outcome {
        config::AcceptanceOutcome::Pass => ExitCode::from(EXIT_OK),
        config::AcceptanceOutcome::Fail => ExitCode::from(EXIT_FINDINGS),
        config::AcceptanceOutcome::Error => ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR),
        config::AcceptanceOutcome::InsufficientEvidence => {
            ExitCode::from(EXIT_INSUFFICIENT_EVIDENCE)
        }
    }
}

pub(crate) fn exit_code_for_report(report: &AuditReport, eval: &PolicyEvaluation) -> ExitCode {
    if matches!(report.http, CollectorOutcome::Failed { .. }) {
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    exit_code_for_acceptance(eval.outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netzzwergenwacht::analysis;
    use netzzwergenwacht::config::PolicyConfig;
    use netzzwergenwacht::domain::{AuditTarget, HttpEvidence, Measurement, TargetPolicy};

    #[test]
    fn exit_code_is_2_on_failed_collection() {
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = netzzwergenwacht::domain::EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Failed {
                error: "dns error".to_owned(),
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let report = analysis::run_all(&snap);
        let eval = config::evaluate_policy(&report, &PolicyConfig::default());
        assert_eq!(
            exit_code_for_report(&report, &eval),
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        );
    }

    #[test]
    fn exit_code_is_1_when_findings_exist() {
        let target = AuditTarget::parse("http://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = netzzwergenwacht::domain::EvidenceSnapshot {
            target,
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: "http://example.com/".to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 10,
                        unit: netzzwergenwacht::domain::MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 0,
                    body_truncated: false,
                    body_text: String::new(),
                },
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let report = analysis::run_all(&snap);
        let eval = config::evaluate_policy(&report, &PolicyConfig::default());
        assert_eq!(
            exit_code_for_report(&report, &eval),
            ExitCode::from(EXIT_FINDINGS)
        );
    }
}
