//! Snapshot collection with live diagnostic events.

use crate::adapters;
use crate::collection;
use crate::domain::{
    AuditTarget, CollectorOutcome, EvidenceSnapshot, ExecutionBudget, TargetPolicy,
};
use crate::events::{CollectorId, DiagnosticEventPayload, DiagnosticEventSink, EventContext};
use crate::tui::action::RunLaunchSpec;

pub(super) async fn collect_snapshot_with_events(
    target: &AuditTarget,
    spec: &RunLaunchSpec,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
    sink: &DiagnosticEventSink,
) -> EvidenceSnapshot {
    let target_str = target.as_str();

    sink.emit(
        EventContext::new()
            .with_target(target_str)
            .with_collector(CollectorId::Http),
        DiagnosticEventPayload::CollectionStarted {
            collector: CollectorId::Http,
        },
    );
    if target.as_str().starts_with("https://") {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(CollectorId::Tls),
            DiagnosticEventPayload::CollectionStarted {
                collector: CollectorId::Tls,
            },
        );
    }

    let mut snapshot = collection::collect_http(target, budget, policy).await;
    emit_collector_outcome(sink, target_str, CollectorId::Http, &snapshot.http);
    emit_collector_outcome(sink, target_str, CollectorId::Tls, &snapshot.tls);

    if spec.enable_browser {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(CollectorId::Browser),
            DiagnosticEventPayload::CollectionStarted {
                collector: CollectorId::Browser,
            },
        );
        let outcome =
            adapters::browser::run_browser_with_policy(target, budget.audit_timeout, policy).await;
        emit_collector_outcome(sink, target_str, CollectorId::Browser, &outcome);
        snapshot.browser = outcome;
    }

    if spec.enable_lighthouse {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(CollectorId::Lighthouse),
            DiagnosticEventPayload::CollectionStarted {
                collector: CollectorId::Lighthouse,
            },
        );
        let outcome =
            adapters::lighthouse::run_lighthouse_with_policy(target, budget.audit_timeout, policy)
                .await;
        emit_collector_outcome(sink, target_str, CollectorId::Lighthouse, &outcome);
        snapshot.lighthouse = outcome;
    }

    if spec.enable_axe {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(CollectorId::Axe),
            DiagnosticEventPayload::CollectionStarted {
                collector: CollectorId::Axe,
            },
        );
        let outcome = adapters::axe::run_axe(target, budget.audit_timeout).await;
        emit_collector_outcome(sink, target_str, CollectorId::Axe, &outcome);
        snapshot.axe = outcome;
    }

    collection::hydrate_browser_tls_and_caa(&mut snapshot);
    snapshot
}

pub(super) fn emit_collector_outcome<T>(
    sink: &DiagnosticEventSink,
    target_str: &str,
    collector: CollectorId,
    outcome: &CollectorOutcome<T>,
) {
    let ctx = EventContext::new()
        .with_target(target_str)
        .with_collector(collector);
    match outcome {
        CollectorOutcome::Captured { .. } => {
            sink.emit(
                ctx,
                DiagnosticEventPayload::CollectionCompleted {
                    collector,
                    partial: false,
                    warnings: Vec::new(),
                },
            );
        }
        CollectorOutcome::Partial { warnings, .. } => {
            sink.emit(
                ctx,
                DiagnosticEventPayload::CollectionCompleted {
                    collector,
                    partial: true,
                    warnings: warnings.clone(),
                },
            );
        }
        CollectorOutcome::Failed { error } => {
            sink.emit(
                ctx,
                DiagnosticEventPayload::CollectionFailed {
                    collector,
                    error: error.clone(),
                },
            );
        }
        CollectorOutcome::Skipped { reason } => {
            sink.emit(
                ctx,
                DiagnosticEventPayload::CollectionSkipped {
                    collector,
                    reason: reason.clone(),
                },
            );
        }
    }
}
