//! Reconnaissance crawl runs launched from the workbench.

use crate::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use crate::events::{
    CollectorId, DiagnosticEventPayload, DiagnosticEventSink, DiagnosticRunMode, EventContext,
};
use crate::tui::state::DiagnosticArtefacts;
use std::time::Instant;
use tokio::sync::watch;

use super::{TuiError, status_label};

/// Runs the shared scan while translating crawl progress into workbench events.
///
/// The observer runs between acquisitions, so it reports work already done rather than
/// an estimate of what is left: the discovery collector row shows completed pages against
/// the configured bound, and each newly admitted URL appears in the target surface as queued.
pub(super) async fn scan_with_progress(
    request: &crate::orchestration::ScanExecutionRequest,
    target_str: &str,
    sink: &DiagnosticEventSink,
    cancel: &crate::cancellation::CancellationSignal,
) -> crate::orchestration::ScanExecutionResult {
    let max_pages = request.crawl_budget.max_pages;
    let observer = |event: crate::discovery::CrawlProgressEvent| match event {
        crate::discovery::CrawlProgressEvent::Discovered { url, depth, source } => {
            sink.emit(
                EventContext::new()
                    .with_target(target_str)
                    .with_collector(CollectorId::Discovery)
                    .with_page(&url),
                DiagnosticEventPayload::TargetDiscovered {
                    url,
                    depth,
                    source: source.label().to_owned(),
                    status: String::from("queued"),
                },
            );
        }
        crate::discovery::CrawlProgressEvent::PageCompleted {
            url,
            status,
            completed_pages,
            analysed_pages,
            failed_pages,
        } => {
            sink.emit(
                EventContext::new()
                    .with_target(target_str)
                    .with_collector(CollectorId::Discovery)
                    .with_page(&url),
                DiagnosticEventPayload::CollectionProgress {
                    collector: CollectorId::Discovery,
                    completed_units: completed_pages,
                    total_units: Some(max_pages),
                    detail: format!(
                        "analysed {analysed_pages} · failed {failed_pages} · {} · {url}",
                        status_label(status)
                    ),
                },
            );
        }
        crate::discovery::CrawlProgressEvent::InternalError { message } => {
            sink.emit(
                EventContext::new()
                    .with_target(target_str)
                    .with_collector(CollectorId::Discovery),
                DiagnosticEventPayload::RunPartiallyCompleted { reason: message },
            );
        }
    };
    crate::orchestration::execute_scan_observed(request, &observer, cancel).await
}

/// Reports every page the crawl discovered, with the status it ended in.
fn emit_crawled_pages(
    target_str: &str,
    crawl: &crate::discovery::CrawlSummary,
    sink: &DiagnosticEventSink,
) {
    for page in &crawl.pages {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_page(page.url.as_str()),
            DiagnosticEventPayload::TargetDiscovered {
                url: page.url.as_str().to_owned(),
                source: String::from("crawl"),
                depth: page.depth,
                status: status_label(page.status).to_owned(),
            },
        );
    }
}

/// Reports that the crawl finished, with the limitations it actually reached.
///
/// The HTTP collector is closed here because the crawl owns the acquisition phase: leaving it
/// `Running` after the run completes would claim work that is no longer happening.
pub(super) fn emit_crawl_completion(
    target_str: &str,
    crawl: &crate::discovery::CrawlSummary,
    sink: &DiagnosticEventSink,
) {
    let mut warnings = Vec::new();
    if !crawl.coverage.complete {
        warnings.push(format!(
            "{} of {} discovered URLs were not acquired within the crawl budget",
            crawl
                .coverage
                .discovered_urls
                .saturating_sub(crawl.coverage.analysed_urls),
            crawl.coverage.discovered_urls
        ));
    }
    if crawl.coverage.robots_blocked_urls > 0 {
        warnings.push(format!(
            "{} URL(s) excluded by robots.txt",
            crawl.coverage.robots_blocked_urls
        ));
    }
    for collector in [CollectorId::Http, CollectorId::Discovery] {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(collector),
            DiagnosticEventPayload::CollectionCompleted {
                collector,
                partial: !crawl.coverage.complete,
                warnings: warnings.clone(),
            },
        );
    }
    if target_str.starts_with("http://") {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_collector(CollectorId::Tls),
            DiagnosticEventPayload::CollectionSkipped {
                collector: CollectorId::Tls,
                reason: String::from("N/A (HTTP target)"),
            },
        );
    }
}

/// Persists a completed crawl within the audit deadline, reporting a failed write instead of
/// hiding it.
pub(super) async fn store_crawl_evidence(
    store_path: &std::path::Path,
    run_id: &str,
    application: &str,
    crawl: &crate::discovery::CrawlSummary,
    assessment: &crate::analysis::assessment::QualityAssessment,
    deadline: tokio::time::Instant,
    sink: &DiagnosticEventSink,
) -> Result<(), TuiError> {
    let recorded_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let stored = Box::pin(crate::orchestration::persist_crawl_run(
        store_path,
        run_id,
        application,
        crawl,
        recorded_at,
        // The workbench evaluates no acceptance policy, so none is recorded.
        Some(crate::evidence_store::RunVerdicts {
            assessment,
            acceptance: None,
        }),
        Some(deadline),
    ))
    .await;
    stored.map_err(|source| {
        let error = TuiError::EvidenceNotStored {
            path: store_path.to_path_buf(),
            source,
        };
        sink.emit(
            EventContext::new().with_target(application),
            DiagnosticEventPayload::Warning {
                message: error.to_string(),
            },
        );
        error
    })
}

/// Identifies one reconnaissance run by wall-clock instant, so two runs cannot collide.
pub(super) fn crawl_run_id() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("tui-scan-{}-{:09}", now.as_secs(), now.subsec_nanos())
}

/// Everything a reconnaissance crawl needs, bundled so the run signature stays readable.
pub(super) struct CrawlRequest {
    /// Validated seed target.
    pub(super) target: AuditTarget,
    /// Seed as entered, used for event context and artefact identity.
    pub(super) target_str: String,
    /// Page bound requested by the operator.
    pub(super) max_pages: usize,
    /// Depth bound requested by the operator.
    pub(super) max_depth: usize,
    /// Directory holding the evidence store.
    pub(super) evidence_dir: std::path::PathBuf,
    /// Target validation policy.
    pub(super) policy: TargetPolicy,
    /// Execution budget for the run.
    pub(super) budget: ExecutionBudget,
    /// Whether to run a bounded headless browser sample over discovered pages.
    pub(super) enable_browser: bool,
}

pub(super) async fn run_reconnaissance_crawl(
    request: CrawlRequest,
    start: Instant,
    cancel: &watch::Receiver<bool>,
    sink: &DiagnosticEventSink,
) -> Result<DiagnosticArtefacts, TuiError> {
    let CrawlRequest {
        target,
        target_str,
        max_pages,
        max_depth,
        evidence_dir,
        policy,
        budget,
        enable_browser,
    } = request;
    if *cancel.borrow() {
        return Err(TuiError::Cancelled { stage: "crawl" });
    }
    sink.emit(
        EventContext::new()
            .with_target(&target_str)
            .with_collector(CollectorId::Http),
        DiagnosticEventPayload::CollectionStarted {
            collector: CollectorId::Http,
        },
    );
    // The workbench runs the same scan as `nzw scan`: shared deadline, conditional-request
    // cache, crawl checkpoint and the optional browser sample.
    let scan_request = crate::orchestration::ScanExecutionRequest {
        target,
        crawl_budget: crate::discovery::CrawlBudget {
            max_pages: max_pages.max(1),
            max_depth,
            max_duration: budget.audit_timeout,
        },
        exec_budget: budget,
        policy,
        strategy: crate::discovery::CrawlStrategy::Http,
        rule_selection: crate::analysis::RuleSelection::default(),
        use_cache: true,
        auto_instruments: false,
        browser_sample: if enable_browser { 3 } else { 0 },
        check_external: false,
        evidence_dir: evidence_dir.clone(),
    };
    let signal = crate::cancellation::CancellationSignal::from_receiver(cancel.clone());
    let scan = Box::pin(scan_with_progress(
        &scan_request,
        &target_str,
        sink,
        &signal,
    ))
    .await;
    if scan.cancelled {
        // The crawl checkpoint was saved by the engine, so a later crawl can resume. The
        // partial summary is not recorded as a finished run.
        return Err(TuiError::Cancelled { stage: "crawl" });
    }
    let audit_deadline = scan.audit_deadline;
    let crawl = scan.summary;
    let assessment = scan.quality_assessment;

    emit_crawled_pages(&target_str, &crawl, sink);
    emit_crawl_completion(&target_str, &crawl, sink);

    let store_path = evidence_dir.join("evidence.db");
    let run_id = crawl_run_id();
    let stored = store_crawl_evidence(
        &store_path,
        &run_id,
        &target_str,
        &crawl,
        &assessment,
        audit_deadline,
        sink,
    )
    .await;

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let summary = format!(
        "Reconnaissance crawl analysed {} of {} discovered URLs, {} systemic clusters, in {elapsed_ms} ms",
        crawl.coverage.analysed_urls,
        crawl.coverage.discovered_urls,
        crawl.systemic_issues.len()
    );
    let completion = match &stored {
        Ok(()) => DiagnosticEventPayload::RunCompleted { summary },
        Err(error) => DiagnosticEventPayload::RunPartiallyCompleted {
            reason: format!("{summary}, but the evidence was not retained: {error}"),
        },
    };
    sink.emit(EventContext::new().with_target(&target_str), completion);

    Ok(DiagnosticArtefacts {
        target: target_str,
        mode: DiagnosticRunMode::ReconnaissanceCrawl,
        snapshot: None,
        audit_report: None,
        investigation_report: None,
        patrol_report: None,
        crawl_summary: Some(crawl),
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms,
    })
}
