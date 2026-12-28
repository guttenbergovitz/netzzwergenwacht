//! Stable text labels for persisted enumerations.

use crate::discovery::{
    PageCrawlStatus, PageType, ResourceKind, ResourceStatus, RobotsOutcome, SystemicClassification,
};
use crate::domain::{Confidence, EvidenceSource, Severity};

pub(super) const fn robots_label(outcome: RobotsOutcome) -> &'static str {
    match outcome {
        RobotsOutcome::Observed => "observed",
        RobotsOutcome::Absent => "absent",
        RobotsOutcome::Unavailable => "unavailable",
    }
}

pub(super) fn robots_from_label(label: &str) -> Option<RobotsOutcome> {
    match label {
        "observed" => Some(RobotsOutcome::Observed),
        "absent" => Some(RobotsOutcome::Absent),
        "unavailable" => Some(RobotsOutcome::Unavailable),
        _ => None,
    }
}

pub(super) const fn systemic_label(classification: SystemicClassification) -> &'static str {
    match classification {
        SystemicClassification::RepeatedRuleOccurrence => "repeated_rule_occurrence",
        SystemicClassification::SuspectedSharedTemplate => "suspected_shared_template",
        SystemicClassification::SuspectedCommonConfiguration => "suspected_common_configuration",
        SystemicClassification::VerifiedCommonCause => "verified_common_cause",
    }
}

pub(super) const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub(super) fn severity_from_label(label: &str) -> Option<Severity> {
    match label {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

pub(super) const fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

pub(super) fn confidence_from_label(label: &str) -> Option<Confidence> {
    match label {
        "low" => Some(Confidence::Low),
        "medium" => Some(Confidence::Medium),
        "high" => Some(Confidence::High),
        _ => None,
    }
}

/// Records the collector that produced a finding's evidence.
///
/// The labels are the `serde` names of [`EvidenceSource`], so a stored reference and a reference
/// produced in memory agree on their spelling rather than on a second private vocabulary.
pub(super) const fn evidence_source_label(source: EvidenceSource) -> &'static str {
    match source {
        EvidenceSource::HttpStatus => "http_status",
        EvidenceSource::HttpFinalUrl => "http_final_url",
        EvidenceSource::HttpRedirectChain => "http_redirect_chain",
        EvidenceSource::HttpHeaders => "http_headers",
        EvidenceSource::HttpTiming => "http_timing",
        EvidenceSource::HttpBody => "http_body",
        EvidenceSource::TlsCertificate => "tls_certificate",
        EvidenceSource::BrowserRuntime => "browser_runtime",
        EvidenceSource::LighthouseReport => "lighthouse_report",
        EvidenceSource::AxeReport => "axe_report",
        EvidenceSource::VisualLayout => "visual_layout",
        EvidenceSource::ProbeExchange => "probe_exchange",
    }
}

pub(super) fn evidence_source_from_label(label: &str) -> Option<EvidenceSource> {
    match label {
        "http_status" => Some(EvidenceSource::HttpStatus),
        "http_final_url" => Some(EvidenceSource::HttpFinalUrl),
        "http_redirect_chain" => Some(EvidenceSource::HttpRedirectChain),
        "http_headers" => Some(EvidenceSource::HttpHeaders),
        "http_timing" => Some(EvidenceSource::HttpTiming),
        "http_body" => Some(EvidenceSource::HttpBody),
        "tls_certificate" => Some(EvidenceSource::TlsCertificate),
        "browser_runtime" => Some(EvidenceSource::BrowserRuntime),
        "lighthouse_report" => Some(EvidenceSource::LighthouseReport),
        "axe_report" => Some(EvidenceSource::AxeReport),
        "visual_layout" => Some(EvidenceSource::VisualLayout),
        "probe_exchange" => Some(EvidenceSource::ProbeExchange),
        _ => None,
    }
}

pub(super) const fn page_type_label(page_type: PageType) -> &'static str {
    match page_type {
        PageType::Homepage => "homepage",
        PageType::Auth => "auth",
        PageType::Legal => "legal",
        PageType::Contact => "contact",
        PageType::Support => "support",
        PageType::Form => "form",
        PageType::Article => "article",
        PageType::Listing => "listing",
        PageType::Unknown => "unknown",
    }
}

pub(super) fn page_type_from_label(label: &str) -> Option<PageType> {
    match label {
        "homepage" => Some(PageType::Homepage),
        "auth" => Some(PageType::Auth),
        "legal" => Some(PageType::Legal),
        "contact" => Some(PageType::Contact),
        "support" => Some(PageType::Support),
        "form" => Some(PageType::Form),
        "article" => Some(PageType::Article),
        "listing" => Some(PageType::Listing),
        "unknown" => Some(PageType::Unknown),
        _ => None,
    }
}

pub(super) const fn page_status_label(status: PageCrawlStatus) -> &'static str {
    match status {
        PageCrawlStatus::Investigated => "investigated",
        PageCrawlStatus::PartiallyInvestigated => "partially_investigated",
        PageCrawlStatus::ReusedEvidence => "reused_evidence",
        PageCrawlStatus::SkippedBudget => "skipped_budget",
        PageCrawlStatus::Excluded => "excluded",
        PageCrawlStatus::Unreachable => "unreachable",
        PageCrawlStatus::Unknown => "unknown",
    }
}

pub(super) fn page_status_from_label(label: &str) -> Option<PageCrawlStatus> {
    match label {
        "investigated" => Some(PageCrawlStatus::Investigated),
        "partially_investigated" => Some(PageCrawlStatus::PartiallyInvestigated),
        "reused_evidence" => Some(PageCrawlStatus::ReusedEvidence),
        "skipped_budget" => Some(PageCrawlStatus::SkippedBudget),
        "excluded" => Some(PageCrawlStatus::Excluded),
        "unreachable" => Some(PageCrawlStatus::Unreachable),
        "unknown" => Some(PageCrawlStatus::Unknown),
        _ => None,
    }
}

pub(super) const fn resource_kind_label(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Script => "script",
        ResourceKind::Stylesheet => "stylesheet",
        ResourceKind::Image => "image",
        ResourceKind::Font => "font",
        ResourceKind::Manifest => "manifest",
    }
}

pub(super) fn resource_kind_from_label(label: &str) -> Option<ResourceKind> {
    match label {
        "script" => Some(ResourceKind::Script),
        "stylesheet" => Some(ResourceKind::Stylesheet),
        "image" => Some(ResourceKind::Image),
        "font" => Some(ResourceKind::Font),
        "manifest" => Some(ResourceKind::Manifest),
        _ => None,
    }
}

pub(super) const fn resource_status_label(status: ResourceStatus) -> &'static str {
    match status {
        ResourceStatus::Fetched => "fetched",
        ResourceStatus::Failed => "failed",
        ResourceStatus::SkippedBudget => "skipped_budget",
    }
}

pub(super) fn resource_status_from_label(label: &str) -> Option<ResourceStatus> {
    match label {
        "fetched" => Some(ResourceStatus::Fetched),
        "failed" => Some(ResourceStatus::Failed),
        "skipped_budget" => Some(ResourceStatus::SkippedBudget),
        _ => None,
    }
}
