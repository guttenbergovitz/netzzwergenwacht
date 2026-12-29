//! Visual artefacts, service workers, TLS and CAA.

use crate::domain::{
    CollectorOutcome, EvidenceRef, EvidenceSnapshot, EvidenceSource,
    ServiceWorkerLifecycleEvidence, TlsAndCaaDiagnostics, TlsEvidence,
};
use serde::Serialize;

use super::EvidenceQueryStatus;
use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;
use super::structure::VisualArtefactsQueryPage;

/// Queries the viewport screenshot SHA-256 digest and landmark region coverage from [`EvidenceSnapshot`].
#[must_use]
pub fn query_visual_artefacts(snapshot: &EvidenceSnapshot) -> VisualArtefactsQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return VisualArtefactsQueryPage {
                status,
                artefacts: None,
            };
        }
    };
    let Some(artefacts) = browser.visual_artefacts.as_ref() else {
        return VisualArtefactsQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "visual artifacts evidence was not captured".to_owned(),
            },
            artefacts: None,
        };
    };
    VisualArtefactsQueryPage {
        status,
        artefacts: Some(artefacts),
    }
}

pub(crate) fn visual_artefacts_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "visual artifacts unavailable".to_owned();
    };
    let page = query_visual_artefacts(snapshot);
    serialize_prompt_context(&page, "visual artifacts unavailable")
}

pub(crate) fn cited_visual_artefact_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_visual_artefacts(snapshot);
    let Some(v) = page.artefacts else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "visual-artifacts:retained_rect_coverage_milli={}:landmarks={}",
            v.above_fold_retained_element_coverage_milli
                .map_or_else(|| "unobserved".to_owned(), |milli| milli.to_string()),
            v.landmarks.len()
        ),
    )]
}

/// Offline view over [`crate::domain::BrowserEvidence::service_worker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceWorkerQueryPage<'a> {
    /// Availability status of the service worker lifecycle collector.
    pub status: EvidenceQueryStatus,
    /// Captured Service Worker, Cache Storage, and manifest lifecycle evidence, if available.
    pub lifecycle: Option<&'a ServiceWorkerLifecycleEvidence>,
}

/// Queries Service Worker registration, Cache Storage, and manifest lifecycle from [`EvidenceSnapshot`].
#[must_use]
pub fn query_service_worker_lifecycle(snapshot: &EvidenceSnapshot) -> ServiceWorkerQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return ServiceWorkerQueryPage {
                status,
                lifecycle: None,
            };
        }
    };
    let Some(lifecycle) = browser.service_worker.as_ref() else {
        return ServiceWorkerQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "service worker lifecycle evidence was not captured".to_owned(),
            },
            lifecycle: None,
        };
    };
    ServiceWorkerQueryPage {
        status,
        lifecycle: Some(lifecycle),
    }
}

/// Alias for [`query_service_worker_lifecycle`].
#[must_use]
pub fn query_service_workers(snapshot: &EvidenceSnapshot) -> ServiceWorkerQueryPage<'_> {
    query_service_worker_lifecycle(snapshot)
}

pub(crate) fn service_worker_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "service worker lifecycle unavailable".to_owned();
    };
    let page = query_service_worker_lifecycle(snapshot);
    serialize_prompt_context(&page, "service worker lifecycle unavailable")
}

pub(crate) fn cited_service_worker_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_service_worker_lifecycle(snapshot);
    let Some(sw) = page.lifecycle else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "service-worker:state={:?}:controlled={}:caches={}",
            sw.registration_state, sw.page_controlled, sw.cache_storage_bucket_count
        ),
    )]
}

/// Offline view over [`crate::domain::BrowserEvidence::tls_and_caa`] and [`EvidenceSnapshot::tls`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsAndCaaQueryPage<'a> {
    /// Availability status of the TLS and CAA diagnostics.
    pub status: EvidenceQueryStatus,
    /// Handshake TLS certificate evidence from Level 1 collection, if captured.
    pub handshake_tls: Option<&'a TlsEvidence>,
    /// Extended browser security state, CT compliance, SAN, and DNS CAA diagnostics, if captured.
    pub diagnostics: Option<&'a TlsAndCaaDiagnostics>,
}

/// Queries combined TLS certificate, CT compliance, and DNS CAA diagnostics from [`EvidenceSnapshot`].
#[must_use]
pub fn query_tls_and_caa(snapshot: &EvidenceSnapshot) -> TlsAndCaaQueryPage<'_> {
    let handshake_tls = match &snapshot.tls {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => Some(data),
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    };
    let browser_diag = match &snapshot.browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            data.tls_and_caa.as_ref()
        }
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    };

    if handshake_tls.is_none() && browser_diag.is_none() {
        let status = match &snapshot.tls {
            CollectorOutcome::Failed { error } => EvidenceQueryStatus::Failed {
                error: error.clone(),
            },
            CollectorOutcome::Unavailable { reason } => EvidenceQueryStatus::Unavailable {
                reason: reason.clone(),
            },
            CollectorOutcome::Skipped { reason } => EvidenceQueryStatus::Skipped {
                reason: reason.clone(),
            },
            _ => EvidenceQueryStatus::Unavailable {
                reason: "TLS and CAA diagnostics were not captured".to_owned(),
            },
        };
        return TlsAndCaaQueryPage {
            status,
            handshake_tls: None,
            diagnostics: None,
        };
    }

    TlsAndCaaQueryPage {
        status: EvidenceQueryStatus::Captured,
        handshake_tls,
        diagnostics: browser_diag,
    }
}

pub(crate) fn tls_and_caa_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "TLS and CAA diagnostics unavailable".to_owned();
    };
    let page = query_tls_and_caa(snapshot);
    serialize_prompt_context(&page, "TLS and CAA diagnostics unavailable")
}

pub(crate) fn cited_tls_and_caa_refs(snapshot: &EvidenceSnapshot, cited: bool) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_tls_and_caa(snapshot);
    if let Some(tls) = page.handshake_tls {
        return vec![EvidenceRef::new(
            EvidenceSource::TlsCertificate,
            format!(
                "tls-caa:days_until_expiry={}:san_count={}:caa_records={}",
                tls.days_until_expiry,
                tls.san_entries.len(),
                tls.caa_records.len()
            ),
        )];
    }
    if let Some(diag) = page.diagnostics {
        return vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            format!(
                "tls-caa:security_state={:?}:caa_records={}",
                diag.browser_security_state,
                diag.caa_records.len()
            ),
        )];
    }
    Vec::new()
}
