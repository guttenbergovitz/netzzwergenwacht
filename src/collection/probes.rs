//! Origin-level probes: soft-404 baseline, well-known paths and archive indexing.

use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, TargetPolicy};
use url::Url;

use super::crawl_cache::CrawlHttpCache;
use super::{ArchiveIndexingEvidence, execute_bounded_get, probe_soft_404_baseline};

/// Default well-known origin paths inspected by [`ProbeCollector`].
pub const DEFAULT_WELL_KNOWN_PROBE_PATHS: &[&str] = &[
    "/.well-known/security.txt",
    "/llms.txt",
    "/humans.txt",
    "/ads.txt",
    "/.well-known/assetlinks.json",
];

/// Captured response metadata for a single well-known origin path probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WellKnownProbeObservation {
    /// Final resolved URL after redirects.
    pub final_url: String,
    /// HTTP status code returned by the origin.
    pub status_code: u16,
    /// `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Observed response body byte length.
    pub body_bytes: usize,
    /// Bounded UTF-8 preview (up to 4096 bytes) for downstream deterministic checks.
    pub body_preview: String,
}

/// Outcome for one path probed by [`ProbeCollector`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WellKnownPathProbe {
    /// Origin-relative path probed (for example `"/.well-known/security.txt"`).
    pub path: String,
    /// Explicit probe outcome (`Captured`, `Failed`, or `Skipped`).
    pub outcome: CollectorOutcome<WellKnownProbeObservation>,
}

/// Aggregated origin-level probe evidence (custom-404 baseline + well-known files).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OriginProbes {
    /// Normalised origin URL (`scheme://host[:port]`).
    pub origin: String,
    /// Random-URL baseline + confirmation re-fetch used for soft-404 verification.
    pub soft_404_baseline: Option<crate::analysis::network::Soft404Baseline>,
    /// Bounded well-known path probe outcomes.
    pub well_known: Vec<WellKnownPathProbe>,
    /// Optional content-negotiation probe sending `Accept: text/markdown` to the origin root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown_response: Option<CollectorOutcome<WellKnownProbeObservation>>,
}

/// Bounded origin probe collector enforcing request-count and payload-size caps.
#[derive(Debug, Clone, Copy)]
pub struct ProbeCollector {
    /// Maximum number of well-known paths probed per origin.
    pub max_well_known_probes: usize,
    /// Maximum response bytes retained in [`WellKnownProbeObservation::body_preview`].
    pub max_preview_bytes: usize,
}

/// Where the HTTP client for one request comes from.
#[derive(Clone, Copy)]
pub(super) enum ClientSource<'a> {
    /// A dedicated client, as used by single-page collection.
    Fresh,
    /// A dedicated client configured with an explicit `User-Agent` header.
    FreshWithUserAgent(&'a str),
    /// A dedicated client sending an explicit `Accept` header (for content negotiation probes).
    FreshWithAccept(&'a str),
    /// A client reused for the crawl, keyed by host and pinned address set.
    Cached(&'a CrawlHttpCache),
}

/// Opt-in check (`such.ax.archive_indexing`) querying a Wayback-compatible CDX endpoint
/// for archived captures of `target_url`.
///
/// Returns [`CollectorOutcome::Skipped`] when `cdx_endpoint` is `None` (default local-first mode).
pub async fn check_archive_indexing(
    target_url: &str,
    cdx_endpoint: Option<&str>,
    budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> CollectorOutcome<ArchiveIndexingEvidence> {
    let Some(endpoint) = cdx_endpoint.map(str::trim).filter(|s| !s.is_empty()) else {
        return CollectorOutcome::Skipped {
            reason: "archive-indexing opt-in endpoint not configured".to_owned(),
        };
    };

    let Ok(mut cdx_url) = Url::parse(endpoint) else {
        return CollectorOutcome::Failed {
            error: "invalid CDX endpoint URL".to_owned(),
        };
    };
    cdx_url
        .query_pairs_mut()
        .append_pair("url", target_url)
        .append_pair("output", "json")
        .append_pair("limit", "5");

    let Ok(cdx_target) = AuditTarget::parse(cdx_url.as_str(), policy) else {
        return CollectorOutcome::Skipped {
            reason: "CDX endpoint blocked by target policy".to_owned(),
        };
    };

    match tokio::time::timeout(
        budget.http_timeout,
        execute_bounded_get(&cdx_target, budget, policy, ClientSource::Fresh),
    )
    .await
    {
        Ok(Ok((http, _))) if http.status_code == 200 => {
            let parsed: Vec<Vec<String>> =
                serde_json::from_str(&http.body_text).unwrap_or_default();
            // Wayback CDX JSON includes a header row at index 0.
            let rows = parsed.len().saturating_sub(1);
            let latest_timestamp = parsed
                .last()
                .filter(|_| parsed.len() > 1)
                .and_then(|row| row.get(1).cloned());
            CollectorOutcome::Captured {
                data: ArchiveIndexingEvidence {
                    queried_url: target_url.to_owned(),
                    snapshot_count: rows,
                    latest_timestamp,
                },
            }
        }
        Ok(Ok((http, _))) => CollectorOutcome::Failed {
            error: format!("CDX endpoint returned HTTP {}", http.status_code),
        },
        Ok(Err(err)) => CollectorOutcome::Failed { error: err.error },
        Err(_) => CollectorOutcome::Failed {
            error: format!(
                "CDX lookup timed out after {} ms",
                budget.http_timeout.as_millis()
            ),
        },
    }
}

impl Default for ProbeCollector {
    fn default() -> Self {
        Self {
            max_well_known_probes: 8,
            max_preview_bytes: 4_096,
        }
    }
}

impl ProbeCollector {
    /// Collects [`OriginProbes`] for `origin_target` within `budget` and `policy`.
    pub async fn collect_origin_probes(
        &self,
        origin_target: &AuditTarget,
        policy: TargetPolicy,
        budget: &ExecutionBudget,
        paths: &[&str],
    ) -> OriginProbes {
        let soft_404_baseline = probe_soft_404_baseline(origin_target, policy, budget).await;
        self.collect_origin_probes_with_baseline(
            origin_target,
            policy,
            budget,
            paths,
            soft_404_baseline,
        )
        .await
    }

    /// Collects [`OriginProbes`] reusing a caller-supplied `soft_404_baseline` so crawls that
    /// already probed before page analysis do not repeat the random-URL request.
    pub async fn collect_origin_probes_with_baseline(
        &self,
        origin_target: &AuditTarget,
        policy: TargetPolicy,
        budget: &ExecutionBudget,
        paths: &[&str],
        soft_404_baseline: Option<crate::analysis::network::Soft404Baseline>,
    ) -> OriginProbes {
        let origin = Url::parse(origin_target.as_str()).map_or_else(
            |_| origin_target.as_str().to_owned(),
            |u| u.origin().ascii_serialization(),
        );

        let effective_paths: &[&str] = if paths.is_empty() {
            DEFAULT_WELL_KNOWN_PROBE_PATHS
        } else {
            paths
        };

        let mut well_known = Vec::new();
        for (idx, &raw_path) in effective_paths.iter().enumerate() {
            if idx >= self.max_well_known_probes {
                well_known.push(WellKnownPathProbe {
                    path: raw_path.to_owned(),
                    outcome: CollectorOutcome::Skipped {
                        reason: format!(
                            "probe skipped at max_well_known_probes={} budget",
                            self.max_well_known_probes
                        ),
                    },
                });
                continue;
            }
            let outcome = self
                .probe_single_path(origin_target, raw_path, policy, budget)
                .await;
            well_known.push(WellKnownPathProbe {
                path: raw_path.to_owned(),
                outcome,
            });
        }

        let markdown_response = Some(
            self.probe_markdown_response(origin_target, policy, budget)
                .await,
        );

        OriginProbes {
            origin,
            soft_404_baseline,
            well_known,
            markdown_response,
        }
    }

    async fn probe_markdown_response(
        &self,
        origin_target: &AuditTarget,
        policy: TargetPolicy,
        budget: &ExecutionBudget,
    ) -> CollectorOutcome<WellKnownProbeObservation> {
        let Ok(mut root_url) = Url::parse(origin_target.as_str()) else {
            return CollectorOutcome::Failed {
                error: "invalid origin URL".to_owned(),
            };
        };
        root_url.set_path("/");
        root_url.set_query(None);
        root_url.set_fragment(None);
        let Ok(root_target) = AuditTarget::parse(root_url.as_str(), policy) else {
            return CollectorOutcome::Skipped {
                reason: "markdown probe URL blocked by target policy".to_owned(),
            };
        };
        self.run_probe_request(
            origin_target,
            &root_target,
            policy,
            budget,
            ClientSource::FreshWithAccept("text/markdown"),
            "markdown negotiation probe redirected cross-origin or downgraded scheme",
        )
        .await
    }

    async fn run_probe_request(
        &self,
        origin_target: &AuditTarget,
        probe_target: &AuditTarget,
        policy: TargetPolicy,
        budget: &ExecutionBudget,
        source: ClientSource<'_>,
        cross_origin_reason: &'static str,
    ) -> CollectorOutcome<WellKnownProbeObservation> {
        match tokio::time::timeout(
            budget.http_timeout,
            execute_bounded_get(probe_target, budget, policy, source),
        )
        .await
        {
            Ok(Ok((http, _))) => {
                let final_in_scope =
                    AuditTarget::parse(&http.final_url, policy).is_ok_and(|final_target| {
                        crate::discovery::is_canonical_origin_alias(origin_target, &final_target)
                    });
                if !final_in_scope {
                    return CollectorOutcome::Skipped {
                        reason: cross_origin_reason.to_owned(),
                    };
                }
                let content_type = http
                    .headers
                    .iter()
                    .find(|h| h.name == "content-type")
                    .map(|h| h.value.clone());
                let body_preview: String = http
                    .body_text
                    .chars()
                    .take(self.max_preview_bytes)
                    .collect();
                CollectorOutcome::Captured {
                    data: WellKnownProbeObservation {
                        final_url: http.final_url,
                        status_code: http.status_code,
                        content_type,
                        body_bytes: http.body_bytes,
                        body_preview,
                    },
                }
            }
            Ok(Err(err)) => CollectorOutcome::Failed { error: err.error },
            Err(_) => CollectorOutcome::Failed {
                error: format!(
                    "probe timed out after {} ms",
                    budget.http_timeout.as_millis()
                ),
            },
        }
    }

    pub(super) async fn probe_single_path(
        &self,
        origin_target: &AuditTarget,
        raw_path: &str,
        policy: TargetPolicy,
        budget: &ExecutionBudget,
    ) -> CollectorOutcome<WellKnownProbeObservation> {
        let Ok(mut probe_url) = Url::parse(origin_target.as_str()) else {
            return CollectorOutcome::Failed {
                error: "invalid origin URL".to_owned(),
            };
        };
        let normalised_path = if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };
        probe_url.set_path(&normalised_path);
        probe_url.set_query(None);
        probe_url.set_fragment(None);

        let Ok(probe_target) = AuditTarget::parse(probe_url.as_str(), policy) else {
            return CollectorOutcome::Skipped {
                reason: "probe URL blocked by target policy".to_owned(),
            };
        };

        self.run_probe_request(
            origin_target,
            &probe_target,
            policy,
            budget,
            ClientSource::Fresh,
            "well-known probe redirected cross-origin or downgraded scheme",
        )
        .await
    }
}
