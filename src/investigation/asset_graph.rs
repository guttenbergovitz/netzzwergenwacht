//! Cross-run Asset Graph and cross-graph `targets_asset` anchors (ADR 0065).
//!
//! Clean-room MIT implementation modelling externally observable application
//! topology separately from immutable `EvidenceSnapshot` payloads and per-mission
//! [`super::lineage::LineageGraph`] state. Zero code is copied from `AGPL-3.0`
//! projects.
//!
//! # Invariants
//!
//! - **Single-writer authority**: untrusted model calls may never insert or
//!   retire factual asset nodes or edges.
//! - **Honest partial coverage**: absence from a partial crawl marks an asset
//!   [`AssetObservationState::UnseenInLatest`]; it never deletes the row or
//!   marks it [`AssetObservationState::RetiredByEvidence`].
//! - **Secret hygiene**: `http(s)` canonical keys are redacted via
//!   [`redacted_url`] before insertion.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::lineage::LineageWriteAuthority;
use crate::discovery::CrawlSummary;
use crate::domain::redacted_url;

/// Typed node kinds in the cross-run Asset Graph (ADR 0065).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetNodeKind {
    /// Canonical scheme+host+port origin.
    Origin,
    /// Hostname within an origin.
    Host,
    /// Normalised route template or path pattern.
    RoutePattern,
    /// Concrete externally observable page or API endpoint.
    Endpoint,
    /// Shared template or component cluster.
    TemplateCluster,
    /// Shared static asset (script, stylesheet, image, font, document).
    SharedAsset,
    /// Observable authentication or session boundary.
    AuthBoundary,
    /// Third-party origin or external dependency.
    ExternalDependency,
}

/// Observation state of an asset across runs (ADR 0065).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetObservationState {
    /// Observed in the latest run covering this scope.
    Active,
    /// Previously seen, not observed in the latest run (never deleted on partial coverage).
    UnseenInLatest,
    /// Explicitly retired with complete-coverage evidence.
    RetiredByEvidence,
}

/// Minimal structural edge vocabulary for the Asset Graph (ADR 0065).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetEdgeKind {
    /// `origin | host` -> `host | endpoint | route_pattern | auth_boundary`.
    Serves,
    /// `route_pattern | host` -> `endpoint`.
    RoutesTo,
    /// `endpoint` -> `endpoint | external_dependency | auth_boundary`.
    LinksTo,
    /// `endpoint | template_cluster | shared_asset` -> `shared_asset | external_dependency`.
    DependsOn,
    /// `endpoint` -> `template_cluster`.
    RenderedBy,
    /// `endpoint | route_pattern` -> `auth_boundary`.
    ProtectedBy,
    /// `endpoint | shared_asset` -> `endpoint | external_dependency`.
    Calls,
}

/// Node in the persistent cross-run Asset Graph (never stores raw bodies or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetNode {
    /// Deterministic opaque node identifier scoped to `(application, kind, key)`.
    pub node_id: String,
    /// Application identifier owning this topology.
    pub application: String,
    /// Node category.
    pub kind: AssetNodeKind,
    /// Current observation state.
    pub state: AssetObservationState,
    /// Redacted canonical key (for example origin, route pattern or URL).
    pub canonical_key: String,
    /// First run ID that observed this asset.
    pub first_seen_run_id: String,
    /// Most recent run ID that observed this asset.
    pub last_seen_run_id: String,
    /// Optional retained snapshot identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_snapshot_id: Option<String>,
    /// Optional SHA-256 content hash of the latest observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// Last update timestamp (Unix seconds).
    pub updated_at_unix_secs: u64,
}

/// Directed structural edge between two [`AssetNode`] records.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssetEdge {
    /// Source node ID.
    pub from_node_id: String,
    /// Target node ID.
    pub to_node_id: String,
    /// Structural relationship kind.
    pub kind: AssetEdgeKind,
    /// Most recent run ID that observed this edge.
    pub last_seen_run_id: String,
}

/// Cross-graph `targets_asset` anchor linking a [`super::lineage::LineageNode`] to an [`AssetNode`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TargetAssetLink {
    /// Lineage node ID (for example `acquisition_intent`, `hypothesis` or `finding`).
    pub lineage_node_id: String,
    /// Target asset node ID.
    pub asset_node_id: String,
    /// Mission identifier scoping this anchor.
    pub mission_id: String,
}

/// Bounded read-only summary of an [`AssetGraph`] suitable for nonce-framed planner prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetOverview {
    /// Total number of nodes retained.
    pub total_nodes: usize,
    /// Total number of structural edges retained.
    pub total_edges: usize,
    /// Node counts keyed by kind label.
    pub counts_by_kind: BTreeMap<String, usize>,
    /// Node counts keyed by observation state label.
    pub counts_by_state: BTreeMap<String, usize>,
    /// Bounded list of highest-priority uncovered or unseen assets.
    pub coverage_gaps: Vec<CoverageGap>,
}

/// Single uncovered or stale asset reported to planners and operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    /// Asset node identifier.
    pub node_id: String,
    /// Node kind.
    pub kind: AssetNodeKind,
    /// Current observation state.
    pub state: AssetObservationState,
    /// Redacted canonical key.
    pub canonical_key: String,
    /// Factual reason explaining the gap (`unseen_in_latest` or `no_lineage_target`).
    pub reason: String,
    /// Deterministic priority score (higher = inspect sooner: auth boundaries, protected
    /// routes, sensitive paths, high fan-in, unseen assets).
    #[serde(default)]
    pub priority_score: u32,
}

/// Transitive dependency impact computed backwards across [`AssetGraph`] edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadius {
    /// Root asset node whose failure or defect is analysed.
    pub root_node_id: String,
    /// Count of distinct upstream nodes transitively reaching `root_node_id`.
    pub affected_nodes: usize,
    /// Subset of `affected_nodes` whose kind is [`AssetNodeKind::Endpoint`].
    pub affected_endpoints: usize,
    /// Bounded deterministic sample of affected node IDs.
    pub sample_node_ids: Vec<String>,
}

/// Validation and authority errors for [`AssetGraph`] mutations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssetGraphError {
    /// Untrusted model attempted to write factual topology directly.
    #[error("model write authority cannot mutate factual AssetGraph nodes or edges")]
    ModelWriteForbidden,
    /// Edge kind is invalid for the source and target node kinds.
    #[error("invalid AssetGraph edge `{kind:?}` from `{from_kind:?}` to `{to_kind:?}`")]
    InvalidEdgeEndpoints {
        /// Rejected edge kind.
        kind: AssetEdgeKind,
        /// Source node kind.
        from_kind: AssetNodeKind,
        /// Target node kind.
        to_kind: AssetNodeKind,
    },
    /// Referenced node does not exist in this graph.
    #[error("AssetGraph node `{node_id}` not found")]
    MissingNode {
        /// Missing node identifier.
        node_id: String,
    },
    /// Canonical key was empty or whitespace-only.
    #[error("AssetGraph canonical_key must not be empty")]
    EmptyCanonicalKey,
    /// Retiring an asset requires complete coverage evidence.
    #[error("cannot retire AssetGraph node `{node_id}` without complete coverage evidence")]
    CannotRetireOnPartialCoverage {
        /// Asset node identifier.
        node_id: String,
    },
}

/// Checks whether `(kind, from_kind, to_kind)` is a valid structural edge per ADR 0065.
#[must_use]
pub const fn is_valid_asset_edge(
    kind: AssetEdgeKind,
    from_kind: AssetNodeKind,
    to_kind: AssetNodeKind,
) -> bool {
    match kind {
        AssetEdgeKind::Serves => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::Origin | AssetNodeKind::Host,
                AssetNodeKind::Host
                    | AssetNodeKind::Endpoint
                    | AssetNodeKind::RoutePattern
                    | AssetNodeKind::AuthBoundary
            )
        ),
        AssetEdgeKind::RoutesTo => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::RoutePattern | AssetNodeKind::Host,
                AssetNodeKind::Endpoint
            )
        ),
        AssetEdgeKind::LinksTo => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::Endpoint,
                AssetNodeKind::Endpoint
                    | AssetNodeKind::ExternalDependency
                    | AssetNodeKind::AuthBoundary
            )
        ),
        AssetEdgeKind::DependsOn => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::Endpoint
                    | AssetNodeKind::TemplateCluster
                    | AssetNodeKind::SharedAsset,
                AssetNodeKind::SharedAsset | AssetNodeKind::ExternalDependency
            )
        ),
        AssetEdgeKind::RenderedBy => matches!(
            (from_kind, to_kind),
            (AssetNodeKind::Endpoint, AssetNodeKind::TemplateCluster)
        ),
        AssetEdgeKind::ProtectedBy => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::Endpoint | AssetNodeKind::RoutePattern,
                AssetNodeKind::AuthBoundary
            )
        ),
        AssetEdgeKind::Calls => matches!(
            (from_kind, to_kind),
            (
                AssetNodeKind::Endpoint | AssetNodeKind::SharedAsset,
                AssetNodeKind::Endpoint | AssetNodeKind::ExternalDependency
            )
        ),
    }
}

/// Normalises and redacts an asset canonical key so secrets never enter the graph.
#[must_use]
pub fn sanitise_canonical_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        redacted_url(trimmed)
    } else {
        trimmed.to_owned()
    }
}

/// Deterministic identifier for an asset node scoped by `(application, kind, canonical_key)`.
#[must_use]
pub fn asset_node_id(application: &str, kind: AssetNodeKind, canonical_key: &str) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    let kind_tag = kind_label(kind);
    for part in [
        application.as_bytes(),
        b"|",
        kind_tag.as_bytes(),
        b"|",
        canonical_key.as_bytes(),
    ] {
        for &byte in part {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    format!("asset-{kind_tag}-{hash:016x}")
}

fn score_coverage_gap(node: &AssetNode, fan_in: usize, is_protected: bool) -> u32 {
    let base = match node.kind {
        AssetNodeKind::AuthBoundary => 100,
        AssetNodeKind::ExternalDependency | AssetNodeKind::SharedAsset => 60,
        AssetNodeKind::TemplateCluster => 50,
        AssetNodeKind::RoutePattern => 30,
        AssetNodeKind::Endpoint => 20,
        AssetNodeKind::Origin | AssetNodeKind::Host => 10,
    };
    let protected_bonus = if is_protected { 40 } else { 0 };
    let unseen_bonus = if node.state == AssetObservationState::UnseenInLatest {
        30
    } else {
        0
    };
    let fan_in_bonus = u32::try_from(fan_in.min(20))
        .unwrap_or(20)
        .saturating_mul(3);
    let lower = node.canonical_key.to_ascii_lowercase();
    let sensitive_bonus = if [
        "/admin",
        "/api/",
        "/auth",
        "/login",
        "/graphql",
        "/debug",
        "/metrics",
        "/actuator",
        "/swagger",
        "/openapi",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        35
    } else {
        0
    };
    base + protected_bonus + unseen_bonus + fan_in_bonus + sensitive_bonus
}

/// Stable `snake_case` label for an [`AssetNodeKind`].
#[must_use]
pub const fn kind_label(kind: AssetNodeKind) -> &'static str {
    match kind {
        AssetNodeKind::Origin => "origin",
        AssetNodeKind::Host => "host",
        AssetNodeKind::RoutePattern => "route_pattern",
        AssetNodeKind::Endpoint => "endpoint",
        AssetNodeKind::TemplateCluster => "template_cluster",
        AssetNodeKind::SharedAsset => "shared_asset",
        AssetNodeKind::AuthBoundary => "auth_boundary",
        AssetNodeKind::ExternalDependency => "external_dependency",
    }
}

/// Stable `snake_case` label for an [`AssetObservationState`].
#[must_use]
pub const fn observation_state_label(state: AssetObservationState) -> &'static str {
    match state {
        AssetObservationState::Active => "active",
        AssetObservationState::UnseenInLatest => "unseen_in_latest",
        AssetObservationState::RetiredByEvidence => "retired_by_evidence",
    }
}

/// Stable `snake_case` label for an [`AssetEdgeKind`].
#[must_use]
pub const fn edge_kind_label(kind: AssetEdgeKind) -> &'static str {
    match kind {
        AssetEdgeKind::Serves => "serves",
        AssetEdgeKind::RoutesTo => "routes_to",
        AssetEdgeKind::LinksTo => "links_to",
        AssetEdgeKind::DependsOn => "depends_on",
        AssetEdgeKind::RenderedBy => "rendered_by",
        AssetEdgeKind::ProtectedBy => "protected_by",
        AssetEdgeKind::Calls => "calls",
    }
}

/// In-memory Asset Graph backing deterministic construction, validation and planner views.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetGraph {
    /// Nodes keyed deterministically by `node_id`.
    pub nodes: BTreeMap<String, AssetNode>,
    /// Structural edges stored in deterministic order without duplicates.
    pub edges: Vec<AssetEdge>,
    /// Cross-graph `targets_asset` anchors linking lineage nodes to asset nodes.
    pub target_links: Vec<TargetAssetLink>,
}

impl AssetGraph {
    /// Creates an empty [`AssetGraph`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            target_links: Vec::new(),
        }
    }

    /// Inserts or refreshes a node while preserving `first_seen_run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AssetGraphError::ModelWriteForbidden`] for model callers or
    /// [`AssetGraphError::EmptyCanonicalKey`] for blank keys.
    pub fn upsert_node(
        &mut self,
        authority: LineageWriteAuthority,
        mut node: AssetNode,
    ) -> Result<(), AssetGraphError> {
        if authority == LineageWriteAuthority::Model {
            return Err(AssetGraphError::ModelWriteForbidden);
        }
        node.canonical_key = sanitise_canonical_key(&node.canonical_key);
        if node.canonical_key.is_empty() {
            return Err(AssetGraphError::EmptyCanonicalKey);
        }
        if let Some(existing) = self.nodes.get(&node.node_id) {
            node.first_seen_run_id
                .clone_from(&existing.first_seen_run_id);
        }
        self.nodes.insert(node.node_id.clone(), node);
        Ok(())
    }

    /// Inserts a validated directed edge between two existing nodes.
    ///
    /// # Errors
    ///
    /// Returns [`AssetGraphError`] when called by a model, when either endpoint is missing,
    /// or when endpoint kinds are incompatible with `edge.kind`.
    pub fn add_edge(
        &mut self,
        authority: LineageWriteAuthority,
        edge: AssetEdge,
    ) -> Result<(), AssetGraphError> {
        if authority == LineageWriteAuthority::Model {
            return Err(AssetGraphError::ModelWriteForbidden);
        }
        let from_kind = self
            .nodes
            .get(&edge.from_node_id)
            .ok_or_else(|| AssetGraphError::MissingNode {
                node_id: edge.from_node_id.clone(),
            })?
            .kind;
        let to_kind = self
            .nodes
            .get(&edge.to_node_id)
            .ok_or_else(|| AssetGraphError::MissingNode {
                node_id: edge.to_node_id.clone(),
            })?
            .kind;
        if !is_valid_asset_edge(edge.kind, from_kind, to_kind) {
            return Err(AssetGraphError::InvalidEdgeEndpoints {
                kind: edge.kind,
                from_kind,
                to_kind,
            });
        }
        if !self.edges.iter().any(|e| {
            e.from_node_id == edge.from_node_id
                && e.to_node_id == edge.to_node_id
                && e.kind == edge.kind
        }) {
            self.edges.push(edge);
            self.edges.sort();
        }
        Ok(())
    }

    /// Adds a cross-graph `targets_asset` link pointing to an existing asset node.
    ///
    /// # Errors
    ///
    /// Returns [`AssetGraphError::ModelWriteForbidden`] for model callers or
    /// [`AssetGraphError::MissingNode`] when the asset does not exist.
    pub fn link_lineage_target(
        &mut self,
        authority: LineageWriteAuthority,
        link: TargetAssetLink,
    ) -> Result<(), AssetGraphError> {
        if authority == LineageWriteAuthority::Model {
            return Err(AssetGraphError::ModelWriteForbidden);
        }
        if !self.nodes.contains_key(&link.asset_node_id) {
            return Err(AssetGraphError::MissingNode {
                node_id: link.asset_node_id,
            });
        }
        if !self.target_links.contains(&link) {
            self.target_links.push(link);
            self.target_links.sort();
        }
        Ok(())
    }

    /// Marks assets not observed in `latest_run_id` as [`AssetObservationState::UnseenInLatest`].
    ///
    /// Never deletes nodes or marks them retired. Returns the number of nodes transitioned.
    #[must_use]
    pub fn mark_unseen_after_run(&mut self, latest_run_id: &str) -> usize {
        let mut changed = 0;
        for node in self.nodes.values_mut() {
            if node.state == AssetObservationState::Active && node.last_seen_run_id != latest_run_id
            {
                node.state = AssetObservationState::UnseenInLatest;
                changed += 1;
            }
        }
        changed
    }

    /// Retires a node only when complete-coverage evidence backs the absence.
    ///
    /// # Errors
    ///
    /// Returns [`AssetGraphError`] when called by a model, when coverage is incomplete,
    /// or when `node_id` does not exist.
    pub fn retire_node(
        &mut self,
        authority: LineageWriteAuthority,
        node_id: &str,
        run_id: &str,
        content_hash: Option<String>,
        complete_coverage: bool,
    ) -> Result<(), AssetGraphError> {
        if authority == LineageWriteAuthority::Model {
            return Err(AssetGraphError::ModelWriteForbidden);
        }
        if !complete_coverage {
            return Err(AssetGraphError::CannotRetireOnPartialCoverage {
                node_id: node_id.to_owned(),
            });
        }
        let node = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| AssetGraphError::MissingNode {
                node_id: node_id.to_owned(),
            })?;
        node.state = AssetObservationState::RetiredByEvidence;
        run_id.clone_into(&mut node.last_seen_run_id);
        if content_hash.is_some() {
            node.content_hash = content_hash;
        }
        Ok(())
    }

    /// Deterministically populates an [`AssetGraph`] from a [`CrawlSummary`] (zero LLM calls).
    #[must_use]
    pub fn from_crawl_summary(
        application: &str,
        run_id: &str,
        summary: &CrawlSummary,
        recorded_at_unix_secs: u64,
    ) -> Self {
        let mut graph = Self::new();
        let seed_key = sanitise_canonical_key(summary.seed.as_str());
        let origin_key = url::Url::parse(&seed_key)
            .ok()
            .map_or_else(|| seed_key.clone(), |u| u.origin().ascii_serialization());
        let origin_id = asset_node_id(application, AssetNodeKind::Origin, &origin_key);
        let _ = graph.upsert_node(
            LineageWriteAuthority::Executor,
            AssetNode {
                node_id: origin_id.clone(),
                application: application.to_owned(),
                kind: AssetNodeKind::Origin,
                state: AssetObservationState::Active,
                canonical_key: origin_key.clone(),
                first_seen_run_id: run_id.to_owned(),
                last_seen_run_id: run_id.to_owned(),
                evidence_snapshot_id: None,
                content_hash: None,
                updated_at_unix_secs: recorded_at_unix_secs,
            },
        );

        for page in &summary.page_diagnostics {
            let page_key = sanitise_canonical_key(&page.url);
            let page_id = asset_node_id(application, AssetNodeKind::Endpoint, &page_key);
            let _ = graph.upsert_node(
                LineageWriteAuthority::Executor,
                AssetNode {
                    node_id: page_id.clone(),
                    application: application.to_owned(),
                    kind: AssetNodeKind::Endpoint,
                    state: AssetObservationState::Active,
                    canonical_key: page_key,
                    first_seen_run_id: run_id.to_owned(),
                    last_seen_run_id: run_id.to_owned(),
                    evidence_snapshot_id: None,
                    content_hash: None,
                    updated_at_unix_secs: recorded_at_unix_secs,
                },
            );
            let _ = graph.add_edge(
                LineageWriteAuthority::Executor,
                AssetEdge {
                    from_node_id: origin_id.clone(),
                    to_node_id: page_id.clone(),
                    kind: AssetEdgeKind::Serves,
                    last_seen_run_id: run_id.to_owned(),
                },
            );

            for ext in &page.external_links {
                let ext_key = sanitise_canonical_key(ext);
                let ext_id =
                    asset_node_id(application, AssetNodeKind::ExternalDependency, &ext_key);
                let _ = graph.upsert_node(
                    LineageWriteAuthority::Executor,
                    AssetNode {
                        node_id: ext_id.clone(),
                        application: application.to_owned(),
                        kind: AssetNodeKind::ExternalDependency,
                        state: AssetObservationState::Active,
                        canonical_key: ext_key,
                        first_seen_run_id: run_id.to_owned(),
                        last_seen_run_id: run_id.to_owned(),
                        evidence_snapshot_id: None,
                        content_hash: None,
                        updated_at_unix_secs: recorded_at_unix_secs,
                    },
                );
                let _ = graph.add_edge(
                    LineageWriteAuthority::Executor,
                    AssetEdge {
                        from_node_id: page_id.clone(),
                        to_node_id: ext_id,
                        kind: AssetEdgeKind::LinksTo,
                        last_seen_run_id: run_id.to_owned(),
                    },
                );
            }
        }

        graph.record_crawl_resources(
            application,
            run_id,
            &origin_key,
            summary,
            recorded_at_unix_secs,
        );
        graph
    }

    fn record_crawl_resources(
        &mut self,
        application: &str,
        run_id: &str,
        origin_key: &str,
        summary: &CrawlSummary,
        recorded_at_unix_secs: u64,
    ) {
        for resource in &summary.resources {
            let res_key = sanitise_canonical_key(&resource.url);
            let res_origin = url::Url::parse(&res_key)
                .ok()
                .map(|u| u.origin().ascii_serialization());
            let kind = if res_origin.as_deref() == Some(origin_key) {
                AssetNodeKind::SharedAsset
            } else {
                AssetNodeKind::ExternalDependency
            };
            let res_id = asset_node_id(application, kind, &res_key);
            let _ = self.upsert_node(
                LineageWriteAuthority::Executor,
                AssetNode {
                    node_id: res_id,
                    application: application.to_owned(),
                    kind,
                    state: AssetObservationState::Active,
                    canonical_key: res_key,
                    first_seen_run_id: run_id.to_owned(),
                    last_seen_run_id: run_id.to_owned(),
                    evidence_snapshot_id: None,
                    content_hash: resource.content_hash.map(|h| format!("{h:016x}")),
                    updated_at_unix_secs: recorded_at_unix_secs,
                },
            );
        }

        for edge in &summary.page_resources {
            let page_key = sanitise_canonical_key(&edge.page_url);
            let page_id = asset_node_id(application, AssetNodeKind::Endpoint, &page_key);
            let res_key = sanitise_canonical_key(&edge.resource_url);
            let shared_id = asset_node_id(application, AssetNodeKind::SharedAsset, &res_key);
            let ext_id = asset_node_id(application, AssetNodeKind::ExternalDependency, &res_key);
            let target_id = if self.nodes.contains_key(&shared_id) {
                Some(shared_id)
            } else if self.nodes.contains_key(&ext_id) {
                Some(ext_id)
            } else {
                None
            };
            if let Some(to_node_id) = target_id {
                let _ = self.add_edge(
                    LineageWriteAuthority::Executor,
                    AssetEdge {
                        from_node_id: page_id,
                        to_node_id,
                        kind: AssetEdgeKind::DependsOn,
                        last_seen_run_id: run_id.to_owned(),
                    },
                );
            }
        }
    }

    /// Returns bounded coverage gaps ranked by risk and topology centrality rather than URL order.
    ///
    /// Prioritises `AuthBoundary` nodes, routes linked via `protected_by`, sensitive path
    /// prefixes, high fan-in hubs and `unseen_in_latest` assets with deterministic tie-breaking.
    #[must_use]
    pub fn coverage_gaps(&self, limit: usize) -> Vec<CoverageGap> {
        let mut fan_in: BTreeMap<&str, usize> = BTreeMap::new();
        let mut protected_nodes: std::collections::BTreeSet<&str> =
            std::collections::BTreeSet::new();
        for edge in &self.edges {
            *fan_in.entry(edge.to_node_id.as_str()).or_insert(0) += 1;
            if edge.kind == AssetEdgeKind::ProtectedBy {
                protected_nodes.insert(edge.from_node_id.as_str());
            }
        }

        let mut gaps = Vec::new();
        for node in self.nodes.values() {
            let reason = if node.state == AssetObservationState::UnseenInLatest {
                "unseen_in_latest"
            } else if node.state == AssetObservationState::Active
                && matches!(
                    node.kind,
                    AssetNodeKind::Endpoint | AssetNodeKind::AuthBoundary
                )
                && !self
                    .target_links
                    .iter()
                    .any(|link| link.asset_node_id == node.node_id)
            {
                "no_lineage_target"
            } else {
                continue;
            };
            let priority_score = score_coverage_gap(
                node,
                fan_in.get(node.node_id.as_str()).copied().unwrap_or(0),
                protected_nodes.contains(node.node_id.as_str()),
            );
            gaps.push(CoverageGap {
                node_id: node.node_id.clone(),
                kind: node.kind,
                state: node.state,
                canonical_key: node.canonical_key.clone(),
                reason: reason.to_owned(),
                priority_score,
            });
        }

        gaps.sort_by(|a, b| {
            b.priority_score
                .cmp(&a.priority_score)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        gaps.truncate(limit);
        gaps
    }

    /// Computes the transitive upstream blast radius of `node_id` across structural edges.
    ///
    /// Walks incoming edges backwards using a visited set so cycles terminate safely.
    #[must_use]
    pub fn blast_radius(&self, node_id: &str, max_samples: usize) -> BlastRadius {
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            reverse
                .entry(edge.to_node_id.as_str())
                .or_default()
                .push(edge.from_node_id.as_str());
        }
        let mut visited: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        visited.insert(node_id);
        queue.push_back(node_id);
        let mut affected = Vec::new();
        while let Some(cur) = queue.pop_front() {
            let Some(sources) = reverse.get(cur) else {
                continue;
            };
            for &src in sources {
                if visited.insert(src) {
                    affected.push(src);
                    queue.push_back(src);
                }
            }
        }
        affected.sort_unstable();
        let affected_endpoints = affected
            .iter()
            .filter(|id| {
                self.nodes
                    .get(**id)
                    .is_some_and(|n| n.kind == AssetNodeKind::Endpoint)
            })
            .count();
        let sample_node_ids = affected
            .iter()
            .take(max_samples)
            .map(|s| (*s).to_owned())
            .collect();
        BlastRadius {
            root_node_id: node_id.to_owned(),
            affected_nodes: affected.len(),
            affected_endpoints,
            sample_node_ids,
        }
    }

    /// Produces a bounded summary view for nonce-framed planner prompts (ADR 0065).
    #[must_use]
    pub fn overview(&self, max_gaps: usize) -> AssetOverview {
        let mut counts_by_kind = BTreeMap::new();
        let mut counts_by_state = BTreeMap::new();
        for node in self.nodes.values() {
            *counts_by_kind
                .entry(kind_label(node.kind).to_owned())
                .or_insert(0) += 1;
            *counts_by_state
                .entry(observation_state_label(node.state).to_owned())
                .or_insert(0) += 1;
        }
        AssetOverview {
            total_nodes: self.nodes.len(),
            total_edges: self.edges.len(),
            counts_by_kind,
            counts_by_state,
            coverage_gaps: self.coverage_gaps(max_gaps),
        }
    }

    /// Returns a deterministic state digest key for wake-fingerprint deduplication (ADR 0065).
    #[must_use]
    pub fn wake_state_key(&self, max_gaps: usize) -> String {
        let nodes: Vec<String> = self
            .nodes
            .values()
            .map(|n| format!("{}:{}", n.node_id, observation_state_label(n.state)))
            .collect();
        let gaps: Vec<String> = self
            .coverage_gaps(max_gaps)
            .into_iter()
            .map(|g| format!("{}:{}", g.node_id, g.reason))
            .collect();
        format!(
            "nodes={};edges={};links={};states=[{}];gaps=[{}]",
            self.nodes.len(),
            self.edges.len(),
            self.target_links.len(),
            nodes.join(","),
            gaps.join(",")
        )
    }

    /// Wraps a bounded `asset_overview` and `coverage_gaps` projection in an ADR 0052
    /// [`crate::intelligence::NonceEnvelope`] for untrusted planner consumption.
    #[must_use]
    pub fn frame_overview_for_planner(
        &self,
        envelope: &crate::intelligence::NonceEnvelope,
        max_gaps: usize,
        max_bytes: usize,
    ) -> String {
        let payload = serde_json::to_string(&self.overview(max_gaps))
            .unwrap_or_else(|_| "{\"error\":\"asset_overview_serialisation_failed\"}".to_owned());
        envelope.frame_json_payload(&payload, max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{
        CrawlCoverage, PageCrawlStatus, PageDiagnostics, PageResourceEdge, PageType, ResourceKind,
        ResourceObservation, ResourceStatus,
    };
    use crate::domain::{AuditTarget, TargetPolicy};

    fn make_node(app: &str, kind: AssetNodeKind, key: &str, run: &str) -> AssetNode {
        let sanitised = sanitise_canonical_key(key);
        AssetNode {
            node_id: asset_node_id(app, kind, &sanitised),
            application: app.to_owned(),
            kind,
            state: AssetObservationState::Active,
            canonical_key: sanitised,
            first_seen_run_id: run.to_owned(),
            last_seen_run_id: run.to_owned(),
            evidence_snapshot_id: None,
            content_hash: None,
            updated_at_unix_secs: 1_700_000_000,
        }
    }

    #[test]
    fn refuses_model_writes_and_invalid_edge_endpoints() {
        let mut graph = AssetGraph::new();
        let origin = make_node("app", AssetNodeKind::Origin, "https://example.org", "r1");
        let asset = make_node(
            "app",
            AssetNodeKind::SharedAsset,
            "https://example.org/app.js",
            "r1",
        );

        assert_eq!(
            graph.upsert_node(LineageWriteAuthority::Model, origin.clone()),
            Err(AssetGraphError::ModelWriteForbidden)
        );
        graph
            .upsert_node(LineageWriteAuthority::Executor, origin.clone())
            .unwrap();
        graph
            .upsert_node(LineageWriteAuthority::Executor, asset.clone())
            .unwrap();

        let bad_edge = AssetEdge {
            from_node_id: asset.node_id,
            to_node_id: origin.node_id,
            kind: AssetEdgeKind::Serves,
            last_seen_run_id: "r1".to_owned(),
        };
        assert!(matches!(
            graph.add_edge(LineageWriteAuthority::Executor, bad_edge),
            Err(AssetGraphError::InvalidEdgeEndpoints { .. })
        ));
    }

    #[test]
    fn partial_coverage_marks_unseen_without_deleting_and_blocks_retirement() {
        let mut graph = AssetGraph::new();
        let ep1 = make_node(
            "app",
            AssetNodeKind::Endpoint,
            "https://example.org/a",
            "r1",
        );
        let ep2 = make_node(
            "app",
            AssetNodeKind::Endpoint,
            "https://example.org/b",
            "r2",
        );
        graph
            .upsert_node(LineageWriteAuthority::Executor, ep1.clone())
            .unwrap();
        graph
            .upsert_node(LineageWriteAuthority::Executor, ep2)
            .unwrap();

        assert_eq!(graph.mark_unseen_after_run("r2"), 1);
        assert_eq!(
            graph.nodes.get(&ep1.node_id).unwrap().state,
            AssetObservationState::UnseenInLatest
        );

        assert!(matches!(
            graph.retire_node(
                LineageWriteAuthority::Executor,
                &ep1.node_id,
                "r2",
                None,
                false
            ),
            Err(AssetGraphError::CannotRetireOnPartialCoverage { .. })
        ));
        graph
            .retire_node(
                LineageWriteAuthority::Executor,
                &ep1.node_id,
                "r3",
                Some("deadbeef".to_owned()),
                true,
            )
            .unwrap();
        assert_eq!(
            graph.nodes.get(&ep1.node_id).unwrap().state,
            AssetObservationState::RetiredByEvidence
        );
    }

    #[test]
    fn builds_redacted_graph_and_overview_from_crawl_summary() {
        let summary = CrawlSummary {
            seed: AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap(),
            pages: Vec::new(),
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage::default(),
            resources: vec![ResourceObservation {
                url: "https://example.org/static/app.js?sig=secret".to_owned(),
                kind: ResourceKind::Script,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("application/javascript".to_owned()),
                content_encoding: None,
                byte_len: Some(128),
                cache_control: None,
                etag_present: Some(false),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: None,
                content_hash: Some(0xdead_beef),
                sniffed_mime: None,
                image_dimensions: None,
            }],
            page_resources: vec![PageResourceEdge {
                page_url: "https://example.org/login?token=supersecret".to_owned(),
                resource_url: "https://example.org/static/app.js?sig=secret".to_owned(),
                kind: ResourceKind::Script,
            }],
            analysis_totals: Vec::new(),
            page_diagnostics: vec![PageDiagnostics {
                url: "https://example.org/login?token=supersecret".to_owned(),
                http_status: Some(200),
                page_type: PageType::Auth,
                status: PageCrawlStatus::Investigated,
                checks_passed: 1,
                checks_failed: 0,
                checks_skipped: 0,
                checks_unavailable: 0,
                findings: Vec::new(),
                external_links: vec!["https://cdn.example.net/sdk.js?key=topsecret".to_owned()],
            }],
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        };

        let graph = AssetGraph::from_crawl_summary("app-1", "run-1", &summary, 1_700_000_000);
        // Origin + Endpoint + SharedAsset + ExternalDependency
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 3);
        assert!(
            graph
                .nodes
                .values()
                .all(|n| !n.canonical_key.contains("supersecret")
                    && !n.canonical_key.contains("topsecret")
                    && !n.canonical_key.contains("sig=secret"))
        );

        let overview = graph.overview(10);
        assert_eq!(overview.total_nodes, 4);
        assert_eq!(overview.total_edges, 3);
        assert_eq!(overview.coverage_gaps.len(), 1);
        assert_eq!(overview.coverage_gaps[0].reason, "no_lineage_target");
    }

    #[test]
    fn coverage_gaps_prioritise_auth_and_high_fan_in_and_compute_blast_radius() {
        let mut graph = AssetGraph::new();
        let make = |kind, key: &str| AssetNode {
            node_id: asset_node_id("app", kind, key),
            application: "app".to_owned(),
            kind,
            state: AssetObservationState::Active,
            canonical_key: key.to_owned(),
            first_seen_run_id: "r1".to_owned(),
            last_seen_run_id: "r1".to_owned(),
            evidence_snapshot_id: Some("snap".to_owned()),
            content_hash: None,
            updated_at_unix_secs: 1,
        };
        let brochure = make(AssetNodeKind::Endpoint, "https://example.org/a-brochure");
        let admin = make(AssetNodeKind::Endpoint, "https://example.org/z-admin/users");
        let auth = make(AssetNodeKind::AuthBoundary, "https://example.org");
        let shared = make(AssetNodeKind::SharedAsset, "https://example.org/app.js");
        let b_id = brochure.node_id.clone();
        let a_id = admin.node_id.clone();
        let auth_id = auth.node_id.clone();
        let s_id = shared.node_id.clone();
        for n in [brochure, admin, auth, shared] {
            graph
                .upsert_node(LineageWriteAuthority::Executor, n)
                .unwrap();
        }
        graph
            .add_edge(
                LineageWriteAuthority::Executor,
                AssetEdge {
                    from_node_id: a_id.clone(),
                    to_node_id: auth_id.clone(),
                    kind: AssetEdgeKind::ProtectedBy,
                    last_seen_run_id: "r1".to_owned(),
                },
            )
            .unwrap();
        for ep in [&b_id, &a_id] {
            graph
                .add_edge(
                    LineageWriteAuthority::Executor,
                    AssetEdge {
                        from_node_id: ep.clone(),
                        to_node_id: s_id.clone(),
                        kind: AssetEdgeKind::DependsOn,
                        last_seen_run_id: "r1".to_owned(),
                    },
                )
                .unwrap();
        }

        let gaps = graph.coverage_gaps(2);
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0].node_id, auth_id);
        assert_eq!(gaps[1].node_id, a_id);
        assert!(gaps[0].priority_score > gaps[1].priority_score);

        let blast = graph.blast_radius(&s_id, 5);
        assert_eq!(blast.affected_nodes, 2);
        assert_eq!(blast.affected_endpoints, 2);
    }
}
