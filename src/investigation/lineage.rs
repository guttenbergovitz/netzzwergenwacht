//! Probe lineage graph over immutable evidence snapshots (ADR 0057).
//!
//! Keeps *what was tried, approved and proven* separate from immutable
//! `EvidenceSnapshot` payloads. Validates every node kind/state pairing, every
//! endpoint pair of the six allowed edge kinds, `produced` content-hash
//! integrity, immutable `OperatorDecision` records and single-writer authority
//! (models may never insert factual anchors, `produced`, `supports` or `refutes`
//! edges directly).

use serde::{Deserialize, Serialize};

/// Supported node kinds in the probe lineage graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageNodeKind {
    /// Mission goal tracked across follow-ups (`open | met | abandoned`).
    MissionGoal,
    /// Typed follow-up intent mirroring ADR 0055.
    AcquisitionIntent,
    /// Hypothesis mirroring `HypothesisStatus`.
    Hypothesis,
    /// Immutable human approval or rejection (ADR 0056).
    OperatorDecision,
    /// External anchor referencing a retained `EvidenceSnapshot` by ID and hash.
    Snapshot,
    /// External anchor referencing a deterministic `Finding` by ID and hash.
    Finding,
    /// External anchor referencing a `ProbeRun` by ID and hash.
    ProbeRun,
}

/// Allowed states across lineage node kinds (validated per kind in Rust).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageNodeState {
    /// Goal open.
    Open,
    /// Goal met with linked evidence.
    Met,
    /// Goal abandoned.
    Abandoned,
    /// Intent or hypothesis proposed.
    Proposed,
    /// Intent authorised by policy.
    Authorised,
    /// Intent running.
    Running,
    /// Intent satisfied with produced observation.
    Satisfied,
    /// Intent blocked (for example, awaiting L3 approval).
    Blocked,
    /// Intent exhausted budget or deadline.
    Exhausted,
    /// Intent or hypothesis rejected.
    Rejected,
    /// Intent cancelled.
    Cancelled,
    /// Hypothesis supported by gated evidence.
    Supported,
    /// Hypothesis inconclusive.
    Inconclusive,
    /// Operator decision approved (immutable).
    Approved,
    /// External anchor currently active.
    Active,
    /// External anchor or hypothesis replaced via explicit `supersedes` edge.
    Superseded,
}

/// Minimal six-edge vocabulary defined by ADR 0057 rule 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageEdgeKind {
    /// `acquisition_intent | hypothesis` -> `hypothesis | snapshot | finding`.
    MotivatedBy,
    /// `acquisition_intent` -> `snapshot | probe_run` (executor-only, hash-bound).
    Produced,
    /// `hypothesis` -> `snapshot | finding | probe_run` (gated, non-model only).
    Supports,
    /// `hypothesis` -> `snapshot | finding | probe_run` (gated, non-model only).
    Refutes,
    /// `acquisition_intent` -> `operator_decision`.
    ApprovedBy,
    /// `hypothesis | snapshot` -> same kind (never deletes the superseded row).
    Supersedes,
}

/// Writer authority checked before mutating the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageWriteAuthority {
    /// Deterministic orchestrator writing proposals, goals and decisions.
    Orchestrator,
    /// Execution engine committing `produced` observations after store commit.
    Executor,
    /// Untrusted model tool surface (may never write factual anchors or links).
    Model,
}

/// Stored lineage node metadata (never carries response bodies or credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNode {
    /// Opaque node identifier.
    pub node_id: String,
    /// Node category.
    pub kind: LineageNodeKind,
    /// Current state validated for `kind`.
    pub state: LineageNodeState,
    /// Origin label (for example `"kommandant"`, rule ID or `"operator"`).
    pub origin: String,
    /// Mission identifier scoping this node.
    pub mission_id: String,
    /// Optional SHA-256 content hash for external anchors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix_secs: u64,
    /// Last update timestamp (Unix seconds).
    pub updated_at_unix_secs: u64,
    /// Monotonic revision incremented on any state or edge-set change.
    pub content_version: u64,
}

/// Stored directed edge between two validated lineage nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    /// Source node identifier.
    pub from_node_id: String,
    /// Target node identifier.
    pub to_node_id: String,
    /// One of the six typed edge kinds.
    pub kind: LineageEdgeKind,
    /// Optional content hash bound to `produced` edges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
}

/// Bounded summary emitted for LLM prompts (never replaces stored `EvidenceRef`s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageSummary {
    /// Total nodes recorded.
    pub total_nodes: usize,
    /// Total edges recorded.
    pub total_edges: usize,
    /// Identifiers of open or inconclusive hypotheses (capped).
    pub open_hypotheses: Vec<String>,
    /// Identifiers of unresolved intents (capped).
    pub unresolved_intents: Vec<String>,
}

/// Offline reconstruction entry exposing missing/pruned anchors explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageChainEntry {
    /// Source node identifier.
    pub from_node_id: String,
    /// Edge relation kind.
    pub edge_kind: LineageEdgeKind,
    /// Target node identifier.
    pub to_node_id: String,
    /// `true` when the referenced anchor is missing or marked unavailable.
    pub evidence_unavailable: bool,
}

/// Error returned when a lineage invariant is violated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineageError {
    /// State is not valid for the node's kind.
    #[error("invalid state `{state:?}` for node kind `{kind:?}`")]
    InvalidStateForKind {
        /// Node category.
        kind: LineageNodeKind,
        /// Rejected state.
        state: LineageNodeState,
    },
    /// Edge endpoints violate ADR 0057 rule 3.
    #[error("invalid `{edge:?}` edge from `{from:?}` to `{to:?}`")]
    InvalidEdgeEndpoints {
        /// Edge kind.
        edge: LineageEdgeKind,
        /// Source node kind.
        from: LineageNodeKind,
        /// Target node kind.
        to: LineageNodeKind,
    },
    /// Referenced node does not exist.
    #[error("unknown lineage node `{0}`")]
    UnknownNode(String),
    /// Duplicate node identifier.
    #[error("duplicate lineage node `{0}`")]
    DuplicateNode(String),
    /// Attempted to mutate an immutable `OperatorDecision`.
    #[error("operator_decision node `{0}` is immutable")]
    ImmutableDecision(String),
    /// Writer authority is forbidden from inserting this node or edge.
    #[error("authority `{0:?}` is not permitted to perform this lineage write")]
    WriterUnauthorised(LineageWriteAuthority),
    /// `produced` edge lacked a required hash or conflicted with an existing hash.
    #[error("produced edge hash mismatch for `{0}` -> `{1}`")]
    HashMismatch(String, String),
}

/// In-memory typed lineage graph mirroring the `lineage_nodes` and `lineage_edges` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageGraph {
    nodes: Vec<LineageNode>,
    edges: Vec<LineageEdge>,
}

impl LineageGraph {
    /// Creates an empty lineage graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and inserts a lineage node under `authority`.
    ///
    /// # Errors
    ///
    /// Returns [`LineageError`] on unauthorised writer, duplicate ID or invalid kind/state.
    pub fn insert_node(
        &mut self,
        authority: LineageWriteAuthority,
        mut node: LineageNode,
    ) -> Result<(), LineageError> {
        if authority == LineageWriteAuthority::Model
            && matches!(
                node.kind,
                LineageNodeKind::Snapshot
                    | LineageNodeKind::Finding
                    | LineageNodeKind::ProbeRun
                    | LineageNodeKind::OperatorDecision
            )
        {
            return Err(LineageError::WriterUnauthorised(authority));
        }
        if !is_valid_state(node.kind, node.state) {
            return Err(LineageError::InvalidStateForKind {
                kind: node.kind,
                state: node.state,
            });
        }
        if self.nodes.iter().any(|n| n.node_id == node.node_id) {
            return Err(LineageError::DuplicateNode(node.node_id));
        }
        node.content_version = node.content_version.max(1);
        self.nodes.push(node);
        Ok(())
    }

    /// Transitions a node's state and increments `content_version`.
    ///
    /// # Errors
    ///
    /// Refuses unknown nodes, invalid kind/state combinations, unauthorised model writes
    /// or attempts to mutate an `OperatorDecision`.
    pub fn update_node_state(
        &mut self,
        authority: LineageWriteAuthority,
        node_id: &str,
        new_state: LineageNodeState,
        now_unix_secs: u64,
    ) -> Result<(), LineageError> {
        if authority == LineageWriteAuthority::Model {
            return Err(LineageError::WriterUnauthorised(authority));
        }
        let Some(node) = self.nodes.iter_mut().find(|n| n.node_id == node_id) else {
            return Err(LineageError::UnknownNode(node_id.to_owned()));
        };
        if node.kind == LineageNodeKind::OperatorDecision {
            return Err(LineageError::ImmutableDecision(node_id.to_owned()));
        }
        if !is_valid_state(node.kind, new_state) {
            return Err(LineageError::InvalidStateForKind {
                kind: node.kind,
                state: new_state,
            });
        }
        node.state = new_state;
        node.updated_at_unix_secs = now_unix_secs;
        node.content_version = node.content_version.saturating_add(1);
        Ok(())
    }

    /// Validates and inserts a typed directed edge under `authority`.
    ///
    /// # Errors
    ///
    /// Refuses unauthorised writers, unknown endpoints, invalid endpoint kinds or
    /// mismatched/missing `produced` content hashes.
    pub fn insert_edge(
        &mut self,
        authority: LineageWriteAuthority,
        edge: LineageEdge,
    ) -> Result<(), LineageError> {
        if authority == LineageWriteAuthority::Model
            && matches!(
                edge.kind,
                LineageEdgeKind::Produced
                    | LineageEdgeKind::Supports
                    | LineageEdgeKind::Refutes
                    | LineageEdgeKind::ApprovedBy
            )
        {
            return Err(LineageError::WriterUnauthorised(authority));
        }
        if edge.kind == LineageEdgeKind::Produced && authority != LineageWriteAuthority::Executor {
            return Err(LineageError::WriterUnauthorised(authority));
        }
        let from_kind = self
            .nodes
            .iter()
            .find(|n| n.node_id == edge.from_node_id)
            .map(|n| n.kind)
            .ok_or_else(|| LineageError::UnknownNode(edge.from_node_id.clone()))?;
        let to_kind = self
            .nodes
            .iter()
            .find(|n| n.node_id == edge.to_node_id)
            .map(|n| n.kind)
            .ok_or_else(|| LineageError::UnknownNode(edge.to_node_id.clone()))?;
        if !is_valid_edge_endpoints(edge.kind, from_kind, to_kind) {
            return Err(LineageError::InvalidEdgeEndpoints {
                edge: edge.kind,
                from: from_kind,
                to: to_kind,
            });
        }
        if edge.kind == LineageEdgeKind::Produced {
            let Some(ref new_hash) = edge.content_hash else {
                return Err(LineageError::HashMismatch(
                    edge.from_node_id,
                    edge.to_node_id,
                ));
            };
            let existing_mismatch = self.edges.iter().any(|e| {
                e.kind == LineageEdgeKind::Produced
                    && e.from_node_id == edge.from_node_id
                    && e.to_node_id == edge.to_node_id
                    && e.content_hash.as_deref() != Some(new_hash.as_str())
            });
            let anchor_mismatch = self.nodes.iter().any(|n| {
                n.node_id == edge.to_node_id
                    && n.content_hash
                        .as_deref()
                        .is_some_and(|h| h != new_hash.as_str())
            });
            if existing_mismatch || anchor_mismatch {
                return Err(LineageError::HashMismatch(
                    edge.from_node_id,
                    edge.to_node_id,
                ));
            }
        }
        if edge.kind == LineageEdgeKind::Supersedes
            && let Some(target) = self.nodes.iter_mut().find(|n| n.node_id == edge.to_node_id)
        {
            target.state = LineageNodeState::Superseded;
            target.content_version = target.content_version.saturating_add(1);
        }
        if let Some(src) = self
            .nodes
            .iter_mut()
            .find(|n| n.node_id == edge.from_node_id)
        {
            src.content_version = src.content_version.saturating_add(1);
        }
        self.edges.push(edge);
        Ok(())
    }

    /// Reconstructs the lineage chain offline, flagging pruned anchors explicitly.
    #[must_use]
    pub fn reconstruct_chain(&self, mission_id: &str) -> Vec<LineageChainEntry> {
        let mission_nodes: std::collections::BTreeSet<&str> = self
            .nodes
            .iter()
            .filter(|n| n.mission_id == mission_id)
            .map(|n| n.node_id.as_str())
            .collect();
        self.edges
            .iter()
            .filter(|e| mission_nodes.contains(e.from_node_id.as_str()))
            .map(|e| {
                let target = self.nodes.iter().find(|n| n.node_id == e.to_node_id);
                let evidence_unavailable = target.is_none_or(|n| {
                    matches!(
                        n.kind,
                        LineageNodeKind::Snapshot
                            | LineageNodeKind::Finding
                            | LineageNodeKind::ProbeRun
                    ) && n.content_hash.is_none()
                });
                LineageChainEntry {
                    from_node_id: e.from_node_id.clone(),
                    edge_kind: e.kind,
                    to_node_id: e.to_node_id.clone(),
                    evidence_unavailable,
                }
            })
            .collect()
    }

    /// Builds a bounded summary suitable for LLM prompt context.
    #[must_use]
    pub fn compact_summary(&self) -> LineageSummary {
        let open_hypotheses = self
            .nodes
            .iter()
            .filter(|n| {
                n.kind == LineageNodeKind::Hypothesis
                    && matches!(
                        n.state,
                        LineageNodeState::Proposed | LineageNodeState::Inconclusive
                    )
            })
            .take(10)
            .map(|n| n.node_id.clone())
            .collect();
        let unresolved_intents = self
            .nodes
            .iter()
            .filter(|n| {
                n.kind == LineageNodeKind::AcquisitionIntent
                    && matches!(
                        n.state,
                        LineageNodeState::Proposed
                            | LineageNodeState::Authorised
                            | LineageNodeState::Running
                            | LineageNodeState::Blocked
                    )
            })
            .take(10)
            .map(|n| n.node_id.clone())
            .collect();
        LineageSummary {
            total_nodes: self.nodes.len(),
            total_edges: self.edges.len(),
            open_hypotheses,
            unresolved_intents,
        }
    }

    /// All nodes stored in insertion order.
    #[must_use]
    pub fn nodes(&self) -> &[LineageNode] {
        &self.nodes
    }

    /// All edges stored in insertion order.
    #[must_use]
    pub fn edges(&self) -> &[LineageEdge] {
        &self.edges
    }
}

/// Pure validation of allowed node states per kind (ADR 0057 rule 2).
#[must_use]
pub const fn is_valid_state(kind: LineageNodeKind, state: LineageNodeState) -> bool {
    match kind {
        LineageNodeKind::MissionGoal => matches!(
            state,
            LineageNodeState::Open | LineageNodeState::Met | LineageNodeState::Abandoned
        ),
        LineageNodeKind::AcquisitionIntent => matches!(
            state,
            LineageNodeState::Proposed
                | LineageNodeState::Authorised
                | LineageNodeState::Running
                | LineageNodeState::Satisfied
                | LineageNodeState::Blocked
                | LineageNodeState::Exhausted
                | LineageNodeState::Rejected
                | LineageNodeState::Cancelled
        ),
        LineageNodeKind::Hypothesis => matches!(
            state,
            LineageNodeState::Proposed
                | LineageNodeState::Supported
                | LineageNodeState::Rejected
                | LineageNodeState::Inconclusive
                | LineageNodeState::Superseded
        ),
        LineageNodeKind::OperatorDecision => {
            matches!(
                state,
                LineageNodeState::Approved | LineageNodeState::Rejected
            )
        }
        LineageNodeKind::Snapshot | LineageNodeKind::Finding | LineageNodeKind::ProbeRun => {
            matches!(
                state,
                LineageNodeState::Active | LineageNodeState::Superseded
            )
        }
    }
}

/// Pure validation of allowed endpoint pairs for the six edge kinds (ADR 0057 rule 3).
#[must_use]
pub const fn is_valid_edge_endpoints(
    edge: LineageEdgeKind,
    from: LineageNodeKind,
    to: LineageNodeKind,
) -> bool {
    match edge {
        LineageEdgeKind::MotivatedBy => {
            matches!(
                from,
                LineageNodeKind::AcquisitionIntent | LineageNodeKind::Hypothesis
            ) && matches!(
                to,
                LineageNodeKind::Hypothesis | LineageNodeKind::Snapshot | LineageNodeKind::Finding
            )
        }
        LineageEdgeKind::Produced => {
            matches!(from, LineageNodeKind::AcquisitionIntent)
                && matches!(to, LineageNodeKind::Snapshot | LineageNodeKind::ProbeRun)
        }
        LineageEdgeKind::Supports | LineageEdgeKind::Refutes => {
            matches!(from, LineageNodeKind::Hypothesis)
                && matches!(
                    to,
                    LineageNodeKind::Snapshot
                        | LineageNodeKind::Finding
                        | LineageNodeKind::ProbeRun
                )
        }
        LineageEdgeKind::ApprovedBy => {
            matches!(from, LineageNodeKind::AcquisitionIntent)
                && matches!(to, LineageNodeKind::OperatorDecision)
        }
        LineageEdgeKind::Supersedes => {
            (matches!(from, LineageNodeKind::Hypothesis)
                && matches!(to, LineageNodeKind::Hypothesis))
                || (matches!(from, LineageNodeKind::Snapshot)
                    && matches!(to, LineageNodeKind::Snapshot))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(
        id: &str,
        kind: LineageNodeKind,
        state: LineageNodeState,
        hash: Option<&str>,
    ) -> LineageNode {
        LineageNode {
            node_id: id.to_owned(),
            kind,
            state,
            origin: "kommandant".to_owned(),
            mission_id: "m-1".to_owned(),
            content_hash: hash.map(str::to_owned),
            created_at_unix_secs: 100,
            updated_at_unix_secs: 100,
            content_version: 1,
        }
    }

    fn seeded_graph() -> LineageGraph {
        let mut g = LineageGraph::new();
        g.insert_node(
            LineageWriteAuthority::Orchestrator,
            node(
                "acq-1",
                LineageNodeKind::AcquisitionIntent,
                LineageNodeState::Satisfied,
                None,
            ),
        )
        .unwrap();
        g.insert_node(
            LineageWriteAuthority::Executor,
            node(
                "snap-1",
                LineageNodeKind::Snapshot,
                LineageNodeState::Active,
                Some("hash-a"),
            ),
        )
        .unwrap();
        g.insert_node(
            LineageWriteAuthority::Orchestrator,
            node(
                "dec-1",
                LineageNodeKind::OperatorDecision,
                LineageNodeState::Approved,
                None,
            ),
        )
        .unwrap();
        g.insert_node(
            LineageWriteAuthority::Orchestrator,
            node(
                "hyp-1",
                LineageNodeKind::Hypothesis,
                LineageNodeState::Supported,
                None,
            ),
        )
        .unwrap();
        g
    }

    #[test]
    fn rejects_invalid_states_endpoints_model_writes_and_hash_mismatches() {
        let mut g = seeded_graph();
        assert!(matches!(
            g.insert_node(
                LineageWriteAuthority::Orchestrator,
                node(
                    "bad",
                    LineageNodeKind::MissionGoal,
                    LineageNodeState::Supported,
                    None
                )
            ),
            Err(LineageError::InvalidStateForKind { .. })
        ));
        assert!(matches!(
            g.insert_node(
                LineageWriteAuthority::Model,
                node(
                    "snap-2",
                    LineageNodeKind::Snapshot,
                    LineageNodeState::Active,
                    Some("abc")
                )
            ),
            Err(LineageError::WriterUnauthorised(
                LineageWriteAuthority::Model
            ))
        ));
        assert!(matches!(
            g.update_node_state(
                LineageWriteAuthority::Orchestrator,
                "dec-1",
                LineageNodeState::Rejected,
                101
            ),
            Err(LineageError::ImmutableDecision(_))
        ));
        assert!(matches!(
            g.insert_edge(
                LineageWriteAuthority::Executor,
                LineageEdge {
                    from_node_id: "acq-1".to_owned(),
                    to_node_id: "dec-1".to_owned(),
                    kind: LineageEdgeKind::Produced,
                    content_hash: Some("x".to_owned()),
                }
            ),
            Err(LineageError::InvalidEdgeEndpoints { .. })
        ));
        assert!(matches!(
            g.insert_edge(
                LineageWriteAuthority::Executor,
                LineageEdge {
                    from_node_id: "acq-1".to_owned(),
                    to_node_id: "snap-1".to_owned(),
                    kind: LineageEdgeKind::Produced,
                    content_hash: Some("wrong-hash".to_owned()),
                }
            ),
            Err(LineageError::HashMismatch(_, _))
        ));
        assert!(matches!(
            g.insert_edge(
                LineageWriteAuthority::Model,
                LineageEdge {
                    from_node_id: "hyp-1".to_owned(),
                    to_node_id: "snap-1".to_owned(),
                    kind: LineageEdgeKind::Supports,
                    content_hash: None,
                }
            ),
            Err(LineageError::WriterUnauthorised(
                LineageWriteAuthority::Model
            ))
        ));
    }

    #[test]
    fn reconstructs_valid_chain_and_builds_compact_summary() {
        let mut g = seeded_graph();
        g.insert_edge(
            LineageWriteAuthority::Executor,
            LineageEdge {
                from_node_id: "acq-1".to_owned(),
                to_node_id: "snap-1".to_owned(),
                kind: LineageEdgeKind::Produced,
                content_hash: Some("hash-a".to_owned()),
            },
        )
        .unwrap();
        g.insert_edge(
            LineageWriteAuthority::Orchestrator,
            LineageEdge {
                from_node_id: "hyp-1".to_owned(),
                to_node_id: "snap-1".to_owned(),
                kind: LineageEdgeKind::Supports,
                content_hash: None,
            },
        )
        .unwrap();
        g.insert_edge(
            LineageWriteAuthority::Orchestrator,
            LineageEdge {
                from_node_id: "acq-1".to_owned(),
                to_node_id: "dec-1".to_owned(),
                kind: LineageEdgeKind::ApprovedBy,
                content_hash: None,
            },
        )
        .unwrap();
        let chain = g.reconstruct_chain("m-1");
        assert_eq!(chain.len(), 3);
        assert!(chain.iter().all(|c| !c.evidence_unavailable));
        let summary = g.compact_summary();
        assert_eq!(summary.total_nodes, 4);
        assert_eq!(summary.total_edges, 3);
    }
}
