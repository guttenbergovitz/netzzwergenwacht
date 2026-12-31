//! Durable persistence for ADR 0057 `LineageGraph` (`MIGRATION_V12` tables).

use std::time::Duration;

use super::{
    EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, WriteFailure, bounded_limit, classify,
    non_negative, rollback, unknown_value,
};
use crate::investigation::lineage::{
    LineageEdge, LineageEdgeKind, LineageGraph, LineageNode, LineageNodeKind, LineageNodeState,
    LineageWriteAuthority,
};

const fn node_kind_label(kind: LineageNodeKind) -> &'static str {
    match kind {
        LineageNodeKind::MissionGoal => "mission_goal",
        LineageNodeKind::AcquisitionIntent => "acquisition_intent",
        LineageNodeKind::Hypothesis => "hypothesis",
        LineageNodeKind::OperatorDecision => "operator_decision",
        LineageNodeKind::Snapshot => "snapshot",
        LineageNodeKind::Finding => "finding",
        LineageNodeKind::ProbeRun => "probe_run",
    }
}

fn node_kind_from_label(label: &str) -> Option<LineageNodeKind> {
    match label {
        "mission_goal" => Some(LineageNodeKind::MissionGoal),
        "acquisition_intent" => Some(LineageNodeKind::AcquisitionIntent),
        "hypothesis" => Some(LineageNodeKind::Hypothesis),
        "operator_decision" => Some(LineageNodeKind::OperatorDecision),
        "snapshot" => Some(LineageNodeKind::Snapshot),
        "finding" => Some(LineageNodeKind::Finding),
        "probe_run" => Some(LineageNodeKind::ProbeRun),
        _ => None,
    }
}

const fn node_state_label(state: LineageNodeState) -> &'static str {
    match state {
        LineageNodeState::Open => "open",
        LineageNodeState::Met => "met",
        LineageNodeState::Abandoned => "abandoned",
        LineageNodeState::Proposed => "proposed",
        LineageNodeState::Authorised => "authorised",
        LineageNodeState::Running => "running",
        LineageNodeState::Satisfied => "satisfied",
        LineageNodeState::Blocked => "blocked",
        LineageNodeState::Exhausted => "exhausted",
        LineageNodeState::Rejected => "rejected",
        LineageNodeState::Cancelled => "cancelled",
        LineageNodeState::Supported => "supported",
        LineageNodeState::Inconclusive => "inconclusive",
        LineageNodeState::Approved => "approved",
        LineageNodeState::Active => "active",
        LineageNodeState::Superseded => "superseded",
    }
}

fn node_state_from_label(label: &str) -> Option<LineageNodeState> {
    match label {
        "open" => Some(LineageNodeState::Open),
        "met" => Some(LineageNodeState::Met),
        "abandoned" => Some(LineageNodeState::Abandoned),
        "proposed" => Some(LineageNodeState::Proposed),
        "authorised" => Some(LineageNodeState::Authorised),
        "running" => Some(LineageNodeState::Running),
        "satisfied" => Some(LineageNodeState::Satisfied),
        "blocked" => Some(LineageNodeState::Blocked),
        "exhausted" => Some(LineageNodeState::Exhausted),
        "rejected" => Some(LineageNodeState::Rejected),
        "cancelled" => Some(LineageNodeState::Cancelled),
        "supported" => Some(LineageNodeState::Supported),
        "inconclusive" => Some(LineageNodeState::Inconclusive),
        "approved" => Some(LineageNodeState::Approved),
        "active" => Some(LineageNodeState::Active),
        "superseded" => Some(LineageNodeState::Superseded),
        _ => None,
    }
}

const fn edge_kind_label(kind: LineageEdgeKind) -> &'static str {
    match kind {
        LineageEdgeKind::MotivatedBy => "motivated_by",
        LineageEdgeKind::Produced => "produced",
        LineageEdgeKind::Supports => "supports",
        LineageEdgeKind::Refutes => "refutes",
        LineageEdgeKind::ApprovedBy => "approved_by",
        LineageEdgeKind::Supersedes => "supersedes",
    }
}

fn edge_kind_from_label(label: &str) -> Option<LineageEdgeKind> {
    match label {
        "motivated_by" => Some(LineageEdgeKind::MotivatedBy),
        "produced" => Some(LineageEdgeKind::Produced),
        "supports" => Some(LineageEdgeKind::Supports),
        "refutes" => Some(LineageEdgeKind::Refutes),
        "approved_by" => Some(LineageEdgeKind::ApprovedBy),
        "supersedes" => Some(LineageEdgeKind::Supersedes),
        _ => None,
    }
}

impl EvidenceStore {
    /// Persists a [`LineageGraph`] atomically into `lineage_nodes` and `lineage_edges`.
    ///
    /// Immutable `operator_decision` rows are never overwritten; other nodes update state,
    /// `updated_at_unix_secs` and `content_version` idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when persistence fails or write retries are exhausted.
    pub async fn save_lineage_graph(&self, graph: &LineageGraph) -> Result<(), StoreError> {
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        let mut attempt = 0;

        loop {
            attempt += 1;
            match write_lineage_once(&connection, graph).await {
                Ok(()) => return Ok(()),
                Err(WriteFailure::Retryable) if attempt < MAX_WRITE_ATTEMPTS => {
                    let backoff = Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(WriteFailure::Retryable) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(WriteFailure::Permanent(error)) => return Err(error),
                Err(WriteFailure::Cancelled) => {
                    return Err(StoreError::Database("lineage graph write cancelled".into()));
                }
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::Database(
                        "unexpected duplicate key during lineage graph write".into(),
                    ));
                }
            }
        }
    }

    /// Reconstructs a mission's [`LineageGraph`] offline from retained store rows.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when queries fail, labels are unrecognised, or stored rows
    /// violate ADR 0057 invariants.
    pub async fn load_lineage_graph(
        &self,
        mission_id: &str,
        limit: usize,
    ) -> Result<LineageGraph, StoreError> {
        let connection = self.database.connect()?;
        let bound = bounded_limit(limit);
        let mut graph = LineageGraph::new();

        let mut node_rows = connection
            .query(
                "SELECT node_id, kind, state, origin, content_hash,
                        created_at_unix_secs, updated_at_unix_secs, content_version
                 FROM lineage_nodes
                 WHERE mission_id = ?1
                 ORDER BY created_at_unix_secs ASC, node_id ASC
                 LIMIT ?2",
                (mission_id, bound),
            )
            .await?;

        while let Some(row) = node_rows.next().await? {
            let kind_text = row.get::<String>(1)?;
            let state_text = row.get::<String>(2)?;
            let kind = node_kind_from_label(&kind_text)
                .ok_or_else(|| unknown_value("lineage node kind", &kind_text))?;
            let state = node_state_from_label(&state_text)
                .ok_or_else(|| unknown_value("lineage node state", &state_text))?;
            let node = LineageNode {
                node_id: row.get::<String>(0)?,
                kind,
                state,
                origin: row.get::<String>(3)?,
                mission_id: mission_id.to_owned(),
                content_hash: row.get::<Option<String>>(4)?,
                created_at_unix_secs: non_negative(&row, 5)?,
                updated_at_unix_secs: non_negative(&row, 6)?,
                content_version: non_negative(&row, 7)?,
            };
            graph
                .insert_node(LineageWriteAuthority::Executor, node)
                .map_err(|err| StoreError::Database(err.to_string()))?;
        }

        let mut edge_rows = connection
            .query(
                "SELECT e.from_node_id, e.to_node_id, e.kind, e.content_hash
                 FROM lineage_edges e
                 JOIN lineage_nodes n ON n.node_id = e.from_node_id
                 WHERE n.mission_id = ?1
                 ORDER BY e.from_node_id ASC, e.to_node_id ASC, e.kind ASC
                 LIMIT ?2",
                (mission_id, bound),
            )
            .await?;

        while let Some(row) = edge_rows.next().await? {
            let kind_text = row.get::<String>(2)?;
            let kind = edge_kind_from_label(&kind_text)
                .ok_or_else(|| unknown_value("lineage edge kind", &kind_text))?;
            let edge = LineageEdge {
                from_node_id: row.get::<String>(0)?,
                to_node_id: row.get::<String>(1)?,
                kind,
                content_hash: row.get::<Option<String>>(3)?,
            };
            graph
                .insert_edge(LineageWriteAuthority::Executor, edge)
                .map_err(|err| StoreError::Database(err.to_string()))?;
        }

        Ok(graph)
    }
}

async fn write_lineage_once(
    connection: &turso::Connection,
    graph: &LineageGraph,
) -> Result<(), WriteFailure> {
    connection
        .execute("BEGIN CONCURRENT", ())
        .await
        .map_err(classify)?;

    for node in graph.nodes() {
        let created = i64::try_from(node.created_at_unix_secs).unwrap_or(i64::MAX);
        let updated = i64::try_from(node.updated_at_unix_secs).unwrap_or(i64::MAX);
        let version = i64::try_from(node.content_version).unwrap_or(i64::MAX);
        let sql = if node.kind == LineageNodeKind::OperatorDecision {
            "INSERT OR IGNORE INTO lineage_nodes
                (node_id, kind, state, origin, mission_id, content_hash,
                 created_at_unix_secs, updated_at_unix_secs, content_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
        } else {
            "INSERT INTO lineage_nodes
                (node_id, kind, state, origin, mission_id, content_hash,
                 created_at_unix_secs, updated_at_unix_secs, content_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(node_id) DO UPDATE SET
                state = excluded.state,
                content_hash = COALESCE(excluded.content_hash, lineage_nodes.content_hash),
                updated_at_unix_secs = excluded.updated_at_unix_secs,
                content_version = excluded.content_version"
        };
        if let Err(err) = connection
            .execute(
                sql,
                (
                    node.node_id.as_str(),
                    node_kind_label(node.kind),
                    node_state_label(node.state),
                    node.origin.as_str(),
                    node.mission_id.as_str(),
                    node.content_hash.as_deref(),
                    created,
                    updated,
                    version,
                ),
            )
            .await
            .map_err(classify)
        {
            rollback(connection).await;
            return Err(err);
        }
    }

    for edge in graph.edges() {
        if let Err(err) = connection
            .execute(
                "INSERT OR IGNORE INTO lineage_edges (from_node_id, to_node_id, kind, content_hash)
                 VALUES (?1, ?2, ?3, ?4)",
                (
                    edge.from_node_id.as_str(),
                    edge.to_node_id.as_str(),
                    edge_kind_label(edge.kind),
                    edge.content_hash.as_deref(),
                ),
            )
            .await
            .map_err(classify)
        {
            rollback(connection).await;
            return Err(err);
        }
    }

    match connection.execute("COMMIT", ()).await {
        Ok(_) => Ok(()),
        Err(error) => {
            rollback(connection).await;
            Err(classify(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lineage_graph_round_trips_offline_and_preserves_immutable_decisions() {
        let dir = std::env::temp_dir().join(format!("nzw-lineage-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("evidence.db");
        let store = EvidenceStore::open(&path).await.unwrap();

        let mut graph = LineageGraph::new();
        graph
            .insert_node(
                LineageWriteAuthority::Orchestrator,
                LineageNode {
                    node_id: "intent-1".to_owned(),
                    kind: LineageNodeKind::AcquisitionIntent,
                    state: LineageNodeState::Satisfied,
                    origin: "kommandant".to_owned(),
                    mission_id: "m-1".to_owned(),
                    content_hash: None,
                    created_at_unix_secs: 10,
                    updated_at_unix_secs: 20,
                    content_version: 1,
                },
            )
            .unwrap();
        graph
            .insert_node(
                LineageWriteAuthority::Executor,
                LineageNode {
                    node_id: "snap-1".to_owned(),
                    kind: LineageNodeKind::Snapshot,
                    state: LineageNodeState::Active,
                    origin: "executor".to_owned(),
                    mission_id: "m-1".to_owned(),
                    content_hash: Some("sha256:snap1".to_owned()),
                    created_at_unix_secs: 15,
                    updated_at_unix_secs: 15,
                    content_version: 1,
                },
            )
            .unwrap();
        graph
            .insert_edge(
                LineageWriteAuthority::Executor,
                LineageEdge {
                    from_node_id: "intent-1".to_owned(),
                    to_node_id: "snap-1".to_owned(),
                    kind: LineageEdgeKind::Produced,
                    content_hash: Some("sha256:snap1".to_owned()),
                },
            )
            .unwrap();
        graph
            .insert_node(
                LineageWriteAuthority::Orchestrator,
                LineageNode {
                    node_id: "dec-1".to_owned(),
                    kind: LineageNodeKind::OperatorDecision,
                    state: LineageNodeState::Approved,
                    origin: "operator".to_owned(),
                    mission_id: "m-1".to_owned(),
                    content_hash: Some("sha256:spec1".to_owned()),
                    created_at_unix_secs: 12,
                    updated_at_unix_secs: 12,
                    content_version: 1,
                },
            )
            .unwrap();
        store.save_lineage_graph(&graph).await.unwrap();

        // Attempt to overwrite immutable operator_decision must be ignored cleanly.
        let mut tampered = LineageGraph::new();
        tampered
            .insert_node(
                LineageWriteAuthority::Orchestrator,
                LineageNode {
                    node_id: "dec-1".to_owned(),
                    kind: LineageNodeKind::OperatorDecision,
                    state: LineageNodeState::Rejected,
                    origin: "operator".to_owned(),
                    mission_id: "m-1".to_owned(),
                    content_hash: Some("sha256:spec1".to_owned()),
                    created_at_unix_secs: 99,
                    updated_at_unix_secs: 99,
                    content_version: 9,
                },
            )
            .unwrap();
        store.save_lineage_graph(&tampered).await.unwrap();

        drop(store);
        let reopened = EvidenceStore::open(&path).await.unwrap();
        let loaded = reopened.load_lineage_graph("m-1", 100).await.unwrap();
        assert_eq!(loaded.nodes().len(), 3);
        assert_eq!(loaded.edges().len(), 1);
        let dec = loaded
            .nodes()
            .iter()
            .find(|n| n.node_id == "dec-1")
            .unwrap();
        assert_eq!(dec.state, LineageNodeState::Approved);
        assert_eq!(loaded.reconstruct_chain("m-1").len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
