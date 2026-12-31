//! Durable persistence for the cross-run Asset Graph and `targets_asset` anchors (ADR 0065).

use std::time::Duration;

use super::{
    EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, WriteFailure, bounded_limit, classify,
    non_negative, rollback, unknown_value,
};
use crate::investigation::asset_graph::{
    AssetEdge, AssetEdgeKind, AssetGraph, AssetNode, AssetNodeKind, AssetObservationState,
    TargetAssetLink, edge_kind_label, kind_label, observation_state_label,
};

fn node_kind_from_label(label: &str) -> Option<AssetNodeKind> {
    match label {
        "origin" => Some(AssetNodeKind::Origin),
        "host" => Some(AssetNodeKind::Host),
        "route_pattern" => Some(AssetNodeKind::RoutePattern),
        "endpoint" => Some(AssetNodeKind::Endpoint),
        "template_cluster" => Some(AssetNodeKind::TemplateCluster),
        "shared_asset" => Some(AssetNodeKind::SharedAsset),
        "auth_boundary" => Some(AssetNodeKind::AuthBoundary),
        "external_dependency" => Some(AssetNodeKind::ExternalDependency),
        _ => None,
    }
}

fn state_from_label(label: &str) -> Option<AssetObservationState> {
    match label {
        "active" => Some(AssetObservationState::Active),
        "unseen_in_latest" => Some(AssetObservationState::UnseenInLatest),
        "retired_by_evidence" => Some(AssetObservationState::RetiredByEvidence),
        _ => None,
    }
}

fn edge_kind_from_label(label: &str) -> Option<AssetEdgeKind> {
    match label {
        "serves" => Some(AssetEdgeKind::Serves),
        "routes_to" => Some(AssetEdgeKind::RoutesTo),
        "links_to" => Some(AssetEdgeKind::LinksTo),
        "depends_on" => Some(AssetEdgeKind::DependsOn),
        "rendered_by" => Some(AssetEdgeKind::RenderedBy),
        "protected_by" => Some(AssetEdgeKind::ProtectedBy),
        "calls" => Some(AssetEdgeKind::Calls),
        _ => None,
    }
}

impl EvidenceStore {
    /// Persists an [`AssetGraph`] atomically into `asset_nodes`, `asset_edges` and `targets_asset`.
    ///
    /// Preserves `first_seen_run_id` on existing nodes and deduplicates structural edges.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when persistence fails or write retries are exhausted.
    pub async fn save_asset_graph(&self, graph: &AssetGraph) -> Result<(), StoreError> {
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        let mut attempt = 0;

        loop {
            attempt += 1;
            match write_asset_graph_once(&connection, graph).await {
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
                    return Err(StoreError::Database("asset graph write cancelled".into()));
                }
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::Database(
                        "unexpected duplicate key during asset graph write".into(),
                    ));
                }
            }
        }
    }

    /// Marks active assets for `application` that were not observed in `latest_run_id`
    /// as `unseen_in_latest` without deleting any row (ADR 0065).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the update fails.
    pub async fn mark_unseen_assets(
        &self,
        application: &str,
        latest_run_id: &str,
    ) -> Result<(), StoreError> {
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        connection
            .execute(
                "UPDATE asset_nodes
                 SET state = 'unseen_in_latest'
                 WHERE application = ?1 AND state = 'active' AND last_seen_run_id != ?2",
                (application, latest_run_id),
            )
            .await?;
        Ok(())
    }

    /// Loads the retained [`AssetGraph`] for an application (bounded by `MAX_READ_ROWS`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or stored enum labels are unrecognised.
    pub async fn load_asset_graph(
        &self,
        application: &str,
        limit: usize,
    ) -> Result<AssetGraph, StoreError> {
        let connection = self.database.connect()?;
        let bound = bounded_limit(limit);
        let mut graph = AssetGraph::new();

        let mut node_rows = connection
            .query(
                "SELECT node_id, kind, state, canonical_key, first_seen_run_id,
                        last_seen_run_id, evidence_snapshot_id, content_hash, updated_at_unix_secs
                 FROM asset_nodes
                 WHERE application = ?1
                 ORDER BY node_id ASC
                 LIMIT ?2",
                (application, bound),
            )
            .await?;

        while let Some(row) = node_rows.next().await? {
            let kind_text = row.get::<String>(1)?;
            let state_text = row.get::<String>(2)?;
            let kind = node_kind_from_label(&kind_text)
                .ok_or_else(|| unknown_value("asset node kind", &kind_text))?;
            let state = state_from_label(&state_text)
                .ok_or_else(|| unknown_value("asset observation state", &state_text))?;
            let node_id = row.get::<String>(0)?;
            graph.nodes.insert(
                node_id.clone(),
                AssetNode {
                    node_id,
                    application: application.to_owned(),
                    kind,
                    state,
                    canonical_key: row.get::<String>(3)?,
                    first_seen_run_id: row.get::<String>(4)?,
                    last_seen_run_id: row.get::<String>(5)?,
                    evidence_snapshot_id: row.get::<Option<String>>(6)?,
                    content_hash: row.get::<Option<String>>(7)?,
                    updated_at_unix_secs: non_negative(&row, 8)?,
                },
            );
        }

        let mut edge_rows = connection
            .query(
                "SELECT e.from_node_id, e.to_node_id, e.kind, e.last_seen_run_id
                 FROM asset_edges e
                 JOIN asset_nodes n ON n.node_id = e.from_node_id
                 WHERE n.application = ?1
                 ORDER BY e.from_node_id ASC, e.to_node_id ASC, e.kind ASC
                 LIMIT ?2",
                (application, bound),
            )
            .await?;

        while let Some(row) = edge_rows.next().await? {
            let kind_text = row.get::<String>(2)?;
            let kind = edge_kind_from_label(&kind_text)
                .ok_or_else(|| unknown_value("asset edge kind", &kind_text))?;
            graph.edges.push(AssetEdge {
                from_node_id: row.get::<String>(0)?,
                to_node_id: row.get::<String>(1)?,
                kind,
                last_seen_run_id: row.get::<String>(3)?,
            });
        }

        let mut link_rows = connection
            .query(
                "SELECT t.lineage_node_id, t.asset_node_id, t.mission_id
                 FROM targets_asset t
                 JOIN asset_nodes n ON n.node_id = t.asset_node_id
                 WHERE n.application = ?1
                 ORDER BY t.lineage_node_id ASC, t.asset_node_id ASC
                 LIMIT ?2",
                (application, bound),
            )
            .await?;

        while let Some(row) = link_rows.next().await? {
            graph.target_links.push(TargetAssetLink {
                lineage_node_id: row.get::<String>(0)?,
                asset_node_id: row.get::<String>(1)?,
                mission_id: row.get::<String>(2)?,
            });
        }

        Ok(graph)
    }
}

async fn write_asset_graph_once(
    connection: &turso::Connection,
    graph: &AssetGraph,
) -> Result<(), WriteFailure> {
    connection
        .execute("BEGIN CONCURRENT", ())
        .await
        .map_err(classify)?;

    for node in graph.nodes.values() {
        let updated = i64::try_from(node.updated_at_unix_secs).unwrap_or(i64::MAX);
        if let Err(err) = connection
            .execute(
                "INSERT INTO asset_nodes
                    (node_id, application, kind, state, canonical_key, first_seen_run_id,
                     last_seen_run_id, evidence_snapshot_id, content_hash, updated_at_unix_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(node_id) DO UPDATE SET
                    state = excluded.state,
                    last_seen_run_id = excluded.last_seen_run_id,
                    evidence_snapshot_id = COALESCE(excluded.evidence_snapshot_id, asset_nodes.evidence_snapshot_id),
                    content_hash = COALESCE(excluded.content_hash, asset_nodes.content_hash),
                    updated_at_unix_secs = excluded.updated_at_unix_secs",
                (
                    node.node_id.as_str(),
                    node.application.as_str(),
                    kind_label(node.kind),
                    observation_state_label(node.state),
                    node.canonical_key.as_str(),
                    node.first_seen_run_id.as_str(),
                    node.last_seen_run_id.as_str(),
                    node.evidence_snapshot_id.as_deref(),
                    node.content_hash.as_deref(),
                    updated,
                ),
            )
            .await
            .map_err(classify)
        {
            rollback(connection).await;
            return Err(err);
        }
    }

    for edge in &graph.edges {
        if let Err(err) = connection
            .execute(
                "INSERT INTO asset_edges (from_node_id, to_node_id, kind, last_seen_run_id)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(from_node_id, to_node_id, kind) DO UPDATE SET
                    last_seen_run_id = excluded.last_seen_run_id",
                (
                    edge.from_node_id.as_str(),
                    edge.to_node_id.as_str(),
                    edge_kind_label(edge.kind),
                    edge.last_seen_run_id.as_str(),
                ),
            )
            .await
            .map_err(classify)
        {
            rollback(connection).await;
            return Err(err);
        }
    }

    for link in &graph.target_links {
        if let Err(err) = connection
            .execute(
                "INSERT OR IGNORE INTO targets_asset (lineage_node_id, asset_node_id, mission_id)
                 VALUES (?1, ?2, ?3)",
                (
                    link.lineage_node_id.as_str(),
                    link.asset_node_id.as_str(),
                    link.mission_id.as_str(),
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
    use crate::investigation::asset_graph::{asset_node_id, sanitise_canonical_key};
    use crate::investigation::lineage::LineageWriteAuthority;

    #[tokio::test]
    async fn asset_graph_round_trips_and_preserves_first_seen_across_reopen() {
        let dir = std::env::temp_dir().join(format!("nzw-asset-graph-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("evidence.db");
        let store = EvidenceStore::open(&path).await.unwrap();

        let mut graph = AssetGraph::new();
        let origin_key = sanitise_canonical_key("https://example.org");
        let origin_id = asset_node_id("app-g", AssetNodeKind::Origin, &origin_key);
        let ep_key = sanitise_canonical_key("https://example.org/pricing?token=hidden");
        let ep_id = asset_node_id("app-g", AssetNodeKind::Endpoint, &ep_key);
        graph
            .upsert_node(
                LineageWriteAuthority::Executor,
                AssetNode {
                    node_id: origin_id.clone(),
                    application: "app-g".to_owned(),
                    kind: AssetNodeKind::Origin,
                    state: AssetObservationState::Active,
                    canonical_key: origin_key,
                    first_seen_run_id: "run-1".to_owned(),
                    last_seen_run_id: "run-1".to_owned(),
                    evidence_snapshot_id: None,
                    content_hash: None,
                    updated_at_unix_secs: 100,
                },
            )
            .unwrap();
        graph
            .upsert_node(
                LineageWriteAuthority::Executor,
                AssetNode {
                    node_id: ep_id.clone(),
                    application: "app-g".to_owned(),
                    kind: AssetNodeKind::Endpoint,
                    state: AssetObservationState::Active,
                    canonical_key: ep_key,
                    first_seen_run_id: "run-1".to_owned(),
                    last_seen_run_id: "run-1".to_owned(),
                    evidence_snapshot_id: Some("snap-1".to_owned()),
                    content_hash: Some("sha256:1".to_owned()),
                    updated_at_unix_secs: 100,
                },
            )
            .unwrap();
        graph
            .add_edge(
                LineageWriteAuthority::Executor,
                AssetEdge {
                    from_node_id: origin_id,
                    to_node_id: ep_id.clone(),
                    kind: AssetEdgeKind::Serves,
                    last_seen_run_id: "run-1".to_owned(),
                },
            )
            .unwrap();
        graph
            .link_lineage_target(
                LineageWriteAuthority::Orchestrator,
                TargetAssetLink {
                    lineage_node_id: "intent-1".to_owned(),
                    asset_node_id: ep_id.clone(),
                    mission_id: "mission-1".to_owned(),
                },
            )
            .unwrap();
        store.save_asset_graph(&graph).await.unwrap();

        // Update same endpoint in run-2; first_seen_run_id must remain run-1.
        graph.nodes.get_mut(&ep_id).unwrap().first_seen_run_id = "run-2".to_owned();
        graph.nodes.get_mut(&ep_id).unwrap().last_seen_run_id = "run-2".to_owned();
        store.save_asset_graph(&graph).await.unwrap();
        // Origin stayed at run-1 so mark_unseen_assets must flag it without deleting it.
        store.mark_unseen_assets("app-g", "run-2").await.unwrap();

        drop(store);
        let reopened = EvidenceStore::open(&path).await.unwrap();
        let loaded = reopened.load_asset_graph("app-g", 100).await.unwrap();
        assert_eq!(loaded.nodes.len(), 2);
        assert_eq!(loaded.edges.len(), 1);
        assert_eq!(loaded.target_links.len(), 1);
        assert_eq!(loaded.nodes.get(&ep_id).unwrap().first_seen_run_id, "run-1");
        assert_eq!(loaded.nodes.get(&ep_id).unwrap().last_seen_run_id, "run-2");
        assert_eq!(
            loaded
                .nodes
                .values()
                .filter(|n| n.state == AssetObservationState::UnseenInLatest)
                .count(),
            1
        );
        assert!(
            !loaded
                .nodes
                .get(&ep_id)
                .unwrap()
                .canonical_key
                .contains("hidden")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
