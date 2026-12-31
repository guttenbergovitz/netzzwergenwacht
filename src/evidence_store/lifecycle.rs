//! Durable persistence for ADR 0066 finding lifecycle records and immutable history.

use std::time::Duration;

use super::{
    EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, WriteFailure, bounded_limit, classify,
    non_negative, rollback, unknown_value,
};
use crate::domain::FindingFingerprint;
use crate::remediation::{
    FindingLifecycleState, LifecycleRecord, LifecycleTransitionEntry, TransitionActor,
};

const fn state_label(state: FindingLifecycleState) -> &'static str {
    match state {
        FindingLifecycleState::Open => "open",
        FindingLifecycleState::Claimed => "claimed",
        FindingLifecycleState::FixedPendingVerification => "fixed_pending_verification",
        FindingLifecycleState::Verified => "verified",
        FindingLifecycleState::Unverified => "unverified",
        FindingLifecycleState::Regressed => "regressed",
        FindingLifecycleState::Waived => "waived",
    }
}

fn state_from_label(label: &str) -> Option<FindingLifecycleState> {
    match label {
        "open" => Some(FindingLifecycleState::Open),
        "claimed" => Some(FindingLifecycleState::Claimed),
        "fixed_pending_verification" => Some(FindingLifecycleState::FixedPendingVerification),
        "verified" => Some(FindingLifecycleState::Verified),
        "unverified" => Some(FindingLifecycleState::Unverified),
        "regressed" => Some(FindingLifecycleState::Regressed),
        "waived" => Some(FindingLifecycleState::Waived),
        _ => None,
    }
}

const fn actor_label(actor: TransitionActor) -> &'static str {
    match actor {
        TransitionActor::Operator => "operator",
        TransitionActor::CodingAgent => "coding_agent",
        TransitionActor::VerificationEngine => "verification_engine",
    }
}

fn actor_from_label(label: &str) -> Option<TransitionActor> {
    match label {
        "operator" => Some(TransitionActor::Operator),
        "coding_agent" => Some(TransitionActor::CodingAgent),
        "verification_engine" => Some(TransitionActor::VerificationEngine),
        _ => None,
    }
}

impl EvidenceStore {
    /// Persists a [`LifecycleRecord`] and appends any new immutable transition history entries.
    ///
    /// History entries are keyed by `(application, finding_id, seq)` and inserted with
    /// `INSERT OR IGNORE`, so repeated saves are idempotent and prior verification records
    /// are never erased.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when persistence fails or write retries are exhausted.
    pub async fn save_finding_lifecycle(
        &self,
        application: &str,
        record: &LifecycleRecord,
        recorded_at_unix_secs: i64,
    ) -> Result<(), StoreError> {
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        let mut attempt = 0;

        loop {
            attempt += 1;
            match write_lifecycle_once(&connection, application, record, recorded_at_unix_secs)
                .await
            {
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
                    return Err(StoreError::Database(
                        "finding lifecycle write cancelled".into(),
                    ));
                }
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::Database(
                        "unexpected duplicate key during finding lifecycle write".into(),
                    ));
                }
            }
        }
    }

    /// Loads one persisted [`LifecycleRecord`] and its ordered transition history.
    ///
    /// Returns `Ok(None)` when no lifecycle record exists for `(application, finding_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or stored enum labels are unrecognised.
    pub async fn load_finding_lifecycle(
        &self,
        application: &str,
        finding_id: &str,
    ) -> Result<Option<LifecycleRecord>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT state, evidence_version
                 FROM finding_lifecycle
                 WHERE application = ?1 AND finding_id = ?2",
                (application, finding_id),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let state_text = row.get::<String>(0)?;
        let state = state_from_label(&state_text)
            .ok_or_else(|| unknown_value("finding lifecycle state", &state_text))?;
        let evidence_version = non_negative(&row, 1)?;
        let history = load_history(&connection, application, finding_id).await?;

        Ok(Some(LifecycleRecord {
            finding_id: FindingFingerprint(finding_id.to_owned()),
            state,
            evidence_version,
            history,
        }))
    }

    /// Lists persisted [`LifecycleRecord`] entries for an application, bounded by `MAX_READ_ROWS`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or stored enum labels are unrecognised.
    pub async fn list_finding_lifecycles(
        &self,
        application: &str,
        limit: usize,
    ) -> Result<Vec<LifecycleRecord>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT finding_id, state, evidence_version
                 FROM finding_lifecycle
                 WHERE application = ?1
                 ORDER BY finding_id ASC
                 LIMIT ?2",
                (application, bounded_limit(limit)),
            )
            .await?;

        let mut records = Vec::new();
        while let Some(row) = rows.next().await? {
            let finding_id = row.get::<String>(0)?;
            let state_text = row.get::<String>(1)?;
            let state = state_from_label(&state_text)
                .ok_or_else(|| unknown_value("finding lifecycle state", &state_text))?;
            let evidence_version = non_negative(&row, 2)?;
            records.push(LifecycleRecord {
                finding_id: FindingFingerprint(finding_id),
                state,
                evidence_version,
                history: Vec::new(),
            });
        }

        for record in &mut records {
            record.history = load_history(&connection, application, &record.finding_id.0).await?;
        }
        Ok(records)
    }
}

async fn write_lifecycle_once(
    connection: &turso::Connection,
    application: &str,
    record: &LifecycleRecord,
    recorded_at_unix_secs: i64,
) -> Result<(), WriteFailure> {
    connection
        .execute("BEGIN CONCURRENT", ())
        .await
        .map_err(classify)?;

    let ev = i64::try_from(record.evidence_version).unwrap_or(i64::MAX);
    if let Err(err) = connection
        .execute(
            "INSERT INTO finding_lifecycle
                (application, finding_id, state, evidence_version, updated_at_unix_secs)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(application, finding_id) DO UPDATE SET
                state = excluded.state,
                evidence_version = excluded.evidence_version,
                updated_at_unix_secs = excluded.updated_at_unix_secs",
            (
                application,
                record.finding_id.0.as_str(),
                state_label(record.state),
                ev,
                recorded_at_unix_secs,
            ),
        )
        .await
        .map_err(classify)
    {
        rollback(connection).await;
        return Err(err);
    }

    for (idx, entry) in record.history.iter().enumerate() {
        let seq = i64::try_from(idx).unwrap_or(i64::MAX);
        let entry_ev = i64::try_from(entry.evidence_version).unwrap_or(i64::MAX);
        if let Err(err) = connection
            .execute(
                "INSERT OR IGNORE INTO finding_lifecycle_history
                    (application, finding_id, seq, from_state, to_state, actor, actor_ref,
                     evidence_version, recorded_at_unix_secs, note, external_ref, unverified_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                (
                    application,
                    record.finding_id.0.as_str(),
                    seq,
                    state_label(entry.from),
                    state_label(entry.to),
                    actor_label(entry.actor),
                    entry.actor_ref.as_str(),
                    entry_ev,
                    recorded_at_unix_secs,
                    entry.note.as_deref(),
                    entry.external_ref.as_deref(),
                    entry.unverified_reason.as_deref(),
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

async fn load_history(
    connection: &turso::Connection,
    application: &str,
    finding_id: &str,
) -> Result<Vec<LifecycleTransitionEntry>, StoreError> {
    let mut rows = connection
        .query(
            "SELECT from_state, to_state, actor, actor_ref, evidence_version,
                    note, external_ref, unverified_reason
             FROM finding_lifecycle_history
             WHERE application = ?1 AND finding_id = ?2
             ORDER BY seq ASC",
            (application, finding_id),
        )
        .await?;

    let mut history = Vec::new();
    while let Some(row) = rows.next().await? {
        let from_text = row.get::<String>(0)?;
        let to_text = row.get::<String>(1)?;
        let actor_text = row.get::<String>(2)?;
        let from = state_from_label(&from_text)
            .ok_or_else(|| unknown_value("finding lifecycle from_state", &from_text))?;
        let to = state_from_label(&to_text)
            .ok_or_else(|| unknown_value("finding lifecycle to_state", &to_text))?;
        let actor = actor_from_label(&actor_text)
            .ok_or_else(|| unknown_value("finding lifecycle actor", &actor_text))?;
        history.push(LifecycleTransitionEntry {
            from,
            to,
            actor,
            actor_ref: row.get::<String>(3)?,
            evidence_version: non_negative(&row, 4)?,
            note: row.get::<Option<String>>(5)?,
            external_ref: row.get::<Option<String>>(6)?,
            unverified_reason: row.get::<Option<String>>(7)?,
        });
    }
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::clean_room::{
        VerificationOutcome, VerificationSource, VerificationVerdict,
    };
    use crate::remediation::{
        LifecycleTransitionInput, apply_claim_transition, apply_verification_outcome,
    };

    #[tokio::test]
    async fn lifecycle_round_trips_and_stays_idempotent_across_reopen() {
        let dir = std::env::temp_dir().join(format!("nzw-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("evidence.db");
        let store = EvidenceStore::open(&path).await.unwrap();

        assert!(
            store
                .load_finding_lifecycle("app-1", "missing")
                .await
                .unwrap()
                .is_none()
        );

        let mut record = LifecycleRecord::new(FindingFingerprint("fp-123".to_owned()), 3);
        apply_claim_transition(
            &mut record,
            &LifecycleTransitionInput {
                target_state: FindingLifecycleState::Claimed,
                actor: TransitionActor::CodingAgent,
                actor_ref: "agent-a".to_owned(),
                note: Some("Triaging".to_owned()),
                external_ref: Some("PR-10".to_owned()),
            },
        )
        .unwrap();
        let gone = VerificationOutcome {
            verdict: VerificationVerdict::Gone,
            source: VerificationSource::DeterministicReplay,
            reason: "Absent with full coverage".to_owned(),
            marker_verified: false,
            fresh_evidence_refs: Vec::new(),
        };
        apply_verification_outcome(&mut record, &gone, 3, 3).unwrap();
        store
            .save_finding_lifecycle("app-1", &record, 1_700_000_001)
            .await
            .unwrap();
        // Idempotent repeat save must not duplicate history entries.
        store
            .save_finding_lifecycle("app-1", &record, 1_700_000_002)
            .await
            .unwrap();

        drop(store);
        let reopened = EvidenceStore::open(&path).await.unwrap();
        let loaded = reopened
            .load_finding_lifecycle("app-1", "fp-123")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.state, FindingLifecycleState::Verified);
        assert_eq!(loaded.history.len(), 2);
        assert!(loaded.was_ever_verified());

        let listed = reopened.list_finding_lifecycles("app-1", 10).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].finding_id.0, "fp-123");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unknown_lifecycle_state_in_store_returns_error() {
        let dir = std::env::temp_dir().join(format!("nzw-lifecycle-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("evidence.db");
        let store = EvidenceStore::open(&path).await.unwrap();
        let conn = store.database.connect().unwrap();
        conn.execute(
            "INSERT INTO finding_lifecycle
                (application, finding_id, state, evidence_version, updated_at_unix_secs)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            ("app-bad", "fp-bad", "bogus_state", 1_i64, 1_700_000_000_i64),
        )
        .await
        .unwrap();

        let err = store
            .load_finding_lifecycle("app-bad", "fp-bad")
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Database(msg) if msg.contains("bogus_state")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
