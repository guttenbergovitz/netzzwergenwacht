//! Persistence for per-run evaluated rule sets powering `nzw verify --latest`.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{
    EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, StoredFinding, WriteFailure, classify, rollback,
};
use crate::domain::redacted_url;

/// Stored baseline run with its findings and exact evaluated rule IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuditBaseline {
    /// Stored run identifier.
    pub run_id: String,
    /// Redacted seed URL.
    pub seed_url: String,
    /// Unix timestamp when the baseline run was recorded.
    pub recorded_at_unix_secs: u64,
    /// Persisted findings for the baseline page.
    pub findings: Vec<StoredFinding>,
    /// Rule IDs that actually executed (`Passed` or `Failed`) during the baseline run.
    pub evaluated_rules: BTreeSet<String>,
}

impl EvidenceStore {
    /// Records the exact set of evaluated rule IDs for a persisted run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persistence fails or write retries are exhausted.
    pub async fn save_run_evaluated_rules(
        &self,
        run_id: &str,
        rule_ids: &[String],
    ) -> Result<(), StoreError> {
        if rule_ids.is_empty() {
            return Ok(());
        }
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        let mut attempt = 0;

        loop {
            attempt += 1;
            match write_evaluated_rules_once(&connection, run_id, rule_ids).await {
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
                        "evaluated rules write cancelled".into(),
                    ));
                }
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::Database(
                        "unexpected duplicate key during evaluated rules write".into(),
                    ));
                }
            }
        }
    }

    /// Loads the evaluated rule IDs recorded for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn load_run_evaluated_rules(
        &self,
        run_id: &str,
    ) -> Result<BTreeSet<String>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT rule_id FROM run_evaluated_rules WHERE run_id = ?1 ORDER BY rule_id ASC",
                (run_id,),
            )
            .await?;
        let mut out = BTreeSet::new();
        while let Some(row) = rows.next().await? {
            out.insert(row.get::<String>(0)?);
        }
        Ok(out)
    }

    /// Loads the newest stored run for `url` that recorded its `evaluated_rules` set.
    ///
    /// Pre-v18 runs lacking `run_evaluated_rules` rows are skipped so `nzw verify --latest`
    /// never silently treats unevaluated rules as clean.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn latest_audit_baseline(
        &self,
        url: &str,
    ) -> Result<Option<StoredAuditBaseline>, StoreError> {
        let clean_url = redacted_url(url);
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT r.run_id, r.seed_url, r.recorded_at_unix_secs
                 FROM runs r
                 WHERE r.seed_url = ?1
                   AND EXISTS (SELECT 1 FROM run_evaluated_rules e WHERE e.run_id = r.run_id)
                 ORDER BY r.recorded_at_unix_secs DESC, r.rowid DESC
                 LIMIT 1",
                (clean_url.as_str(),),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let run_id = row.get::<String>(0)?;
        let seed_url = row.get::<String>(1)?;
        let recorded_at_unix_secs = u64::try_from(row.get::<i64>(2)?.max(0)).unwrap_or(0);
        let (findings, _) = self.findings_up_to(&run_id, 4_096).await?;
        let evaluated_rules = self.load_run_evaluated_rules(&run_id).await?;
        Ok(Some(StoredAuditBaseline {
            run_id,
            seed_url,
            recorded_at_unix_secs,
            findings,
            evaluated_rules,
        }))
    }
}

async fn write_evaluated_rules_once(
    connection: &turso::Connection,
    run_id: &str,
    rule_ids: &[String],
) -> Result<(), WriteFailure> {
    connection
        .execute("BEGIN CONCURRENT", ())
        .await
        .map_err(classify)?;
    let stmt = match connection
        .prepare(
            "INSERT OR IGNORE INTO run_evaluated_rules (run_id, rule_id)
             VALUES (?1, ?2)",
        )
        .await
        .map_err(classify)
    {
        Ok(stmt) => stmt,
        Err(err) => {
            rollback(connection).await;
            return Err(err);
        }
    };
    let mut stmt = stmt;
    for rule_id in rule_ids {
        if let Err(err) = stmt
            .execute((run_id, rule_id.as_str()))
            .await
            .map_err(classify)
        {
            rollback(connection).await;
            return Err(err);
        }
    }
    connection
        .execute("COMMIT", ())
        .await
        .map_err(classify)
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brigade::DwarfId;
    use crate::domain::{
        AnalyserResult, AuditTarget, CheckStatus, CollectorOutcome, Confidence, EvidenceLevel,
        EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind,
        RuleId, Severity, TargetPolicy,
    };

    fn sample_report(url: &str, captured_at: u64) -> crate::analysis::AuditReport {
        let target = AuditTarget::parse(url, TargetPolicy::PublicOnly).unwrap();
        crate::analysis::AuditReport {
            schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
            target,
            captured_at_unix_secs: captured_at,
            http: CollectorOutcome::Skipped {
                reason: "fixture".to_owned(),
            },
            level2_collectors: Vec::new(),
            rendered_history: None,
            ai_synthesis: None,
            store_error: None,
            cancelled: false,
            analysers: vec![AnalyserResult {
                dwarf_id: DwarfId::Sicherheits,
                findings: vec![Finding {
                    fingerprint: FindingFingerprint("fp-1".to_owned()),
                    rule_id: RuleId::new("sec.headers.csp"),
                    category: FindingCategory::Security,
                    evidence_level: EvidenceLevel::Source,
                    kind: FindingKind::Deterministic,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    title: "Missing CSP".to_owned(),
                    summary: "No CSP header".to_owned(),
                    evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "missing")],
                    remediation: None,
                }],
                checks: vec![
                    CheckStatus::failed("sec.headers.csp", EvidenceLevel::Source),
                    CheckStatus::passed("sec.headers.hsts", EvidenceLevel::Source),
                    CheckStatus::Skipped {
                        rule_id: RuleId::new("sec.tls.ciphers"),
                        evidence_level: EvidenceLevel::Source,
                        reason: "skipped".to_owned(),
                    },
                ],
            }],
            summary: crate::analysis::AuditSummary::default(),
        }
    }

    #[tokio::test]
    async fn latest_audit_baseline_round_trips_evaluated_rules_only() {
        let dir = std::env::temp_dir().join(format!(
            "nzw-eval-rules-{}",
            crate::orchestration::unique_run_id("test")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = EvidenceStore::open(&dir.join("evidence.db")).await.unwrap();
        let report = sample_report("https://example.org/", 1_700_000_000);
        store
            .record_audit_report("run-1", "example.org", &report, 1_700_000_000, None)
            .await
            .unwrap();
        let loaded = store
            .latest_audit_baseline("https://example.org/")
            .await
            .unwrap()
            .expect("baseline present");
        assert_eq!(loaded.run_id, "run-1");
        assert_eq!(loaded.findings.len(), 1);
        assert_eq!(
            loaded.evaluated_rules,
            BTreeSet::from(["sec.headers.csp".to_owned(), "sec.headers.hsts".to_owned()])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
