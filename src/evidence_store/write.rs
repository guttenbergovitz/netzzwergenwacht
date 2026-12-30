//! Write path: one recorded run and its observations.

use super::{
    CrawlRecord, EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, WriteFailure, classify,
    confidence_label, count, epoch, evidence_source_label, flag, insert_graph_results,
    insert_page_validators, page_status_label, page_type_label, resource_kind_label,
    resource_status_label, robots_label, rollback, severity_label, systemic_label,
};

/// Maximum `page_validators` rows committed per cache transaction after the atomic run commit.
const VALIDATOR_BATCH_SIZE: usize = 256;

impl EvidenceStore {
    pub(super) async fn write_once(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
        cancel: Option<&crate::cancellation::CancellationSignal>,
    ) -> Result<(), WriteFailure> {
        if cancel.is_some_and(crate::cancellation::CancellationSignal::is_cancelled) {
            return Err(WriteFailure::Cancelled);
        }
        connection
            .execute("BEGIN CONCURRENT", ())
            .await
            .map_err(classify)?;

        let outcome = self.insert_run(connection, record).await;
        match outcome {
            Ok(()) => {}
            Err(failure) => {
                rollback(connection).await;
                return Err(failure);
            }
        }

        if let Err(failure) = self.insert_observations(connection, record).await {
            rollback(connection).await;
            return Err(failure);
        }

        if let Err(failure) = insert_verdicts(connection, record).await {
            rollback(connection).await;
            return Err(failure);
        }

        // Last atomic check before commit so a run cancelled during persistence records nothing.
        if cancel.is_some_and(crate::cancellation::CancellationSignal::is_cancelled) {
            rollback(connection).await;
            return Err(WriteFailure::Cancelled);
        }

        match connection.execute("COMMIT", ()).await {
            Ok(_) => Ok(()),
            Err(error) => {
                rollback(connection).await;
                Err(classify(error))
            }
        }
    }

    /// Commits warm-scan `page_validators` rows in bounded transactions after the atomic run
    /// commit. If cancellation fires between batches, remaining cache rows are skipped while the
    /// already-committed run remains intact and readable.
    pub(super) async fn write_page_validators_batched(
        &self,
        connection: &turso::Connection,
        application: &str,
        validators: &[crate::discovery::PageValidator],
        recorded_at_unix_secs: i64,
        cancel: Option<&crate::cancellation::CancellationSignal>,
    ) -> Result<(), StoreError> {
        for chunk in validators.chunks(VALIDATOR_BATCH_SIZE) {
            if cancel.is_some_and(crate::cancellation::CancellationSignal::is_cancelled) {
                tracing::warn!(
                    application,
                    "cancellation signalled after run commit; skipping remaining page_validators cache batches"
                );
                return Ok(());
            }
            let mut attempt = 0;
            loop {
                attempt += 1;
                match connection.execute("BEGIN CONCURRENT", ()).await {
                    Ok(_) => {}
                    Err(error) => match classify(error) {
                        WriteFailure::Retryable if attempt < MAX_WRITE_ATTEMPTS => {
                            let backoff =
                                std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        WriteFailure::Retryable => {
                            return Err(StoreError::WriteConflict { attempts: attempt });
                        }
                        WriteFailure::Permanent(err) => return Err(err),
                        WriteFailure::Cancelled => return Ok(()),
                        WriteFailure::DuplicateRun => {
                            return Err(StoreError::Database(
                                "unexpected duplicate run during page_validators write".to_owned(),
                            ));
                        }
                    },
                }
                let batch_res =
                    insert_page_validators(connection, application, chunk, recorded_at_unix_secs)
                        .await;
                let commit_res = match batch_res {
                    Ok(()) => connection
                        .execute("COMMIT", ())
                        .await
                        .map(|_| ())
                        .map_err(classify),
                    Err(failure) => Err(failure),
                };
                match commit_res {
                    Ok(()) => break,
                    Err(WriteFailure::Retryable) if attempt < MAX_WRITE_ATTEMPTS => {
                        rollback(connection).await;
                        let backoff =
                            std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                        tokio::time::sleep(backoff).await;
                    }
                    Err(WriteFailure::Retryable) => {
                        rollback(connection).await;
                        return Err(StoreError::WriteConflict { attempts: attempt });
                    }
                    Err(WriteFailure::Permanent(err)) => {
                        rollback(connection).await;
                        return Err(err);
                    }
                    Err(WriteFailure::Cancelled) => {
                        rollback(connection).await;
                        return Ok(());
                    }
                    Err(WriteFailure::DuplicateRun) => {
                        rollback(connection).await;
                        return Err(StoreError::Database(
                            "unexpected duplicate run during page_validators write".to_owned(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) async fn insert_run(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
    ) -> Result<(), WriteFailure> {
        let mut rows = connection
            .query("SELECT 1 FROM runs WHERE run_id = ?1", (record.run_id,))
            .await
            .map_err(classify)?;
        if rows.next().await.map_err(classify)?.is_some() {
            return Err(WriteFailure::DuplicateRun);
        }

        let coverage = record.summary.coverage;
        let resources = coverage.resources;
        let statement = "INSERT INTO runs (
                    run_id, application, seed_url, recorded_at_unix_secs, complete, budget_exhausted,
                    robots, discovered_urls, fetched_urls, analysed_urls, failed_urls,
                    skipped_budget_urls, cancelled_urls, robots_blocked_urls, queue_rejections,
                    duplicate_offers, max_pages, max_depth, resources_discovered,
                    resources_fetched, resources_failed, resources_skipped, resources_cancelled,
                    resources_truncated, resources_external_refused, resources_max,
                    deadline_reached, cancelled_by_request
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)";
        let seed_url = crate::domain::redacted_url(record.summary.seed.as_str());
        connection
            .execute(
                statement,
                turso::params![
                    record.run_id,
                    record.application,
                    seed_url.as_str(),
                    epoch(record.recorded_at_unix_secs),
                    flag(coverage.complete),
                    flag(record.summary.budget_exhausted),
                    robots_label(coverage.robots),
                    count(coverage.discovered_urls),
                    count(coverage.fetched_urls),
                    count(coverage.analysed_urls),
                    count(coverage.failed_urls),
                    count(coverage.skipped_budget_urls),
                    count(coverage.cancelled_urls),
                    count(coverage.robots_blocked_urls),
                    count(coverage.queue_rejections),
                    count(coverage.duplicate_offers),
                    count(coverage.max_pages),
                    count(coverage.max_depth),
                    count(resources.discovered_resources),
                    count(resources.fetched_resources),
                    count(resources.failed_resources),
                    count(resources.skipped_resources),
                    count(resources.cancelled_resources),
                    count(resources.truncated_resources),
                    count(resources.external_refused),
                    count(resources.max_resources),
                    flag(coverage.deadline_reached),
                    flag(coverage.cancelled_by_request),
                ],
            )
            .await
            .map_err(classify)?;
        Ok(())
    }

    pub(super) async fn insert_observations(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
    ) -> Result<(), WriteFailure> {
        let mut stmt_pages = connection
            .prepare(
                "INSERT INTO pages (run_id, url, depth, page_type, status)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(run_id, url) DO NOTHING",
            )
            .await
            .map_err(classify)?;
        for page in &record.summary.pages {
            super::yield_point().await;
            let page_url = crate::domain::redacted_url(page.url.as_str());
            stmt_pages
                .execute((
                    record.run_id,
                    page_url.as_str(),
                    count(page.depth),
                    page_type_label(page.page_type),
                    page_status_label(page.status),
                ))
                .await
                .map_err(classify)?;
        }

        insert_resources(connection, record.run_id, &record.summary.resources).await?;

        let mut stmt_systemic_issues = connection
            .prepare(
                "INSERT INTO systemic_issues
                        (run_id, issue_id, rule_id, affected_urls, classification, summary)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(run_id, issue_id) DO NOTHING",
            )
            .await
            .map_err(classify)?;
        for issue in &record.summary.systemic_issues {
            super::yield_point().await;
            stmt_systemic_issues
                .execute((
                    record.run_id,
                    issue.id.as_str(),
                    issue.rule_id.to_string(),
                    count(issue.affected_urls.len()),
                    systemic_label(issue.classification),
                    issue.summary.clone(),
                ))
                .await
                .map_err(classify)?;
        }

        insert_graph_results(connection, record.run_id, &record.summary.graph_results).await?;

        let mut stmt_page_resources = connection
            .prepare(
                "INSERT INTO page_resources (run_id, page_url, resource_url, kind)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(run_id, page_url, resource_url) DO NOTHING",
            )
            .await
            .map_err(classify)?;
        for edge in &record.summary.page_resources {
            super::yield_point().await;
            let page_url = crate::domain::redacted_url(&edge.page_url);
            let resource_url = crate::domain::redacted_url(&edge.resource_url);
            stmt_page_resources
                .execute((
                    record.run_id,
                    page_url.as_str(),
                    resource_url.as_str(),
                    resource_kind_label(edge.kind),
                ))
                .await
                .map_err(classify)?;
        }

        self.insert_page_findings(connection, record.run_id, &record.summary.page_diagnostics)
            .await?;
        self.insert_dwarf_totals(connection, record.run_id, &record.summary.analysis_totals)
            .await?;
        Ok(())
    }

    /// Writes per-page findings and the evidence references that raised them.
    ///
    /// Split from [`Self::insert_observations`] purely to keep each write routine
    /// readable; both run inside the caller's transaction.
    pub(super) async fn insert_page_findings(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        pages: &[crate::discovery::PageDiagnostics],
    ) -> Result<(), WriteFailure> {
        let mut stmt_page_findings = connection
            .prepare(
                "INSERT INTO page_findings (run_id, page_url, finding_index, rule_id,
                            dwarf, severity, confidence, title, summary, remediation,
                            fingerprint)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                         ON CONFLICT(run_id, page_url, finding_index) DO NOTHING",
            )
            .await
            .map_err(classify)?;
        let mut stmt_finding_evidence = connection
            .prepare(
                "INSERT INTO finding_evidence (run_id, page_url, finding_index,
                                evidence_index, source, detail, excerpt_json)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                             ON CONFLICT(run_id, page_url, finding_index, evidence_index)
                                 DO NOTHING",
            )
            .await
            .map_err(classify)?;
        for page in pages {
            super::yield_point().await;
            let page_url = crate::domain::redacted_url(page.url.as_str());
            for (finding_index, finding) in page.findings.iter().enumerate() {
                stmt_page_findings
                    .execute((
                        run_id,
                        page_url.as_str(),
                        count(finding_index),
                        finding.rule_id.to_string(),
                        finding.dwarf_id.config_key(),
                        severity_label(finding.severity),
                        confidence_label(finding.confidence),
                        finding.title.clone(),
                        finding.summary.clone(),
                        finding.remediation.clone(),
                        Some(finding.fingerprint.0.clone()).filter(|fp| !fp.is_empty()),
                    ))
                    .await
                    .map_err(classify)?;

                for (evidence_index, reference) in finding.evidence_refs.iter().enumerate() {
                    let excerpt = reference
                        .excerpt
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|error| {
                            WriteFailure::Permanent(super::StoreError::Excerpt(error.to_string()))
                        })?;
                    stmt_finding_evidence
                        .execute((
                            run_id,
                            page_url.as_str(),
                            count(finding_index),
                            count(evidence_index),
                            evidence_source_label(reference.source),
                            reference.detail.clone(),
                            excerpt,
                        ))
                        .await
                        .map_err(classify)?;
                }
            }
        }

        Ok(())
    }

    /// Writes the per-specialist verdict counts for one run.
    pub(super) async fn insert_dwarf_totals(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        totals: &[crate::discovery::DwarfAnalysisTotal],
    ) -> Result<(), WriteFailure> {
        let mut stmt_dwarf_totals = connection
            .prepare(
                "INSERT INTO dwarf_totals (run_id, dwarf, checks_evaluated, checks_passed,
                        checks_failed, checks_skipped, checks_unavailable, findings_count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(run_id, dwarf) DO NOTHING",
            )
            .await
            .map_err(classify)?;
        for total in totals {
            super::yield_point().await;
            stmt_dwarf_totals
                .execute((
                    run_id,
                    total.dwarf_id.config_key(),
                    count(total.checks_evaluated),
                    count(total.checks_passed),
                    count(total.checks_failed),
                    count(total.checks_skipped),
                    count(total.checks_unavailable),
                    count(total.findings_count),
                ))
                .await
                .map_err(classify)?;
        }
        Ok(())
    }
}

/// Inserts the resource observations of one run, ignoring rows already stored.
async fn insert_resources(
    connection: &turso::Connection,
    run_id: &str,
    resources: &[crate::discovery::ResourceObservation],
) -> Result<(), WriteFailure> {
    let mut stmt_resources = connection
        .prepare(
            "INSERT INTO resources (run_id, url, kind, status, http_status, content_type,
                    byte_len, truncated, content_encoding, cache_control, etag_present,
                    last_modified_present, error, content_signals_json, content_hash,
                    sniffed_mime, image_width, image_height)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                 ON CONFLICT(run_id, url) DO NOTHING",
        )
        .await
        .map_err(classify)?;
    for resource in resources {
        super::yield_point().await;
        let resource_url = crate::domain::redacted_url(&resource.url);
        let signals_json = resource
            .content_signals
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let content_hash_hex = resource.content_hash.map(|h| format!("{h:016x}"));
        let image_width = resource.image_dimensions.map(|(w, _)| i64::from(w));
        let image_height = resource.image_dimensions.map(|(_, h)| i64::from(h));
        stmt_resources
            .execute(turso::params![
                run_id,
                resource_url.as_str(),
                resource_kind_label(resource.kind),
                resource_status_label(resource.status),
                resource.http_status.map(i64::from),
                resource.content_type.clone(),
                resource.byte_len.map(epoch),
                flag(resource.truncated),
                resource.content_encoding.clone(),
                resource.cache_control.clone(),
                resource.etag_present.map(i64::from),
                resource.last_modified_present.map(i64::from),
                resource.error.clone(),
                signals_json,
                content_hash_hex,
                resource.sniffed_mime.clone(),
                image_width,
                image_height,
            ])
            .await
            .map_err(classify)?;
    }
    Ok(())
}

/// Writes the verdicts a run was given, inside the run's own transaction, so a stored run either
/// has the verdicts its caller supplied or none were supplied.
async fn insert_verdicts(
    connection: &turso::Connection,
    record: CrawlRecord<'_>,
) -> Result<(), WriteFailure> {
    let Some(verdicts) = record.verdicts else {
        return Ok(());
    };
    let encode = |error: serde_json::Error| {
        WriteFailure::Permanent(super::StoreError::Verdicts(error.to_string()))
    };
    let assessment = serde_json::to_string(verdicts.assessment).map_err(encode)?;
    let acceptance = verdicts
        .acceptance
        .map(serde_json::to_string)
        .transpose()
        .map_err(encode)?;
    connection
        .execute(
            "INSERT INTO run_verdicts (run_id, assessment_json, acceptance_json)
             VALUES (?1, ?2, ?3)",
            turso::params![record.run_id, assessment, acceptance],
        )
        .await
        .map_err(classify)?;
    Ok(())
}
