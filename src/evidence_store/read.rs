//! Read path: queries over recorded runs.

use super::{
    DwarfId, EvidenceRef, EvidenceStore, PageCrawlStatus, ResourceKind, ResourceObservation,
    Severity, StoreError, StoredComparisonBasis, StoredCoverage, StoredDependent, StoredDwarfTotal,
    StoredFinding, StoredPage, StoredResourceCoverage, StoredRun, StoredSystemicIssue,
    StoredTrendBasis, StoredVerdicts, bounded_limit, confidence_from_label, count,
    evidence_source_from_label, non_negative, optional_flag, optional_u16, optional_u64,
    page_status_from_label, page_status_label, page_type_from_label, positive,
    resource_kind_from_label, resource_kind_label, resource_status_from_label, robots_from_label,
    severity_from_label, severity_label, unknown_value,
};

impl EvidenceStore {
    /// Reads the coverage record of one run.
    ///
    /// Returns `None` when the run was never recorded; an absent run is not an
    /// empty one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn coverage(&self, run_id: &str) -> Result<Option<StoredCoverage>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT robots, discovered_urls, fetched_urls, analysed_urls, failed_urls,
                        skipped_budget_urls, cancelled_urls, robots_blocked_urls, queue_rejections,
                        duplicate_offers, complete, budget_exhausted,
                        resources_discovered, resources_fetched, resources_failed,
                        resources_skipped, resources_cancelled, resources_truncated,
                        resources_external_refused, resources_max,
                        deadline_reached, cancelled_by_request
                 FROM runs WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };

        let robots = robots_from_label(&row.get::<String>(0)?).ok_or_else(|| {
            unknown_value("robots outcome", &row.get::<String>(0).unwrap_or_default())
        })?;

        Ok(Some(StoredCoverage {
            discovered_urls: positive(&row, 1)?,
            fetched_urls: positive(&row, 2)?,
            analysed_urls: positive(&row, 3)?,
            failed_urls: positive(&row, 4)?,
            skipped_budget_urls: positive(&row, 5)?,
            cancelled_urls: positive(&row, 6)?,
            robots_blocked_urls: positive(&row, 7)?,
            queue_rejections: positive(&row, 8)?,
            duplicate_offers: positive(&row, 9)?,
            complete: row.get::<i64>(10)? != 0,
            budget_exhausted: row.get::<i64>(11)? != 0,
            deadline_reached: optional_flag(&row, 20),
            cancelled_by_request: optional_flag(&row, 21),
            robots,
            resources: StoredResourceCoverage {
                discovered_resources: positive(&row, 12)?,
                fetched_resources: positive(&row, 13)?,
                failed_resources: positive(&row, 14)?,
                skipped_resources: positive(&row, 15)?,
                cancelled_resources: positive(&row, 16)?,
                truncated_resources: positive(&row, 17)?,
                external_refused: positive(&row, 18)?,
                max_resources: positive(&row, 19)?,
            },
        }))
    }

    /// Reads the verdicts a run was given when it was recorded.
    ///
    /// Returns `None` when the run has none: it was recorded without them, or before the store
    /// captured them. Verdicts are never recomputed here, so a missing one stays visibly missing.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or a stored payload cannot be decoded.
    pub async fn run_verdicts(&self, run_id: &str) -> Result<Option<StoredVerdicts>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT assessment_json, acceptance_json FROM run_verdicts WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let decode = |error: serde_json::Error| StoreError::Verdicts(error.to_string());
        let assessment = serde_json::from_str(&row.get::<String>(0)?).map_err(decode)?;
        let acceptance = match row.get::<Option<String>>(1)? {
            Some(json) => Some(serde_json::from_str(&json).map_err(decode)?),
            None => None,
        };
        Ok(Some(StoredVerdicts {
            assessment,
            acceptance,
        }))
    }

    /// Reads one recorded run, or `None` when it was never recorded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn run(&self, run_id: &str) -> Result<Option<StoredRun>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT run_id, application, seed_url, recorded_at_unix_secs, complete,
                        discovered_urls
                 FROM runs WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        Ok(Some(StoredRun {
            run_id: row.get::<String>(0)?,
            application: row.get::<String>(1)?,
            seed_url: row.get::<String>(2)?,
            recorded_at_unix_secs: non_negative(&row, 3)?,
            complete: row.get::<i64>(4)? != 0,
            discovered_urls: positive(&row, 5)?,
        }))
    }

    /// Lists recorded runs, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn runs(&self, limit: usize) -> Result<Vec<StoredRun>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT run_id, application, seed_url, recorded_at_unix_secs, complete,
                        discovered_urls
                 FROM runs ORDER BY recorded_at_unix_secs DESC, rowid DESC LIMIT ?1",
                (bounded_limit(limit),),
            )
            .await?;

        let mut runs = Vec::new();
        while let Some(row) = rows.next().await? {
            runs.push(StoredRun {
                run_id: row.get::<String>(0)?,
                application: row.get::<String>(1)?,
                seed_url: row.get::<String>(2)?,
                recorded_at_unix_secs: non_negative(&row, 3)?,
                complete: row.get::<i64>(4)? != 0,
                discovered_urls: positive(&row, 5)?,
            });
        }
        Ok(runs)
    }

    /// Lists pages of one run, optionally restricted to one crawl status.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn pages(
        &self,
        run_id: &str,
        status: Option<PageCrawlStatus>,
        limit: usize,
    ) -> Result<Vec<StoredPage>, StoreError> {
        let connection = self.database.connect()?;
        let limit = bounded_limit(limit);
        let mut rows = match status {
            Some(status) => {
                connection
                    .query(
                        "SELECT url, depth, page_type, status FROM pages
                         WHERE run_id = ?1 AND status = ?2 ORDER BY url ASC LIMIT ?3",
                        (run_id, page_status_label(status), limit),
                    )
                    .await?
            }
            None => {
                connection
                    .query(
                        "SELECT url, depth, page_type, status FROM pages
                         WHERE run_id = ?1 ORDER BY url ASC LIMIT ?2",
                        (run_id, limit),
                    )
                    .await?
            }
        };

        let mut pages = Vec::new();
        while let Some(row) = rows.next().await? {
            let page_type = row.get::<String>(2)?;
            let status = row.get::<String>(3)?;
            pages.push(StoredPage {
                url: row.get::<String>(0)?,
                depth: positive(&row, 1)?,
                page_type: page_type_from_label(&page_type)
                    .ok_or_else(|| unknown_value("page type", &page_type))?,
                status: page_status_from_label(&status)
                    .ok_or_else(|| unknown_value("page status", &status))?,
            });
        }
        Ok(pages)
    }

    /// Lists subresources of one run, optionally restricted to one kind.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn resources(
        &self,
        run_id: &str,
        kind: Option<ResourceKind>,
        limit: usize,
    ) -> Result<Vec<ResourceObservation>, StoreError> {
        self.resources_page(run_id, kind, 0, limit).await
    }

    /// Lists one window of the subresources of a run in URL order, optionally restricted to one
    /// kind. See [`findings_page`](Self::findings_page) for how windows are read.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn resources_page(
        &self,
        run_id: &str,
        kind: Option<ResourceKind>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ResourceObservation>, StoreError> {
        let connection = self.database.connect()?;
        let offset = count(offset);
        let limit = bounded_limit(limit);
        let mut rows =
            match kind {
                Some(kind) => connection
                    .query(
                        "SELECT url, kind, status, http_status, content_type, byte_len, truncated,
                                content_encoding, cache_control, etag_present, last_modified_present,
                                error, content_signals_json, content_hash, sniffed_mime,
                                image_width, image_height
                         FROM resources WHERE run_id = ?1 AND kind = ?2 ORDER BY url ASC
                         LIMIT ?3 OFFSET ?4",
                        (run_id, resource_kind_label(kind), limit, offset),
                    )
                    .await?,
                None => connection
                    .query(
                        "SELECT url, kind, status, http_status, content_type, byte_len, truncated,
                                content_encoding, cache_control, etag_present, last_modified_present,
                                error, content_signals_json, content_hash, sniffed_mime,
                                image_width, image_height
                         FROM resources WHERE run_id = ?1 ORDER BY url ASC LIMIT ?2 OFFSET ?3",
                        (run_id, limit, offset),
                    )
                    .await?,
            };

        let mut resources = Vec::new();
        while let Some(row) = rows.next().await? {
            let kind_label = row.get::<String>(1)?;
            let status_label = row.get::<String>(2)?;
            let kind = resource_kind_from_label(&kind_label)
                .ok_or_else(|| unknown_value("resource kind", &kind_label))?;
            let status = resource_status_from_label(&status_label)
                .ok_or_else(|| unknown_value("resource status", &status_label))?;
            let content_signals = row
                .get::<String>(12)
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok());
            let content_hash = row
                .get::<String>(13)
                .ok()
                .and_then(|hex| u64::from_str_radix(&hex, 16).ok());
            let sniffed_mime = row.get::<String>(14).ok();
            let image_dimensions = match (row.get::<i64>(15).ok(), row.get::<i64>(16).ok()) {
                (Some(w), Some(h)) if w > 0 && h > 0 => {
                    u32::try_from(w).ok().zip(u32::try_from(h).ok())
                }
                _ => None,
            };
            resources.push(ResourceObservation {
                url: row.get::<String>(0)?,
                kind,
                status,
                http_status: optional_u16(&row, 3)?,
                content_type: row.get::<String>(4).ok(),
                byte_len: optional_u64(&row, 5)?,
                content_encoding: row.get::<String>(7).ok(),
                cache_control: row.get::<String>(8).ok(),
                etag_present: optional_flag(&row, 9),
                last_modified_present: optional_flag(&row, 10),
                truncated: row.get::<i64>(6)? != 0,
                error: row.get::<String>(11).ok(),
                content_signals,
                content_hash,
                sniffed_mime,
                image_dimensions,
            });
        }
        Ok(resources)
    }

    /// Lists the pages that reference one subresource, sorted by page URL.
    ///
    /// This is the leverage query: a defect in a stylesheet referenced by three hundred pages is
    /// one remediation, not three hundred findings. The result is bounded like every other read.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn resource_dependents(
        &self,
        run_id: &str,
        resource_url: &str,
        limit: usize,
    ) -> Result<Vec<StoredDependent>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT page_url, kind FROM page_resources
                 WHERE run_id = ?1 AND resource_url = ?2
                 ORDER BY page_url ASC LIMIT ?3",
                (run_id, resource_url, bounded_limit(limit)),
            )
            .await?;

        let mut dependents = Vec::new();
        while let Some(row) = rows.next().await? {
            let kind_label = row.get::<String>(1)?;
            let kind = resource_kind_from_label(&kind_label)
                .ok_or_else(|| unknown_value("resource kind", &kind_label))?;
            dependents.push(StoredDependent {
                page_url: row.get::<String>(0)?,
                kind,
            });
        }
        Ok(dependents)
    }

    /// Lists retained findings of one run, optionally narrowed to a page and a severity.
    ///
    /// Both filters are optional; `None` means "no restriction", not "unavailable". The limit is
    /// never widened, and evidence references are read for each returned finding.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn findings(
        &self,
        run_id: &str,
        page_url: Option<&str>,
        severity: Option<Severity>,
        limit: usize,
    ) -> Result<Vec<StoredFinding>, StoreError> {
        self.findings_page(run_id, page_url, severity, 0, limit)
            .await
    }

    /// Reads what a trend needs from one run, or `None` when the run does not exist. It reads
    /// counts and the stored verdicts, never the findings themselves.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn trend_basis(&self, run_id: &str) -> Result<Option<StoredTrendBasis>, StoreError> {
        let Some(run) = self.run(run_id).await? else {
            return Ok(None);
        };
        let Some(coverage) = self.coverage(run_id).await? else {
            return Ok(None);
        };
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT max_pages, max_depth FROM runs WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(bounds) = rows.next().await? else {
            return Ok(None);
        };
        let (max_pages, max_depth) = (positive(&bounds, 0)?, positive(&bounds, 1)?);

        let mut counts = connection
            .query(
                "SELECT severity, COUNT(*) FROM page_findings WHERE run_id = ?1 GROUP BY severity",
                (run_id,),
            )
            .await?;
        let mut findings = nzw_contracts::trend::SeverityCounts::default();
        while let Some(row) = counts.next().await? {
            let label = row.get::<String>(0)?;
            let severity =
                severity_from_label(&label).ok_or_else(|| unknown_value("severity", &label))?;
            for _ in 0..positive(&row, 1)? {
                findings.add(severity);
            }
        }
        let verdicts = self.run_verdicts(run_id).await?.map(|stored| {
            stored
                .assessment
                .domains
                .iter()
                .map(|domain| domain.verdict)
                .collect()
        });
        Ok(Some(StoredTrendBasis {
            run,
            max_pages,
            max_depth,
            findings,
            verdicts,
            analysed: coverage.analysed_urls,
            discovered: coverage.discovered_urls,
            complete: coverage.complete,
        }))
    }

    /// Reads what a comparison needs from one run, or `None` when the run does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn comparison_basis(
        &self,
        run_id: &str,
    ) -> Result<Option<StoredComparisonBasis>, StoreError> {
        let Some(run) = self.run(run_id).await? else {
            return Ok(None);
        };
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT max_pages, max_depth FROM runs WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(bounds) = rows.next().await? else {
            return Ok(None);
        };
        let (max_pages, max_depth) = (positive(&bounds, 0)?, positive(&bounds, 1)?);

        let mut pages = connection
            .query(
                "SELECT url FROM pages WHERE run_id = ?1 AND status IN (?2, ?3) LIMIT ?4",
                (
                    run_id,
                    page_status_label(PageCrawlStatus::Investigated),
                    page_status_label(PageCrawlStatus::ReusedEvidence),
                    count(super::MAX_COMPARED_PAGES + 1),
                ),
            )
            .await?;
        let mut observed_pages = std::collections::HashSet::new();
        while let Some(row) = pages.next().await? {
            observed_pages.insert(row.get::<String>(0)?);
        }
        let pages_cut = observed_pages.len() > super::MAX_COMPARED_PAGES;

        let (findings, findings_cut) = self
            .findings_up_to(run_id, super::MAX_COMPARED_FINDINGS)
            .await?;
        let unavailable = self
            .dwarf_totals(run_id)
            .await?
            .into_iter()
            .map(|total| {
                (
                    total.dwarf_id,
                    total
                        .checks_unavailable
                        .saturating_add(total.checks_skipped),
                )
            })
            .collect();
        Ok(Some(StoredComparisonBasis {
            run,
            max_pages,
            max_depth,
            observed_pages,
            findings,
            unavailable,
            cut: pages_cut || findings_cut,
        }))
    }

    /// Reads up to `limit` findings of a run, however many reads that takes, and says whether the
    /// run holds more.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn findings_up_to(
        &self,
        run_id: &str,
        limit: usize,
    ) -> Result<(Vec<StoredFinding>, bool), StoreError> {
        self.findings_up_to_in_windows(run_id, limit, super::MAX_READ_ROWS)
            .await
    }

    pub(super) async fn findings_up_to_in_windows(
        &self,
        run_id: &str,
        limit: usize,
        window: usize,
    ) -> Result<(Vec<StoredFinding>, bool), StoreError> {
        read_up_to(limit, window, |offset, size| {
            self.findings_page(run_id, None, None, offset, size)
        })
        .await
    }

    /// Reads up to `limit` resources of a run, however many reads that takes, and says whether
    /// the run holds more.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn resources_up_to(
        &self,
        run_id: &str,
        limit: usize,
    ) -> Result<(Vec<ResourceObservation>, bool), StoreError> {
        self.resources_up_to_in_windows(run_id, limit, super::MAX_READ_ROWS)
            .await
    }

    pub(super) async fn resources_up_to_in_windows(
        &self,
        run_id: &str,
        limit: usize,
        window: usize,
    ) -> Result<(Vec<ResourceObservation>, bool), StoreError> {
        read_up_to(limit, window, |offset, size| {
            self.resources_page(run_id, None, offset, size)
        })
        .await
    }

    /// Lists one window of the retained findings of a run, in the order page, then position.
    ///
    /// A single read returns at most [`MAX_READ_ROWS`](super::MAX_READ_ROWS) rows, however large
    /// the limit. A caller that needs more reads successive windows with a growing `offset`; the
    /// order is stable, so the windows neither overlap nor skip a finding.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn findings_page(
        &self,
        run_id: &str,
        page_url: Option<&str>,
        severity: Option<Severity>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<StoredFinding>, StoreError> {
        let connection = self.database.connect()?;
        let severity_label_value = severity.map(severity_label);
        let mut rows = connection
            .query(
                "SELECT page_url, finding_index, rule_id, dwarf, severity, confidence, title,
                        summary, remediation, fingerprint
                 FROM page_findings
                 WHERE run_id = ?1
                   AND (?2 IS NULL OR page_url = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                 ORDER BY page_url ASC, finding_index ASC
                 LIMIT ?4 OFFSET ?5",
                (
                    run_id,
                    page_url,
                    severity_label_value,
                    bounded_limit(limit),
                    count(offset),
                ),
            )
            .await?;

        let mut findings = Vec::new();
        while let Some(row) = rows.next().await? {
            let dwarf_label = row.get::<String>(3)?;
            let dwarf_id = DwarfId::from_config_key(&dwarf_label)
                .ok_or_else(|| unknown_value("dwarf", &dwarf_label))?;
            let severity_value = row.get::<String>(4)?;
            let severity = severity_from_label(&severity_value)
                .ok_or_else(|| unknown_value("severity", &severity_value))?;
            let confidence_value = row.get::<String>(5)?;
            let confidence = confidence_from_label(&confidence_value)
                .ok_or_else(|| unknown_value("confidence", &confidence_value))?;
            let page = row.get::<String>(0)?;
            let index = positive(&row, 1)?;

            findings.push(StoredFinding {
                page_url: page.clone(),
                finding_index: index,
                rule_id: row.get::<String>(2)?,
                fingerprint: row.get::<String>(9).ok(),
                dwarf_id,
                severity,
                confidence,
                title: row.get::<String>(6)?,
                summary: row.get::<String>(7)?,
                remediation: row.get::<String>(8).ok(),
                evidence_refs: self
                    .finding_evidence(&connection, run_id, &page, index)
                    .await?,
            });
        }
        Ok(findings)
    }

    pub(super) async fn finding_evidence(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        page_url: &str,
        finding_index: usize,
    ) -> Result<Vec<EvidenceRef>, StoreError> {
        let mut rows = connection
            .query(
                "SELECT source, detail, excerpt_json FROM finding_evidence
                 WHERE run_id = ?1 AND page_url = ?2 AND finding_index = ?3
                 ORDER BY evidence_index ASC",
                (run_id, page_url, count(finding_index)),
            )
            .await?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next().await? {
            let label = row.get::<String>(0)?;
            // A label this build cannot interpret is skipped rather than mapped onto a
            // plausible source, which would attach the evidence to the wrong observation.
            if let Some(source) = evidence_source_from_label(&label) {
                let mut reference = EvidenceRef::new(source, row.get::<String>(1)?);
                reference.excerpt = row
                    .get::<String>(2)
                    .ok()
                    .map(|json| serde_json::from_str(&json))
                    .transpose()
                    .map_err(|error| StoreError::Excerpt(error.to_string()))?;
                refs.push(reference);
            }
        }
        Ok(refs)
    }

    /// Lists each specialist's verdict totals for one run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or a stored dwarf key is not recognised.
    pub async fn dwarf_totals(&self, run_id: &str) -> Result<Vec<StoredDwarfTotal>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT dwarf, checks_evaluated, checks_passed, checks_failed, checks_skipped,
                        checks_unavailable, findings_count
                 FROM dwarf_totals WHERE run_id = ?1 ORDER BY dwarf ASC",
                (run_id,),
            )
            .await?;

        let mut totals = Vec::new();
        while let Some(row) = rows.next().await? {
            let label = row.get::<String>(0)?;
            let dwarf_id =
                DwarfId::from_config_key(&label).ok_or_else(|| unknown_value("dwarf", &label))?;
            totals.push(StoredDwarfTotal {
                dwarf_id,
                checks_evaluated: positive(&row, 1)?,
                checks_passed: positive(&row, 2)?,
                checks_failed: positive(&row, 3)?,
                checks_skipped: positive(&row, 4)?,
                checks_unavailable: positive(&row, 5)?,
                findings_count: positive(&row, 6)?,
            });
        }
        Ok(totals)
    }

    /// Lists systemic clusters of one run, ordered by affected breadth.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn systemic_issues(
        &self,
        run_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredSystemicIssue>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT issue_id, rule_id, affected_urls, classification, summary
                 FROM systemic_issues WHERE run_id = ?1
                 ORDER BY affected_urls DESC, issue_id ASC LIMIT ?2",
                (run_id, bounded_limit(limit)),
            )
            .await?;

        let mut issues = Vec::new();
        while let Some(row) = rows.next().await? {
            issues.push(StoredSystemicIssue {
                issue_id: row.get::<String>(0)?,
                rule_id: row.get::<String>(1)?,
                affected_urls: positive(&row, 2)?,
                classification: row.get::<String>(3)?,
                summary: row.get::<String>(4)?,
            });
        }
        Ok(issues)
    }

    /// Returns persisted site-wide `graph.*` [`crate::domain::AnalyserResult`] entries for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query or JSON deserialisation fails.
    pub async fn graph_results(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::domain::AnalyserResult>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT payload_json FROM graph_results WHERE run_id = ?1 ORDER BY dwarf_id ASC LIMIT ?2",
                (run_id, count(super::MAX_READ_ROWS)),
            )
            .await?;

        let mut results = Vec::new();
        while let Some(row) = rows.next().await? {
            let raw = row.get::<String>(0)?;
            let parsed: crate::domain::AnalyserResult =
                serde_json::from_str(&raw).map_err(|err| {
                    StoreError::Database(format!("invalid persisted graph_results JSON: {err}"))
                })?;
            results.push(parsed);
        }
        Ok(results)
    }
}

/// Reads up to `limit` rows in windows of `window`, asking `read` for `(offset, size)`, and says
/// whether more exist. It asks for one row beyond `limit`, which tells a result that just fits
/// from one that was cut.
async fn read_up_to<T, F, Fut>(
    limit: usize,
    window: usize,
    mut read: F,
) -> Result<(Vec<T>, bool), StoreError>
where
    F: FnMut(usize, usize) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, StoreError>>,
{
    let wanted = limit.saturating_add(1);
    let mut found = Vec::new();
    while found.len() < wanted {
        let size = window.min(wanted - found.len());
        let batch = read(found.len(), size).await?;
        if batch.is_empty() {
            break;
        }
        found.extend(batch);
    }
    let truncated = found.len() > limit;
    found.truncate(limit);
    Ok((found, truncated))
}
