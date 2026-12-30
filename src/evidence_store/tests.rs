use super::schema::{
    MIGRATION_V2, MIGRATION_V3, MIGRATION_V4, MIGRATION_V5, MIGRATION_V6, MIGRATION_V7,
    MIGRATION_V8, SCHEMA_V1,
};
use super::{CrawlRecord, EvidenceStore, SCHEMA_VERSION, StoreError};
use crate::brigade::DwarfId;
use crate::discovery::{
    CrawlCoverage, CrawlSummary, DiscoveredPage, DwarfAnalysisTotal, PageCrawlStatus,
    PageDiagnostics, PageFinding, PageResourceEdge, PageType, ResourceCoverage, ResourceKind,
    ResourceObservation, ResourceStatus, RobotsOutcome, SystemicClassification, SystemicIssue,
};
use crate::domain::{
    AuditTarget, Confidence, EvidenceRef, EvidenceSource, RuleId, Severity, TargetPolicy,
};
use std::path::PathBuf;
use turso::Builder;

fn store_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nzw-evidence-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("evidence.db")
}

fn target(url: &str) -> AuditTarget {
    AuditTarget::parse(url, TargetPolicy::AllowPrivate).expect("fixture target")
}

fn observation(url: &str, kind: ResourceKind, bytes: Option<u64>) -> ResourceObservation {
    ResourceObservation {
        url: url.to_owned(),
        kind,
        status: ResourceStatus::Fetched,
        http_status: Some(200),
        content_type: Some("text/css".to_owned()),
        content_encoding: None,
        byte_len: bytes,
        cache_control: Some("max-age=600".to_owned()),
        etag_present: Some(true),
        last_modified_present: Some(false),
        truncated: false,
        error: None,
        content_signals: None,
        content_hash: None,
        sniffed_mime: None,
        image_dimensions: None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "One fixture-and-assert scenario; splitting it would hide the setup"
)]
fn summary() -> CrawlSummary {
    let coverage = CrawlCoverage {
        discovered_urls: 6,
        fetched_urls: 4,
        analysed_urls: 4,
        failed_urls: 1,
        skipped_budget_urls: 1,
        cancelled_urls: 0,
        robots_blocked_urls: 1,
        reused_evidence_urls: 0,
        unknown_urls: 0,
        robots: RobotsOutcome::Observed,
        queue_rejections: 3,
        duplicate_offers: 5,
        max_pages: 8,
        max_depth: 2,
        complete: false,
        deadline_reached: false,
        cancelled_by_request: false,
        resources: ResourceCoverage {
            discovered_resources: 4,
            fetched_resources: 2,
            failed_resources: 1,
            skipped_resources: 1,
            cancelled_resources: 0,
            truncated_resources: 1,
            external_refused: 2,
            max_resources: 64,
        },
    };

    CrawlSummary {
        seed: target("https://example.org/"),
        page_validators: Vec::new(),
        recovery_errors: Vec::new(),
        browser_sampling: None,
        pages: vec![
            DiscoveredPage {
                url: target("https://example.org/"),
                page_type: PageType::Homepage,
                depth: 0,
                status: PageCrawlStatus::Investigated,
            },
            DiscoveredPage {
                url: target("https://example.org/blog/post"),
                page_type: PageType::Article,
                depth: 1,
                status: PageCrawlStatus::PartiallyInvestigated,
            },
            DiscoveredPage {
                url: target("https://example.org/dead"),
                page_type: PageType::Unknown,
                depth: 1,
                status: PageCrawlStatus::Unreachable,
            },
        ],
        systemic_issues: vec![SystemicIssue {
            id: "systemic.rule.1".to_owned(),
            rule_id: RuleId::new("sec.header.hsts_missing"),
            affected_urls: vec![
                "https://example.org/".to_owned(),
                "https://example.org/blog/post".to_owned(),
            ],
            affected_page_types: vec![PageType::Homepage, PageType::Article],
            classification: SystemicClassification::SuspectedCommonConfiguration,
            summary: "HSTS is absent on both observed page types.".to_owned(),
            recurrence_confidence: Confidence::High,
            shared_cause_confidence: Confidence::Medium,
            severity: Severity::High,
            dwarf_id: DwarfId::Sicherheits,
        }],
        budget_exhausted: true,
        graph_results: Vec::new(),
        coverage,
        page_resources: vec![PageResourceEdge {
            page_url: "https://example.org/".to_owned(),
            resource_url: "https://example.org/site.css".to_owned(),
            kind: ResourceKind::Stylesheet,
        }],
        resources: vec![
            observation(
                "https://example.org/app.js",
                ResourceKind::Script,
                Some(120),
            ),
            observation(
                "https://example.org/site.css",
                ResourceKind::Stylesheet,
                Some(21),
            ),
        ],
        analysis_totals: vec![DwarfAnalysisTotal {
            dwarf_id: DwarfId::Sicherheits,
            checks_evaluated: 10,
            checks_passed: 7,
            checks_failed: 1,
            checks_skipped: 2,
            checks_unavailable: 0,
            findings_count: 1,
        }],
        page_diagnostics: vec![PageDiagnostics {
            url: "https://example.org/".to_owned(),
            http_status: Some(200),
            page_type: PageType::Homepage,
            status: PageCrawlStatus::Investigated,
            checks_passed: 7,
            checks_failed: 1,
            checks_skipped: 2,
            checks_unavailable: 0,
            findings: vec![PageFinding {
                rule_id: RuleId::new("sec.header.hsts_missing"),
                dwarf_id: DwarfId::Sicherheits,
                severity: Severity::High,
                confidence: Confidence::High,
                title: "HSTS header is missing".to_owned(),
                summary: "The response carried no Strict-Transport-Security header.".to_owned(),
                remediation: Some("Send Strict-Transport-Security on https responses.".to_owned()),
                evidence_refs: vec![
                    EvidenceRef::new(
                        EvidenceSource::HttpHeaders,
                        "header=strict-transport-security",
                    )
                    .with_excerpt(crate::domain::EvidenceExcerpt {
                        location: "https://example.org/".to_owned(),
                        line: Some(3),
                        column: Some(1),
                        snippet: "server: nginx".to_owned(),
                        highlight_start: Some(0),
                        highlight_len: Some(6),
                        label: Some("no strict-transport-security header".to_owned()),
                        help: Some("add the header".to_owned()),
                    }),
                    EvidenceRef::new(EvidenceSource::HttpStatus, "status=200"),
                ],
                fingerprint: crate::domain::FindingFingerprint("fp-hsts".to_owned()),
            }],
            external_links: Vec::new(),
        }],
    }
}

#[tokio::test]
async fn schema_version_is_created_and_stable_across_reopen() {
    let path = store_path("schema");
    let store = EvidenceStore::open(&path).await.expect("open");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    drop(store);

    let reopened = EvidenceStore::open(&path).await.expect("reopen");
    assert_eq!(
        reopened.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
}

#[tokio::test]
async fn a_newer_schema_is_refused_instead_of_partially_read() {
    let path = store_path("too-new");
    let store = EvidenceStore::open(&path).await.expect("open");
    let connection = store.connection_for_test().expect("connection");
    connection
        .execute("PRAGMA user_version = 99", ())
        .await
        .expect("set version");
    drop(store);

    match EvidenceStore::open(&path).await {
        Err(StoreError::SchemaTooNew { found, supported }) => {
            assert_eq!(found, 99);
            assert_eq!(supported, SCHEMA_VERSION);
        }
        other => panic!("expected SchemaTooNew, got {other:?}"),
    }
}

#[tokio::test]
async fn coverage_is_read_back_exactly_as_recorded() {
    let store = EvidenceStore::open(&store_path("coverage"))
        .await
        .expect("open");
    let summary = summary();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let coverage = store
        .coverage("run-1")
        .await
        .expect("read")
        .expect("present");
    let recorded = summary.coverage;
    assert_eq!(coverage.discovered_urls, recorded.discovered_urls);
    assert_eq!(coverage.fetched_urls, recorded.fetched_urls);
    assert_eq!(coverage.analysed_urls, recorded.analysed_urls);
    assert_eq!(coverage.failed_urls, recorded.failed_urls);
    assert_eq!(coverage.skipped_budget_urls, recorded.skipped_budget_urls);
    assert_eq!(coverage.cancelled_urls, recorded.cancelled_urls);
    assert_eq!(coverage.robots_blocked_urls, recorded.robots_blocked_urls);
    assert_eq!(coverage.queue_rejections, recorded.queue_rejections);
    assert_eq!(coverage.duplicate_offers, recorded.duplicate_offers);
    assert_eq!(coverage.complete, recorded.complete);
    assert_eq!(coverage.budget_exhausted, summary.budget_exhausted);
    assert_eq!(coverage.robots, recorded.robots);
    assert_eq!(coverage.resources.discovered_resources, 4);
    assert_eq!(coverage.resources.fetched_resources, 2);
    assert_eq!(coverage.resources.failed_resources, 1);
    assert_eq!(coverage.resources.skipped_resources, 1);
    assert_eq!(coverage.resources.truncated_resources, 1);
    assert_eq!(coverage.resources.external_refused, 2);
    assert_eq!(coverage.resources.max_resources, 64);
    assert!(store.coverage("absent").await.expect("read").is_none());
}

#[tokio::test]
async fn pages_resources_and_clusters_are_queryable_and_bounded() {
    let store = EvidenceStore::open(&store_path("reads"))
        .await
        .expect("open");
    let summary = summary();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let pages = store.pages("run-1", None, 10).await.expect("pages");
    assert_eq!(pages.len(), 3);
    assert_eq!(pages[0].url, "https://example.org/");
    assert_eq!(pages[0].page_type, PageType::Homepage);

    let unreachable = store
        .pages("run-1", Some(PageCrawlStatus::Unreachable), 10)
        .await
        .expect("pages");
    assert_eq!(unreachable.len(), 1);
    assert_eq!(unreachable[0].url, "https://example.org/dead");

    let bounded = store.pages("run-1", None, 1).await.expect("pages");
    assert_eq!(bounded.len(), 1);

    let stylesheets = store
        .resources("run-1", Some(ResourceKind::Stylesheet), 10)
        .await
        .expect("resources");
    assert_eq!(stylesheets.len(), 1);
    assert_eq!(stylesheets[0].byte_len, Some(21));
    assert_eq!(stylesheets[0].http_status, Some(200));

    let issues = store.systemic_issues("run-1", 10).await.expect("issues");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].rule_id, "sec.header.hsts_missing");
    assert_eq!(issues[0].affected_urls, 2);

    let runs = store.runs(10).await.expect("runs");
    assert_eq!(runs.len(), 1);
    assert!(!runs[0].complete);
}

#[tokio::test]
async fn runs_recorded_within_one_second_list_the_latest_insertion_first() {
    // `recorded_at_unix_secs` has one-second resolution, so a quick partial scan followed
    // by its resumption can share a timestamp. Run identifiers are random, so they cannot
    // break the tie; insertion order must.
    let store = EvidenceStore::open(&store_path("same-second"))
        .await
        .expect("open");
    let summary = summary();
    for run_id in ["run-a-first", "run-z-second"] {
        store
            .record_crawl(CrawlRecord {
                run_id,
                application: "https://example.org",
                summary: &summary,
                recorded_at_unix_secs: 1_700_000_000,
                verdicts: None,
            })
            .await
            .expect("record");
    }

    let runs = store.runs(10).await.expect("runs");
    assert_eq!(runs[0].run_id, "run-z-second");
    assert_eq!(runs[1].run_id, "run-a-first");
}

#[tokio::test]
async fn recording_the_same_run_twice_is_refused_without_partial_rows() {
    let store = EvidenceStore::open(&store_path("duplicate"))
        .await
        .expect("open");
    let summary = summary();
    let record = CrawlRecord {
        run_id: "run-1",
        application: "https://example.org",
        summary: &summary,
        recorded_at_unix_secs: 1_700_000_000,
        verdicts: None,
    };
    store.record_crawl(record).await.expect("first");
    match store.record_crawl(record).await {
        Err(StoreError::DuplicateRun { run_id }) => assert_eq!(run_id, "run-1"),
        other => panic!("expected DuplicateRun, got {other:?}"),
    }
    assert_eq!(
        store.pages("run-1", None, 10).await.expect("pages").len(),
        3
    );
}

#[tokio::test]
async fn resource_detail_survives_the_round_trip() {
    let store = EvidenceStore::open(&store_path("resource-detail"))
        .await
        .expect("open");
    let mut summary = summary();
    let mut script = observation(
        "https://example.org/app.js",
        ResourceKind::Script,
        Some(120),
    );
    script.content_encoding = Some("br".to_owned());
    script.cache_control = Some("public, max-age=31536000".to_owned());
    script.etag_present = Some(true);
    script.last_modified_present = Some(false);
    let failed = ResourceObservation {
        status: ResourceStatus::Failed,
        http_status: None,
        content_type: None,
        byte_len: None,
        cache_control: None,
        etag_present: None,
        last_modified_present: None,
        error: Some("connection reset".to_owned()),
        ..observation(
            "https://example.org/missing.css",
            ResourceKind::Stylesheet,
            None,
        )
    };
    summary.resources = vec![script, failed];

    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let stored = store.resources("run-1", None, 10).await.expect("resources");
    assert_eq!(stored.len(), 2, "both observations must be retained");
    let app = stored
        .iter()
        .find(|resource| resource.url.ends_with("app.js"))
        .expect("script observation");
    assert_eq!(app.content_encoding.as_deref(), Some("br"));
    assert_eq!(
        app.cache_control.as_deref(),
        Some("public, max-age=31536000")
    );
    assert_eq!(app.etag_present, Some(true));
    assert_eq!(app.last_modified_present, Some(false));

    let missing = stored
        .iter()
        .find(|resource| resource.url.ends_with("missing.css"))
        .expect("failed observation");
    assert_eq!(missing.error.as_deref(), Some("connection reset"));
    assert_eq!(
        missing.etag_present, None,
        "a failed acquisition must not claim the header was absent"
    );
}

#[tokio::test]
async fn a_version_one_store_is_migrated_without_inventing_header_observations() {
    let path = store_path("migrate");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("create directory");
    }
    let location = path.to_str().expect("UTF-8 path");
    let database = turso::Builder::new_local(location)
        .build()
        .await
        .expect("build legacy store");
    let connection = database.connect().expect("connection");
    connection
        .execute_batch(SCHEMA_V1)
        .await
        .expect("legacy schema");
    connection
        .execute("PRAGMA user_version = 1", ())
        .await
        .expect("legacy version");
    connection
        .execute(
            "INSERT INTO resources
                (run_id, url, kind, status, http_status, content_type, byte_len, truncated)
             VALUES ('legacy', 'https://example.org/legacy.css', 'stylesheet', 'fetched',
                200, 'text/css', 10, 0)",
            (),
        )
        .await
        .expect("legacy row");
    drop(connection);
    drop(database);

    let store = EvidenceStore::open(&path).await.expect("migrate");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    let resources = store
        .resources("legacy", None, 10)
        .await
        .expect("resources");
    assert_eq!(resources.len(), 1, "migration must keep existing rows");
    assert_eq!(resources[0].url, "https://example.org/legacy.css");
    assert_eq!(resources[0].etag_present, None);
    assert_eq!(resources[0].last_modified_present, None);
    assert_eq!(resources[0].content_encoding, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_runs_are_persisted_independently() {
    let store = EvidenceStore::open(&store_path("concurrent"))
        .await
        .expect("open");
    let mut handles = Vec::new();
    for index in 0..4 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            let summary = summary();
            let run_id = format!("run-{index}");
            store
                .record_crawl(CrawlRecord {
                    run_id: &run_id,
                    application: "https://example.org",
                    summary: &summary,
                    recorded_at_unix_secs: 1_700_000_000 + u64::try_from(index).unwrap_or(0),
                    verdicts: None,
                })
                .await
        }));
    }
    for handle in handles {
        handle.await.expect("join").expect("write");
    }

    let runs = store.runs(10).await.expect("runs");
    assert_eq!(runs.len(), 4);
    for run in &runs {
        let coverage = store
            .coverage(&run.run_id)
            .await
            .expect("coverage")
            .expect("present");
        assert_eq!(coverage.discovered_urls, 6);
    }
}

#[tokio::test]
async fn page_resource_edges_attribute_a_shared_resource_to_its_dependents() {
    let store = EvidenceStore::open(&store_path("edges"))
        .await
        .expect("open");
    store
        .record_crawl(CrawlRecord {
            run_id: "run-edges",
            application: "https://example.org",
            summary: &summary(),
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let dependents = store
        .resource_dependents("run-edges", "https://example.org/site.css", 10)
        .await
        .expect("dependents");
    assert_eq!(dependents.len(), 1);
    assert_eq!(dependents[0].page_url, "https://example.org/");
    assert_eq!(dependents[0].kind, ResourceKind::Stylesheet);

    assert_eq!(
        store
            .resource_dependents("run-edges", "https://example.org/site.css", 0)
            .await
            .expect("bounded")
            .len(),
        0,
        "a zero limit must bound the result, not be treated as unlimited"
    );
    assert_eq!(
        store
            .resource_dependents("run-edges", "https://example.org/unreferenced.css", 10)
            .await
            .expect("absent")
            .len(),
        0,
        "a resource with no observed dependents is an empty observation, not an error"
    );
}

#[tokio::test]
async fn a_version_two_store_gains_the_edge_table_without_losing_rows() {
    let path = store_path("migrate-v2");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("create directory");
    }
    let location = path.to_str().expect("UTF-8 path");
    let database = turso::Builder::new_local(location)
        .build()
        .await
        .expect("build legacy store");
    let connection = database.connect().expect("connection");
    connection
        .execute_batch(SCHEMA_V1)
        .await
        .expect("legacy schema");
    connection
        .execute_batch(MIGRATION_V2)
        .await
        .expect("version two schema");
    connection
        .execute("PRAGMA user_version = 2", ())
        .await
        .expect("legacy version");
    connection
        .execute(
            "INSERT INTO resources
                (run_id, url, kind, status, http_status, content_type, byte_len, truncated,
                 content_encoding, cache_control, etag_present, last_modified_present, error)
             VALUES ('legacy', 'https://example.org/app.js', 'script', 'fetched',
                200, 'application/javascript', 42, 0, 'br', 'max-age=60', 1, 0, NULL)",
            (),
        )
        .await
        .expect("legacy row");
    drop(connection);
    drop(database);

    let store = EvidenceStore::open(&path).await.expect("migrate");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    let resources = store
        .resources("legacy", None, 10)
        .await
        .expect("resources");
    assert_eq!(resources.len(), 1, "migration must keep existing rows");
    assert_eq!(resources[0].etag_present, Some(true));
    assert_eq!(resources[0].last_modified_present, Some(false));
    assert_eq!(
        store
            .resource_dependents("legacy", "https://example.org/app.js", 10)
            .await
            .expect("edges table")
            .len(),
        0,
        "a pre-edge store has no observed dependents, which is not an error"
    );
}

#[tokio::test]
async fn findings_and_their_evidence_survive_the_round_trip() {
    let store = EvidenceStore::open(&store_path("findings"))
        .await
        .expect("open");
    store
        .record_crawl(CrawlRecord {
            run_id: "run-findings",
            application: "https://example.org",
            summary: &summary(),
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let findings = store
        .findings("run-findings", None, None, 16)
        .await
        .expect("findings");
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.page_url, "https://example.org/");
    assert_eq!(finding.finding_index, 0);
    assert_eq!(finding.rule_id, "sec.header.hsts_missing");
    assert_eq!(finding.dwarf_id, DwarfId::Sicherheits);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.title, "HSTS header is missing");
    assert_eq!(finding.fingerprint.as_deref(), Some("fp-hsts"));
    assert_eq!(
        finding.remediation.as_deref(),
        Some("Send Strict-Transport-Security on https responses.")
    );
    assert_eq!(
        finding.evidence_refs.len(),
        2,
        "a stored finding must carry the evidence it was raised from"
    );
    assert_eq!(finding.evidence_refs[0].source, EvidenceSource::HttpHeaders);
    assert_eq!(
        finding.evidence_refs[0].detail,
        "header=strict-transport-security"
    );
    assert_eq!(finding.evidence_refs[1].source, EvidenceSource::HttpStatus);
    let excerpt = finding.evidence_refs[0]
        .excerpt
        .as_ref()
        .expect("the excerpt is stored with its reference");
    assert_eq!(excerpt.snippet, "server: nginx");
    assert_eq!(excerpt.line, Some(3));
    assert_eq!(excerpt.highlight_len, Some(6));
    assert_eq!(excerpt.help.as_deref(), Some("add the header"));
    assert_eq!(
        finding.evidence_refs[1].excerpt, None,
        "a reference without an excerpt reads as having none"
    );
}

#[tokio::test]
async fn findings_can_be_narrowed_by_page_and_severity_without_widening_the_limit() {
    let store = EvidenceStore::open(&store_path("finding-filters"))
        .await
        .expect("open");
    store
        .record_crawl(CrawlRecord {
            run_id: "run-filters",
            application: "https://example.org",
            summary: &summary(),
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    assert_eq!(
        store
            .findings("run-filters", Some("https://example.org/"), None, 8)
            .await
            .expect("by page")
            .len(),
        1
    );
    assert_eq!(
        store
            .findings(
                "run-filters",
                Some("https://example.org/elsewhere"),
                None,
                8
            )
            .await
            .expect("other page")
            .len(),
        0
    );
    assert_eq!(
        store
            .findings("run-filters", None, Some(Severity::Critical), 8)
            .await
            .expect("by severity")
            .len(),
        0,
        "a severity filter must not fall back to broader matches"
    );
    assert_eq!(
        store
            .findings("run-filters", None, None, 0)
            .await
            .expect("bounded")
            .len(),
        0
    );
}

#[tokio::test]
async fn each_dwarf_verdict_outcome_is_stored_separately() {
    let store = EvidenceStore::open(&store_path("dwarf-totals"))
        .await
        .expect("open");
    store
        .record_crawl(CrawlRecord {
            run_id: "run-totals",
            application: "https://example.org",
            summary: &summary(),
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let totals = store.dwarf_totals("run-totals").await.expect("totals");
    assert_eq!(totals.len(), 1);
    let total = totals[0];
    assert_eq!(total.dwarf_id, DwarfId::Sicherheits);
    assert_eq!(total.checks_evaluated, 10);
    assert_eq!(total.checks_passed, 7);
    assert_eq!(total.checks_failed, 1);
    assert_eq!(total.checks_skipped, 2);
    assert_eq!(total.checks_unavailable, 0);
    assert_eq!(total.findings_count, 1);
}

#[tokio::test]
async fn a_version_three_store_gains_finding_tables_without_losing_rows() {
    let path = store_path("migrate-v3");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("dir");
    }
    let database = Builder::new_local(&path.to_string_lossy())
        .build()
        .await
        .expect("raw store");
    let connection = database.connect().expect("connect");
    connection
        .execute_batch(SCHEMA_V1)
        .await
        .expect("schema v1");
    connection
        .execute_batch(MIGRATION_V2)
        .await
        .expect("migration v2");
    connection
        .execute_batch(MIGRATION_V3)
        .await
        .expect("migration v3");
    connection
        .execute(
            "INSERT INTO runs (run_id, application, seed_url, recorded_at_unix_secs,
                complete, budget_exhausted, robots, discovered_urls, fetched_urls,
                analysed_urls, failed_urls, skipped_budget_urls, cancelled_urls,
                robots_blocked_urls, queue_rejections, duplicate_offers, max_pages,
                max_depth, resources_discovered, resources_fetched, resources_failed,
                resources_skipped, resources_cancelled, resources_truncated,
                resources_external_refused, resources_max)
             VALUES ('legacy', 'https://example.org', 'https://example.org/', 1,
                1, 0, 'observed', 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)",
            (),
        )
        .await
        .expect("legacy run");
    connection
        .execute(
            "INSERT INTO pages (run_id, url, depth, page_type, status)
             VALUES ('legacy', 'https://example.org/', 0, 'homepage', 'investigated')",
            (),
        )
        .await
        .expect("legacy page");
    connection
        .execute("PRAGMA user_version = 3", ())
        .await
        .expect("version");
    drop(connection);
    drop(database);

    let store = EvidenceStore::open(&path).await.expect("reopen");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    assert_eq!(
        store.pages("legacy", None, 8).await.expect("pages").len(),
        1,
        "the migration must not discard the pages it did not touch"
    );
    assert_eq!(
        store
            .findings("legacy", None, None, 8)
            .await
            .expect("findings")
            .len(),
        0,
        "a legacy run has no stored findings, which is not an error"
    );
    assert_eq!(store.dwarf_totals("legacy").await.expect("totals").len(), 0);
}

#[tokio::test]
async fn a_version_four_store_without_graph_results_is_migrated_to_v5() {
    let path = store_path("migrate-v4");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("dir");
    }
    let database = turso::Builder::new_local(path.to_str().expect("utf8"))
        .build()
        .await
        .expect("open legacy");
    let connection = database.connect().expect("connect");
    connection
        .execute_batch(SCHEMA_V1)
        .await
        .expect("schema v1");
    connection
        .execute_batch(MIGRATION_V2)
        .await
        .expect("migration v2");
    connection
        .execute_batch(MIGRATION_V3)
        .await
        .expect("migration v3");
    connection
        .execute_batch(MIGRATION_V4)
        .await
        .expect("migration v4");
    connection
        .execute("DROP TABLE IF EXISTS graph_results", ())
        .await
        .expect("drop graph_results to simulate pre-graph v4 db");
    connection
        .execute("PRAGMA user_version = 4", ())
        .await
        .expect("version 4");
    drop(connection);
    drop(database);

    let store = EvidenceStore::open(&path).await.expect("migrate v4 -> v5");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    assert_eq!(
        store
            .graph_results("missing-run")
            .await
            .expect("graph_results")
            .len(),
        0
    );
}

#[tokio::test]
async fn record_audit_report_persists_single_page_findings_and_totals() {
    use crate::domain::{CollectorOutcome, Measurement};

    let store = EvidenceStore::open(&store_path("record-audit-report"))
        .await
        .expect("open");
    let snapshot = crate::domain::EvidenceSnapshot {
        target: target("https://example.org/"),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: crate::domain::HttpEvidence {
                final_url: "https://example.org/".to_owned(),
                status_code: 200,
                headers: Vec::new(),
                body_text: "<html><body>Hello</body></html>".to_owned(),
                body_truncated: false,
                body_bytes: 33,
                redirect_chain: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 12,
                    unit: crate::domain::MeasurementUnit::Milliseconds,
                },
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "unit test".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "unit test".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "unit test".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "unit test".to_owned(),
        },
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = crate::analysis::run_all(&snapshot);
    store
        .record_audit_report(
            "check-1",
            "https://example.org/",
            &report,
            1_700_000_000,
            None,
        )
        .await
        .expect("record audit report");

    let runs = store.runs(10).await.expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].run_id, "check-1");
    assert!(runs[0].complete);

    let totals = store.dwarf_totals("check-1").await.expect("totals");
    assert_ne!(totals.len(), 0);
}

#[tokio::test]
async fn saves_loads_clears_checkpoints_and_queries_fresh_pages_for_incremental_scan() {
    let dir = std::env::temp_dir().join(format!(
        "nzw-checkpoint-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store_path = dir.join("evidence.db");
    let store = EvidenceStore::open(&store_path).await.expect("open");

    let cp = super::CrawlCheckpoint {
        application: "https://example.org/".to_owned(),
        run_id: "scan-1".to_owned(),
        frontier_urls: vec!["https://example.org/pricing".to_owned()],
        frontier_entries: vec![super::CrawlCheckpointEntry {
            url: "https://example.org/pricing".to_owned(),
            depth: 3,
            source: crate::discovery::DiscoverySource::Sitemap,
        }],
        in_flight_entries: vec![super::CrawlCheckpointEntry {
            url: "https://example.org/details".to_owned(),
            depth: 4,
            source: crate::discovery::DiscoverySource::Link,
        }],
        visited_urls: vec!["https://example.org/".to_owned()],
        updated_at_unix_secs: 1_700_000_000,
    };
    store.save_checkpoint(&cp).await.expect("save checkpoint");
    let loaded = store
        .load_checkpoint("https://example.org/")
        .await
        .expect("load checkpoint")
        .expect("checkpoint present");
    assert_eq!(loaded, cp);

    store
        .clear_checkpoint("https://example.org/")
        .await
        .expect("clear checkpoint");
    assert_eq!(
        store
            .load_checkpoint("https://example.org/")
            .await
            .expect("load cleared"),
        None
    );

    let staged = vec![super::StagedCrawlPage {
        url: "https://example.org/".to_owned(),
        depth: 0,
        page_type: PageType::Homepage,
        status: PageCrawlStatus::Investigated,
        http_status: Some(200),
        cached_page_json: "{}".to_owned(),
        etag: Some("\"v1\"".to_owned()),
        last_modified: None,
        recorded_at_unix_secs: 1_700_000_000,
    }];
    store
        .stage_crawl_pages("https://example.org/", "run-1", &staged)
        .await
        .expect("stage pages");
    let reloaded = store
        .load_staged_pages("https://example.org/", "run-1")
        .await
        .expect("load staged");
    assert_eq!(reloaded, staged);
    store
        .clear_staged_pages("https://example.org/", Some("run-1"))
        .await
        .expect("clear staged");
    assert_eq!(
        store
            .load_staged_pages("https://example.org/", "run-1")
            .await
            .expect("load cleared staged")
            .len(),
        0
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn staged_jsonl_sets_private_permissions_tolerates_torn_tail_and_clears() {
    use std::io::Write as _;

    let path = store_path("staging-jsonl");
    let store = EvidenceStore::open(&path).await.expect("open");
    let staged = vec![super::StagedCrawlPage {
        url: "https://example.org/".to_owned(),
        depth: 0,
        page_type: PageType::Homepage,
        status: PageCrawlStatus::Investigated,
        http_status: Some(200),
        cached_page_json: "{}".to_owned(),
        etag: Some("\"v1\"".to_owned()),
        last_modified: None,
        recorded_at_unix_secs: 1_700_000_000,
    }];
    store
        .stage_crawl_pages("https://example.org/", "run-torn", &staged)
        .await
        .expect("stage before torn line");
    let staging_dir = path.parent().expect("parent").join(".staging");
    let entry = std::fs::read_dir(&staging_dir)
        .expect("read .staging")
        .next()
        .expect("staging file")
        .expect("dir entry");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&staging_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(entry.path())
        .unwrap();
    write!(f, "{{\"url\":\"https://example.org/truncated").unwrap();
    drop(f);
    let recovered = store
        .load_staged_pages("https://example.org/", "run-torn")
        .await
        .expect("load ignoring torn tail");
    assert_eq!(recovered, staged);

    // An interior corrupt line (followed by a valid line) must fail loudly rather than
    // silently dropping staged evidence.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(entry.path())
        .unwrap();
    writeln!(f).unwrap();
    writeln!(f, "{}", serde_json::to_string(&staged[0]).unwrap()).unwrap();
    drop(f);
    assert!(
        store
            .load_staged_pages("https://example.org/", "run-torn")
            .await
            .is_err(),
        "corrupt interior JSONL line must return an error"
    );

    store
        .clear_staged_pages("https://example.org/", None)
        .await
        .expect("clear all staged for app");
    assert!(!entry.path().exists());
}

#[tokio::test]
async fn page_validators_round_trip_for_conditional_recrawl() {
    let store = EvidenceStore::open(&store_path("validators"))
        .await
        .expect("open");
    let mut s = summary();
    s.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v1\"".to_owned()),
        last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
        cached_page: None,
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-val",
            application: "https://example.org/",
            summary: &s,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let loaded = store
        .page_validators("https://example.org/", 3600, 1_700_000_100, 100)
        .await
        .expect("load validators");
    assert_eq!(
        loaded.get("https://example.org/about"),
        Some(&crate::discovery::HttpValidators {
            etag: Some("\"v1\"".to_owned()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
        })
    );
}

#[tokio::test]
async fn updating_validator_without_snapshot_clears_stale_cache_and_mismatched_rules_version_is_ignored()
 {
    let store = EvidenceStore::open(&store_path("validators-cache-invalidation"))
        .await
        .expect("open");
    let cached = crate::discovery::CachedPageEvidence {
        rules_version: crate::discovery::CACHE_RULES_VERSION,
        config_fingerprint: 0,
        browser_captured_at_unix_secs: None,
        page_type: PageType::Article,
        links: Vec::new(),
        resources: Vec::new(),
        external_resources: 0,
        graph_input: None,
        report: None,
        http_status: Some(200),
        external_links: Vec::new(),
    };
    let mut s1 = summary();
    s1.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v1\"".to_owned()),
        last_modified: None,
        cached_page: Some(cached.clone()),
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-cache-1",
            application: "https://example.org/",
            summary: &s1,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record s1");
    let (_, loaded1) = store
        .page_validators_with_cache("https://example.org/", 3600, 1_700_000_010)
        .await
        .expect("load s1");
    assert!(loaded1.contains_key("https://example.org/about"));

    // Re-recording a validator with `cached_page: None` and `preserve_cached_page: false` clears
    // the stale snapshot.
    let mut s2 = summary();
    s2.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v2\"".to_owned()),
        last_modified: None,
        cached_page: None,
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-cache-2",
            application: "https://example.org/",
            summary: &s2,
            recorded_at_unix_secs: 1_700_000_020,
            verdicts: None,
        })
        .await
        .expect("record s2");
    let (vals2, loaded2) = store
        .page_validators_with_cache("https://example.org/", 3600, 1_700_000_030)
        .await
        .expect("load s2");
    assert_eq!(
        vals2.get("https://example.org/about"),
        Some(&crate::discovery::HttpValidators {
            etag: Some("\"v2\"".to_owned()),
            last_modified: None,
        })
    );
    assert!(!loaded2.contains_key("https://example.org/about"));

    // Cached entry with an outdated rules_version is ignored.
    let mut s3 = summary();
    let mut stale = cached.clone();
    stale.rules_version = 0;
    s3.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v3\"".to_owned()),
        last_modified: None,
        cached_page: Some(stale),
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-cache-3",
            application: "https://example.org/",
            summary: &s3,
            recorded_at_unix_secs: 1_700_000_040,
            verdicts: None,
        })
        .await
        .expect("record s3");
    let (_, loaded3) = store
        .page_validators_with_cache("https://example.org/", 3600, 1_700_000_050)
        .await
        .expect("load s3");
    assert!(!loaded3.contains_key("https://example.org/about"));
}

#[tokio::test]
async fn warm_revalidation_preserves_cached_page_json_and_updates_validator() {
    let store = EvidenceStore::open(&store_path("validators-warm-preserve"))
        .await
        .expect("open");
    let cached = crate::discovery::CachedPageEvidence {
        rules_version: crate::discovery::CACHE_RULES_VERSION,
        config_fingerprint: 0,
        browser_captured_at_unix_secs: None,
        page_type: PageType::Article,
        links: Vec::new(),
        resources: Vec::new(),
        external_resources: 0,
        graph_input: None,
        report: None,
        http_status: Some(200),
        external_links: Vec::new(),
    };
    let mut cold = summary();
    cold.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v4\"".to_owned()),
        last_modified: None,
        cached_page: Some(cached),
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-cache-cold",
            application: "https://example.org/",
            summary: &cold,
            recorded_at_unix_secs: 1_700_000_060,
            verdicts: None,
        })
        .await
        .expect("record cold");
    let mut warm = summary();
    warm.page_validators = vec![crate::discovery::PageValidator {
        url: "https://example.org/about".to_owned(),
        etag: Some("\"v5\"".to_owned()),
        last_modified: None,
        cached_page: None,
        preencoded_cached_page_json: None,
        preserve_cached_page: true,
    }];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-cache-warm",
            application: "https://example.org/",
            summary: &warm,
            recorded_at_unix_secs: 1_700_000_080,
            verdicts: None,
        })
        .await
        .expect("record warm");
    let (vals, loaded) = store
        .page_validators_with_cache("https://example.org/", 3600, 1_700_000_090)
        .await
        .expect("load warm");
    assert_eq!(
        vals.get("https://example.org/about"),
        Some(&crate::discovery::HttpValidators {
            etag: Some("\"v5\"".to_owned()),
            last_modified: None,
        })
    );
    assert!(loaded.contains_key("https://example.org/about"));
}

#[tokio::test]
async fn round_trips_resource_intelligence_fields() {
    let store = EvidenceStore::open(&store_path("resource-roundtrip"))
        .await
        .expect("open");
    let mut s = summary();
    s.resources = vec![
        ResourceObservation {
            url: "https://example.org/hero.png".to_owned(),
            kind: ResourceKind::Image,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            content_type: Some("image/png".to_owned()),
            byte_len: Some(1234),
            content_hash: Some(0xdead_beef_cafe_1234),
            sniffed_mime: Some("image/png".to_owned()),
            image_dimensions: Some((1920, 1080)),
            ..ResourceObservation::default()
        },
        ResourceObservation {
            url: "https://example.org/app.css".to_owned(),
            kind: ResourceKind::Stylesheet,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            content_type: Some("text/css".to_owned()),
            byte_len: Some(500),
            content_signals: Some(crate::discovery::resources::ResourceContentSignals {
                unminified: false,
                has_source_map_ref: true,
                source_map_exposed: Some(true),
                missing_font_display: false,
                unbalanced_braces: true,
                sample_complete: true,
            }),
            ..ResourceObservation::default()
        },
    ];
    store
        .record_crawl(CrawlRecord {
            run_id: "run-rt-1",
            application: "https://example.org/",
            summary: &s,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");
    let loaded = store.resources("run-rt-1", None, 10).await.expect("read");
    assert_eq!(loaded.len(), 2);
    let css = &loaded[0];
    assert_eq!(css.url, "https://example.org/app.css");
    assert_eq!(css.content_signals.map(|c| c.unbalanced_braces), Some(true));
    assert_eq!(
        css.content_signals.and_then(|c| c.source_map_exposed),
        Some(true)
    );
    let img = &loaded[1];
    assert_eq!(img.url, "https://example.org/hero.png");
    assert_eq!(img.content_hash, Some(0xdead_beef_cafe_1234));
    assert_eq!(img.sniffed_mime.as_deref(), Some("image/png"));
    assert_eq!(img.image_dimensions, Some((1920, 1080)));
}

/// A warm scan can only reuse pages whose validators it loaded; a 256-row cap once limited every
/// warm scan to 256 reused pages, whatever the site size.
#[tokio::test]
async fn page_validators_are_not_capped_below_the_requested_limit() {
    let store = EvidenceStore::open(&store_path("validators-many"))
        .await
        .expect("open");
    let mut s = summary();
    s.page_validators = (0..300)
        .map(|index| crate::discovery::PageValidator {
            url: format!("https://example.org/p/{index:03}"),
            etag: Some(format!("\"v{index}\"")),
            last_modified: None,
            cached_page: None,
            preencoded_cached_page_json: None,
            preserve_cached_page: false,
        })
        .collect();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-many",
            application: "https://example.org/",
            summary: &s,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");
    let loaded = store
        .page_validators("https://example.org/", 3600, 1_700_000_100, 1_000)
        .await
        .expect("load validators");
    assert_eq!(loaded.len(), 300);
    let bounded = store
        .page_validators("https://example.org/", 3600, 1_700_000_100, 10)
        .await
        .expect("load bounded validators");
    assert_eq!(bounded.len(), 10, "an explicit limit still applies");
}

fn assessed(
    summary: &CrawlSummary,
) -> (
    crate::analysis::assessment::QualityAssessment,
    crate::config::PolicyEvaluation,
) {
    (
        crate::analysis::assessment::assess_crawl_summary(summary),
        crate::config::evaluate_crawl_policy_at(
            summary,
            &crate::config::PolicyConfig::default(),
            false,
            None,
            1_700_000_000,
        ),
    )
}

#[tokio::test]
async fn verdicts_are_stored_with_the_run_and_read_back_unchanged() {
    let store = EvidenceStore::open(&store_path("verdicts"))
        .await
        .expect("open");
    let summary = summary();
    let (assessment, acceptance) = assessed(&summary);
    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: Some(super::RunVerdicts {
                assessment: &assessment,
                acceptance: Some(&acceptance),
            }),
        })
        .await
        .expect("record");

    let stored = store
        .run_verdicts("run-1")
        .await
        .expect("read")
        .expect("present");
    assert_eq!(stored.assessment, assessment);
    assert_eq!(stored.acceptance, Some(acceptance));
    assert!(store.run_verdicts("absent").await.expect("read").is_none());
}

#[tokio::test]
async fn a_run_recorded_without_verdicts_reads_none_rather_than_a_default() {
    let store = EvidenceStore::open(&store_path("no-verdicts"))
        .await
        .expect("open");
    let summary = summary();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");
    assert!(store.run_verdicts("run-1").await.expect("read").is_none());
}

#[tokio::test]
async fn a_verdict_recorded_without_acceptance_stays_without_it() {
    let store = EvidenceStore::open(&store_path("assessment-only"))
        .await
        .expect("open");
    let summary = summary();
    let (assessment, _) = assessed(&summary);
    store
        .record_crawl(CrawlRecord {
            run_id: "run-1",
            application: "https://example.org",
            summary: &summary,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: Some(super::RunVerdicts {
                assessment: &assessment,
                acceptance: None,
            }),
        })
        .await
        .expect("record");
    let stored = store
        .run_verdicts("run-1")
        .await
        .expect("read")
        .expect("present");
    assert_eq!(stored.assessment, assessment);
    assert_eq!(stored.acceptance, None);
}

#[tokio::test]
async fn coverage_records_whether_the_clock_or_an_operator_stopped_the_crawl() {
    let store = EvidenceStore::open(&store_path("stop-cause"))
        .await
        .expect("open");
    let mut cancelled = summary();
    cancelled.coverage.cancelled_by_request = true;
    cancelled.coverage.complete = false;
    let mut timed_out = summary();
    timed_out.coverage.deadline_reached = true;
    timed_out.coverage.complete = false;
    for (run_id, run) in [("cancelled", &cancelled), ("timed-out", &timed_out)] {
        store
            .record_crawl(CrawlRecord {
                run_id,
                application: "https://example.org",
                summary: run,
                recorded_at_unix_secs: 1_700_000_000,
                verdicts: None,
            })
            .await
            .expect("record");
    }
    let by_operator = store
        .coverage("cancelled")
        .await
        .expect("read")
        .expect("present");
    assert_eq!(by_operator.cancelled_by_request, Some(true));
    assert_eq!(by_operator.deadline_reached, Some(false));
    let by_clock = store
        .coverage("timed-out")
        .await
        .expect("read")
        .expect("present");
    assert_eq!(by_clock.cancelled_by_request, Some(false));
    assert_eq!(by_clock.deadline_reached, Some(true));
}

#[tokio::test]
async fn a_version_eight_store_gains_verdicts_and_keeps_unknown_causes_unknown() {
    let path = store_path("migrate-v8");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("create directory");
    }
    let location = path.to_str().expect("UTF-8 path");
    let database = turso::Builder::new_local(location)
        .build()
        .await
        .expect("build legacy store");
    let connection = database.connect().expect("connection");
    for schema in [
        SCHEMA_V1,
        MIGRATION_V2,
        MIGRATION_V3,
        MIGRATION_V4,
        MIGRATION_V5,
        MIGRATION_V6,
        MIGRATION_V7,
        MIGRATION_V8,
    ] {
        connection
            .execute_batch(schema)
            .await
            .expect("legacy schema");
    }
    connection
        .execute("PRAGMA user_version = 8", ())
        .await
        .expect("legacy version");
    connection
        .execute(
            "INSERT INTO runs (run_id, application, seed_url, recorded_at_unix_secs, complete,
                budget_exhausted, robots, discovered_urls, fetched_urls, analysed_urls,
                failed_urls, skipped_budget_urls, cancelled_urls, robots_blocked_urls,
                queue_rejections, duplicate_offers, max_pages, max_depth, resources_discovered,
                resources_fetched, resources_failed, resources_skipped, resources_cancelled,
                resources_truncated, resources_external_refused, resources_max)
             VALUES ('legacy', 'https://example.org', 'https://example.org/', 1700000000, 0, 0,
                'absent', 3, 3, 2, 1, 0, 0, 0, 0, 0, 10, 2, 0, 0, 0, 0, 0, 0, 0, 0)",
            (),
        )
        .await
        .expect("legacy run");
    drop(connection);
    drop(database);

    let store = EvidenceStore::open(&path).await.expect("migrate");
    assert_eq!(
        store.schema_version().await.expect("version"),
        SCHEMA_VERSION
    );
    let coverage = store
        .coverage("legacy")
        .await
        .expect("read")
        .expect("present");
    assert_eq!(coverage.discovered_urls, 3, "existing rows are kept");
    assert_eq!(
        coverage.deadline_reached, None,
        "an unrecorded cause is unknown"
    );
    assert_eq!(coverage.cancelled_by_request, None);
    assert!(store.run_verdicts("legacy").await.expect("read").is_none());
}

#[tokio::test]
async fn a_run_with_more_findings_than_one_read_returns_is_read_in_windows_without_gaps() {
    let store = EvidenceStore::open(&store_path("finding-windows"))
        .await
        .expect("open");
    let mut crawl = summary();
    let template = crawl.page_diagnostics[0].clone();
    let total = super::MAX_READ_ROWS + 44;
    crawl.page_diagnostics = (0..total)
        .map(|index| PageDiagnostics {
            url: format!("https://example.org/p{index:04}"),
            ..template.clone()
        })
        .collect();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-windows",
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let first = store
        .findings("run-windows", None, None, usize::MAX)
        .await
        .expect("first window");
    assert_eq!(first.len(), super::MAX_READ_ROWS, "one read is bounded");

    let rest = store
        .findings_page("run-windows", None, None, first.len(), usize::MAX)
        .await
        .expect("second window");
    assert_eq!(rest.len(), 44);

    let mut urls: Vec<_> = first
        .iter()
        .chain(&rest)
        .map(|f| f.page_url.clone())
        .collect();
    urls.dedup();
    assert_eq!(urls.len(), total, "no finding twice and none skipped");
}

#[tokio::test]
async fn findings_up_to_reads_every_window_and_says_when_it_cut_the_run() {
    let store = EvidenceStore::open(&store_path("findings-up-to"))
        .await
        .expect("open");
    let mut crawl = summary();
    let template = crawl.page_diagnostics[0].clone();
    crawl.page_diagnostics = (0..25)
        .map(|index| PageDiagnostics {
            url: format!("https://example.org/p{index:02}"),
            ..template.clone()
        })
        .collect();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-up-to",
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    // Windows of ten force three reads for twenty-five findings.
    let (all, cut) = store
        .findings_up_to_in_windows("run-up-to", 100, 10)
        .await
        .expect("all");
    assert_eq!((all.len(), cut), (25, false));
    let mut urls: Vec<_> = all.iter().map(|f| f.page_url.clone()).collect();
    urls.dedup();
    assert_eq!(urls.len(), 25, "no finding twice and none skipped");

    let (some, cut) = store
        .findings_up_to_in_windows("run-up-to", 12, 10)
        .await
        .expect("some");
    assert_eq!((some.len(), cut), (12, true));

    let (exact, cut) = store
        .findings_up_to_in_windows("run-up-to", 25, 10)
        .await
        .expect("exact");
    assert_eq!(
        (exact.len(), cut),
        (25, false),
        "a run that just fits is not cut"
    );
}

#[tokio::test]
async fn the_comparison_basis_holds_the_bounds_the_observed_pages_and_the_unavailable_checks() {
    let store = EvidenceStore::open(&store_path("basis"))
        .await
        .expect("open");
    let crawl = summary();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-basis",
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let basis = store
        .comparison_basis("run-basis")
        .await
        .expect("read")
        .expect("the run exists");
    assert_eq!(basis.max_pages, crawl.coverage.max_pages);
    assert_eq!(basis.max_depth, crawl.coverage.max_depth);
    assert!(basis.observed_pages.contains("https://example.org/"));
    assert!(
        !basis.observed_pages.contains("https://example.org/missing"),
        "a page that was not investigated is not an observation"
    );
    assert_eq!(basis.findings.len(), 1);
    // Skipped checks (2) count as unevaluated alongside unavailable checks (0).
    assert_eq!(basis.unavailable.get(&DwarfId::Sicherheits), Some(&2));
    assert!(!basis.cut);
    assert!(
        store
            .comparison_basis("absent")
            .await
            .expect("read")
            .is_none()
    );
}

#[test]
fn every_schema_version_has_exactly_one_migration() {
    assert_eq!(
        i64::try_from(super::schema::MIGRATIONS.len()).expect("small"),
        SCHEMA_VERSION,
        "SCHEMA_VERSION and the migration list must move together"
    );
}

#[tokio::test]
async fn resources_up_to_reads_every_window_and_says_when_it_cut_the_run() {
    let store = EvidenceStore::open(&store_path("resources-up-to"))
        .await
        .expect("open");
    let mut crawl = summary();
    crawl.resources = (0..25)
        .map(|index| {
            observation(
                &format!("https://example.org/a{index:02}.js"),
                ResourceKind::Script,
                Some(10),
            )
        })
        .collect();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-resources",
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let (all, cut) = store
        .resources_up_to_in_windows("run-resources", 100, 10)
        .await
        .expect("all");
    assert_eq!((all.len(), cut), (25, false));
    let mut urls: Vec<_> = all.iter().map(|r| r.url.clone()).collect();
    urls.dedup();
    assert_eq!(urls.len(), 25, "no resource twice and none skipped");

    let (some, cut) = store
        .resources_up_to_in_windows("run-resources", 12, 10)
        .await
        .expect("some");
    assert_eq!((some.len(), cut), (12, true));
}

/// A crawl large enough that a write needs many separate steps.
fn large_crawl() -> CrawlSummary {
    let mut crawl = summary();
    let template = crawl.page_diagnostics[0].clone();
    crawl.page_diagnostics = (0..12)
        .map(|index| PageDiagnostics {
            url: format!("https://example.org/p{index:02}"),
            ..template.clone()
        })
        .collect();
    crawl.resources = (0..12)
        .map(|index| {
            observation(
                &format!("https://example.org/r{index:02}.js"),
                ResourceKind::Script,
                Some(10),
            )
        })
        .collect();
    crawl
}

/// Polls `record_crawl` `polls` times, yielding to the runtime between polls, then drops it, as
/// an audit deadline does. Returns whether the write finished first.
async fn record_then_cancel(
    store: &EvidenceStore,
    crawl: &CrawlSummary,
    run_id: &str,
    polls: usize,
) -> bool {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let mut write = std::pin::pin!(store.record_crawl(CrawlRecord {
        run_id,
        application: "https://example.org",
        summary: crawl,
        recorded_at_unix_secs: 1_700_000_000,
        verdicts: None,
    }));
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..polls {
        if let Poll::Ready(outcome) = write.as_mut().poll(&mut context) {
            outcome.expect("an uncancelled write succeeds");
            return true;
        }
        tokio::task::yield_now().await;
    }
    false
}

/// What the store holds under one run id.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    run: bool,
    pages: usize,
    findings: usize,
    evidence_refs: usize,
    resources: usize,
    totals: usize,
    systemic: usize,
}

async fn held(store: &EvidenceStore, run_id: &str) -> Held {
    let findings = store
        .findings(run_id, None, None, 1_000)
        .await
        .expect("findings");
    Held {
        run: store.run(run_id).await.expect("run").is_some(),
        pages: store.pages(run_id, None, 1_000).await.expect("pages").len(),
        evidence_refs: findings.iter().map(|f| f.evidence_refs.len()).sum(),
        findings: findings.len(),
        resources: store
            .resources(run_id, None, 1_000)
            .await
            .expect("resources")
            .len(),
        totals: store.dwarf_totals(run_id).await.expect("totals").len(),
        systemic: store
            .systemic_issues(run_id, 1_000)
            .await
            .expect("systemic")
            .len(),
    }
}

#[tokio::test]
async fn a_write_cancelled_at_any_point_leaves_the_whole_run_or_none_of_it() {
    let path = store_path("cancelled-write");
    let store = EvidenceStore::open(&path).await.expect("open");
    let crawl = large_crawl();

    // The finished run is the yardstick for "the whole run".
    let mut polls_needed = 0;
    while !record_then_cancel(
        &store,
        &crawl,
        &format!("whole-{polls_needed}"),
        polls_needed,
    )
    .await
    {
        polls_needed += 1;
        assert!(polls_needed < 5_000, "the write never finished");
    }
    let whole = held(&store, &format!("whole-{polls_needed}")).await;
    assert!(whole.run && whole.pages > 0 && whole.findings > 0 && whole.resources > 0);
    assert!(
        polls_needed > 3,
        "the write has several steps to cancel between"
    );

    let nothing = Held {
        run: false,
        pages: 0,
        findings: 0,
        evidence_refs: 0,
        resources: 0,
        totals: 0,
        systemic: 0,
    };
    let mut cancelled = Vec::new();
    for polls in 0..polls_needed {
        let run_id = format!("cut-{polls}");
        assert!(!record_then_cancel(&store, &crawl, &run_id, polls).await);
        let now = held(&store, &run_id).await;
        assert!(
            now == nothing || now == whole,
            "cancelled after {polls} polls left a torn run: {now:?}"
        );
        cancelled.push((run_id, now == whole));
    }

    // A reader that opens the store afterwards sees the same, and a cancelled run can be
    // recorded again under its own id.
    drop(store);
    let reopened = EvidenceStore::open(&path).await.expect("reopen");
    for (run_id, was_whole) in &cancelled {
        let now = held(&reopened, run_id).await;
        assert_eq!(now == whole, *was_whole, "{run_id} changed after reopening");
        assert!(now == nothing || now == whole, "{run_id}: {now:?}");
    }
    let (retry, _) = cancelled
        .iter()
        .find(|(_, was_whole)| !was_whole)
        .expect("at least one write was cut before it committed");
    reopened
        .record_crawl(CrawlRecord {
            run_id: retry,
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("a cancelled run can be recorded again");
    assert_eq!(held(&reopened, retry).await, whole);
}

#[tokio::test]
async fn the_trend_basis_counts_findings_by_severity_and_keeps_the_stored_verdicts_apart() {
    let store = EvidenceStore::open(&store_path("trend-basis"))
        .await
        .expect("open");
    let mut crawl = summary();
    let template = crawl.page_diagnostics[0].clone();
    crawl.page_diagnostics = (0..5)
        .map(|index| PageDiagnostics {
            url: format!("https://example.org/p{index}"),
            ..template.clone()
        })
        .collect();
    store
        .record_crawl(CrawlRecord {
            run_id: "run-trend",
            application: "https://example.org",
            summary: &crawl,
            recorded_at_unix_secs: 1_700_000_000,
            verdicts: None,
        })
        .await
        .expect("record");

    let basis = store
        .trend_basis("run-trend")
        .await
        .expect("read")
        .expect("the run exists");
    assert_eq!(basis.findings.total(), 5);
    assert_eq!(
        basis.findings.of(Severity::High),
        5,
        "the fixture's finding is High"
    );
    assert_eq!(
        (basis.max_pages, basis.max_depth),
        (crawl.coverage.max_pages, crawl.coverage.max_depth)
    );
    assert_eq!(
        basis.verdicts, None,
        "a run recorded without verdicts has none, not an empty list"
    );
    assert_eq!(basis.discovered, crawl.coverage.discovered_urls);
    assert!(store.trend_basis("absent").await.expect("read").is_none());
}

#[tokio::test]
async fn cancelled_write_rolls_back_and_commits_zero_run_rows() {
    let store = EvidenceStore::open(&store_path("cancel-before-commit"))
        .await
        .expect("store");
    let crawl = summary();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let signal = crate::cancellation::CancellationSignal::from_receiver(rx);
    let _ = tx.send(true);

    let err = store
        .record_crawl_if_not_cancelled(
            CrawlRecord {
                run_id: "run-cancelled",
                application: "https://example.org",
                summary: &crawl,
                recorded_at_unix_secs: 1_700_000_001,
                verdicts: None,
            },
            Some(&signal),
        )
        .await
        .expect_err("cancelled write must return Cancelled");
    assert!(matches!(err, StoreError::Cancelled));
    assert!(store.run("run-cancelled").await.expect("query").is_none());

    // Exercise the transactional check inside write_once directly as well.
    let conn = store.database.connect().expect("conn");
    let res = store
        .write_once(
            &conn,
            CrawlRecord {
                run_id: "run-cancelled-tx",
                application: "https://example.org",
                summary: &crawl,
                recorded_at_unix_secs: 1_700_000_002,
                verdicts: None,
            },
            Some(&signal),
        )
        .await;
    assert!(matches!(
        res,
        Err(crate::evidence_store::WriteFailure::Cancelled)
    ));
    assert!(
        store
            .run("run-cancelled-tx")
            .await
            .expect("query")
            .is_none()
    );
}

#[tokio::test]
async fn reopening_current_schema_store_reapplies_mvcc_journal_mode() {
    let path = store_path("reopen-mvcc");
    let store = EvidenceStore::open(&path).await.expect("initial open");
    drop(store);

    let reopened = EvidenceStore::open(&path).await.expect("reopen");
    let conn = reopened.database.connect().expect("conn");
    let mut rows = conn
        .query("PRAGMA journal_mode", ())
        .await
        .expect("pragma query");
    let mode = rows
        .next()
        .await
        .expect("next")
        .expect("row")
        .get::<String>(0)
        .expect("string");
    assert_eq!(mode.to_ascii_lowercase(), "mvcc");
}
