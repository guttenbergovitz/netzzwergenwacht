//! The patrol run as a sequence of phases over shared state.
//!
//! One patrol discovers pages, inspects a bounded sample, verifies remembered pages, compares
//! with history, analyses the application graph, optionally delegates anomalies to specialists
//! and finally updates institutional memory. The phases share a lot of state, so it lives in
//! [`PatrolRun`] and each phase is a method that owns one step and its budget checks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use super::{
    AnomalyCategory, ApplicationMap, ApplicationMemory, AuditReport, AuditTarget, CollectorOutcome,
    CoverageMatrix, DiagnosticBackend, DwarfId, EvidenceFreshness, ExecutionBudget,
    InvestigationBudget, InvestigationReport, LlmBudget, Origin, PageType, PatrolAnomaly,
    PatrolBudget, PatrolReport, PatrolResourceLedger, ProviderRouter, RegressionReport,
    RememberedPage, SampleSelection, SamplingPlan, Severity, SpecialistDelegation,
    SpecialistOutput, TargetPolicy, analysis, build_executive_summary, build_sampling_plan,
    classify_page, collection, detect_anomalies, detect_locale, discover_same_origin_links,
    extract_first_url_from_summary, hash_body, load_memory, memory, persistence, prompts,
    record_patrol_run, sampling, save_memory, seed_sitemap_urls, template_fingerprint,
    unix_now_secs,
};

/// One inspected page: its selection, report, template fingerprint and body hash.
type InspectedPage = (SampleSelection, AuditReport, Option<String>, Option<String>);

/// What the specialist delegation phase produced.
pub(super) struct Delegation {
    specialist_escalations: Vec<DwarfId>,
    specialist_delegations: Vec<SpecialistDelegation>,
    specialist_llm_calls: usize,
    specialist_tool_calls: usize,
    investigation: Option<InvestigationReport>,
}

/// Everything the phases before memory update established about the application.
pub(super) struct Findings {
    pub(super) regression: Option<RegressionReport>,
    pub(super) subpage_regressions: Vec<RegressionReport>,
    pub(super) graph_results: Vec<crate::domain::AnalyserResult>,
    pub(super) anomalies: Vec<PatrolAnomaly>,
    pub(super) current_graph_rules: BTreeSet<String>,
}

/// Shared state of one patrol run.
pub(super) struct PatrolRun<'a> {
    seed: AuditTarget,
    policy: TargetPolicy,
    exec_budget: ExecutionBudget,
    patrol_budget: PatrolBudget,
    memory_dir: Option<&'a Path>,
    router: Option<&'a dyn ProviderRouter>,
    backend: Arc<dyn DiagnosticBackend>,
    cancel: &'a crate::cancellation::CancellationSignal,
    cancelled: bool,
    started: std::time::Instant,
    now: u64,
    origin: Origin,
    patrol_number: usize,
    is_returning: bool,
    mem: ApplicationMemory,
    memory_load_error: Option<String>,
    discovered: Vec<AuditTarget>,
    sitemap_urls: std::collections::HashSet<String>,
    sampling_plan: SamplingPlan,
    seed_report: Option<AuditReport>,
    page_reports: Vec<InspectedPage>,
    page_snapshots: BTreeMap<String, crate::domain::EvidenceSnapshot>,
    locales_set: BTreeSet<String>,
    page_types: BTreeMap<String, PageType>,
    template_families: BTreeMap<String, String>,
    extra_links: Vec<AuditTarget>,
    budget_exhausted: bool,
    verified_reused_count: usize,
    unverified_reused_count: usize,
    conditional_checks: usize,
    inspected_urls: std::collections::HashSet<String>,
}

/// Inputs starting one [`PatrolRun`].
pub(super) struct PatrolStart<'a> {
    pub(super) seed: AuditTarget,
    pub(super) policy: TargetPolicy,
    pub(super) exec_budget: ExecutionBudget,
    pub(super) patrol_budget: PatrolBudget,
    pub(super) memory_dir: Option<&'a Path>,
    pub(super) router: Option<&'a dyn ProviderRouter>,
    pub(super) backend: Arc<dyn DiagnosticBackend>,
    pub(super) cancel: &'a crate::cancellation::CancellationSignal,
}

impl<'a> PatrolRun<'a> {
    /// Loads memory, discovers candidate pages and builds the sampling plan.
    pub(super) async fn start(input: PatrolStart<'a>) -> Self {
        let PatrolStart {
            seed,
            policy,
            exec_budget,
            patrol_budget,
            memory_dir,
            router,
            backend,
            cancel,
        } = input;
        let started = std::time::Instant::now();
        let now = unix_now_secs();
        let origin = Origin::from_target(&seed);
        let app_id = memory::ApplicationId::from_origin(&origin);

        let (mem, memory_load_error) = load_initial_memory(memory_dir, &seed, &app_id, now);
        let is_returning = mem.patrol_count > 0;
        let patrol_number = mem.patrol_count + 1;

        let (mut discovered, cancelled) =
            discover_initial_urls(&seed, exec_budget, policy, cancel).await;
        let sitemap_urls: std::collections::HashSet<String> =
            discovered.iter().map(|u| u.as_str().to_owned()).collect();
        for url_str in mem.page_records.keys() {
            if let Ok(t) = AuditTarget::parse(url_str, policy)
                && Origin::from_target(&t) == origin
            {
                discovered.push(t);
            }
        }

        // 2. Build stratified SamplingPlan before inspecting pages.
        let sampling_plan = build_sampling_plan(
            &seed,
            &discovered,
            if is_returning { Some(&mem) } else { None },
            patrol_budget.max_pages,
            patrol_budget.max_deep_samples,
            now,
            patrol_budget.freshness_ttl_secs,
        );

        // 3. Level 1 deterministic inspection for selected pages.
        let seed_report: Option<AuditReport> = None;
        let page_reports: Vec<(SampleSelection, AuditReport, Option<String>, Option<String>)> =
            Vec::new();
        let page_snapshots: BTreeMap<String, crate::domain::EvidenceSnapshot> = BTreeMap::new();
        let locales_set: BTreeSet<String> = mem.known_locales.iter().cloned().collect();
        let mut page_types: BTreeMap<String, PageType> = BTreeMap::new();
        let mut template_families: BTreeMap<String, String> = BTreeMap::new();

        for (url, rec) in &mem.page_records {
            page_types.insert(url.clone(), rec.page_type);
            if let Some(tpl) = &rec.template_fingerprint {
                template_families.insert(url.clone(), tpl.clone());
            }
        }
        for url in &discovered {
            page_types
                .entry(url.as_str().to_owned())
                .or_insert(PageType::Unknown);
        }

        let extra_links: Vec<AuditTarget> = Vec::new();
        let budget_exhausted = false;

        let verified_reused_count = 0usize;
        let unverified_reused_count = 0usize;
        let conditional_checks = 0usize;
        let inspected_urls = std::collections::HashSet::new();
        Self {
            seed,
            policy,
            exec_budget,
            patrol_budget,
            memory_dir,
            router,
            backend,
            cancel,
            cancelled,
            started,
            now,
            origin,
            patrol_number,
            is_returning,
            mem,
            memory_load_error,
            discovered,
            sitemap_urls,
            sampling_plan,
            seed_report,
            page_reports,
            page_snapshots,
            locales_set,
            page_types,
            template_families,
            extra_links,
            budget_exhausted,
            verified_reused_count,
            unverified_reused_count,
            conditional_checks,
            inspected_urls,
        }
    }

    /// Level 1 (and optionally Level 2) inspection of the sampled pages.
    pub(super) async fn inspect_sample(&mut self) {
        if self.cancelled || self.cancel.is_cancelled() {
            self.cancelled = true;
            return;
        }
        for sel in &self.sampling_plan.selections {
            if self.cancel.is_cancelled() {
                self.cancelled = true;
                break;
            }
            let rem = self
                .exec_budget
                .audit_timeout
                .saturating_sub(self.started.elapsed());
            if rem.is_zero() {
                self.budget_exhausted = true;
                break;
            }
            let step_budget = ExecutionBudget {
                audit_timeout: rem,
                http_timeout: self.exec_budget.http_timeout.min(rem),
                ..self.exec_budget
            };
            let mut snap = tokio::select! {
                biased;
                () = self.cancel.cancelled() => {
                    self.cancelled = true;
                    break;
                }
                s = collection::collect_http(&sel.url, &step_budget, self.policy) => s,
            };
            if self.patrol_budget.enable_level2
                && sel.depth == sampling::DiagnosticDepth::Level2Deep
            {
                let l2_rem = self
                    .exec_budget
                    .audit_timeout
                    .saturating_sub(self.started.elapsed());
                if !l2_rem.is_zero() {
                    snap.browser = tokio::select! {
                        biased;
                        () = self.cancel.cancelled() => {
                            self.cancelled = true;
                            break;
                        }
                        b = crate::adapters::browser::run_browser_with_policy(
                            &sel.url,
                            l2_rem,
                            self.policy,
                        ) => b,
                    };
                }
            }
            let report = analysis::run_all(&snap);
            let (pt, tpl, body_hash) = if let CollectorOutcome::Captured { data } = &snap.http {
                let obs = analysis::document::DocumentObservations::from_html(&data.body_text);
                let pt = classify_page(&sel.url, &obs);
                let tpl = template_fingerprint(&obs);
                if let Some(loc) = detect_locale(&sel.url, Some(&obs)) {
                    self.locales_set.insert(loc.tag);
                }
                if sel.url == self.seed {
                    self.extra_links = discover_same_origin_links(&self.seed, &obs, self.policy);
                }
                (pt, Some(tpl), Some(hash_body(&data.body_text)))
            } else {
                (sel.page_type.unwrap_or(PageType::Unknown), None, None)
            };
            self.page_types.insert(sel.url.as_str().to_owned(), pt);
            if let Some(t) = &tpl {
                self.template_families
                    .insert(sel.url.as_str().to_owned(), t.clone());
            }
            if sel.url == self.seed {
                self.seed_report = Some(report.clone());
            }
            self.page_snapshots
                .insert(sel.url.as_str().to_owned(), snap);
            self.page_reports
                .push((sel.clone(), report, tpl, body_hash));
        }
    }

    /// Verifies remembered healthy pages with conditional requests, re-inspecting changed ones.
    pub(super) async fn verify_reused(&mut self) {
        if self.cancelled || self.cancel.is_cancelled() {
            self.cancelled = true;
            return;
        }
        // 3b. Verify reused healthy candidates via conditional HTTP (capped at max_pages);
        // immediately re-inspect changed pages while active inspections remain < max_pages.
        for reused_url in &self.sampling_plan.reused_urls {
            if self.cancel.is_cancelled() {
                self.cancelled = true;
                break;
            }
            if self.conditional_checks >= self.patrol_budget.max_pages {
                self.unverified_reused_count += 1;
                continue;
            }
            let rem = self
                .exec_budget
                .audit_timeout
                .saturating_sub(self.started.elapsed());
            if rem.is_zero() {
                self.budget_exhausted = true;
                self.unverified_reused_count += 1;
                continue;
            }
            let Some(rec) = self.mem.page_records.get(reused_url).cloned() else {
                self.unverified_reused_count += 1;
                continue;
            };
            if rec.etag.is_none() && rec.last_modified.is_none() {
                self.unverified_reused_count += 1;
                continue;
            }
            let Ok(target) = AuditTarget::parse(reused_url, self.policy) else {
                self.unverified_reused_count += 1;
                continue;
            };
            let step_budget = ExecutionBudget {
                audit_timeout: rem,
                http_timeout: self.exec_budget.http_timeout.min(rem),
                ..self.exec_budget
            };
            self.conditional_checks += 1;
            let outcome = collection::check_if_unchanged(
                &target,
                rec.etag.as_deref(),
                rec.last_modified.as_deref(),
                &step_budget,
                self.policy,
            )
            .await;
            if outcome == collection::ConditionalCheckOutcome::Unchanged {
                self.verified_reused_count += 1;
                if let Some(entry) = self.mem.page_records.get_mut(reused_url) {
                    entry.freshness = EvidenceFreshness::HttpRepresentationOnly;
                    entry.last_inspected_unix_secs = self.now;
                }
            } else if self.page_reports.len() < self.patrol_budget.max_pages {
                // Changed or unverifiable: immediately re-inspect within max_pages cap.
                let snap = collection::collect_http(&target, &step_budget, self.policy).await;
                let report = analysis::run_all(&snap);
                let (pt, tpl, body_hash) = if let CollectorOutcome::Captured { data } = &snap.http {
                    let obs = analysis::document::DocumentObservations::from_html(&data.body_text);
                    let pt = classify_page(&target, &obs);
                    let tpl = template_fingerprint(&obs);
                    (pt, Some(tpl), Some(hash_body(&data.body_text)))
                } else {
                    (rec.page_type, None, None)
                };
                self.page_types.insert(reused_url.clone(), pt);
                if let Some(t) = &tpl {
                    self.template_families.insert(reused_url.clone(), t.clone());
                }
                self.page_reports.push((
                    SampleSelection {
                        url: target,
                        reason: sampling::SelectionReason::RecentlyChanged,
                        depth: sampling::DiagnosticDepth::Level1Deterministic,
                        locale: rec.locale.clone(),
                        page_type: Some(pt),
                    },
                    report,
                    tpl,
                    body_hash,
                ));
            } else {
                self.unverified_reused_count += 1;
            }
        }
    }

    /// Inspects newly discovered seed links within the remaining page budget.
    pub(super) async fn inspect_seed_links(&mut self) {
        if self.cancelled || self.cancel.is_cancelled() {
            self.cancelled = true;
            return;
        }
        // 3c. Inspect newly discovered seed links within remaining max_pages budget so first-run
        // patrol also evaluates cross-page graph relationships (e.g. duplicate metadata).
        self.inspected_urls = self
            .page_reports
            .iter()
            .map(|(sel, _, _, _)| sel.url.as_str().to_owned())
            .collect();
        for link in std::mem::take(&mut self.extra_links) {
            if !self.page_types.contains_key(link.as_str()) {
                self.page_types
                    .insert(link.as_str().to_owned(), PageType::Unknown);
            }
            self.sampling_plan.total_discovered = self
                .page_types
                .len()
                .max(self.sampling_plan.total_discovered);
            if self.page_reports.len() >= self.patrol_budget.max_pages || self.budget_exhausted {
                continue;
            }
            if self.inspected_urls.contains(link.as_str())
                || self.mem.page_records.contains_key(link.as_str())
            {
                continue;
            }
            let rem = self
                .exec_budget
                .audit_timeout
                .saturating_sub(self.started.elapsed());
            if rem.is_zero() {
                self.budget_exhausted = true;
                continue;
            }
            let step_budget = ExecutionBudget {
                audit_timeout: rem,
                http_timeout: self.exec_budget.http_timeout.min(rem),
                ..self.exec_budget
            };
            let snap = collection::collect_http(&link, &step_budget, self.policy).await;
            let report = analysis::run_all(&snap);
            let (pt, tpl, body_hash) = if let CollectorOutcome::Captured { data } = &snap.http {
                let obs = analysis::document::DocumentObservations::from_html(&data.body_text);
                let pt = classify_page(&link, &obs);
                let tpl = template_fingerprint(&obs);
                (pt, Some(tpl), Some(hash_body(&data.body_text)))
            } else {
                (PageType::Unknown, None, None)
            };
            self.page_types.insert(link.as_str().to_owned(), pt);
            if let Some(t) = &tpl {
                self.template_families
                    .insert(link.as_str().to_owned(), t.clone());
            }
            self.inspected_urls.insert(link.as_str().to_owned());
            self.page_snapshots.insert(link.as_str().to_owned(), snap);
            self.page_reports.push((
                SampleSelection {
                    url: link,
                    reason: sampling::SelectionReason::RecentlyChanged,
                    depth: sampling::DiagnosticDepth::Level1Deterministic,
                    locale: None,
                    page_type: Some(pt),
                },
                report,
                tpl,
                body_hash,
            ));
        }
    }

    /// Compares the seed and remembered subpages with their previous reports.
    pub(super) fn compare_history(&self) -> (Option<RegressionReport>, Vec<RegressionReport>) {
        // 4. Historical comparison on the primary entry point and all remembered subpages.
        let regression = match (&self.mem.latest_report, &self.seed_report) {
            (Some(prev), Some(curr)) => Some(persistence::diff_reports(prev, curr)),
            _ => None,
        };
        let subpage_regressions: Vec<RegressionReport> = self
            .page_reports
            .iter()
            .filter(|(sel, _, _, _)| sel.url != self.seed)
            .filter_map(|(sel, curr, _, _)| {
                self.mem
                    .page_records
                    .get(sel.url.as_str())
                    .and_then(|rec| rec.latest_report.as_ref())
                    .map(|prev| persistence::diff_reports(prev, curr))
            })
            .collect();
        (regression, subpage_regressions)
    }

    /// Builds the application graph and derives anomalies from regressions and graph defects.
    pub(super) fn analyse_graph(
        &self,
        regression: Option<&RegressionReport>,
        subpage_regressions: &[RegressionReport],
    ) -> (
        Vec<crate::domain::AnalyserResult>,
        Vec<PatrolAnomaly>,
        BTreeSet<String>,
    ) {
        // 5. Application Graph analysis + anomaly detection across seed + subpages (including reused
        // pages whose cached AuditReport is still in patrol memory).
        let mut graph_inputs: Vec<crate::analysis::graph::GraphPageInput> = self
            .page_reports
            .iter()
            .map(|(sel, rep, _, _)| {
                let in_sitemap = self.sitemap_urls.contains(sel.url.as_str());
                match &rep.http {
                    CollectorOutcome::Captured { data } => {
                        crate::discovery::build_captured_graph_input(
                            &sel.url,
                            data,
                            &crate::analysis::document::DocumentObservations::from_html(
                                &data.body_text,
                            ),
                            usize::from(sel.url != self.seed),
                            in_sitemap,
                            self.policy,
                        )
                    }
                    _ => crate::discovery::unreachable_graph_input(
                        &sel.url,
                        usize::from(sel.url != self.seed),
                        in_sitemap,
                    ),
                }
            })
            .collect();
        for reused_url in &self.sampling_plan.reused_urls {
            if self.inspected_urls.contains(reused_url) {
                continue;
            }
            if let Some(rec) = self.mem.page_records.get(reused_url)
                && let Some(ref rep) = rec.latest_report
                && let CollectorOutcome::Captured { data } = &rep.http
            {
                let in_sitemap = self.sitemap_urls.contains(reused_url.as_str());
                graph_inputs.push(crate::discovery::build_captured_graph_input(
                    &rep.target,
                    data,
                    &crate::analysis::document::DocumentObservations::from_html(&data.body_text),
                    usize::from(rep.target != self.seed),
                    in_sitemap,
                    self.policy,
                ));
            }
        }
        let app_graph = crate::analysis::graph::ApplicationGraph::from_pages(
            &graph_inputs,
            self.page_reports.len() >= self.discovered.len(),
        );
        let graph_results = crate::analysis::graph::analyse(&app_graph);

        let mut anomalies = detect_anomalies(
            &self.page_reports,
            regression,
            subpage_regressions,
            self.is_returning,
        );
        let prev_graph_rules: std::collections::HashSet<&str> = self
            .mem
            .known_graph_rule_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut current_graph_rules: BTreeSet<String> = BTreeSet::new();
        for res in &graph_results {
            for f in &res.findings {
                let sig = format!("{}::{}", f.rule_id.as_str(), f.summary);
                current_graph_rules.insert(sig.clone());
                let is_new_graph_defect =
                    !self.is_returning || !prev_graph_rules.contains(sig.as_str());
                if f.severity >= Severity::Medium && is_new_graph_defect {
                    let affected_url = extract_first_url_from_summary(&f.summary)
                        .unwrap_or_else(|| self.seed.as_str().to_owned());
                    anomalies.push(PatrolAnomaly {
                        id: format!("anom-graph-{}", anomalies.len() + 1),
                        category: AnomalyCategory::NewDefect,
                        affected_url,
                        severity: f.severity,
                        summary: format!("[Graph: {}] {}", f.rule_id.as_str(), f.title),
                        suggested_competency: res.dwarf_id,
                    });
                }
            }
        }
        (graph_results, anomalies, current_graph_rules)
    }

    /// Delegates anomalies to specialists and lets `KommandantZwerg` synthesise their findings.
    pub(super) async fn delegate(&mut self, anomalies: &[PatrolAnomaly]) -> Delegation {
        // 6. Collaborative specialist delegation followed by KommandantZwerg synthesis over
        // the specialist contributions, bounded by the remaining patrol wall-clock deadline.
        let mut out = Delegation {
            specialist_escalations: Vec::new(),
            specialist_delegations: Vec::new(),
            specialist_llm_calls: 0,
            specialist_tool_calls: 0,
            investigation: None,
        };
        if anomalies.is_empty() || self.cancelled || self.cancel.is_cancelled() {
            if self.cancel.is_cancelled() {
                self.cancelled = true;
            }
            return out;
        }
        if self.remaining().is_zero() {
            self.budget_exhausted = true;
        } else if self.patrol_budget.allow_ai_escalation {
            let mut prior = Vec::new();
            for a in anomalies.iter().take(3) {
                if !out.specialist_escalations.contains(&a.suggested_competency) {
                    out.specialist_escalations.push(a.suggested_competency);
                }
                let spec_rem = self.remaining();
                if spec_rem.is_zero() {
                    self.budget_exhausted = true;
                    break;
                }
                if self.cancel.is_cancelled() {
                    self.cancelled = true;
                    break;
                }
                self.consult_specialist(a, spec_rem, &mut out, &mut prior)
                    .await;
            }
            let kommandant_rem = self.remaining();
            if self.cancelled || self.cancel.is_cancelled() {
                self.cancelled = true;
            } else if kommandant_rem.is_zero() {
                self.budget_exhausted = true;
            } else {
                out.investigation = self.synthesise(anomalies, prior, kommandant_rem).await;
            }
        }
        out
    }

    /// Wall-clock time left before the audit timeout elapses.
    fn remaining(&self) -> std::time::Duration {
        self.exec_budget
            .audit_timeout
            .saturating_sub(self.started.elapsed())
    }

    /// Asks the specialist for one anomaly, optionally runs its requested tool, and records
    /// the outcome in `out` and `prior`.
    async fn consult_specialist(
        &mut self,
        a: &PatrolAnomaly,
        spec_rem: std::time::Duration,
        out: &mut Delegation,
        prior: &mut Vec<crate::investigation::SpecialistContribution>,
    ) {
        let spec_llm = self.router.and_then(|r| {
            r.resolve_for_dwarf(a.suggested_competency)
                .or_else(|| r.resolve_for_dwarf(DwarfId::Kommandant))
        });
        let Some(provider) = spec_llm else {
            return;
        };
        let page_findings: Vec<String> = self
            .page_reports
            .iter()
            .find(|(sel, _, _, _)| sel.url.as_str() == a.affected_url)
            .map_or_default(|(_, rep, _, _)| {
                rep.analysers
                    .iter()
                    .flat_map(|an| an.findings.iter())
                    .take(10)
                    .map(|f| format!("[{:?}] {}: {}", f.severity, f.rule_id.as_str(), f.title))
                    .collect()
            });
        // Keep page-derived anomaly text out of system instructions and inside a per-run nonce envelope.
        let Ok(envelope) = crate::intelligence::NonceEnvelope::generate() else {
            return;
        };
        let contract = prompts::specialist_prompt(
            a.suggested_competency,
            "Investigate the reported anomaly from the supplied evidence and state what is confirmed versus uncertain",
        );
        let source_evidence = analysis::segmentation::content_evidence_context(
            self.page_snapshots.get(&a.affected_url),
        );
        let redacted_target = crate::domain::redacted_url(&a.affected_url);
        let severity = format!("{:?}", a.severity);
        let findings_text = page_findings.join(" | ");
        let user_msg = envelope.frame_fields(
            &[
                ("anomaly_id", &a.id),
                ("target", &redacted_target),
                ("severity", &severity),
                ("summary", &a.summary),
                ("page_findings", &findings_text),
                ("source_content_evidence", &source_evidence),
            ],
            crate::intelligence::DEFAULT_FIELD_BYTE_CAP,
            crate::intelligence::DEFAULT_TURN_BYTE_CAP,
        );
        let llm_budget = LlmBudget {
            max_tokens: 512,
            max_requests: 1,
            timeout: spec_rem.min(std::time::Duration::from_secs(15)),
        };
        out.specialist_llm_calls += 1;
        let Ok(raw_resp) = provider
            .complete(&contract.system_prompt, &user_msg, llm_budget)
            .await
        else {
            return;
        };
        let mut structured = serde_json::from_str::<SpecialistOutput>(&raw_resp).ok();
        let (tool_executed, tool_findings_count) = match structured.as_mut() {
            Some(output) => {
                self.run_requested_tool(a, output, &mut out.specialist_tool_calls)
                    .await
            }
            None => (None, 0),
        };
        let focus = format!("{} ({})", a.id, a.affected_url);
        prior.push(match &structured {
            Some(o) => crate::investigation::SpecialistContribution {
                dwarf_id: a.suggested_competency,
                focus,
                observations: o.confirmed_observations.clone(),
                uncertainty: o.remaining_uncertainty.clone(),
            },
            None => crate::investigation::SpecialistContribution {
                dwarf_id: a.suggested_competency,
                focus,
                observations: vec![raw_resp.clone()],
                uncertainty: "unstructured specialist response".to_owned(),
            },
        });
        out.specialist_delegations.push(SpecialistDelegation {
            anomaly_id: a.id.clone(),
            dwarf_id: a.suggested_competency,
            model_used: provider.model_name().to_owned(),
            target_url: a.affected_url.clone(),
            assessment: raw_resp,
            structured_output: structured,
            tool_executed,
            tool_findings_count,
        });
    }

    /// Runs the tool a specialist requested against the page snapshot, if time remains.
    ///
    /// Returns the executed tool id and the number of findings it produced; tool findings
    /// are folded into the specialist output as evidence references and observations.
    async fn run_requested_tool(
        &mut self,
        a: &PatrolAnomaly,
        output: &mut SpecialistOutput,
        tool_calls: &mut usize,
    ) -> (Option<String>, usize) {
        let Some(tool_id) = output.requested_tool.clone() else {
            return (None, 0);
        };
        let Ok(spec_target) = AuditTarget::parse(&a.affected_url, self.policy) else {
            return (None, 0);
        };
        let tool_rem = self.remaining();
        let Some(snap) = self.page_snapshots.get_mut(&a.affected_url) else {
            return (None, 0);
        };
        if tool_rem.is_zero() {
            return (None, 0);
        }
        *tool_calls += 1;
        let (ok, tool_outputs) = crate::investigation::run_specialist_tool_on_snapshot(
            &tool_id,
            &spec_target,
            self.policy,
            tool_rem,
            Arc::clone(&self.backend),
            snap,
        )
        .await;
        if !ok {
            return (None, 0);
        }
        let mut count = 0usize;
        for res in &tool_outputs {
            count += res.findings.len();
            for f in &res.findings {
                output.evidence_refs.push(f.rule_id.to_string());
                output
                    .confirmed_observations
                    .push(format!("{}: {}", f.rule_id.as_str(), f.title));
            }
        }
        (Some(tool_id), count)
    }

    /// Runs the `KommandantZwerg` investigation over the specialist contributions.
    async fn synthesise(
        &self,
        anomalies: &[PatrolAnomaly],
        prior: Vec<crate::investigation::SpecialistContribution>,
        kommandant_rem: std::time::Duration,
    ) -> Option<InvestigationReport> {
        let provider = self
            .router
            .and_then(|r| r.resolve_for_dwarf(DwarfId::Kommandant))?;
        let first = anomalies.first()?;
        let investigation_target = AuditTarget::parse(&first.affected_url, self.policy)
            .unwrap_or_else(|_| self.seed.clone());
        let objective = format!(
            "Synthesise {} specialist findings and investigate {} patrol anomaly(ies); top concern on {}: {}",
            prior.len(),
            anomalies.len(),
            investigation_target.as_str(),
            first.summary
        );
        let default_inv_budget = InvestigationBudget::default();
        let bounded_inv_budget = InvestigationBudget {
            max_duration: kommandant_rem.min(default_inv_budget.max_duration),
            ..default_inv_budget
        };
        Some(
            Box::pin(crate::investigation::run_investigation_with_specialists(
                investigation_target,
                objective,
                self.policy,
                bounded_inv_budget,
                Arc::clone(&self.backend),
                provider,
                prior,
            ))
            .await,
        )
    }

    fn has_failed_pages(&self) -> bool {
        self.page_reports
            .iter()
            .any(|(_, report, _, _)| !matches!(report.http, CollectorOutcome::Captured { .. }))
    }

    /// Updates institutional memory from this patrol and persists it.
    ///
    /// Failed page acquisitions never increment a healthy streak or replace a previously retained
    /// report, and an unsuccessful patrol never overwrites baseline, latest or graph memory.
    ///
    /// Returns a message when saving failed, so the report can state it honestly.
    fn update_memory(
        &mut self,
        execution_succeeded: bool,
        current_graph_rules: BTreeSet<String>,
    ) -> Option<String> {
        for (sel, report, tpl, body_hash) in &self.page_reports {
            if !matches!(report.http, CollectorOutcome::Captured { .. }) {
                if let Some(prior) = self.mem.page_records.get_mut(sel.url.as_str()) {
                    prior.healthy_streak = 0;
                    prior.freshness = EvidenceFreshness::Unverified;
                }
                continue;
            }
            let open_finding_count = report.summary.critical_findings
                + report.summary.high_findings
                + report.summary.medium_findings
                + report.summary.low_findings;
            let prev_streak = self
                .mem
                .page_records
                .get(sel.url.as_str())
                .map_or(0, |r| r.healthy_streak);
            let healthy_streak = if open_finding_count == 0 {
                prev_streak + 1
            } else {
                0
            };
            let pt = self
                .page_types
                .get(sel.url.as_str())
                .copied()
                .unwrap_or(PageType::Unknown);
            let (freshness, etag, last_modified) = match &report.http {
                CollectorOutcome::Captured { data } => (
                    EvidenceFreshness::CurrentlyVerified,
                    data.headers
                        .iter()
                        .find(|h| h.name == "etag")
                        .map(|h| h.value.clone()),
                    data.headers
                        .iter()
                        .find(|h| h.name == "last-modified")
                        .map(|h| h.value.clone()),
                ),
                _ => (EvidenceFreshness::Unverified, None, None),
            };
            self.mem.page_records.insert(
                sel.url.as_str().to_owned(),
                RememberedPage {
                    url: sel.url.as_str().to_owned(),
                    locale: sel.locale.clone(),
                    page_type: pt,
                    template_fingerprint: tpl.clone(),
                    content_hash: body_hash.clone(),
                    etag,
                    last_modified,
                    latest_report: Some(report.clone()),
                    last_inspected_unix_secs: self.now,
                    open_finding_count,
                    healthy_streak,
                    freshness,
                },
            );
        }
        self.mem.patrol_count = self.patrol_number;
        self.mem.last_patrolled_unix_secs = self.now;
        if execution_succeeded {
            self.mem.known_locales = self.locales_set.iter().cloned().collect();
            self.mem.known_graph_rule_ids = current_graph_rules.into_iter().collect();
            if self.mem.baseline_report.is_none() {
                self.mem.baseline_report.clone_from(&self.seed_report);
            }
            if self.seed_report.is_some() {
                self.mem.latest_report.clone_from(&self.seed_report);
            }
        }
        self.memory_dir
            .and_then(|dir| save_memory(dir, &self.mem).err())
            .map(|err| format!("failed to save patrol memory: {err}"))
    }

    /// Totals what this patrol spent on requests, browsers, model turns and tools.
    fn resource_ledger(
        &self,
        browser_sessions: usize,
        specialist_llm_calls: usize,
        specialist_tool_calls: usize,
        investigation: Option<&InvestigationReport>,
    ) -> PatrolResourceLedger {
        PatrolResourceLedger {
            discovery_requests: usize::from(!self.discovered.is_empty()).max(1),
            http_requests: self.page_reports.len(),
            browser_sessions,
            llm_requests: specialist_llm_calls
                + investigation.map_or(0, |inv| inv.ledger.llm_turns_used),
            investigation_tool_calls: specialist_tool_calls
                + investigation.map_or(0, |inv| inv.ledger.tool_calls_used),
            conditional_checks: self.conditional_checks,
            reused_observations: self.verified_reused_count,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn report_limitations(&self, execution_succeeded: bool) -> Vec<String> {
        let mut limitations = self.limitations();
        if !execution_succeeded || self.has_failed_pages() {
            limitations.push(
                "Page acquisition failed during this patrol; failed fetches were not counted as healthy and previously retained reports were kept.".to_owned(),
            );
        }
        limitations
    }

    fn deep_inspected_count(&self) -> usize {
        self.page_reports
            .iter()
            .filter(|(sel, _, _, _)| {
                self.patrol_budget.enable_level2
                    && sel.depth == sampling::DiagnosticDepth::Level2Deep
            })
            .count()
    }

    /// States what this patrol did not cover, so the report never over-claims.
    fn limitations(&self) -> Vec<String> {
        let mut limitations = vec![
            "Authenticated customer journeys and post-login state were not inspected.".to_owned(),
        ];
        if !self.patrol_budget.enable_level2 {
            limitations.push(
                "Level 2 headless browser diagnostics were not enabled for this patrol.".to_owned(),
            );
        }
        if self.unverified_reused_count > 0 {
            limitations.push(format!(
            "{} healthy candidate(s) lacked verifiable ETag/Last-Modified confirmation and were not counted as verified unchanged.",
            self.unverified_reused_count
        ));
        }
        limitations
    }

    /// A patrol is quiet only when it ran and captured pages cleanly with no new or unverified signal.
    fn is_quiet(
        &self,
        anomalies: &[PatrolAnomaly],
        regression: Option<&RegressionReport>,
        subpage_regressions: &[RegressionReport],
        execution_succeeded: bool,
    ) -> bool {
        let has_subpage_regressions = subpage_regressions
            .iter()
            .any(|r| r.summary.new_count > 0 || r.summary.reintroduced_count > 0);
        execution_succeeded
            && !self.has_failed_pages()
            && anomalies.is_empty()
            && !has_subpage_regressions
            && self.unverified_reused_count == 0
            && !self.budget_exhausted
            && self.memory_load_error.is_none()
            && regression
                .is_none_or(|r| r.summary.new_count == 0 && r.summary.reintroduced_count == 0)
    }

    /// Summarises how much of the discovered application this patrol covered.
    fn coverage_matrix(
        application_map: &ApplicationMap,
        inspected_urls: usize,
        deep_inspected_urls: usize,
        reused_urls: usize,
        limitations: Vec<String>,
    ) -> CoverageMatrix {
        let distinct_page_types: BTreeSet<PageType> =
            application_map.page_types.values().copied().collect();
        let distinct_templates: BTreeSet<&str> = application_map
            .template_families
            .values()
            .map(String::as_str)
            .collect();
        CoverageMatrix {
            discovered_urls: application_map.discovered_urls.len(),
            inspected_urls,
            deep_inspected_urls,
            reused_urls,
            locales_observed: application_map.locales_observed.clone(),
            page_types_observed: distinct_page_types.len(),
            template_families_observed: distinct_templates.len(),
            limitations,
        }
    }

    /// Updates institutional memory and assembles the patrol report.
    pub(super) fn finish(mut self, findings: Findings, delegation: Delegation) -> PatrolReport {
        let Findings {
            regression,
            subpage_regressions,
            graph_results,
            anomalies,
            current_graph_rules,
        } = findings;
        let patrol_number = self.patrol_number;
        let now = self.now;
        let Delegation {
            specialist_escalations,
            specialist_delegations,
            specialist_llm_calls,
            specialist_tool_calls,
            investigation,
        } = delegation;
        let execution_succeeded = !self.cancelled
            && self
                .seed_report
                .as_ref()
                .is_some_and(|r| matches!(r.http, CollectorOutcome::Captured { .. }));
        let memory_save_error = (!self.cancelled)
            .then(|| self.update_memory(execution_succeeded, current_graph_rules))
            .flatten();

        let reused_page_count = self.verified_reused_count;
        let is_quiet_patrol = self.is_quiet(
            &anomalies,
            regression.as_ref(),
            &subpage_regressions,
            execution_succeeded,
        );
        let deep_inspected_urls = self.deep_inspected_count();
        let resource_ledger = self.resource_ledger(
            deep_inspected_urls,
            specialist_llm_calls,
            specialist_tool_calls,
            investigation.as_ref(),
        );

        let limitations = self.report_limitations(execution_succeeded);
        let application_map = ApplicationMap {
            origin: self.origin.canonical_string(),
            discovered_urls: self.page_types.keys().cloned().collect(),
            locales_observed: self.locales_set.iter().cloned().collect(),
            page_types: self.page_types,
            template_families: self.template_families,
            last_patrolled_unix_secs: self.now,
        };

        let coverage_matrix = Self::coverage_matrix(
            &application_map,
            self.page_reports.len(),
            deep_inspected_urls,
            reused_page_count,
            limitations,
        );

        let coverage_summary = format!(
            "Patrol #{patrol_number}: {} discovered URLs, {} inspected, {} reused healthy observations, {} locale(s) observed.",
            application_map.discovered_urls.len(),
            self.page_reports.len(),
            reused_page_count,
            application_map.locales_observed.len()
        );
        let executive_summary = summary_for_finish(
            self.cancelled,
            patrol_number,
            execution_succeeded,
            is_quiet_patrol,
            &anomalies,
            regression.as_ref(),
        );

        let mut report = PatrolReport {
            patrol_id: format!("patrol-{patrol_number}-{now}"),
            patrol_number: self.patrol_number,
            target: self.seed,
            execution_succeeded,
            application_map,
            sampling_plan: self.sampling_plan,
            reused_page_count,
            coverage_matrix,
            resource_ledger,
            anomalies,
            graph_results,
            specialist_escalations,
            specialist_delegations,
            investigation,
            regression,
            coverage_summary,
            executive_summary,
            cancelled: self.cancelled,
            is_quiet_patrol: !self.cancelled && is_quiet_patrol,
            memory_load_error: self.memory_load_error,
            memory_save_error,
            store_error: None,
        };
        record_if_active(
            &mut report,
            self.cancelled,
            self.memory_dir,
            &self.mem.app_id,
        );
        report
    }
}

fn load_initial_memory(
    memory_dir: Option<&Path>,
    seed: &AuditTarget,
    app_id: &memory::ApplicationId,
    now: u64,
) -> (ApplicationMemory, Option<String>) {
    match memory_dir {
        Some(dir) => match load_memory(dir, app_id) {
            Ok(Some(loaded)) => (loaded, None),
            Ok(None) => (ApplicationMemory::new(seed, now), None),
            Err(err) => (
                ApplicationMemory::new(seed, now),
                Some(format!("failed to load patrol memory: {err}")),
            ),
        },
        None => (ApplicationMemory::new(seed, now), None),
    }
}

async fn discover_initial_urls(
    seed: &AuditTarget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    cancel: &crate::cancellation::CancellationSignal,
) -> (Vec<AuditTarget>, bool) {
    if cancel.is_cancelled() {
        return (Vec::new(), true);
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => (Vec::new(), true),
        urls = seed_sitemap_urls(seed, exec_budget, policy) => (urls, false),
    }
}

fn record_if_active(
    report: &mut PatrolReport,
    cancelled: bool,
    memory_dir: Option<&Path>,
    app_id: &memory::ApplicationId,
) {
    if !cancelled
        && let Some(dir) = memory_dir
        && report.memory_save_error.is_none()
        && let Err(err) = record_patrol_run(dir, app_id, report)
    {
        report.memory_save_error = Some(format!("failed to record patrol run in catalog: {err}"));
    }
}

fn summary_for_finish(
    cancelled: bool,
    patrol_number: usize,
    execution_succeeded: bool,
    is_quiet_patrol: bool,
    anomalies: &[PatrolAnomaly],
    regression: Option<&RegressionReport>,
) -> String {
    if cancelled {
        return format!(
            "Patrol #{patrol_number} cancelled by operator signal; retained institutional memory unchanged."
        );
    }
    build_executive_summary(
        patrol_number,
        execution_succeeded,
        is_quiet_patrol,
        anomalies,
        regression,
    )
}
