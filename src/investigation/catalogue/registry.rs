//! Curated static registry of 40 real catalogue tools across five families.

use serde_json::Value;

use crate::brigade::DwarfId;

use super::super::tools::{
    CalculateDistributionArgs, PreviousFindingsArgs, TargetToolArgs, VerifyFindingArgs,
};
use super::dispatch::{
    EmptyArgs, JourneyProposalArgs, LimitArgs, OffsetArgs, PatrolMemoryArgs, ProbeProposalArgs,
};
use super::types::{CostClass, SafetyTier, ToolDefinitionEntry, ToolFamily, ToolId, ToolKind};

fn schema_of<T: schemars::JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Null)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Registry row constructor mirrors curated static columns of the catalogue table"
)]
fn entry(
    id: &str,
    name: &str,
    dwarf: DwarfId,
    family: ToolFamily,
    summary: &str,
    docs: &[&str],
    schema: Value,
    cost: CostClass,
    tier: SafetyTier,
    instruments: &[&'static str],
    network: bool,
    kind: ToolKind,
) -> ToolDefinitionEntry {
    let tool_id = ToolId::from_static(id);
    ToolDefinitionEntry {
        tool_id,
        name: name.to_owned(),
        dwarf_id: dwarf,
        family,
        summary: summary.to_owned(),
        embedding_docs: docs.iter().map(|s| (*s).to_owned()).collect(),
        parameters_schema: schema,
        cost_class: cost,
        safety_tier: tier,
        required_instruments: instruments.to_vec(),
        requires_network: network,
        schema_version: super::types::CATALOGUE_SCHEMA_VERSION,
        kind,
    }
}

fn offline_paged_entries() -> Vec<ToolDefinitionEntry> {
    vec![
        entry(
            "query_browser_timeline",
            "query_browser_timeline",
            DwarfId::Browser,
            ToolFamily::OfflineEvidence,
            "Query captured browser runtime timeline events (console errors, network, navigation) from the current snapshot with an offset.",
            &[
                "browser timeline console errors uncaught exception CSP violation failed network request navigation event sequence",
                "runtime JavaScript error traceback browser event log console_error uncaught_exception request failed event order",
            ],
            schema_of::<OffsetArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::PagedSnapshotQuery,
        ),
        entry(
            "query_request_chains",
            "query_request_chains",
            DwarfId::Browser,
            ToolFamily::OfflineEvidence,
            "Reconstruct multi-hop HTTP redirect and subresource request chains with final statuses, transport failures and policy blocks.",
            &[
                "redirect chain multi-hop request chain status 301 302 transport failure policy block network dependency chain",
                "redirect loop cross origin redirect chain request lifecycle waterfall chain HTTP status redirect location",
            ],
            schema_of::<OffsetArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::PagedSnapshotQuery,
        ),
        entry(
            "query_rendered_content",
            "query_rendered_content",
            DwarfId::Inhalts,
            ToolFamily::OfflineEvidence,
            "Inspect rendered DOM block segmentation, visibility, word counts and text fingerprints from the snapshot.",
            &[
                "rendered DOM blocks text segmentation visible hidden word count content fingerprint block node number",
                "content missing after JavaScript render DOM block visibility text fingerprint rendered segment",
            ],
            schema_of::<OffsetArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::PagedSnapshotQuery,
        ),
    ]
}

fn context_query(id: &str, dwarf: DwarfId, summary: &str, keywords: &str) -> ToolDefinitionEntry {
    let s = schema_of::<EmptyArgs>();
    entry(
        id,
        id,
        dwarf,
        ToolFamily::OfflineEvidence,
        summary,
        &[summary, keywords],
        s,
        CostClass::Low,
        SafetyTier::L0,
        &[],
        false,
        ToolKind::OfflineContextQuery,
    )
}

fn offline_context_entries() -> Vec<ToolDefinitionEntry> {
    let mut all = offline_context_a();
    all.extend(offline_context_b());
    all
}

fn offline_context_a() -> Vec<ToolDefinitionEntry> {
    use DwarfId::{
        Browser as B, Gestaltungs as G, Inhalts as C, Sicherheits as S, Zugaenglichkeits as A,
    };
    let rows: [(&str, DwarfId, &str, &str); 10] = [
        (
            "query_failed_dependencies",
            B,
            "Failed subresource dependencies",
            "broken script 404 asset",
        ),
        (
            "compare_source_and_rendered",
            C,
            "Compare HTML source with rendered DOM",
            "SSR hydration diff source",
        ),
        (
            "query_interactive_elements",
            B,
            "Inventory buttons, links and inputs",
            "clickable form controls targets",
        ),
        (
            "query_application_state",
            B,
            "Inspect captured application state",
            "URL title SPA state hydration",
        ),
        (
            "query_interaction_trace",
            B,
            "Inspect behavioural interaction trace",
            "click keyboard trace steps",
        ),
        (
            "query_element_geometry",
            G,
            "Query element layout geometry",
            "bounding rect overflow offscreen",
        ),
        (
            "query_accessibility_nodes",
            A,
            "Inspect accessibility tree nodes",
            "AX role accessible name aria",
        ),
        (
            "query_storage_and_cookies",
            S,
            "Inspect cookies and Web Storage",
            "HttpOnly SameSite __Host- storage",
        ),
        (
            "query_third_party_origins",
            S,
            "List third-party origins contacted",
            "external domains tracking CDN",
        ),
        (
            "query_security_posture",
            S,
            "Inspect captured security posture",
            "CSP HSTS HTTPS headers security",
        ),
    ];
    rows.into_iter()
        .map(|(id, d, s, k)| context_query(id, d, s, k))
        .collect()
}

fn offline_context_b() -> Vec<ToolDefinitionEntry> {
    use DwarfId::{
        Browser as B, Gestaltungs as G, Inhalts as C, Leistungs as L, Sicherheits as S,
        Struktur as St, Such as Se,
    };
    let rows: [(&str, DwarfId, &str, &str); 10] = [
        (
            "query_security_challenge",
            S,
            "Inspect WAF and rate-limit challenges",
            "WAF CAPTCHA Cloudflare 429 block",
        ),
        (
            "query_performance_attribution",
            L,
            "Attribute CWV and blocking resources",
            "LCP CLS render blocking scripts",
        ),
        (
            "query_media_and_fonts",
            C,
            "Inspect media and web font inventory",
            "images video captions fonts",
        ),
        (
            "query_indexability_authority",
            Se,
            "Inspect indexability and canonical",
            "robots noindex canonical SEO",
        ),
        (
            "query_structured_data",
            Se,
            "Inspect structured data blocks",
            "JSON-LD schema rich results",
        ),
        (
            "query_responsive_comparison",
            G,
            "Compare desktop versus mobile layout",
            "responsive viewport breakpoint",
        ),
        (
            "query_link_graph",
            St,
            "Inspect link graph and form endpoints",
            "internal links form action graph",
        ),
        (
            "query_visual_artifacts",
            G,
            "Inspect visual artefact summaries",
            "screenshot digest rect coverage",
        ),
        (
            "query_service_worker_lifecycle",
            B,
            "Inspect service worker lifecycle",
            "service worker cache offline PWA",
        ),
        (
            "query_tls_and_caa",
            S,
            "Query TLS certificate and DNS CAA",
            "TLS SSL cipher expiry CAA trust",
        ),
    ];
    rows.into_iter()
        .map(|(id, d, s, k)| context_query(id, d, s, k))
        .collect()
}

fn wrapper_entry(
    id: &str,
    dwarf: DwarfId,
    summary: &str,
    keywords: &str,
    cost: CostClass,
    instruments: &[&'static str],
    kind: ToolKind,
) -> ToolDefinitionEntry {
    entry(
        id,
        id,
        dwarf,
        ToolFamily::InstrumentAcquisition,
        summary,
        &[summary, keywords],
        schema_of::<TargetToolArgs>(),
        cost,
        SafetyTier::L1,
        instruments,
        true,
        kind,
    )
}

fn instrument_entries() -> Vec<ToolDefinitionEntry> {
    use CostClass::{High, Medium};
    use DwarfId::{Browser, Leistungs, Netz, Sicherheits, Struktur, Zugaenglichkeits};
    let mut v = vec![
        wrapper_entry(
            "inspect_browser_runtime",
            Browser,
            "Launch bounded headless Chromium against an authorised in-scope URL for console errors, network timeline and DOM layout.",
            "headless Chromium browser console errors subresource failures CDP render capture",
            High,
            &["chromium"],
            ToolKind::TargetWrapper,
        ),
        wrapper_entry(
            "inspect_rendered_accessibility",
            Zugaenglichkeits,
            "Run axe-core accessibility rules in headless mode against an authorised URL.",
            "axe-core accessibility WCAG violations automated a11y contrast labels",
            High,
            &["axe"],
            ToolKind::TargetWrapper,
        ),
        wrapper_entry(
            "inspect_page_performance",
            Leistungs,
            "Run Lighthouse laboratory audit for Core Web Vitals (LCP, CLS, TBT) and score.",
            "Lighthouse Core Web Vitals laboratory LCP CLS TBT performance score",
            High,
            &["lighthouse"],
            ToolKind::TargetWrapper,
        ),
        wrapper_entry(
            "inspect_document_structure",
            Struktur,
            "Fetch an authorised URL and evaluate landmarks, headings, IDs and semantics.",
            "HTML5 landmarks heading hierarchy duplicate IDs semantic HTML main header",
            Medium,
            &[],
            ToolKind::TargetWrapper,
        ),
        wrapper_entry(
            "inspect_security_posture",
            Sicherheits,
            "Fetch an authorised URL and evaluate HTTPS, HSTS, CSP, TLS and security headers.",
            "security headers HTTPS HSTS Content-Security-Policy CSP TLS cookie flags transport",
            Medium,
            &[],
            ToolKind::TargetWrapper,
        ),
        wrapper_entry(
            "crawl_and_cluster_site",
            Netz,
            "Perform a bounded same-origin crawl and cluster systemic issues.",
            "crawl site discovery same-origin link graph systemic issues resource graph",
            High,
            &[],
            ToolKind::TargetWrapper,
        ),
    ];
    v.push(entry(
        "verify_finding",
        "verify_finding",
        Sicherheits,
        ToolFamily::InstrumentAcquisition,
        "Re-fetch an authorised URL and re-check one rule_id (resolved, persisting or unverified).",
        &[
            "verify finding remediation recheck rule_id resolved persisting unverified",
            "retest fixed defect rule verification status",
        ],
        schema_of::<VerifyFindingArgs>(),
        Medium,
        SafetyTier::L1,
        &[],
        true,
        ToolKind::VerifyFinding,
    ));
    v.push(entry(
        "query_browser_evidence", "query_browser_evidence", Browser, ToolFamily::InstrumentAcquisition,
        "Query browser network waterfall, third-party hosts and runtime error counts from snapshot or capture.",
        &["browser waterfall third-party hosts runtime errors transfer bytes resources", "slow subresources third party scripts network timing error summary"],
        schema_of::<EmptyArgs>(), Medium, SafetyTier::L1, &["chromium"], true, ToolKind::BrowserEvidenceQuery,
    ));
    v
}

fn stats_history_entries() -> Vec<ToolDefinitionEntry> {
    use ToolFamily::StatisticsHistory as F;
    vec![
        entry(
            "calculate_distribution",
            "calculate_distribution",
            DwarfId::Leistungs,
            F,
            "Compute descriptive statistics (min, max, mean, median, p75, p95, IQR, MAD) and Tukey IQR upper-tail outliers over numeric samples.",
            &[
                "distribution statistics percentiles median p95 p75 mean IQR MAD outlier Tukey measurement series",
                "outliers latency series p95 p75 quartiles statistical spread summary numeric samples",
            ],
            schema_of::<CalculateDistributionArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::Distribution,
        ),
        entry(
            "diff_with_baseline_report",
            "diff_with_baseline_report",
            DwarfId::Dokumentations,
            F,
            "Compare a stored baseline audit report (loaded by the orchestrator) with this run's initial report to find new, fixed or persisting issues.",
            &[
                "diff baseline report regression compare historical runs new fixed persisting findings nzw diff",
                "regression comparison baseline versus current report what changed since previous audit",
            ],
            schema_of::<LimitArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::BaselineDiff,
        ),
        entry(
            "inspect_previous_findings",
            "inspect_previous_findings",
            DwarfId::Dokumentations,
            F,
            "Load a prior audit report file (confined to orchestrator-approved read roots) and list its finding rule IDs and capture time.",
            &[
                "previous findings historical report rule IDs baseline history inspect prior report local evidence file",
                "old audit findings report lookup prior finding rules baseline file",
            ],
            schema_of::<PreviousFindingsArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::PreviousFindings,
        ),
    ]
}

fn operational_entries() -> Vec<ToolDefinitionEntry> {
    use ToolFamily::OperationalRead as F;
    vec![
        entry(
            "inspect_patrol_memory",
            "inspect_patrol_memory",
            DwarfId::Dokumentations,
            F,
            "Read-only summary of patrol institutional memory for this origin (patrol count, locales, last patrol time, remembered page URLs).",
            &[
                "patrol memory historical patrol count locales remembered pages institutional memory last patrolled",
                "what did previous patrols observe patrol baseline known locales patrol history",
            ],
            schema_of::<PatrolMemoryArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::PatrolMemory,
        ),
        entry(
            "inspect_waivers",
            "inspect_waivers",
            DwarfId::Kommandant,
            F,
            "Read-only view of configured policy finding waivers and which are active versus expired; never lifts or writes a waiver.",
            &[
                "waivers policy exceptions expired active waiver rules acceptance gate suppression exceptions",
                "which findings are waived exception policy active expired waiver list",
            ],
            schema_of::<EmptyArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::Waivers,
        ),
        entry(
            "inspect_collector_availability",
            "inspect_collector_availability",
            DwarfId::Kommandant,
            F,
            "Report collector states (http, tls, browser, lighthouse, axe, external links, user agents) from the current snapshot with reasons.",
            &[
                "collector availability collector states browser skipped lighthouse failed axe captured evidence coverage missing",
                "why was browser evidence missing which collector failed or skipped unavailable evidence source status",
            ],
            schema_of::<EmptyArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::CollectorAvailability,
        ),
        entry(
            "inspect_budget_status",
            "inspect_budget_status",
            DwarfId::Kommandant,
            F,
            "Report remaining investigation budget: used and maximum tool calls, used and maximum LLM turns and remaining wall time.",
            &[
                "budget status remaining tool calls LLM turns wall time limits cost budget consumption",
                "how much budget left investigation limits remaining tool calls remaining turns",
            ],
            schema_of::<EmptyArgs>(),
            CostClass::Low,
            SafetyTier::L0,
            &[],
            false,
            ToolKind::BudgetStatus,
        ),
    ]
}

fn proposal_entries() -> Vec<ToolDefinitionEntry> {
    use ToolFamily::ProposalL3 as F;
    let l3 = SafetyTier::L3;
    vec![
        entry(
            "propose_active_access_probe",
            "propose_active_access_probe",
            DwarfId::Sicherheits,
            F,
            "Prepare a Level 3 proposal specification for an active cross-identity access probe (returns an approval request receipt, never executes requests).",
            &[
                "propose active access control probe cross identity IDOR horizontal privilege escalation authorisation test proposal approval",
                "IDOR cross-user data access proposal authenticated authorization probe approval request",
            ],
            schema_of::<ProbeProposalArgs>(),
            CostClass::High,
            l3,
            &[],
            false,
            ToolKind::ProposalProbeL3,
        ),
        entry(
            "propose_mutating_journey",
            "propose_mutating_journey",
            DwarfId::Browser,
            F,
            "Prepare a Level 3 proposal for a mutating user journey on an in-scope URL (returns an approval request receipt, never clicks or submits).",
            &[
                "propose mutating user journey form submission cart checkout state-changing flow approval proposal",
                "write action checkout submit form proposal operator consent journey L3 approval",
            ],
            schema_of::<JourneyProposalArgs>(),
            CostClass::Medium,
            l3,
            &[],
            false,
            ToolKind::ProposalJourneyL3,
        ),
    ]
}

/// Builds the static catalogue of 40 real tools across five families.
#[must_use]
pub fn build_entries() -> Vec<ToolDefinitionEntry> {
    let mut out = Vec::with_capacity(40);
    out.extend(offline_paged_entries());
    out.extend(offline_context_entries());
    out.extend(instrument_entries());
    out.extend(stats_history_entries());
    out.extend(operational_entries());
    out.extend(proposal_entries());
    out
}
