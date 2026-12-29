//! Hard Rust policy, budget and path gates plus typed catalogue tool execution.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::brigade::DwarfId;
use crate::domain::{AuditTarget, EvidenceSnapshot, TargetPolicy, redacted_url};
use crate::investigation::{
    InvestigationContext, InvestigationId, InvestigationState, ToolInvocationRecord,
};
use rig_core::tool::Tool;

use super::super::followups::{execute_rig_tool, run_snapshot_page_query};
use super::super::model::{BudgetLedger, CatalogueDiagnostics};
use super::super::tools::{
    CalculateDistributionArgs, CalculateDistributionTool, InspectPreviousFindingsTool,
    PreviousFindingsArgs, TargetToolArgs, VerifyFindingArgs, VerifyFindingTool,
};
use super::ToolCatalogue;
use super::context::{SharedRunConfig, ToolRunContext};
use super::types::{
    InvokeStatus, InvokeToolArgs, InvokeToolOutput, SafetyTier, ToolDefinitionEntry, ToolKind,
};

/// Arguments for a parameterless catalogue tool.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyArgs {}

/// Arguments for a paged snapshot query.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OffsetArgs {
    /// 0-based item offset into the page (default 0).
    #[serde(default)]
    pub offset: Option<usize>,
}

/// Arguments bounding how many items a read-only summary returns.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LimitArgs {
    /// Maximum items to include (default 20, capped at 100).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Arguments for read-only patrol memory inspection.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatrolMemoryArgs {
    /// Maximum remembered page URLs sampled (default 20, capped at 50).
    #[serde(default)]
    pub max_pages: Option<usize>,
}

/// Arguments for proposing an active cross-identity probe (Level 3, never executed here).
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeProposalArgs {
    /// Origin URL the probe would target (must stay inside mission scope).
    pub origin: String,
    /// Path prefixes covered by the proposed probe (each starting with `/`).
    pub path_prefixes: Vec<String>,
    /// Operator-facing reason for commissioning the probe.
    pub purpose: String,
}

/// Arguments for proposing a mutating user journey (Level 3, never executed here).
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JourneyProposalArgs {
    /// Start URL inside mission scope.
    pub url: String,
    /// Business flow the journey would exercise.
    pub goal: String,
}

/// Result of an in-loop `InvokeTool` dispatch.
pub(crate) struct LoopInvokeResult {
    /// Structured `InvokeTool` output returned to callers and prompt context.
    pub output: InvokeToolOutput,
    /// Optional JSON observation appended to `evaluate_hypothesis` context.
    pub extra_observation: Option<String>,
    /// Newly produced `AnalyserResult`s from the executed tool.
    pub new_results: Vec<crate::domain::AnalyserResult>,
    /// Whether hypothesis evaluation should run (`false` for refusals handled in context).
    pub evaluate: bool,
}

struct GateFailure {
    status: InvokeStatus,
    summary: String,
}

impl GateFailure {
    fn refused(summary: impl Into<String>) -> Self {
        Self {
            status: InvokeStatus::Refused,
            summary: summary.into(),
        }
    }

    fn invalid(summary: impl Into<String>) -> Self {
        Self {
            status: InvokeStatus::InvalidArguments,
            summary: summary.into(),
        }
    }
}

fn strict_args<T: DeserializeOwned>(args: Value) -> Result<T, GateFailure> {
    serde_json::from_value(args).map_err(|err| {
        GateFailure::invalid(format!("arguments did not match the tool schema: {err}"))
    })
}

/// Canonicalises a JSON value with sorted object keys for deterministic hashing.
#[must_use]
pub fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            let mut out = serde_json::Map::with_capacity(map.len());
            for key in keys {
                out.insert(key.clone(), canonical_json(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

fn proposal_fingerprint(
    tool_id: &str,
    args: &Value,
    origin: &str,
    spec: Option<&crate::investigation::escalation::ApprovalSpec>,
) -> (
    String,
    Option<crate::investigation::escalation::ApprovalSpec>,
) {
    if let Some(spec) = spec
        && let Ok(hash) = crate::investigation::escalation::approval_spec_sha256(spec)
    {
        return (hash, spec.canonicalised().ok());
    }
    let hash = crate::investigation::escalation::sha256_canonical_json(
        &json!({ "tool_id": tool_id, "origin": origin, "args": args }),
    );
    (hash, None)
}

fn l3_spec_for_receipt(
    validated: &ValidatedArgs,
) -> Option<crate::investigation::escalation::ApprovalSpec> {
    use crate::investigation::escalation::{ApprovalActionType, ApprovalSpec};
    match validated {
        ValidatedArgs::ProbeProposal(pargs, target) => {
            let origin = url::Url::parse(target.as_str())
                .ok()?
                .origin()
                .ascii_serialization();
            Some(ApprovalSpec {
                action_type: ApprovalActionType::ActiveProbe,
                method: "GET".to_owned(),
                origin,
                path_prefixes: pargs.path_prefixes.clone(),
                probe_file_diff: None,
                estimated_requests: 20,
                max_duration_secs: 60,
            })
        }
        ValidatedArgs::JourneyProposal(_, target) => {
            let origin = url::Url::parse(target.as_str())
                .ok()?
                .origin()
                .ascii_serialization();
            Some(ApprovalSpec {
                action_type: ApprovalActionType::MutatingJourney,
                method: "POST".to_owned(),
                origin,
                path_prefixes: vec!["/".to_owned()],
                probe_file_diff: None,
                estimated_requests: 20,
                max_duration_secs: 120,
            })
        }
        _ => None,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn parse_scoped_url(
    url: &str,
    policy: TargetPolicy,
    shared: &SharedRunConfig,
) -> Result<AuditTarget, GateFailure> {
    let parsed = AuditTarget::parse(url, policy)
        .map_err(|err| GateFailure::refused(format!("target URL refused by policy: {err}")))?;
    if !shared.scope.permits_target(&parsed) {
        return Err(GateFailure::refused(format!(
            "target URL `{}` is outside authorised investigation scope",
            redacted_url(url)
        )));
    }
    Ok(parsed)
}

fn check_report_path_allowed(path: &str, roots: &[PathBuf]) -> Result<String, GateFailure> {
    if roots.is_empty() {
        return Err(GateFailure::refused(
            "no allowed_read_roots configured for reading local report files",
        ));
    }
    let canon = std::fs::canonicalize(path).map_err(|_| {
        GateFailure::refused("report_path does not exist or cannot be canonicalised")
    })?;
    if !canon.is_file() || !roots.iter().any(|root| canon.starts_with(root)) {
        return Err(GateFailure::refused(
            "report_path is not a regular file inside allowed_read_roots",
        ));
    }
    Ok(canon.to_string_lossy().into_owned())
}

enum ValidatedArgs {
    Empty,
    Offset(OffsetArgs),
    Target(AuditTarget),
    Verify(VerifyFindingArgs),
    Previous(PreviousFindingsArgs),
    Distribution(CalculateDistributionArgs),
    Limit(LimitArgs),
    Patrol(PatrolMemoryArgs),
    ProbeProposal(ProbeProposalArgs, AuditTarget),
    JourneyProposal(JourneyProposalArgs, AuditTarget),
}

fn check_instruments(
    entry: &ToolDefinitionEntry,
    snapshot: &EvidenceSnapshot,
    shared: &SharedRunConfig,
) -> Result<(), GateFailure> {
    let has_browser_snapshot = matches!(
        snapshot.browser,
        crate::domain::CollectorOutcome::Captured { .. }
            | crate::domain::CollectorOutcome::Partial { .. }
    );
    for instrument in &entry.required_instruments {
        if entry.kind == ToolKind::BrowserEvidenceQuery && has_browser_snapshot {
            break;
        }
        if !shared.available_instruments.contains(*instrument) {
            return Err(GateFailure::refused(format!(
                "instrument_missing: required instrument `{instrument}` is not available"
            )));
        }
    }
    Ok(())
}

fn validate_probe_proposal(
    args: ProbeProposalArgs,
    policy: TargetPolicy,
    shared: &SharedRunConfig,
) -> Result<(ProbeProposalArgs, AuditTarget), GateFailure> {
    let target = parse_scoped_url(&args.origin, policy, shared)?;
    let purpose = args.purpose.trim();
    if purpose.is_empty() || purpose.chars().count() > 300 {
        return Err(GateFailure::invalid(
            "proposal purpose must be 1..=300 characters",
        ));
    }
    if args.path_prefixes.is_empty()
        || args.path_prefixes.len() > 20
        || !args.path_prefixes.iter().all(|p| {
            p.starts_with('/')
                && p.len() <= 120
                && !p.contains("..")
                && !p.contains('?')
                && !p.contains('#')
                && !p.chars().any(char::is_control)
        })
    {
        return Err(GateFailure::invalid(
            "path_prefixes must contain 1..=20 clean path prefixes starting with `/`",
        ));
    }
    Ok((args, target))
}

fn validate_journey_proposal(
    args: JourneyProposalArgs,
    policy: TargetPolicy,
    shared: &SharedRunConfig,
) -> Result<(JourneyProposalArgs, AuditTarget), GateFailure> {
    let target = parse_scoped_url(&args.url, policy, shared)?;
    let goal = args.goal.trim();
    if goal.is_empty() || goal.chars().count() > 300 {
        return Err(GateFailure::invalid(
            "journey goal must be 1..=300 characters",
        ));
    }
    Ok((args, target))
}

fn preflight(
    entry: &ToolDefinitionEntry,
    raw_args: Value,
    policy: TargetPolicy,
    snapshot: &EvidenceSnapshot,
    shared: &SharedRunConfig,
) -> Result<ValidatedArgs, GateFailure> {
    if entry.safety_tier >= SafetyTier::L2
        && entry.safety_tier < SafetyTier::L3
        && matches!(
            shared.journey_policy,
            crate::analysis::journeys::JourneySafetyPolicy::ReadOnlyOnly
        )
    {
        return Err(GateFailure::refused(
            "JourneySafetyPolicy::ReadOnlyOnly forbids interactive probes above L1",
        ));
    }
    match entry.kind {
        ToolKind::ProposalProbeL3 => {
            let (validated, target) =
                validate_probe_proposal(strict_args(raw_args)?, policy, shared)?;
            return Ok(ValidatedArgs::ProbeProposal(validated, target));
        }
        ToolKind::ProposalJourneyL3 => {
            let (validated, target) =
                validate_journey_proposal(strict_args(raw_args)?, policy, shared)?;
            return Ok(ValidatedArgs::JourneyProposal(validated, target));
        }
        _ => check_instruments(entry, snapshot, shared)?,
    }

    match entry.kind {
        ToolKind::PagedSnapshotQuery => Ok(ValidatedArgs::Offset(strict_args(raw_args)?)),
        ToolKind::TargetWrapper => {
            let typed: TargetToolArgs = strict_args(raw_args)?;
            let target = parse_scoped_url(&typed.url, policy, shared)?;
            Ok(ValidatedArgs::Target(target))
        }
        ToolKind::VerifyFinding => {
            let typed: VerifyFindingArgs = strict_args(raw_args)?;
            let _ = parse_scoped_url(&typed.url, policy, shared)?;
            if typed.rule_id.trim().is_empty() || typed.rule_id.len() > 128 {
                return Err(GateFailure::invalid("rule_id must be 1..=128 characters"));
            }
            Ok(ValidatedArgs::Verify(typed))
        }
        ToolKind::PreviousFindings => {
            let typed: PreviousFindingsArgs = strict_args(raw_args)?;
            let safe_path =
                check_report_path_allowed(&typed.report_path, &shared.allowed_read_roots)?;
            Ok(ValidatedArgs::Previous(PreviousFindingsArgs {
                report_path: safe_path,
            }))
        }
        ToolKind::Distribution => Ok(ValidatedArgs::Distribution(strict_args(raw_args)?)),
        ToolKind::BaselineDiff => {
            if shared.baseline_report.is_none() {
                return Err(GateFailure::refused(
                    "baseline_report_missing: no baseline report loaded by orchestrator",
                ));
            }
            Ok(ValidatedArgs::Limit(strict_args(raw_args)?))
        }
        ToolKind::PatrolMemory => {
            if shared.patrol_memory_dir.is_none() {
                return Err(GateFailure::refused(
                    "patrol_memory_dir is not configured by the orchestrator",
                ));
            }
            Ok(ValidatedArgs::Patrol(strict_args(raw_args)?))
        }
        ToolKind::OfflineContextQuery
        | ToolKind::BrowserEvidenceQuery
        | ToolKind::Waivers
        | ToolKind::CollectorAvailability
        | ToolKind::BudgetStatus => {
            let _: EmptyArgs = strict_args(raw_args)?;
            Ok(ValidatedArgs::Empty)
        }
        ToolKind::ProposalProbeL3 | ToolKind::ProposalJourneyL3 => Err(GateFailure::refused(
            "proposal kind handled before execution preflight",
        )),
    }
}

/// Retrieval origin metadata attached to `ToolInvocationRecord`s.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RetrievalTag {
    /// Whether the tool came from retrieval results or shortlist.
    pub via_search: bool,
    /// 1-based rank from `SearchTools`, when applicable.
    pub retrieved_rank: Option<u16>,
}

/// Mutable execution environment shared by in-loop and standalone `InvokeTool` calls.
pub(crate) struct DispatchContext<'a> {
    /// Catalogue index used for exact `ToolId` lookup.
    pub catalogue: &'a ToolCatalogue,
    /// Network target policy enforced on URLs.
    pub policy: TargetPolicy,
    /// Orchestrator-trusted scope, paths and instrument capabilities.
    pub shared: &'a SharedRunConfig,
    /// Remaining wall-clock budget allocated to this invocation.
    pub remaining: Duration,
    /// Live evidence snapshot mutated by acquisition tools.
    pub snapshot: &'a mut EvidenceSnapshot,
    /// Live investigation context (ledger, trace and page results).
    pub ctx: &'a mut InvestigationContext,
    /// Retrieval origin metadata for trace records written by this call.
    pub retrieval: RetrievalTag,
}

fn push_trace(
    ctx: &mut InvestigationContext,
    tool_id: &str,
    dwarf_id: DwarfId,
    authorised: bool,
    succeeded: bool,
    summary: &str,
    retrieval: RetrievalTag,
) {
    ctx.tool_trace.push(ToolInvocationRecord {
        tool_id: tool_id.to_owned(),
        acquisition_intent_id: None,
        dwarf_id,
        authorised,
        succeeded,
        summary: summary.to_owned(),
        via_search: retrieval.via_search,
        retrieved_rank: retrieval.retrieved_rank,
    });
}

fn refusal_with_json(output: InvokeToolOutput) -> LoopInvokeResult {
    let extra = serde_json::to_string(&output).unwrap_or_else(|_| "{}".to_owned());
    LoopInvokeResult {
        extra_observation: Some(extra),
        output,
        new_results: Vec::new(),
        evaluate: false,
    }
}

fn refuse_with_trace(
    env: &mut DispatchContext<'_>,
    tool_id_label: &str,
    entry_dwarf: Option<DwarfId>,
    status: InvokeStatus,
    summary: String,
) -> LoopInvokeResult {
    let dwarf = entry_dwarf.unwrap_or(DwarfId::Kommandant);
    push_trace(
        env.ctx,
        tool_id_label,
        dwarf,
        false,
        false,
        &summary,
        env.retrieval,
    );
    refusal_with_json(InvokeToolOutput {
        tool_id: tool_id_label.to_owned(),
        status,
        authorised: false,
        succeeded: false,
        summary,
        result: None,
        proposal_fingerprint: None,
    })
}

fn finish_trace_batch(
    ctx: &mut InvestigationContext,
    trace_before: usize,
    retrieval: RetrievalTag,
) -> String {
    let mut summaries = Vec::new();
    for record in ctx.tool_trace.iter_mut().skip(trace_before) {
        record.via_search = retrieval.via_search;
        record.retrieved_rank = retrieval.retrieved_rank;
        summaries.push(record.summary.clone());
    }
    summaries.join(" | ")
}

fn finish_simple(
    env: &mut DispatchContext<'_>,
    entry: &ToolDefinitionEntry,
    value: Value,
    summary: &str,
) -> LoopInvokeResult {
    push_trace(
        env.ctx,
        &entry.name,
        entry.dwarf_id,
        true,
        true,
        summary,
        env.retrieval,
    );
    let extra = value.to_string();
    LoopInvokeResult {
        output: InvokeToolOutput {
            tool_id: entry.tool_id.as_str().to_owned(),
            status: InvokeStatus::Executed,
            authorised: true,
            succeeded: true,
            summary: summary.to_owned(),
            result: Some(value),
            proposal_fingerprint: None,
        },
        extra_observation: Some(extra),
        new_results: Vec::new(),
        evaluate: true,
    }
}

fn run_baseline_diff_view(
    limit: usize,
    ctx: &InvestigationContext,
    shared: &SharedRunConfig,
) -> Result<(Value, String), String> {
    let baseline = shared
        .baseline_report
        .as_deref()
        .ok_or_else(|| "baseline report is not configured".to_owned())?;
    let current = ctx
        .initial_report
        .as_ref()
        .ok_or_else(|| "initial deterministic report is not yet available".to_owned())?;
    let diff = crate::persistence::diff_reports(baseline, current);
    let mut value = serde_json::to_value(&diff).unwrap_or_else(|_| json!({}));
    cap_diff_lists(&mut value, limit.clamp(1, 100));
    let summary = format!(
        "baseline diff computed against report captured at {} (list cap {limit})",
        baseline.captured_at_unix_secs
    );
    Ok((value, summary))
}

fn run_patrol_memory_view(pargs: &PatrolMemoryArgs, shared: &SharedRunConfig) -> (Value, String) {
    let max_pages = pargs.max_pages.unwrap_or(20).clamp(1, 50);
    match read_patrol_memory(max_pages, shared) {
        Ok((value, summary)) => (value, summary),
        Err(reason) => (json!({ "unavailable": reason }), reason),
    }
}

fn cap_diff_lists(value: &mut Value, limit: usize) {
    if let Value::Object(map) = value {
        for v in map.values_mut() {
            if let Value::Array(items) = v {
                items.truncate(items.len().min(limit));
            }
        }
    }
}

fn read_patrol_memory(
    max_pages: usize,
    shared: &SharedRunConfig,
) -> Result<(Value, String), String> {
    let dir = shared
        .patrol_memory_dir
        .as_deref()
        .ok_or_else(|| "patrol_memory_dir not configured".to_owned())?;
    let origin = crate::domain::Origin::from_target(&shared.target);
    let app_id = crate::patrol::memory::ApplicationId::from_origin(&origin);
    let memory = crate::patrol::memory::load_memory(dir, &app_id)
        .map_err(|e| format!("patrol memory read failed: {e}"))?;
    let Some(mem) = memory else {
        return Ok((
            json!({ "present": false, "origin": origin.canonical_string() }),
            "no patrol memory recorded yet for this origin".to_owned(),
        ));
    };
    let urls: Vec<String> = mem
        .page_records
        .keys()
        .take(max_pages)
        .map(|u| redacted_url(u))
        .collect();
    Ok((
        json!({
            "present": true,
            "origin": mem.origin,
            "patrol_count": mem.patrol_count,
            "known_locales": mem.known_locales,
            "last_patrolled_unix_secs": mem.last_patrolled_unix_secs,
            "remembered_pages": mem.page_records.len(),
            "sample_page_urls": urls,
        }),
        format!(
            "patrol memory: {} patrol(s), {} remembered page(s)",
            mem.patrol_count,
            mem.page_records.len()
        ),
    ))
}

fn run_waivers_view(shared: &SharedRunConfig) -> (Value, String) {
    let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
    let active_count = shared
        .waivers
        .iter()
        .filter(|w| w.expires_at_unix_secs > now)
        .count();
    let items: Vec<Value> = shared
        .waivers
        .iter()
        .take(50)
        .map(|w| {
            json!({
                "rule_id": w.rule_id,
                "active": w.expires_at_unix_secs > now,
                "expires_at_unix_secs": w.expires_at_unix_secs,
                "page_scoped": w.page_url.is_some(),
            })
        })
        .collect();
    (
        json!({ "waivers": items, "total": shared.waivers.len(), "active": active_count }),
        format!(
            "{} waiver(s) inspected ({} active); read-only view",
            shared.waivers.len(),
            active_count
        ),
    )
}

fn collector_states(snapshot: &EvidenceSnapshot) -> Vec<Value> {
    [
        ("http", snapshot.http.status_summary()),
        ("tls", snapshot.tls.status_summary()),
        ("browser", snapshot.browser.status_summary()),
        ("lighthouse", snapshot.lighthouse.status_summary()),
        ("axe", snapshot.axe.status_summary()),
        ("external_links", snapshot.external_links.status_summary()),
        (
            "user_agent_comparisons",
            snapshot.user_agent_comparisons.status_summary(),
        ),
    ]
    .into_iter()
    .map(|(name, (state, detail))| {
        json!({ "collector": name, "state": state.as_str(), "detail": detail })
    })
    .collect()
}

fn run_budget_view(ctx: &InvestigationContext, remaining: Duration) -> (Value, String) {
    let remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
    let view = super::types::budget_status_view(&ctx.ledger, remaining_ms);
    let value = serde_json::to_value(view).unwrap_or_else(|_| json!({}));
    (
        value,
        format!(
            "budget: {} tool call(s), {} LLM turn(s) used; {remaining_ms} ms remaining",
            ctx.ledger.tool_calls_used, ctx.ledger.llm_turns_used
        ),
    )
}

fn run_l3_proposal(
    entry: &ToolDefinitionEntry,
    validated: &ValidatedArgs,
    args_json: &Value,
) -> (InvokeToolOutput, String) {
    let spec = l3_spec_for_receipt(validated);
    let receipt = match validated {
        ValidatedArgs::ProbeProposal(pargs, target) => {
            let (fp, canon) = proposal_fingerprint(
                &entry.tool_id.to_string(),
                args_json,
                target.as_str(),
                spec.as_ref(),
            );
            json!({
                "proposal_fingerprint": fp,
                "spec_sha256": fp,
                "spec": canon,
                "status": "awaiting_operator_decision",
                "proposal_kind": "active_access_probe",
                "origin": redacted_url(target.as_str()),
                "path_prefixes": pargs.path_prefixes,
                "purpose": clean_for_receipt(&pargs.purpose),
                "credential_rule": "environment variables prefixed NZW_PROBE_ only (ADR 0051)",
                "executed": false,
            })
        }
        ValidatedArgs::JourneyProposal(jargs, target) => {
            let (fp, canon) = proposal_fingerprint(
                &entry.tool_id.to_string(),
                args_json,
                target.as_str(),
                spec.as_ref(),
            );
            json!({
                "proposal_fingerprint": fp,
                "spec_sha256": fp,
                "spec": canon,
                "status": "awaiting_operator_decision",
                "proposal_kind": "mutating_journey",
                "start_url": redacted_url(target.as_str()),
                "goal": clean_for_receipt(&jargs.goal),
                "required_journey_policy": "authorised_test_environment",
                "executed": false,
            })
        }
        _ => json!({ "executed": false }),
    };
    let fp = receipt
        .get("proposal_fingerprint")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary =
        "level_3 proposal receipt generated; no network or side-effect execution performed"
            .to_owned();
    let extra = receipt.to_string();
    (
        InvokeToolOutput {
            tool_id: entry.tool_id.as_str().to_owned(),
            status: InvokeStatus::ApprovalRequired,
            authorised: false,
            succeeded: true,
            summary,
            result: Some(receipt),
            proposal_fingerprint: fp,
        },
        extra,
    )
}

fn clean_for_receipt(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(300)
        .collect()
}

pub(crate) async fn invoke_with_context(
    args: &InvokeToolArgs,
    env: &mut DispatchContext<'_>,
) -> LoopInvokeResult {
    env.ctx.catalogue_diagnostics.invoke_calls =
        env.ctx.catalogue_diagnostics.invoke_calls.saturating_add(1);
    let Some(entry) = env.catalogue.entry(&args.tool_id) else {
        env.ctx.catalogue_diagnostics.unknown_tool_attempts = env
            .ctx
            .catalogue_diagnostics
            .unknown_tool_attempts
            .saturating_add(1);
        let summary = format!(
            "unknown_tool: `{}` is not in the tool catalogue",
            args.tool_id
        );
        return refuse_with_trace(env, &args.tool_id, None, InvokeStatus::UnknownTool, summary);
    };

    let validated = match preflight(
        entry,
        args.arguments.clone(),
        env.policy,
        env.snapshot,
        env.shared,
    ) {
        Ok(v) => v,
        Err(failure) => {
            env.ctx.catalogue_diagnostics.policy_refusals = env
                .ctx
                .catalogue_diagnostics
                .policy_refusals
                .saturating_add(1);
            let summary = format!("catalogue gate refused: {}", failure.summary);
            return refuse_with_trace(
                env,
                &entry.name,
                Some(entry.dwarf_id),
                failure.status,
                summary,
            );
        }
    };

    if entry.safety_tier == SafetyTier::L3 {
        env.ctx.catalogue_diagnostics.l3_proposal_count = env
            .ctx
            .catalogue_diagnostics
            .l3_proposal_count
            .saturating_add(1);
        let (output, extra) = run_l3_proposal(entry, &validated, &args.arguments);
        push_trace(
            env.ctx,
            &entry.name,
            entry.dwarf_id,
            false,
            true,
            &output.summary,
            env.retrieval,
        );
        return LoopInvokeResult {
            output,
            extra_observation: Some(extra),
            new_results: Vec::new(),
            evaluate: true,
        };
    }

    run_validated_non_l3(entry, validated, env).await
}

async fn run_validated_non_l3(
    entry: &ToolDefinitionEntry,
    validated: ValidatedArgs,
    env: &mut DispatchContext<'_>,
) -> LoopInvokeResult {
    match validated {
        ValidatedArgs::Offset(offset) => {
            let trace_before = env.ctx.tool_trace.len();
            let (ok, new_results) = run_snapshot_page_query(
                &entry.name,
                env.snapshot,
                offset.offset.unwrap_or(0),
                env.ctx,
            );
            let summary = finish_trace_batch(env.ctx, trace_before, env.retrieval);
            make_ran_result(entry, ok, summary, new_results)
        }
        ValidatedArgs::Target(target) => run_wrapper_on_target(entry, &target, env).await,
        ValidatedArgs::Empty
            if matches!(
                entry.kind,
                ToolKind::OfflineContextQuery | ToolKind::BrowserEvidenceQuery
            ) =>
        {
            let shared_target = env.shared.target.clone();
            run_wrapper_on_target(entry, &shared_target, env).await
        }
        ValidatedArgs::Empty => {
            let (value, summary) = if entry.kind == ToolKind::Waivers {
                run_waivers_view(env.shared)
            } else if entry.kind == ToolKind::CollectorAvailability {
                (
                    json!({ "collectors": collector_states(env.snapshot) }),
                    "collector availability and states summarised from snapshot".to_owned(),
                )
            } else {
                run_budget_view(env.ctx, env.remaining)
            };
            finish_simple(env, entry, value, &summary)
        }
        ValidatedArgs::Verify(vargs) => {
            let tool = VerifyFindingTool::new(
                env.shared.target.clone(),
                env.policy,
                env.remaining,
                Arc::clone(&env.shared.backend),
            );
            run_portable_simple(
                env,
                entry,
                tool.call(&mut rig_core::tool::ToolContext::default(), vargs)
                    .await,
            )
        }
        ValidatedArgs::Previous(pargs) => {
            let tool = InspectPreviousFindingsTool::new(env.shared.target.clone(), env.policy);
            run_portable_simple(
                env,
                entry,
                tool.call(&mut rig_core::tool::ToolContext::default(), pargs)
                    .await,
            )
        }
        ValidatedArgs::Distribution(dargs) => run_portable_simple(
            env,
            entry,
            CalculateDistributionTool
                .call(&mut rig_core::tool::ToolContext::default(), dargs)
                .await,
        ),
        ValidatedArgs::Limit(lim) => {
            match run_baseline_diff_view(lim.limit.unwrap_or(20), env.ctx, env.shared) {
                Ok((value, summary)) => finish_simple(env, entry, value, &summary),
                Err(reason) => refuse_with_trace(
                    env,
                    &entry.name,
                    Some(entry.dwarf_id),
                    InvokeStatus::Refused,
                    reason,
                ),
            }
        }
        ValidatedArgs::Patrol(p) => {
            let (value, summary) = run_patrol_memory_view(&p, env.shared);
            finish_simple(env, entry, value, &summary)
        }
        ValidatedArgs::ProbeProposal(..) | ValidatedArgs::JourneyProposal(..) => refuse_with_trace(
            env,
            &entry.name,
            Some(entry.dwarf_id),
            InvokeStatus::Refused,
            "proposal dispatched without L3 branch".to_owned(),
        ),
    }
}

async fn run_wrapper_on_target(
    entry: &ToolDefinitionEntry,
    target: &AuditTarget,
    env: &mut DispatchContext<'_>,
) -> LoopInvokeResult {
    let trace_before = env.ctx.tool_trace.len();
    let (ok, new_results) = execute_rig_tool(
        &entry.name,
        target,
        env.policy,
        env.remaining,
        Arc::clone(&env.shared.backend),
        env.snapshot,
        env.ctx,
    )
    .await;
    let summary = finish_trace_batch(env.ctx, trace_before, env.retrieval);
    make_ran_result(entry, ok, summary, new_results)
}

fn make_ran_result(
    entry: &ToolDefinitionEntry,
    ok: bool,
    summary: String,
    new_results: Vec<crate::domain::AnalyserResult>,
) -> LoopInvokeResult {
    let obs = json!({ "execution_summary": summary }).to_string();
    LoopInvokeResult {
        output: InvokeToolOutput {
            tool_id: entry.tool_id.as_str().to_owned(),
            status: InvokeStatus::Executed,
            authorised: true,
            succeeded: ok,
            summary,
            result: None,
            proposal_fingerprint: None,
        },
        extra_observation: Some(obs),
        new_results,
        evaluate: true,
    }
}

fn run_portable_simple<O, E>(
    env: &mut DispatchContext<'_>,
    entry: &ToolDefinitionEntry,
    result: Result<O, E>,
) -> LoopInvokeResult
where
    O: serde::Serialize,
    E: std::fmt::Display,
{
    match result {
        Ok(out) => {
            let value = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
            let summary = format!("catalogue tool `{}` completed", entry.name);
            finish_simple(env, entry, value, &summary)
        }
        Err(err) => {
            let summary = format!("catalogue tool `{}` failed: {err}", entry.name);
            push_trace(
                env.ctx,
                &entry.name,
                entry.dwarf_id,
                true,
                false,
                &summary,
                env.retrieval,
            );
            LoopInvokeResult {
                output: InvokeToolOutput {
                    tool_id: entry.tool_id.as_str().to_owned(),
                    status: InvokeStatus::Executed,
                    authorised: true,
                    succeeded: false,
                    summary,
                    result: None,
                    proposal_fingerprint: None,
                },
                extra_observation: None,
                new_results: Vec::new(),
                evaluate: true,
            }
        }
    }
}

pub(crate) async fn invoke_standalone(
    catalogue: &ToolCatalogue,
    args: &InvokeToolArgs,
    state: &Arc<ToolRunContext>,
) -> InvokeToolOutput {
    let mut snapshot = state.snapshot.lock().await;
    let mut ledger = state.ledger.lock().await;
    let Ok(timeout) = ledger.try_consume_tool(state.budget_started) else {
        let mut trace = state.tool_trace.lock().await;
        trace.push(ToolInvocationRecord {
            tool_id: args.tool_id.clone(),
            acquisition_intent_id: None,
            dwarf_id: DwarfId::Kommandant,
            authorised: false,
            succeeded: false,
            summary: "budget exhausted before catalogue invocation".to_owned(),
            via_search: false,
            retrieved_rank: None,
        });
        return InvokeToolOutput {
            tool_id: args.tool_id.clone(),
            status: InvokeStatus::Refused,
            authorised: false,
            succeeded: false,
            summary: "investigation budget exhausted".to_owned(),
            result: None,
            proposal_fingerprint: None,
        };
    };

    let mut local = local_ctx(state, &ledger);
    let retrieval = RetrievalTag::default();
    let mut env = DispatchContext {
        catalogue,
        policy: state.shared.policy,
        shared: &state.shared,
        remaining: timeout,
        snapshot: &mut snapshot,
        ctx: &mut local,
        retrieval,
    };
    let result = invoke_with_context(args, &mut env).await;
    *ledger = local.ledger.clone();
    drop(ledger);
    let mut trace = state.tool_trace.lock().await;
    trace.extend(local.tool_trace);
    result.output
}

fn local_ctx(state: &ToolRunContext, ledger: &BudgetLedger) -> InvestigationContext {
    InvestigationContext {
        id: InvestigationId("catalogue-standalone".to_owned()),
        target: state.shared.target.clone(),
        objective: "standalone catalogue tool invocation".to_owned(),
        state: InvestigationState::Investigating,
        snapshot: None,
        initial_report: None,
        follow_up_results: Vec::new(),
        discovered_pages: Vec::new(),
        systemic_issues: Vec::new(),
        specialists: Vec::new(),
        hypotheses: Vec::new(),
        tool_trace: Vec::new(),
        events: Vec::new(),
        ledger: ledger.clone(),
        catalogue_diagnostics: CatalogueDiagnostics::default(),
        acquisition_intents: Vec::new(),
        followup_budget: None,
        approval_requests: Vec::new(),
        operator_decisions: Vec::new(),
        boundary_spoof_attempts: 0,
    }
}
