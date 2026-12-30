//! Loop-side state and helpers connecting `KommandantZwerg` turns to Tool RAG.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::Value;

use super::catalogue::{
    DescribeToolArgs, SearchToolsArgs, SharedRunConfig, ToolCard, ToolCatalogue, ToolRunContext,
};
use super::hypothesis::CataloguePromptInput;
use super::{DiagnosticBackend, DiagnosticHypothesis};
use crate::domain::{AuditTarget, TargetPolicy};

/// Bounded number of discovery (`search_tools` / `describe_tool`) calls per investigation.
pub(super) const MAX_DISCOVERY_CALLS: usize = 8;

/// Hard cap of consecutive or accumulated duplicate refusals before loop termination.
pub(super) const MAX_DUPLICATE_REFUSALS: usize = 3;

const MAX_OBSERVATIONS_KEPT: usize = 4;
const MAX_OBSERVATION_CHARS: usize = 4096;

/// Kind of a discovery call outcome for diagnostics accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiscoveryKind {
    /// Executed `search_tools` (`fallback` reports whether feature-hash served it).
    Search {
        /// Whether fallback ranking served the query.
        fallback: bool,
    },
    /// Executed `describe_tool`.
    Describe,
    /// Refused or failed before producing a result.
    Refused,
}

/// Outcome of a local `search_tools` or `describe_tool` execution.
pub(super) struct DiscoveryOutcome {
    /// Whether the call was accepted by argument/tool lookup gates.
    pub authorised: bool,
    /// Whether a result payload was produced.
    pub ok: bool,
    /// Execution kind classification for metrics.
    pub kind: DiscoveryKind,
    /// Concise summary for `ToolInvocationRecord`.
    pub summary: String,
    /// JSON payload (result or structured error) supplied as next-turn observation.
    pub observation_json: String,
}

/// State owned by one investigation loop run for catalogue retrieval and observations.
pub(super) struct LoopCatalogueState {
    /// Catalogue shared with `PortableTool` dispatchers.
    pub catalogue: Arc<ToolCatalogue>,
    /// Trusted scope, policy and instrument configuration.
    pub shared: SharedRunConfig,
    /// Availability shown on tool cards.
    pub availability: super::catalogue::AvailabilityContext,
    /// Bounded queue of recent discovery/refusal observation JSON strings.
    pub observations: Vec<String>,
    /// Tool IDs returned by explicit `SearchTools` results.
    pub search_ids: HashSet<String>,
    /// Best 1-based rank per tool ID returned by explicit `SearchTools`.
    pub search_ranks: HashMap<String, u16>,
    /// Tool IDs that have appeared in automatic RAG shortlists.
    pub shortlist_ids: HashSet<String>,
    /// Current turn's automatic RAG shortlist cards.
    pub shortlist_cards: Vec<ToolCard>,
    /// Number of discovery calls requested so far (including refused caps).
    pub discovery_calls: usize,
    /// Number of duplicate `invoke_tool` requests refused so far.
    pub duplicate_refusals: usize,
    /// Canonical `(tool_id, args)` keys already invoked.
    pub invoked_keys: HashSet<String>,
}

impl LoopCatalogueState {
    /// Builds loop catalogue state with offline default feature-hash index and probed instruments.
    pub fn new(
        target: &AuditTarget,
        policy: TargetPolicy,
        backend: Arc<dyn DiagnosticBackend>,
    ) -> Self {
        Self::from_catalogue(Arc::new(ToolCatalogue::builtin()), target, policy, backend)
    }

    /// Builds loop catalogue state using an optional loopback HTTP embedder (ADR 0060).
    ///
    /// When `embedder.base_url` is unset, behaves identically to [`Self::new`]. When a
    /// configured loopback endpoint is unreachable or times out, falls back cleanly to the
    /// offline feature-hash index (`fallback_ranking: true`).
    ///
    /// # Errors
    ///
    /// Returns [`super::catalogue::ToolCatalogueError::InvalidEmbedderConfig`] when
    /// `embedder` specifies a non-loopback or malformed URL.
    pub async fn new_with_embedder(
        target: &AuditTarget,
        policy: TargetPolicy,
        backend: Arc<dyn DiagnosticBackend>,
        embedder: Option<&crate::config::EmbedderConfig>,
    ) -> Result<Self, super::catalogue::ToolCatalogueError> {
        let Some(cfg) = embedder else {
            return Ok(Self::new(target, policy, backend));
        };
        let Some(base_url) = cfg.base_url.as_deref() else {
            return Ok(Self::new(target, policy, backend));
        };
        let model = cfg.model.as_deref().map_or("", str::trim);
        if model.is_empty() {
            return Err(super::catalogue::ToolCatalogueError::InvalidEmbedderConfig(
                "embedder model must be set and non-empty when base_url is configured".to_owned(),
            ));
        }
        let catalogue =
            ToolCatalogue::build_with_loopback_embedder(base_url, model, cfg.api.into()).await?;
        Ok(Self::from_catalogue(
            Arc::new(catalogue),
            target,
            policy,
            backend,
        ))
    }

    fn from_catalogue(
        catalogue: Arc<ToolCatalogue>,
        target: &AuditTarget,
        policy: TargetPolicy,
        backend: Arc<dyn DiagnosticBackend>,
    ) -> Self {
        let instruments = ToolRunContext::detect_instruments_with(&|k| std::env::var(k).ok());
        let shared = ToolCatalogue::shared_config(target, policy, backend, instruments);
        let mut availability = ToolCatalogue::availability_from_shared(&shared);
        availability.policy_allows_network = true;
        Self {
            catalogue,
            shared,
            availability,
            observations: Vec::new(),
            search_ids: HashSet::new(),
            search_ranks: HashMap::new(),
            shortlist_ids: HashSet::new(),
            shortlist_cards: Vec::new(),
            discovery_calls: 0,
            duplicate_refusals: 0,
            invoked_keys: HashSet::new(),
        }
    }

    /// Computes automatic RAG top-K shortlist for the next `propose_hypothesis` turn.
    pub async fn refresh_shortlist(
        &mut self,
        objective: &str,
        hypotheses: &[DiagnosticHypothesis],
    ) {
        let recent: Vec<&str> = hypotheses
            .iter()
            .rev()
            .take(2)
            .map(|h| h.proposed_explanation.as_str())
            .collect();
        let raw_query = format!("{objective} {}", recent.join(" "));
        let query: String = raw_query.chars().take(600).collect();
        let args = SearchToolsArgs {
            query,
            domain: None,
            safety_tier: None,
            top_k: Some(6),
            include_schemas: Some(true),
        };
        if let Ok(out) = self.catalogue.search(&args, &self.availability).await {
            for card in &out.results {
                self.shortlist_ids.insert(card.tool_id.clone());
            }
            self.shortlist_cards = out.results;
        }
    }

    /// Borrows current shortlist and bounded observations for `propose_hypothesis`.
    pub fn prompt_input(&self) -> CataloguePromptInput<'_> {
        CataloguePromptInput {
            shortlist: &self.shortlist_cards,
            observations: self.observations.as_slice(),
        }
    }

    /// Pushes a bounded observation string, keeping only the most recent entries.
    pub fn push_observation(&mut self, text: &str) {
        let capped: String = text.chars().take(MAX_OBSERVATION_CHARS).collect();
        self.observations.push(capped);
        while self.observations.len() > MAX_OBSERVATIONS_KEPT {
            self.observations.remove(0);
        }
    }

    /// Executes a validated discovery tool locally (no side effects outside retrieval).
    pub async fn run_discovery(&mut self, tool_name: &str, args_value: Value) -> DiscoveryOutcome {
        self.discovery_calls = self.discovery_calls.saturating_add(1);
        if self.discovery_calls > MAX_DISCOVERY_CALLS {
            return DiscoveryOutcome {
                authorised: false,
                ok: false,
                kind: DiscoveryKind::Refused,
                summary: format!("discovery call cap ({MAX_DISCOVERY_CALLS}) reached"),
                observation_json: serde_json::json!({
                    "error": "discovery_cap_reached",
                    "detail": "Tool discovery cap reached; use invoke_tool on known candidates or conclude."
                })
                .to_string(),
            };
        }
        if tool_name == "search_tools" {
            self.run_search_args(args_value).await
        } else {
            self.run_describe_args(args_value)
        }
    }

    async fn run_search_args(&mut self, args_value: Value) -> DiscoveryOutcome {
        let sargs: SearchToolsArgs = match serde_json::from_value(args_value) {
            Ok(a) => a,
            Err(err) => {
                return refused_outcome(
                    format!("invalid search_tools arguments: {err}"),
                    serde_json::json!({"error": "invalid_tool_arguments", "tool": "search_tools"})
                        .to_string(),
                );
            }
        };
        match self.catalogue.search(&sargs, &self.availability).await {
            Ok(out) => {
                for (idx, card) in out.results.iter().enumerate() {
                    self.search_ids.insert(card.tool_id.clone());
                    let rank = u16::try_from(idx + 1).unwrap_or(u16::MAX);
                    self.search_ranks
                        .entry(card.tool_id.clone())
                        .and_modify(|r| *r = (*r).min(rank))
                        .or_insert(rank);
                }
                let count = out.results.len();
                let fallback = out.fallback_ranking;
                let json = serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_owned());
                DiscoveryOutcome {
                    authorised: true,
                    ok: true,
                    kind: DiscoveryKind::Search { fallback },
                    summary: format!(
                        "search_tools returned {count} tool card(s) (fallback={fallback})"
                    ),
                    observation_json: format!("{{\"tool\":\"search_tools\",\"result\":{json}}}"),
                }
            }
            Err(err) => refused_outcome(
                format!("search_tools rejected: {err}"),
                serde_json::json!({"error": "search_rejected", "detail": err.to_string()})
                    .to_string(),
            ),
        }
    }

    fn run_describe_args(&mut self, args_value: Value) -> DiscoveryOutcome {
        let dargs: DescribeToolArgs = match serde_json::from_value(args_value) {
            Ok(a) => a,
            Err(_) => {
                return refused_outcome(
                    "invalid describe_tool arguments".to_owned(),
                    serde_json::json!({"error": "invalid_tool_arguments", "tool": "describe_tool"})
                        .to_string(),
                );
            }
        };
        match self.catalogue.describe(&dargs, &self.availability) {
            Ok(desc) => {
                let tid = desc.tool_id.clone();
                let json = serde_json::to_string(&desc).unwrap_or_else(|_| "{}".to_owned());
                DiscoveryOutcome {
                    authorised: true,
                    ok: true,
                    kind: DiscoveryKind::Describe,
                    summary: format!("describe_tool `{tid}` returned parameter schema"),
                    observation_json: format!("{{\"tool\":\"describe_tool\",\"result\":{json}}}"),
                }
            }
            Err(err) => refused_outcome(
                format!("describe_tool failed: {err}"),
                serde_json::json!({"error": "describe_rejected", "detail": err.to_string()})
                    .to_string(),
            ),
        }
    }
}

fn refused_outcome(summary: String, observation_json: String) -> DiscoveryOutcome {
    DiscoveryOutcome {
        authorised: false,
        ok: false,
        kind: DiscoveryKind::Refused,
        summary,
        observation_json,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EmbedderApiKind, EmbedderConfig};
    use crate::investigation::LiveDiagnosticBackend;

    #[tokio::test]
    async fn embedder_config_rejects_public_host_and_falls_back_when_loopback_unreachable() {
        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let backend: Arc<dyn DiagnosticBackend> = Arc::new(LiveDiagnosticBackend);

        let public = EmbedderConfig {
            base_url: Some("https://api.openai.com".to_owned()),
            model: Some("text-embedding-3-small".to_owned()),
            api: EmbedderApiKind::OpenAiCompatible,
        };
        let err = LoopCatalogueState::new_with_embedder(
            &target,
            TargetPolicy::PublicOnly,
            Arc::clone(&backend),
            Some(&public),
        )
        .await;
        assert!(matches!(
            err,
            Err(super::super::catalogue::ToolCatalogueError::InvalidEmbedderConfig(_))
        ));

        let unreachable = EmbedderConfig {
            base_url: Some("http://127.0.0.1:1".to_owned()),
            model: Some("nomic-embed-text".to_owned()),
            api: EmbedderApiKind::Ollama,
        };
        let state = LoopCatalogueState::new_with_embedder(
            &target,
            TargetPolicy::PublicOnly,
            backend,
            Some(&unreachable),
        )
        .await
        .expect("unreachable loopback embedder falls back to offline index");
        assert!(state.catalogue.entries().len() >= 40);
        let search_out = state
            .catalogue
            .search(
                &super::super::catalogue::SearchToolsArgs {
                    query: "security headers tls".to_owned(),
                    domain: None,
                    safety_tier: None,
                    top_k: Some(3),
                    include_schemas: Some(false),
                },
                &state.availability,
            )
            .await
            .expect("fallback search works offline");
        assert!(search_out.fallback_ranking);
    }
}
