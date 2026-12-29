//! Dynamic tool catalogue and Rig-native RAG selection (ADR 0060).
//!
//! Rig provides the `PortableTool` / `PortableToolEmbedding` / `EmbeddingModel` /
//! `VectorStoreIndex` contracts and `InMemoryVectorIndex`; NZW owns the curated
//! catalogue, `ToolRunContext` trusted state, policy/budget/approval gates and dispatch.

mod context;
mod dispatch;
mod dispatchers;
mod embedder;
mod registry;
mod types;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rig_core::vector_store::VectorSearchRequest;
use rig_core::vector_store::VectorSearchResult;
use rig_core::vector_store::VectorStoreIndex;
use rig_core::vector_store::in_memory_store::{InMemoryVectorIndex, InMemoryVectorStore};
use rig_core::vector_store::request::Filter;

use types::{DEFAULT_SEARCH_TOP_K, MAX_SEARCH_QUERY_CHARS, MAX_SEARCH_TOP_K};

pub use context::ToolRunContext;
pub(crate) use dispatch::{DispatchContext, RetrievalTag, canonical_json, invoke_with_context};
pub use dispatchers::{CatalogueTool, DescribeToolTool, InvokeToolTool, SearchToolsTool};
pub use embedder::{FeatureHashEmbedder, HttpEmbedderApi, HttpEmbeddingClient};
pub use types::{AvailabilityContext, CATALOGUE_SCHEMA_VERSION};
pub use types::{
    CostClass, DescribeToolArgs, InvokeStatus, InvokeToolArgs, InvokeToolOutput, SafetyTier,
    SearchToolsArgs, SearchToolsOutput, ToolCard, ToolCatalogueError, ToolContextPayload,
    ToolDefinitionEntry, ToolDescription, ToolFamily, ToolId,
};

pub use context::SharedRunConfig;
use dispatchers::static_card;
use embedder::{CatalogueLocalTransport, FEATURE_HASH_DIMS};
use types::ToolIndexDoc;

/// Default probe set for runtime availability cards.
#[must_use]
pub fn detect_instruments() -> BTreeSet<String> {
    context::detect_available_instruments(&|k| std::env::var(k).ok())
}

#[must_use]
pub(crate) fn availability_for(
    entry: &ToolDefinitionEntry,
    availability: &AvailabilityContext,
) -> (bool, Option<String>) {
    if entry.safety_tier == SafetyTier::L3 {
        return (false, Some("level_3_requires_approval".to_owned()));
    }
    if entry.requires_network && !availability.policy_allows_network {
        return (false, Some("outside_network_policy".to_owned()));
    }
    if entry.kind == types::ToolKind::BaselineDiff && !availability.baseline_report_present {
        return (false, Some("baseline_report_missing".to_owned()));
    }
    if entry.kind == types::ToolKind::PatrolMemory && !availability.patrol_memory_dir_configured {
        return (false, Some("directory_not_configured".to_owned()));
    }
    if entry.kind == types::ToolKind::PreviousFindings
        && !availability.allowed_read_roots_configured
    {
        return (false, Some("directory_not_configured".to_owned()));
    }
    for instrument in &entry.required_instruments {
        if !availability.available_instruments.contains(*instrument) {
            return (false, Some(format!("instrument_missing: {instrument}")));
        }
    }
    (true, None)
}

fn document_embedding_text(entry: &ToolDefinitionEntry) -> String {
    format!(
        "{}. {}\n{}",
        entry.name,
        entry.summary,
        entry.embedding_docs.join("\n")
    )
}

fn make_index_doc(entry: &ToolDefinitionEntry) -> ToolIndexDoc {
    let payload = ToolContextPayload {
        tool_id: entry.tool_id.as_str().to_owned(),
        schema_version: CATALOGUE_SCHEMA_VERSION,
    };
    ToolIndexDoc {
        tool_id: entry.tool_id.as_str().to_owned(),
        tool_name: entry.name.clone(),
        domain: types::dwarf_filter_name(entry.dwarf_id).to_owned(),
        safety_tier: entry.safety_tier.as_str().to_owned(),
        context: serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
    }
}

fn build_feature_hash_store(
    entries: &[ToolDefinitionEntry],
    embedder: &FeatureHashEmbedder,
) -> InMemoryVectorStore<ToolIndexDoc> {
    let docs: Vec<(ToolIndexDoc, Vec<rig_core::embeddings::Embedding>)> = entries
        .iter()
        .map(|entry| {
            let text = document_embedding_text(entry);
            let vec = embedder.embed_one(&text);
            let embedding = rig_core::embeddings::Embedding {
                document: text,
                vec,
            };
            (make_index_doc(entry), vec![embedding])
        })
        .collect();
    InMemoryVectorStore::from_documents_with_ids(
        docs.into_iter()
            .map(|(doc, vecs)| (doc.tool_id.clone(), doc, vecs)),
    )
}

async fn build_http_store(
    entries: &[ToolDefinitionEntry],
    client: &HttpEmbeddingClient,
) -> Result<InMemoryVectorStore<ToolIndexDoc>, String> {
    let texts: Vec<String> = entries.iter().map(document_embedding_text).collect();
    let vecs = tokio::time::timeout(Duration::from_secs(5), client.embed_batch(&texts))
        .await
        .map_err(|_| "embedder build timed out".to_owned())??;
    let docs: Vec<(ToolIndexDoc, Vec<rig_core::embeddings::Embedding>)> = entries
        .iter()
        .zip(texts)
        .zip(vecs)
        .map(|((entry, text), vec)| {
            let embedding = rig_core::embeddings::Embedding {
                document: text,
                vec,
            };
            (make_index_doc(entry), vec![embedding])
        })
        .collect();
    Ok(InMemoryVectorStore::from_documents_with_ids(
        docs.into_iter()
            .map(|(doc, vecs)| (doc.tool_id.clone(), doc, vecs)),
    ))
}

fn build_filter(
    args: &SearchToolsArgs,
) -> Result<Option<Filter<serde_json::Value>>, ToolCatalogueError> {
    let domain_filter = match &args.domain {
        Some(d) => {
            if types::parse_dwarf_filter(d).is_none() {
                return Err(ToolCatalogueError::InvalidArguments {
                    tool_id: "search_tools".to_owned(),
                    reason: format!("unknown canonical dwarf domain filter `{d}`"),
                });
            }
            Some(Filter::Eq("domain".to_owned(), serde_json::json!(d)))
        }
        None => None,
    };
    let tier_filter = args
        .safety_tier
        .map(|t| Filter::Eq("safety_tier".to_owned(), serde_json::json!(t.as_str())));
    Ok(match (domain_filter, tier_filter) {
        (Some(a), Some(b)) => Some(Filter::And(Box::new(a), Box::new(b))),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    })
}

async fn query_index<I>(
    index: &I,
    query: &str,
    fetch_n: usize,
    filter: Option<Filter<serde_json::Value>>,
) -> Result<Vec<VectorSearchResult<ToolIndexDoc>>, String>
where
    I: VectorStoreIndex<Filter = Filter<serde_json::Value>>,
{
    let n = u64::try_from(fetch_n).unwrap_or(30);
    let req: VectorSearchRequest<Filter<serde_json::Value>> = match filter {
        Some(f) => VectorSearchRequest::builder()
            .query(query)
            .samples(n)
            .filter(f)
            .build(),
        None => VectorSearchRequest::builder()
            .query(query)
            .samples(n)
            .build(),
    };
    index
        .top_n::<ToolIndexDoc>(req)
        .await
        .map_err(|e| e.to_string())
}

/// Dynamic tool catalogue backed by Rig `InMemoryVectorIndex` and curated static NZW metadata.
pub struct ToolCatalogue {
    entries: Vec<ToolDefinitionEntry>,
    by_id: HashMap<String, usize>,
    primary_index: InMemoryVectorIndex<ToolIndexDoc>,
    fallback_index: InMemoryVectorIndex<ToolIndexDoc>,
    neural_active: bool,
    neural_configured: bool,
}

impl Default for ToolCatalogue {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ToolCatalogue {
    /// Builds the default offline catalogue with the deterministic feature-hash embedder.
    /// Works with zero API keys, zero network and identical ranking across runs.
    #[must_use]
    pub fn builtin() -> Self {
        Self::assemble_sync(registry::build_entries())
    }

    fn assemble_sync(entries: Vec<ToolDefinitionEntry>) -> Self {
        let texts: Vec<String> = entries.iter().map(document_embedding_text).collect();
        let fh_embedder = FeatureHashEmbedder::with_corpus_idf(&texts, FEATURE_HASH_DIMS);
        let fallback_store = build_feature_hash_store(&entries, &fh_embedder);
        let fallback_model =
            CatalogueLocalTransport::FeatureHash(fh_embedder.clone()).erased_model();
        let fallback_index = InMemoryVectorIndex::new(fallback_model, fallback_store);
        let primary_store = build_feature_hash_store(&entries, &fh_embedder);
        let primary_model = CatalogueLocalTransport::FeatureHash(fh_embedder).erased_model();
        let primary_index = InMemoryVectorIndex::new(primary_model, primary_store);
        let by_id = entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.tool_id.as_str().to_owned(), i))
            .collect();
        Self {
            entries,
            by_id,
            primary_index,
            fallback_index,
            neural_active: false,
            neural_configured: false,
        }
    }

    /// Builds a catalogue with an optional loopback HTTP neural embedder (for example local Ollama).
    ///
    /// If the loopback embedder fails or times out while indexing static tool docs, the catalogue
    /// falls back to deterministic feature-hash ranking and reports `fallback_ranking: true`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolCatalogueError::InvalidEmbedderConfig`] if `base_url` is invalid,
    /// non-HTTP(S), contains credentials or is not a loopback host.
    pub async fn build_with_loopback_embedder(
        base_url: &str,
        model: &str,
        api: HttpEmbedderApi,
    ) -> Result<Self, ToolCatalogueError> {
        let client = HttpEmbeddingClient::new(base_url, model, api)?;
        let entries = registry::build_entries();
        let http_store = build_http_store(&entries, &client).await.ok();
        let mut catalogue = Self::assemble_sync(entries);
        catalogue.neural_configured = true;
        if let Some(store) = http_store {
            let model = CatalogueLocalTransport::Http(client).erased_model();
            catalogue.primary_index = InMemoryVectorIndex::new(model, store);
            catalogue.neural_active = true;
        }
        Ok(catalogue)
    }

    /// Returns all curated tool definitions in canonical order.
    #[must_use]
    pub fn entries(&self) -> &[ToolDefinitionEntry] {
        &self.entries
    }

    /// Resolves an exact `tool_id` string (never fuzzy-matched). Also matches `name` only
    /// when identical to a tool's `tool_id` (all static entries have `tool_id == name`).
    #[must_use]
    pub fn entry(&self, tool_id: &str) -> Option<&ToolDefinitionEntry> {
        self.by_id.get(tool_id).map(|&i| &self.entries[i])
    }

    /// Reconstructs a typed `CatalogueTool` via `PortableToolEmbedding::init` using an
    /// orchestrator-built `Arc<ToolRunContext>` and the non-sensitive metadata context.
    ///
    /// # Errors
    ///
    /// Returns [`ToolCatalogueError::UnknownTool`] or `SchemaVersionMismatch` when the tool
    /// is absent from the catalogue or context schema version differs.
    pub fn reconstruct_tool(
        tool_id: &str,
        state: Arc<ToolRunContext>,
    ) -> Result<CatalogueTool, ToolCatalogueError> {
        let context = ToolContextPayload {
            tool_id: tool_id.to_owned(),
            schema_version: CATALOGUE_SCHEMA_VERSION,
        };
        CatalogueTool::init(state, context)
    }

    /// Runs a RAG `SearchTools` query over the catalogue with metadata filters and availability cards.
    ///
    /// # Errors
    ///
    /// Returns [`ToolCatalogueError::InvalidArguments`] when `query` is empty, exceeds
    /// 512 characters or names an unknown `domain` filter, or when fallback ranking fails.
    pub async fn search(
        &self,
        args: &SearchToolsArgs,
        availability: &AvailabilityContext,
    ) -> Result<SearchToolsOutput, ToolCatalogueError> {
        let query = args.query.trim();
        if query.is_empty() || query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            return Err(ToolCatalogueError::InvalidArguments {
                tool_id: "search_tools".to_owned(),
                reason: format!("query must be 1..={MAX_SEARCH_QUERY_CHARS} characters"),
            });
        }
        let top_k = args
            .top_k
            .unwrap_or(DEFAULT_SEARCH_TOP_K)
            .clamp(1, MAX_SEARCH_TOP_K);
        let fetch_n = self.entries.len().max(top_k);
        let filter = build_filter(args)?;

        let (rows, fallback_ranking) = if self.neural_active {
            let primary = tokio::time::timeout(
                Duration::from_secs(4),
                query_index(&self.primary_index, query, fetch_n, filter.clone()),
            )
            .await;
            if let Ok(Ok(rows)) = primary {
                (rows, false)
            } else {
                let rows = query_index(&self.fallback_index, query, fetch_n, filter)
                    .await
                    .map_err(|reason| ToolCatalogueError::InvalidArguments {
                        tool_id: "search_tools".to_owned(),
                        reason,
                    })?;
                (rows, true)
            }
        } else {
            let rows = query_index(&self.fallback_index, query, fetch_n, filter)
                .await
                .map_err(|reason| ToolCatalogueError::InvalidArguments {
                    tool_id: "search_tools".to_owned(),
                    reason,
                })?;
            (rows, self.neural_configured)
        };

        let mut rows = rows;
        rows.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        let include_schemas = args.include_schemas.unwrap_or(false);
        let mut results = Vec::with_capacity(top_k);
        for result in rows {
            let score = result.score;
            let doc = result.document;
            if let Some(d) = &args.domain
                && &doc.domain != d
            {
                continue;
            }
            if let Some(t) = args.safety_tier
                && doc.safety_tier != t.as_str()
            {
                continue;
            }
            let Some(entry) = self.entry(&doc.tool_id) else {
                continue;
            };
            let mut card = static_card(entry, availability);
            card.score = Some(score);
            if include_schemas {
                card.parameters_schema = Some(entry.parameters_schema.clone());
            }
            results.push(card);
            if results.len() >= top_k {
                break;
            }
        }

        Ok(SearchToolsOutput {
            results,
            fallback_ranking,
        })
    }

    /// Returns exact tool metadata and parameter schema for `DescribeTool`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolCatalogueError::UnknownTool`] when `tool_id` is not in the registry.
    pub fn describe(
        &self,
        args: &DescribeToolArgs,
        availability: &AvailabilityContext,
    ) -> Result<ToolDescription, ToolCatalogueError> {
        let entry = self
            .entry(&args.tool_id)
            .ok_or_else(|| ToolCatalogueError::UnknownTool(args.tool_id.clone()))?;
        let (available_now, unavailable_reason) = availability_for(entry, availability);
        Ok(ToolDescription {
            tool_id: entry.tool_id.as_str().to_owned(),
            name: entry.name.clone(),
            summary: entry.summary.clone(),
            parameters_schema: entry.parameters_schema.clone(),
            cost_class: entry.cost_class,
            safety_tier: entry.safety_tier,
            family: entry.family,
            available_now,
            unavailable_reason,
            schema_version: entry.schema_version,
        })
    }

    /// Builds a `SharedRunConfig` for a loop or external caller from explicit run facts.
    #[must_use]
    pub fn shared_config(
        target: &crate::domain::AuditTarget,
        policy: crate::domain::TargetPolicy,
        backend: Arc<dyn crate::investigation::DiagnosticBackend>,
        available_instruments: BTreeSet<String>,
    ) -> SharedRunConfig {
        SharedRunConfig {
            target: target.clone(),
            policy,
            scope: crate::domain::InvestigationScope::for_target(target, policy),
            journey_policy: crate::analysis::journeys::JourneySafetyPolicy::ReadOnlyOnly,
            allowed_read_roots: Vec::new(),
            patrol_memory_dir: None,
            waivers: Vec::new(),
            baseline_report: None,
            available_instruments,
            backend,
        }
    }

    /// Builds an `AvailabilityContext` from a `SharedRunConfig`.
    #[must_use]
    pub fn availability_from_shared(shared: &SharedRunConfig) -> AvailabilityContext {
        AvailabilityContext {
            available_instruments: shared.available_instruments.clone(),
            policy_allows_network: true,
            patrol_memory_dir_configured: shared.patrol_memory_dir.is_some(),
            baseline_report_present: shared.baseline_report.is_some(),
            allowed_read_roots_configured: !shared.allowed_read_roots.is_empty(),
        }
    }
}
