//! Rig `Tool` dispatchers and `ToolEmbedding` catalogue tool wrapper.

use std::sync::Arc;

use rig_core::tool::{Tool, ToolContext, ToolEmbedding};
use serde_json::Value;

use super::ToolCatalogue;
use super::context::ToolRunContext;
use super::dispatch::invoke_standalone;
use super::types::{
    CATALOGUE_SCHEMA_VERSION, DescribeToolArgs, InvokeToolArgs, InvokeToolOutput, SearchToolsArgs,
    SearchToolsOutput, ToolCard, ToolCatalogueError, ToolContextPayload, ToolDefinitionEntry,
    ToolDescription,
};

/// Stable catalogue adapter implementing Rig `Tool` + `ToolEmbedding`.
///
/// `Tool::Args` is `serde_json::Value` at the trait boundary so a heterogeneous
/// catalogue shares one type, but `call` immediately deserialises into the concrete
/// per-tool `Args` struct with `deny_unknown_fields` inside `dispatch::preflight` before
/// any side effect runs. In Rig 0.47 `ToolEmbedding` no longer has `init`/`State`;
/// reconstruction is performed by this crate's trusted factory (`CatalogueTool::init`
/// / `ToolCatalogue::reconstruct_tool`), which always injects an orchestrator-built
/// `Arc<ToolRunContext>` into the struct and never reads scope or budget from `context`.
pub struct CatalogueTool {
    pub(crate) entry: ToolDefinitionEntry,
    pub(crate) context_payload: ToolContextPayload,
    pub(crate) state: Arc<ToolRunContext>,
}

impl CatalogueTool {
    pub(crate) fn from_entry(entry: ToolDefinitionEntry, state: Arc<ToolRunContext>) -> Self {
        let context_payload = ToolContextPayload {
            tool_id: entry.tool_id.as_str().to_owned(),
            schema_version: CATALOGUE_SCHEMA_VERSION,
        };
        Self {
            entry,
            context_payload,
            state,
        }
    }

    /// Trusted reconstruction from non-sensitive metadata plus orchestrator `state`.
    ///
    /// # Errors
    ///
    /// Returns `SchemaVersionMismatch` when `context.schema_version` differs from
    /// [`CATALOGUE_SCHEMA_VERSION`] or `UnknownTool` when the tool is not in `state.catalogue`.
    pub fn init(
        state: Arc<ToolRunContext>,
        context: ToolContextPayload,
    ) -> Result<Self, ToolCatalogueError> {
        if context.schema_version != CATALOGUE_SCHEMA_VERSION {
            return Err(ToolCatalogueError::SchemaVersionMismatch(
                context.schema_version,
            ));
        }
        let entry = state
            .catalogue
            .entry(&context.tool_id)
            .cloned()
            .ok_or_else(|| ToolCatalogueError::UnknownTool(context.tool_id.clone()))?;
        let mut tool = Self::from_entry(entry, state);
        tool.context_payload = context;
        Ok(tool)
    }
}

impl Tool for CatalogueTool {
    const NAME: &'static str = "catalogue_tool";
    type Args = Value;
    type Output = InvokeToolOutput;
    type Error = ToolCatalogueError;

    fn description(&self) -> String {
        format!("{}: {}", self.entry.name, self.entry.summary)
    }

    fn parameters(&self) -> Value {
        self.entry.parameters_schema.clone()
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        arguments: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        let invoke_args = InvokeToolArgs {
            tool_id: self.context_payload.tool_id.clone(),
            arguments,
        };
        Ok(invoke_standalone(&self.state.catalogue, &invoke_args, &self.state).await)
    }
}

impl ToolEmbedding for CatalogueTool {
    type Context = ToolContextPayload;

    fn embedding_docs(&self) -> Vec<String> {
        self.entry.embedding_docs.clone()
    }

    fn context(&self) -> Self::Context {
        self.context_payload.clone()
    }
}

/// `SearchTools` Rig tool: natural-language retrieval over the catalogue.
pub struct SearchToolsTool {
    /// Catalogue index queried by this tool.
    pub catalogue: Arc<ToolCatalogue>,
    /// Current run availability snapshot shown on returned cards.
    pub availability: super::types::AvailabilityContext,
}

impl Tool for SearchToolsTool {
    const NAME: &'static str = "search_tools";
    type Args = SearchToolsArgs;
    type Output = SearchToolsOutput;
    type Error = ToolCatalogueError;

    fn description(&self) -> String {
        "Search the full NZW diagnostic tool catalogue by symptom or purpose. Returns ranked tool cards with tool_id, summary, cost_class, safety_tier and availability. Use tool_id with invoke_tool.".to_owned()
    }

    fn parameters(&self) -> Value {
        serde_json::to_value(schemars::schema_for!(SearchToolsArgs)).unwrap_or(Value::Null)
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        arguments: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        self.catalogue.search(&arguments, &self.availability).await
    }
}

/// `DescribeTool` Rig tool: exact parameter schema and availability for one `tool_id`.
pub struct DescribeToolTool {
    /// Catalogue queried by this tool.
    pub catalogue: Arc<ToolCatalogue>,
    /// Current run availability snapshot.
    pub availability: super::types::AvailabilityContext,
}

impl Tool for DescribeToolTool {
    const NAME: &'static str = "describe_tool";
    type Args = DescribeToolArgs;
    type Output = ToolDescription;
    type Error = ToolCatalogueError;

    fn description(&self) -> String {
        "Return the exact parameter JSON Schema, cost_class, safety_tier and availability for one catalogue tool_id before calling invoke_tool.".to_owned()
    }

    fn parameters(&self) -> Value {
        serde_json::to_value(schemars::schema_for!(DescribeToolArgs)).unwrap_or(Value::Null)
    }

    fn call(
        &self,
        _context: &mut ToolContext,
        arguments: Self::Args,
    ) -> impl std::future::Future<Output = Result<Self::Output, Self::Error>> + Send {
        std::future::ready(self.catalogue.describe(&arguments, &self.availability))
    }
}

/// `InvokeTool` Rig tool: single policy-gated execution entry point for catalogue tools.
pub struct InvokeToolTool {
    /// Catalogue containing executable entries.
    pub catalogue: Arc<ToolCatalogue>,
    /// Orchestrator-constructed trusted context.
    pub state: Arc<ToolRunContext>,
}

impl Tool for InvokeToolTool {
    const NAME: &'static str = "invoke_tool";
    type Args = InvokeToolArgs;
    type Output = InvokeToolOutput;
    type Error = ToolCatalogueError;

    fn description(&self) -> String {
        "Invoke a catalogue tool by exact tool_id and JSON arguments. NZW enforces scope, TargetPolicy, budgets and approvals in Rust before execution. Unknown tool_ids and schema mismatches are rejected.".to_owned()
    }

    fn parameters(&self) -> Value {
        serde_json::to_value(schemars::schema_for!(InvokeToolArgs)).unwrap_or(Value::Null)
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        arguments: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        Ok(invoke_standalone(&self.catalogue, &arguments, &self.state).await)
    }
}

/// Builds a static provider-facing `ToolCard` from an entry and availability (no RAG score).
pub(crate) fn static_card(
    entry: &ToolDefinitionEntry,
    availability: &super::types::AvailabilityContext,
) -> ToolCard {
    let (available_now, unavailable_reason) = super::availability_for(entry, availability);
    ToolCard {
        tool_id: entry.tool_id.as_str().to_owned(),
        summary: entry.summary.clone(),
        cost_class: entry.cost_class,
        safety_tier: entry.safety_tier,
        family: entry.family,
        available_now,
        unavailable_reason,
        parameters_schema: None,
        score: None,
    }
}
