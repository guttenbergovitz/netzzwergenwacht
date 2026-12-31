//! Escalation ladder, deterministic loop guards and operator approvals (ADR 0056).

mod approval;
mod guards;
mod hash;
mod ladder;
mod types;

#[cfg(test)]
mod tests;

pub use approval::{ApprovalRegistry, verify_approved_target, verify_decision_for_request};
pub use guards::{
    FailureLoopGuard, LoopGuardOutcome, LoopGuardStop, LoopGuards, PollLoopGuard, StagnationGuard,
    StagnationVerdict, ToolOutcomeInput, canonical_args_sha256, semantic_fingerprint_html,
    semantic_fingerprint_json,
};
pub(crate) use hash::{approval_spec_sha256, sha256_canonical_json};
pub use ladder::{DeepBudget, DeepBudgetLimits, budget_class_for_rung, rung_for_request};
pub use types::{
    ApprovalActionType, ApprovalError, ApprovalRequest, ApprovalSpec, BudgetClass, DecisionOutcome,
    LoopGuardKind, OperatorCommand, OperatorDecision, ScopeDiff,
};
