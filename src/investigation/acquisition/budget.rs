//! Two separate budgets under one shared mission deadline (ADR 0055 rule 4).

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::super::InvestigationBudget;
use super::types::CostEstimate;

/// Hard caps for the follow-up (agent-steerable) budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FollowUpBudgetLimits {
    /// Maximum follow-up wall time in seconds (capped by the shared mission deadline).
    pub max_followup_duration_secs: u64,
    /// Maximum number of new follow-up acquisition executions.
    pub max_acquisitions: usize,
    /// Maximum new pages acquired from the network.
    pub max_pages: usize,
    /// Maximum browser render sessions started.
    pub max_browser_renders: usize,
    /// Maximum LLM tokens budgeted for follow-up planning work.
    pub max_llm_tokens: u64,
}

impl FollowUpBudgetLimits {
    /// Derives conservative default follow-up caps from an `InvestigationBudget`.
    /// Explicit `InvestigationBudget.followup_limits` override these when set.
    #[must_use]
    pub fn for_investigation(budget: &InvestigationBudget) -> Self {
        Self {
            max_followup_duration_secs: budget.max_duration.as_secs() / 2,
            max_acquisitions: budget.max_tool_calls.clamp(1, 6),
            max_pages: budget.max_tool_calls.min(6),
            max_browser_renders: (budget.max_tool_calls / 3).clamp(1, 4),
            max_llm_tokens: u64::from(budget.max_tokens).saturating_mul(2),
        }
    }

    fn pool(&self) -> BudgetPool {
        BudgetPool {
            max_duration: Duration::from_secs(self.max_followup_duration_secs),
            max_acquisitions: self.max_acquisitions,
            max_pages: self.max_pages,
            max_renders: self.max_browser_renders,
            max_llm_tokens: self.max_llm_tokens,
            used_duration: Duration::ZERO,
            used_acquisitions: 0,
            used_pages: 0,
            used_renders: 0,
            used_llm_tokens: 0,
        }
    }
}

impl Default for FollowUpBudgetLimits {
    fn default() -> Self {
        Self::for_investigation(&InvestigationBudget::default())
    }
}

#[derive(Debug, Clone)]
struct BudgetPool {
    max_duration: Duration,
    max_acquisitions: usize,
    max_pages: usize,
    max_renders: usize,
    max_llm_tokens: u64,
    used_duration: Duration,
    used_acquisitions: usize,
    used_pages: usize,
    used_renders: usize,
    used_llm_tokens: u64,
}

impl BudgetPool {
    fn exhaustion_for(&self, est: &CostEstimate) -> Option<ExhaustionReason> {
        if self.used_duration.saturating_add(est.wall_time) > self.max_duration {
            return Some(ExhaustionReason::FollowupDurationExhausted);
        }
        if self.used_acquisitions.saturating_add(1) > self.max_acquisitions {
            return Some(ExhaustionReason::FollowupAcquisitionsExhausted);
        }
        if self.used_pages.saturating_add(est.pages) > self.max_pages {
            return Some(ExhaustionReason::FollowupPagesExhausted);
        }
        if self.used_renders.saturating_add(est.browser_renders) > self.max_renders {
            return Some(ExhaustionReason::FollowupBrowserRendersExhausted);
        }
        None
    }

    fn reserve(&mut self, est: &CostEstimate) {
        self.used_duration = self.used_duration.saturating_add(est.wall_time);
        self.used_acquisitions = self.used_acquisitions.saturating_add(1);
        self.used_pages = self.used_pages.saturating_add(est.pages);
        self.used_renders = self.used_renders.saturating_add(est.browser_renders);
    }

    fn reconcile(
        &mut self,
        reserved: &CostEstimate,
        actual_duration: Duration,
        actual_pages: usize,
        actual_renders: usize,
    ) {
        self.used_duration = self
            .used_duration
            .saturating_sub(reserved.wall_time)
            .saturating_add(actual_duration);
        self.used_pages = self
            .used_pages
            .saturating_sub(reserved.pages)
            .saturating_add(actual_pages);
        self.used_renders = self
            .used_renders
            .saturating_sub(reserved.browser_renders)
            .saturating_add(actual_renders);
    }
}

/// Typed reason follow-up work cannot proceed within budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExhaustionReason {
    /// Shared mission deadline (`Instant`) has passed.
    SharedDeadline,
    /// Follow-up wall-time pool exhausted.
    FollowupDurationExhausted,
    /// Maximum follow-up acquisitions reached.
    FollowupAcquisitionsExhausted,
    /// Maximum follow-up new pages reached.
    FollowupPagesExhausted,
    /// Maximum follow-up browser renders reached.
    FollowupBrowserRendersExhausted,
    /// Follow-up LLM token cap reached.
    FollowupLlmTokensExhausted,
}

/// Serialisable budget usage snapshot embedded in investigation reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FollowUpBudgetSnapshot {
    /// Configured limits of the follow-up pool.
    pub limits: FollowUpBudgetLimits,
    /// Follow-up wall time consumed (milliseconds).
    pub used_followup_duration_ms: u64,
    /// Follow-up acquisitions consumed.
    pub used_acquisitions: usize,
    /// Follow-up new pages consumed.
    pub used_pages: usize,
    /// Follow-up browser renders consumed.
    pub used_browser_renders: usize,
    /// Follow-up LLM tokens reserved/consumed.
    pub used_llm_tokens: u64,
    /// Baseline wall time consumed (milliseconds) — never spent by model intents.
    pub baseline_used_duration_ms: u64,
    /// Baseline pages processed — never reduced by model intents.
    pub baseline_pages_processed: usize,
    /// Remaining follow-up wall time in milliseconds at report time.
    pub remaining_followup_duration_ms: u64,
}

/// Holds separate baseline and follow-up pools plus the one shared `Instant` deadline.
///
/// Model intents can only reserve from `followup`. Methods touching `baseline` are
/// explicitly named `record_baseline_*` and are never called from intent dispatch,
/// so curious or adversarial model proposals cannot starve the deterministic baseline.
pub struct DualBudget {
    pub(crate) deadline: Instant,
    baseline: BudgetPool,
    followup: BudgetPool,
}

impl DualBudget {
    /// Creates two disjoint pools sharing `deadline` (from `start + budget.max_duration`).
    #[must_use]
    pub fn new(
        budget: &InvestigationBudget,
        limits: FollowUpBudgetLimits,
        deadline: Instant,
    ) -> Self {
        let baseline_limits = FollowUpBudgetLimits {
            max_followup_duration_secs: budget.max_duration.as_secs(),
            max_acquisitions: budget.max_tool_calls,
            max_pages: budget.max_tool_calls,
            max_browser_renders: budget.max_tool_calls,
            max_llm_tokens: u64::from(budget.max_tokens),
        };
        Self {
            deadline,
            baseline: baseline_limits.pool(),
            followup: limits.pool(),
        }
    }

    /// Shared deadline instant for timeout computations.
    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Records spend by the deterministic baseline (orchestrator-only call site).
    pub fn record_baseline_spend(&mut self, duration: Duration, pages: usize) {
        self.baseline.used_duration = self.baseline.used_duration.saturating_add(duration);
        self.baseline.used_pages = self.baseline.used_pages.saturating_add(pages);
    }

    /// Pure check (given `now`) whether follow-up admission is within caps and deadline.
    #[must_use]
    pub fn check_followup(&self, now: Instant, est: &CostEstimate) -> Option<ExhaustionReason> {
        if now >= self.deadline {
            return Some(ExhaustionReason::SharedDeadline);
        }
        self.followup.exhaustion_for(est)
    }

    /// Remaining wall time for one execution after admission (bounded by both the
    /// shared mission deadline and the remaining follow-up duration pool).
    #[must_use]
    pub fn remaining_followup_time(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now).min(
            self.followup
                .max_duration
                .saturating_sub(self.followup.used_duration),
        )
    }

    /// Atomically reserves estimated follow-up budget prior to dispatching a worker.
    ///
    /// Returns `Some(reason)` without mutating the pool if any cap or the shared deadline
    /// would be exceeded, preventing concurrent batches from over-committing shared limits.
    pub fn reserve_followup(
        &mut self,
        now: Instant,
        est: &CostEstimate,
    ) -> Option<ExhaustionReason> {
        if let Some(reason) = self.check_followup(now, est) {
            return Some(reason);
        }
        self.followup.reserve(est);
        None
    }

    /// Reconciles an earlier [`Self::reserve_followup`] reservation against actual execution spend.
    pub fn reconcile_followup(
        &mut self,
        reserved: &CostEstimate,
        duration: Duration,
        pages: usize,
        renders: usize,
    ) {
        self.followup.reconcile(reserved, duration, pages, renders);
    }

    /// Records actual follow-up spend AFTER execution completes.
    pub fn record_followup_spend(&mut self, duration: Duration, pages: usize, renders: usize) {
        self.followup.used_duration = self.followup.used_duration.saturating_add(duration);
        self.followup.used_acquisitions = self.followup.used_acquisitions.saturating_add(1);
        self.followup.used_pages = self.followup.used_pages.saturating_add(pages);
        self.followup.used_renders = self.followup.used_renders.saturating_add(renders);
    }

    /// Attempts to reserve follow-up LLM tokens; returns false without mutation when over cap.
    pub fn reserve_llm_tokens(&mut self, now: Instant, tokens: u64) -> bool {
        if now >= self.deadline
            || self.followup.used_llm_tokens.saturating_add(tokens) > self.followup.max_llm_tokens
        {
            return false;
        }
        self.followup.used_llm_tokens = self.followup.used_llm_tokens.saturating_add(tokens);
        true
    }

    /// Builds a serialisable usage view at `now`.
    #[must_use]
    pub fn snapshot(&self, now: Instant) -> FollowUpBudgetSnapshot {
        let limits = FollowUpBudgetLimits {
            max_followup_duration_secs: self.followup.max_duration.as_secs(),
            max_acquisitions: self.followup.max_acquisitions,
            max_pages: self.followup.max_pages,
            max_browser_renders: self.followup.max_renders,
            max_llm_tokens: self.followup.max_llm_tokens,
        };
        FollowUpBudgetSnapshot {
            limits,
            used_followup_duration_ms: ms(self.followup.used_duration),
            used_acquisitions: self.followup.used_acquisitions,
            used_pages: self.followup.used_pages,
            used_browser_renders: self.followup.used_renders,
            used_llm_tokens: self.followup.used_llm_tokens,
            baseline_used_duration_ms: ms(self.baseline.used_duration),
            baseline_pages_processed: self.baseline.used_pages,
            remaining_followup_duration_ms: ms(self.deadline.saturating_duration_since(now).min(
                self.followup
                    .max_duration
                    .saturating_sub(self.followup.used_duration),
            )),
        }
    }
}

fn ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
