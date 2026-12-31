//! Four-level escalation ladder and Level 2 `deep_budget` capacity (ADR 0056 rule 2).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::investigation::SafetyTier;
use crate::investigation::acquisition::AcquisitionRequest;

use super::types::BudgetClass;

/// Deep-budget hard caps for Level 2 instrument work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepBudgetLimits {
    /// Maximum deep-budget wall time in seconds.
    pub max_duration_secs: u64,
    /// Maximum Level 2 instrument acquisitions.
    pub max_acquisitions: usize,
    /// Maximum browser/render sessions.
    pub max_renders: usize,
}

impl DeepBudgetLimits {
    /// Conservative default deep budget derived from total investigation budget.
    #[must_use]
    pub fn from_budget(max_duration: Duration, max_tool_calls: usize) -> Self {
        Self {
            max_duration_secs: (max_duration.as_secs() / 3).max(1),
            max_acquisitions: max_tool_calls.clamp(1, 4),
            max_renders: max_tool_calls.clamp(1, 4),
        }
    }
}

/// Deep budget usage pool tracked separately from L1 follow-up budget.
#[derive(Debug, Clone)]
pub struct DeepBudget {
    limits: DeepBudgetLimits,
    used_duration: Duration,
    used_acquisitions: usize,
    used_renders: usize,
}

impl DeepBudget {
    /// Creates a fresh deep budget with explicit limits.
    #[must_use]
    pub fn new(limits: DeepBudgetLimits) -> Self {
        Self {
            limits,
            used_duration: Duration::ZERO,
            used_acquisitions: 0,
            used_renders: 0,
        }
    }

    /// Default deep budget from total investigation budget values.
    #[must_use]
    pub fn default_for(max_duration: Duration, max_tool_calls: usize) -> Self {
        Self::new(DeepBudgetLimits::from_budget(max_duration, max_tool_calls))
    }

    /// Pure check whether an estimated L2/L3 deep operation fits within caps and deadline.
    #[must_use]
    pub fn can_spend(
        &self,
        now: std::time::Instant,
        deadline: std::time::Instant,
        wall_est: Duration,
        renders: usize,
    ) -> bool {
        if now >= deadline {
            return false;
        }
        if self.used_duration.saturating_add(wall_est)
            > Duration::from_secs(self.limits.max_duration_secs)
        {
            return false;
        }
        if self.used_acquisitions.saturating_add(1) > self.limits.max_acquisitions {
            return false;
        }
        self.used_renders.saturating_add(renders) <= self.limits.max_renders
    }

    /// Atomically reserves estimated deep budget prior to worker dispatch.
    pub fn try_reserve(
        &mut self,
        now: std::time::Instant,
        deadline: std::time::Instant,
        wall_est: Duration,
        renders: usize,
    ) -> bool {
        if !self.can_spend(now, deadline, wall_est, renders) {
            return false;
        }
        self.used_duration = self.used_duration.saturating_add(wall_est);
        self.used_acquisitions = self.used_acquisitions.saturating_add(1);
        self.used_renders = self.used_renders.saturating_add(renders);
        true
    }

    /// Reconciles a prior [`Self::try_reserve`] reservation against actual deep spend.
    pub fn reconcile(
        &mut self,
        wall_est: Duration,
        renders_est: usize,
        actual: Duration,
        actual_renders: usize,
    ) {
        self.used_duration = self
            .used_duration
            .saturating_sub(wall_est)
            .saturating_add(actual);
        self.used_renders = self
            .used_renders
            .saturating_sub(renders_est)
            .saturating_add(actual_renders);
    }

    /// Records actual spend after execution.
    pub fn spend(&mut self, actual: Duration, renders: usize) {
        self.used_duration = self.used_duration.saturating_add(actual);
        self.used_acquisitions = self.used_acquisitions.saturating_add(1);
        self.used_renders = self.used_renders.saturating_add(renders);
    }

    /// Used deep acquisitions.
    #[must_use]
    pub fn used_acquisitions(&self) -> usize {
        self.used_acquisitions
    }

    /// Used deep wall time.
    #[must_use]
    pub fn used_duration(&self) -> Duration {
        self.used_duration
    }
}

/// Maps an `AcquisitionRequest` to its default ADR 0056 escalation rung.
#[must_use]
pub const fn rung_for_request(req: &AcquisitionRequest) -> SafetyTier {
    match req {
        AcquisitionRequest::RunDiagnosticQuery { .. }
        | AcquisitionRequest::CompareWithRetainedRun { .. } => SafetyTier::L0,
        AcquisitionRequest::FetchHttpObservation { .. } => SafetyTier::L1,
        AcquisitionRequest::RenderPageWithBrowser { .. } => SafetyTier::L2,
        AcquisitionRequest::RequestL3Approval { .. } => SafetyTier::L3,
    }
}

/// Maps a rung to its budget class.
#[must_use]
pub const fn budget_class_for_rung(rung: SafetyTier) -> BudgetClass {
    match rung {
        SafetyTier::L0 => BudgetClass::Offline,
        SafetyTier::L1 => BudgetClass::FollowUp,
        SafetyTier::L2 | SafetyTier::L3 => BudgetClass::Deep,
    }
}
