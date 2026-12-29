//! Typed acquisition intents, lifecycle, dual budgets, quiet wake and steering (ADR 0055).

mod budget;
mod scheduler;
mod types;
mod validate;

#[cfg(test)]
mod tests;

pub use budget::{ExhaustionReason, FollowUpBudgetLimits, FollowUpBudgetSnapshot};
pub use scheduler::{AcquisitionScheduler, ExecutionContext, next_authorised_priority_order};
pub use types::{
    AcquisitionIntent, AcquisitionRequest, CostEstimate, EvidenceQuerySpec, HttpUrl,
    IntentObservation, IntentOrigin, IntentState, RejectionReason, SteeringAction, TransitionError,
    can_transition,
};
pub use validate::{ValidationContext, ValidationRejection, validate_request};
