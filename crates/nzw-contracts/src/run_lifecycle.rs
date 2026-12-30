//! Lifecycle of a diagnostic run, independent of any interface.
//!
//! Every interface that starts, cancels and observes runs needs the same answer to "what state
//! is this run in, and what may happen next". The rules live here, as one pure state machine, so
//! the Ratatui workbench and the Dioxus workbench cannot disagree about them. Nothing in this
//! module knows about terminals, windows or the engine.

use serde::{Deserialize, Serialize};

/// Lifecycle state of a diagnostic run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunLifecycleState {
    /// No run started; waiting in the launcher or exploring loaded files.
    Idle,
    /// The operator is configuring a new run.
    Configuring,
    /// A background diagnostic run is actively executing.
    Running,
    /// Cancellation has been requested; waiting for the background task to stop.
    Cancelling,
    /// The run completed cleanly; results can be explored.
    Completed,
    /// The run completed with partial evidence or warnings.
    Partial,
    /// The run failed with an error.
    Failed,
    /// The run was cancelled and cleanup has been confirmed.
    Cancelled,
    /// Cancellation was requested but the task did not stop before the deadline and had to be
    /// force-terminated. Cleanup is not confirmed.
    TerminationEscalated,
}

/// Something that happened to a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// A run was launched.
    Started,
    /// The operator asked the run to stop.
    CancelRequested,
    /// The run stopped after a cancellation request. `escalated` means it did not stop in time
    /// and was force-terminated, so its cleanup is not confirmed.
    CancellationSettled {
        /// Whether the task had to be force-terminated.
        escalated: bool,
    },
    /// The run ended with an error.
    Failed,
    /// The run reported that it ended with partial evidence.
    PartiallyCompleted,
    /// The run reported that it was cancelled.
    Cancelled,
    /// The run delivered its results. `degraded` means a collector failed or was partial.
    Finished {
        /// Whether any collector ended partial or failed.
        degraded: bool,
    },
}

impl RunLifecycleState {
    /// The state after `event`.
    ///
    /// Transitions are total: an event that does not apply leaves the state unchanged, except
    /// that failure, partial completion, cancellation and settlement are facts reported by the
    /// run and therefore always take effect. A failed or cancelled run stays so when results
    /// arrive late, because a later delivery must not turn a failure into a success.
    #[must_use]
    pub const fn on(self, event: LifecycleEvent) -> Self {
        match event {
            LifecycleEvent::Started => Self::Running,
            LifecycleEvent::CancelRequested => match self {
                Self::Running => Self::Cancelling,
                other => other,
            },
            LifecycleEvent::CancellationSettled { escalated: true } => Self::TerminationEscalated,
            LifecycleEvent::CancellationSettled { escalated: false }
            | LifecycleEvent::Cancelled => Self::Cancelled,
            LifecycleEvent::Failed => Self::Failed,
            LifecycleEvent::PartiallyCompleted => Self::Partial,
            LifecycleEvent::Finished { degraded } => match self {
                Self::Failed | Self::Cancelled | Self::Cancelling | Self::TerminationEscalated => {
                    self
                }
                _ if degraded => Self::Partial,
                _ => Self::Completed,
            },
        }
    }

    /// Whether a cancellation request would take effect now.
    #[must_use]
    pub const fn can_cancel(self) -> bool {
        matches!(self, Self::Running)
    }

    /// Whether a background task is still executing, including while it shuts down.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Cancelling)
    }

    /// Whether the run has ended, in any way, and will not change state on its own.
    #[must_use]
    pub const fn is_finished(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Partial
                | Self::Failed
                | Self::Cancelled
                | Self::TerminationEscalated
        )
    }
}

#[cfg(test)]
mod tests {
    use super::LifecycleEvent::{
        CancelRequested, CancellationSettled, Cancelled, Failed, Finished, PartiallyCompleted,
        Started,
    };
    use super::RunLifecycleState::{
        self, Cancelled as StateCancelled, Cancelling, Completed, Configuring,
        Failed as StateFailed, Idle, Partial, Running, TerminationEscalated,
    };

    const ALL: [RunLifecycleState; 9] = [
        Idle,
        Configuring,
        Running,
        Cancelling,
        Completed,
        Partial,
        StateFailed,
        StateCancelled,
        TerminationEscalated,
    ];

    #[test]
    fn a_launch_always_starts_a_running_run() {
        for state in ALL {
            assert_eq!(state.on(Started), Running, "from {state:?}");
        }
    }

    #[test]
    fn only_a_running_run_can_be_asked_to_cancel() {
        for state in ALL {
            let expected = if state == Running { Cancelling } else { state };
            assert_eq!(state.on(CancelRequested), expected, "from {state:?}");
            assert_eq!(state.can_cancel(), state == Running, "from {state:?}");
        }
    }

    #[test]
    fn settling_a_cancellation_says_whether_cleanup_is_confirmed() {
        for state in ALL {
            assert_eq!(
                state.on(CancellationSettled { escalated: false }),
                StateCancelled
            );
            assert_eq!(
                state.on(CancellationSettled { escalated: true }),
                TerminationEscalated,
                "a forced termination never reads as a confirmed cancellation"
            );
        }
    }

    #[test]
    fn facts_reported_by_the_run_always_take_effect() {
        for state in ALL {
            assert_eq!(state.on(Failed), StateFailed);
            assert_eq!(state.on(PartiallyCompleted), Partial);
            assert_eq!(state.on(Cancelled), StateCancelled);
        }
    }

    #[test]
    fn delivered_results_never_turn_a_failure_or_cancellation_into_success() {
        for degraded in [false, true] {
            assert_eq!(StateFailed.on(Finished { degraded }), StateFailed);
            assert_eq!(StateCancelled.on(Finished { degraded }), StateCancelled);
            assert_eq!(Cancelling.on(Finished { degraded }), Cancelling);
            assert_eq!(
                TerminationEscalated.on(Finished { degraded }),
                TerminationEscalated
            );
        }
    }

    #[test]
    fn delivered_results_complete_or_degrade_every_other_state() {
        for state in ALL {
            if matches!(
                state,
                StateFailed | StateCancelled | Cancelling | TerminationEscalated
            ) {
                continue;
            }
            assert_eq!(state.on(Finished { degraded: false }), Completed);
            assert_eq!(state.on(Finished { degraded: true }), Partial);
        }
    }

    #[test]
    fn active_and_finished_states_are_disjoint_and_cover_a_run() {
        for state in ALL {
            assert!(
                !(state.is_active() && state.is_finished()),
                "{state:?} cannot be both"
            );
        }
        assert!(Running.is_active() && Cancelling.is_active());
        assert!(!Idle.is_active() && !Configuring.is_active());
        for finished in [
            Completed,
            Partial,
            StateFailed,
            StateCancelled,
            TerminationEscalated,
        ] {
            assert!(finished.is_finished(), "{finished:?}");
        }
        assert!(!Idle.is_finished() && !Running.is_finished());
    }
}
