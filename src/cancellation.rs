//! Cooperative cancellation for diagnostic runs.
//!
//! A run observes a [`CancellationSignal`] at every await point that can take long. When the
//! signal fires, the run drops the work in flight (which terminates adapter process groups),
//! keeps what it already collected and reports that it was cancelled. Cancellation is distinct
//! from a deadline: a report must be able to say whether the operator or the clock stopped it.

use tokio::sync::watch;

/// Read side of a cancellation request, cheap to clone and to pass down into a run.
#[derive(Debug, Clone, Default)]
pub struct CancellationSignal {
    receiver: Option<watch::Receiver<bool>>,
}

/// Write side that requests cancellation.
#[derive(Debug)]
pub struct CancellationHandle {
    sender: watch::Sender<bool>,
}

impl CancellationSignal {
    /// A signal that never fires, for runs that cannot be cancelled.
    #[must_use]
    pub const fn never() -> Self {
        Self { receiver: None }
    }

    /// Creates a handle and the signal it controls.
    #[must_use]
    pub fn channel() -> (CancellationHandle, Self) {
        let (sender, receiver) = watch::channel(false);
        (
            CancellationHandle { sender },
            Self {
                receiver: Some(receiver),
            },
        )
    }

    /// Observes an existing flag, where `true` means cancelled.
    #[must_use]
    pub const fn from_receiver(receiver: watch::Receiver<bool>) -> Self {
        Self {
            receiver: Some(receiver),
        }
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.receiver.as_ref().is_some_and(|rx| *rx.borrow())
    }

    /// Completes when cancellation is requested. Pending forever for [`Self::never`] and when
    /// the handle was dropped without cancelling, so it is safe to race against other futures.
    pub async fn cancelled(&self) {
        let Some(receiver) = &self.receiver else {
            return std::future::pending().await;
        };
        let mut receiver = receiver.clone();
        loop {
            if *receiver.borrow_and_update() {
                return;
            }
            if receiver.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }
}

impl CancellationHandle {
    /// Requests cancellation. Idempotent.
    pub fn cancel(&self) {
        self.sender.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_never_signal_is_not_cancelled() {
        assert!(!CancellationSignal::never().is_cancelled());
        assert!(!CancellationSignal::default().is_cancelled());
    }

    #[tokio::test]
    async fn cancelling_the_handle_fires_every_clone() {
        let (handle, signal) = CancellationSignal::channel();
        let clone = signal.clone();
        assert!(!signal.is_cancelled());
        handle.cancel();
        assert!(signal.is_cancelled() && clone.is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), clone.cancelled())
            .await
            .expect("an already cancelled signal completes at once");
    }

    #[tokio::test]
    async fn cancellation_wakes_a_waiting_task() {
        let (handle, signal) = CancellationSignal::channel();
        let waiter = tokio::spawn(async move { signal.cancelled().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.cancel();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the waiter wakes")
            .expect("the waiter does not panic");
    }

    #[tokio::test]
    async fn a_dropped_handle_is_not_a_cancellation() {
        let (handle, signal) = CancellationSignal::channel();
        drop(handle);
        assert!(!signal.is_cancelled());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), signal.cancelled())
                .await
                .is_err(),
            "dropping the handle must not cancel the run"
        );
    }

    #[test]
    fn an_existing_flag_can_be_observed() {
        let (sender, receiver) = watch::channel(false);
        let signal = CancellationSignal::from_receiver(receiver);
        assert!(!signal.is_cancelled());
        sender.send_replace(true);
        assert!(signal.is_cancelled());
    }
}
