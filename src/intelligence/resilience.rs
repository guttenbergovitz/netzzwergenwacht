//! Bounded LLM provider resilience mechanics consistent with ADR 0024 §9.
//!
//! Provides:
//! - typed classification of Rig `0.47.2` [`rig_core::error::ProviderError`]
//!   reports (distinguishing HTTP `402` quota exhaustion from transient `429`
//!   rate limits without parsing error strings);
//! - pre-flight [`WindowTokens`] estimation guarding against oversized requests;
//! - per-profile [`CircuitBreaker`] with single-trip accounting and a single
//!   half-open probe after the open cooldown;
//! - explicit-only [`ResilientProviderChain`] that never substitutes an ambient
//!   or unconfigured model and records the concrete `model_name()` returned by
//!   every call alongside any explicit [`FallbackEvent`].

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{LlmBudget, LlmProvider, ProviderError};

/// Default consecutive real call failures required to trip a circuit breaker.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default cooldown before a single half-open probe is admitted.
pub const DEFAULT_OPEN_DURATION: Duration = Duration::from_secs(5);

/// Conservative default context-window limit in tokens.
pub const DEFAULT_WINDOW_TOKENS: usize = 32_768;

/// Configured context-window size for a provider profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowTokens(pub usize);

impl Default for WindowTokens {
    fn default() -> Self {
        Self(DEFAULT_WINDOW_TOKENS)
    }
}

/// Classifies a Rig `0.47.2` error report into typed crate [`ProviderError`] variants.
///
/// Inspects the structured `http_status` directly instead of matching free-form text.
#[must_use]
pub fn classify_rig_error(err: rig_core::error::ProviderError) -> ProviderError {
    let report = err.report();
    match report.http_status {
        Some(402) => ProviderError::QuotaExhausted {
            status: 402,
            detail: report.message,
        },
        Some(429) => ProviderError::RateLimited {
            status: 429,
            detail: report.message,
        },
        Some(status) => ProviderError::HttpStatus {
            status,
            detail: report.message,
        },
        None => ProviderError::RequestFailed {
            source: Box::new(err),
        },
    }
}

/// Returns `true` only for transient failures eligible for bounded retry.
///
/// HTTP `402` quota exhaustion, context-window overflows, open circuits and
/// configuration errors are never retried tightly on the same profile.
#[must_use]
pub const fn is_retryable_error(err: &ProviderError) -> bool {
    matches!(
        err,
        ProviderError::RateLimited { .. } | ProviderError::RequestTimedOut { .. }
    )
}

/// Conservative deterministic token estimate (`ceil(bytes / 4)`).
#[must_use]
pub const fn estimate_prompt_tokens(system_prompt: &str, user_prompt: &str) -> usize {
    system_prompt
        .len()
        .saturating_add(user_prompt.len())
        .div_ceil(4)
}

/// Verifies that estimated prompt tokens plus completion cap fit inside `window`.
///
/// # Errors
///
/// Returns [`ProviderError::ContextWindowExceeded`] when the request would exceed `window`.
pub fn check_context_window(
    window: WindowTokens,
    system_prompt: &str,
    user_prompt: &str,
    max_completion_tokens: u32,
) -> Result<usize, ProviderError> {
    let estimated_input = estimate_prompt_tokens(system_prompt, user_prompt);
    let completion = usize::try_from(max_completion_tokens).unwrap_or(usize::MAX);
    if estimated_input.saturating_add(completion) > window.0 {
        return Err(ProviderError::ContextWindowExceeded {
            estimated_input_tokens: estimated_input,
            max_completion_tokens,
            window_tokens: window.0,
        });
    }
    Ok(estimated_input)
}

/// Snapshot of a [`CircuitBreaker`]'s current state for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerStateKind {
    /// Accepting calls normally.
    Closed,
    /// Rejecting calls until the cooldown elapses.
    Open,
    /// Allowing exactly one probe call.
    HalfOpen,
}

/// Observable counters of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerSnapshot {
    /// Current breaker state.
    pub state: BreakerStateKind,
    /// Consecutive real failures recorded while `Closed`.
    pub consecutive_failures: u32,
    /// Number of distinct trips into `Open` (one outage increments this once).
    pub trip_count: u64,
}

/// Admission permit returned by [`CircuitBreaker::acquire_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerPermit {
    /// Normal call admitted while `Closed`.
    Closed {
        /// Epoch generation when the call was admitted.
        generation: u64,
    },
    /// Single probe call admitted after the open cooldown expired.
    HalfOpenProbe {
        /// Epoch generation of the half-open probe.
        generation: u64,
    },
}

enum InternalState {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen,
}

struct BreakerInner {
    state: InternalState,
    generation: u64,
    trip_count: u64,
}

/// Per-profile circuit breaker with single-trip accounting and one half-open probe.
pub struct CircuitBreaker {
    profile: String,
    failure_threshold: u32,
    open_duration: Duration,
    inner: Mutex<BreakerInner>,
}

impl CircuitBreaker {
    /// Creates a breaker for `profile` with explicit failure threshold and cooldown.
    #[must_use]
    pub fn new(
        profile: impl Into<String>,
        failure_threshold: u32,
        open_duration: Duration,
    ) -> Self {
        Self {
            profile: profile.into(),
            failure_threshold: failure_threshold.max(1),
            open_duration,
            inner: Mutex::new(BreakerInner {
                state: InternalState::Closed {
                    consecutive_failures: 0,
                },
                generation: 0,
                trip_count: 0,
            }),
        }
    }

    /// Requests admission for one call at `now`.
    ///
    /// While `Open`, rejects callers until `open_duration` has elapsed, then admits
    /// **exactly one** half-open probe.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::CircuitOpen`] when the breaker is open or a half-open probe
    /// is already in flight.
    pub fn acquire_at(&self, now: Instant) -> Result<BreakerPermit, ProviderError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match inner.state {
            InternalState::Closed { .. } => Ok(BreakerPermit::Closed {
                generation: inner.generation,
            }),
            InternalState::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.open_duration {
                    inner.state = InternalState::HalfOpen;
                    Ok(BreakerPermit::HalfOpenProbe {
                        generation: inner.generation,
                    })
                } else {
                    Err(ProviderError::CircuitOpen {
                        profile: self.profile.clone(),
                        retry_after_ms: self
                            .open_duration
                            .saturating_sub(now.saturating_duration_since(opened_at))
                            .as_millis(),
                    })
                }
            }
            InternalState::HalfOpen => Err(ProviderError::CircuitOpen {
                profile: self.profile.clone(),
                retry_after_ms: self.open_duration.as_millis(),
            }),
        }
    }

    /// Records a successful call associated with `permit`.
    pub fn record_success(&self, permit: BreakerPermit) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let permit_gen = match permit {
            BreakerPermit::Closed { generation } | BreakerPermit::HalfOpenProbe { generation } => {
                generation
            }
        };
        if permit_gen != inner.generation {
            return;
        }
        inner.state = InternalState::Closed {
            consecutive_failures: 0,
        };
    }

    /// Records a real remote call failure associated with `permit` at `now`.
    ///
    /// Concurrent callers from the same generation that fail after the breaker already
    /// tripped are ignored so one outage counts as **one** trip, not N trips.
    pub fn record_failure_at(&self, permit: BreakerPermit, now: Instant) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match permit {
            BreakerPermit::Closed { generation } => {
                if generation != inner.generation {
                    return;
                }
                if let InternalState::Closed {
                    consecutive_failures,
                } = &mut inner.state
                {
                    *consecutive_failures = consecutive_failures.saturating_add(1);
                    if *consecutive_failures >= self.failure_threshold {
                        inner.state = InternalState::Open { opened_at: now };
                        inner.generation = inner.generation.saturating_add(1);
                        inner.trip_count = inner.trip_count.saturating_add(1);
                    }
                }
            }
            BreakerPermit::HalfOpenProbe { generation } => {
                if generation != inner.generation {
                    return;
                }
                if matches!(inner.state, InternalState::HalfOpen) {
                    inner.state = InternalState::Open { opened_at: now };
                    inner.generation = inner.generation.saturating_add(1);
                    inner.trip_count = inner.trip_count.saturating_add(1);
                }
            }
        }
    }

    /// Returns an immutable snapshot of breaker state and counters.
    #[must_use]
    pub fn snapshot(&self) -> BreakerSnapshot {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match inner.state {
            InternalState::Closed {
                consecutive_failures,
            } => BreakerSnapshot {
                state: BreakerStateKind::Closed,
                consecutive_failures,
                trip_count: inner.trip_count,
            },
            InternalState::Open { .. } => BreakerSnapshot {
                state: BreakerStateKind::Open,
                consecutive_failures: 0,
                trip_count: inner.trip_count,
            },
            InternalState::HalfOpen => BreakerSnapshot {
                state: BreakerStateKind::HalfOpen,
                consecutive_failures: 0,
                trip_count: inner.trip_count,
            },
        }
    }
}

/// Diagnostic record emitted whenever an explicit fallback step is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackEvent {
    /// Failed profile identifier.
    pub from_profile: String,
    /// Concrete model name on the failed profile.
    pub from_model: String,
    /// Next explicitly configured profile identifier.
    pub to_profile: String,
    /// Concrete model name on the fallback profile.
    pub to_model: String,
    /// Concise failure classification (never echoes credentials).
    pub reason: String,
}

/// Provenance recorded for every completed model call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCallRecord {
    /// Configured profile identifier that fulfilled the call.
    pub profile: String,
    /// Concrete model identifier returned by `LlmProvider::model_name()`.
    pub actual_model: String,
    /// `true` when an explicitly configured fallback profile answered instead of primary.
    pub used_fallback: bool,
    /// Conservative input token estimate checked before calling the provider.
    pub input_tokens_estimate: usize,
}

/// Completion payload paired with concrete model provenance and fallback diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResilientCompletion {
    /// Text returned by the winning provider.
    pub text: String,
    /// Concrete model provenance record.
    pub call: ModelCallRecord,
    /// Explicit fallback transitions executed before success (empty on primary success).
    pub fallbacks: Vec<FallbackEvent>,
}

/// Single explicitly configured entry inside a [`ResilientProviderChain`].
pub struct ProviderProfile {
    /// Logical profile identifier (for example `kommandant.primary`).
    pub profile: String,
    /// Concrete provider implementation.
    pub provider: Arc<dyn LlmProvider>,
    /// Pre-flight context-window cap for this model.
    pub window: WindowTokens,
    /// Per-profile circuit breaker.
    pub breaker: CircuitBreaker,
}

impl ProviderProfile {
    /// Creates a profile using default breaker thresholds (`3` failures, `5 s` cooldown).
    #[must_use]
    pub fn new(
        profile: impl Into<String>,
        provider: Arc<dyn LlmProvider>,
        window: WindowTokens,
    ) -> Self {
        let name = profile.into();
        let breaker = CircuitBreaker::new(
            name.clone(),
            DEFAULT_FAILURE_THRESHOLD,
            DEFAULT_OPEN_DURATION,
        );
        Self {
            profile: name,
            provider,
            window,
            breaker,
        }
    }
}

/// Ordered, **explicit-only** provider fallback chain (ADR 0024 §9).
///
/// Never reads ambient environment variables and never substitutes an
/// unconfigured model. If all configured profiles fail or have open breakers,
/// returns the last failure explicitly.
pub struct ResilientProviderChain {
    profiles: Vec<ProviderProfile>,
}

impl ResilientProviderChain {
    /// Creates a chain containing only the explicitly supplied profiles, in priority order.
    #[must_use]
    pub fn new(profiles: Vec<ProviderProfile>) -> Self {
        Self { profiles }
    }

    /// Executes a completion across the explicitly configured chain.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::NoConfiguredFallback`] when the chain is empty, or the
    /// last [`ProviderError`] encountered when every configured profile failed or was gated.
    pub async fn complete(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        budget: LlmBudget,
    ) -> Result<ResilientCompletion, ProviderError> {
        if self.profiles.is_empty() {
            return Err(ProviderError::NoConfiguredFallback);
        }
        let mut fallbacks = Vec::new();
        let mut last_err: Option<ProviderError> = None;

        for (idx, entry) in self.profiles.iter().enumerate() {
            let input_est = match check_context_window(
                entry.window,
                system_prompt,
                user_prompt,
                budget.max_tokens,
            ) {
                Ok(est) => est,
                Err(err) => {
                    record_fallback(&self.profiles, idx, &err, &mut fallbacks);
                    last_err = Some(err);
                    continue;
                }
            };

            let permit = match entry.breaker.acquire_at(Instant::now()) {
                Ok(p) => p,
                Err(err) => {
                    record_fallback(&self.profiles, idx, &err, &mut fallbacks);
                    last_err = Some(err);
                    continue;
                }
            };

            match entry
                .provider
                .complete(system_prompt, user_prompt, budget)
                .await
            {
                Ok(text) => {
                    entry.breaker.record_success(permit);
                    return Ok(ResilientCompletion {
                        text,
                        call: ModelCallRecord {
                            profile: entry.profile.clone(),
                            actual_model: entry.provider.model_name().to_owned(),
                            used_fallback: idx > 0,
                            input_tokens_estimate: input_est,
                        },
                        fallbacks,
                    });
                }
                Err(err) => {
                    entry.breaker.record_failure_at(permit, Instant::now());
                    record_fallback(&self.profiles, idx, &err, &mut fallbacks);
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or(ProviderError::NoConfiguredFallback))
    }

    /// Returns the breaker snapshot for `profile`, if present.
    #[must_use]
    pub fn breaker_snapshot(&self, profile: &str) -> Option<BreakerSnapshot> {
        self.profiles
            .iter()
            .find(|p| p.profile == profile)
            .map(|p| p.breaker.snapshot())
    }
}

fn record_fallback(
    profiles: &[ProviderProfile],
    idx: usize,
    err: &ProviderError,
    fallbacks: &mut Vec<FallbackEvent>,
) {
    if let Some(next) = profiles.get(idx + 1) {
        let current = &profiles[idx];
        fallbacks.push(FallbackEvent {
            from_profile: current.profile.clone(),
            from_model: current.provider.model_name().to_owned(),
            to_profile: next.profile.clone(),
            to_model: next.provider.model_name().to_owned(),
            reason: err.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::LlmFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedProvider {
        model: &'static str,
        mode: ScriptMode,
        calls: AtomicUsize,
    }

    enum ScriptMode {
        Ok(&'static str),
        Quota402,
        RateLimit429,
    }

    impl LlmProvider for ScriptedProvider {
        fn model_name(&self) -> &str {
            self.model
        }

        fn complete<'a>(
            &'a self,
            _system: &'a str,
            _user: &'a str,
            _budget: LlmBudget,
        ) -> LlmFuture<'a> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mode = match self.mode {
                ScriptMode::Ok(text) => Ok(text.to_owned()),
                ScriptMode::Quota402 => Err(ProviderError::QuotaExhausted {
                    status: 402,
                    detail: "insufficient credits".to_owned(),
                }),
                ScriptMode::RateLimit429 => Err(ProviderError::RateLimited {
                    status: 429,
                    detail: "slow down".to_owned(),
                }),
            };
            Box::pin(async move { mode })
        }
    }

    #[test]
    fn classifies_402_and_429_from_structured_rig_error() {
        let quota = rig_core::error::ProviderError::from_http_response(
            reqwest::StatusCode::PAYMENT_REQUIRED,
            "quota exceeded",
        );
        let mapped_quota = classify_rig_error(quota);
        assert!(matches!(
            mapped_quota,
            ProviderError::QuotaExhausted { status: 402, .. }
        ));
        assert!(!is_retryable_error(&mapped_quota));

        let rl = rig_core::error::ProviderError::from_http_response(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            "rate limited",
        );
        let mapped_rl = classify_rig_error(rl);
        assert!(matches!(
            mapped_rl,
            ProviderError::RateLimited { status: 429, .. }
        ));
        assert!(is_retryable_error(&mapped_rl));
    }

    #[test]
    fn breaker_trips_once_per_outage_and_admits_single_half_open_probe() {
        let start = Instant::now();
        let breaker = CircuitBreaker::new("primary", 3, Duration::from_secs(5));

        let p1 = breaker.acquire_at(start).unwrap();
        let p2 = breaker.acquire_at(start).unwrap();
        let p3 = breaker.acquire_at(start).unwrap();
        let p4 = breaker.acquire_at(start).unwrap();

        breaker.record_failure_at(p1, start);
        breaker.record_failure_at(p2, start);
        breaker.record_failure_at(p3, start);
        // Concurrent failure from same generation must NOT double-increment trip_count.
        breaker.record_failure_at(p4, start);

        let open_snap = breaker.snapshot();
        assert_eq!(open_snap.state, BreakerStateKind::Open);
        assert_eq!(open_snap.trip_count, 1);

        // Before cooldown expires, callers are rejected.
        assert!(matches!(
            breaker.acquire_at(start + Duration::from_secs(4)),
            Err(ProviderError::CircuitOpen { .. })
        ));

        // After cooldown, exactly one probe is admitted.
        let after = start + Duration::from_secs(5);
        let probe = breaker.acquire_at(after).unwrap();
        assert!(matches!(probe, BreakerPermit::HalfOpenProbe { .. }));
        assert!(matches!(
            breaker.acquire_at(after),
            Err(ProviderError::CircuitOpen { .. })
        ));

        // Probe succeeds -> breaker closes.
        breaker.record_success(probe);
        assert_eq!(breaker.snapshot().state, BreakerStateKind::Closed);
        assert_eq!(breaker.snapshot().trip_count, 1);
    }

    #[test]
    fn context_window_guard_rejects_oversized_prompt() {
        let err =
            check_context_window(WindowTokens(100), &"s".repeat(400), "user", 50).unwrap_err();
        assert!(matches!(err, ProviderError::ContextWindowExceeded { .. }));
    }

    #[tokio::test]
    async fn explicit_fallback_records_actual_model_and_never_uses_unconfigured_provider() {
        let primary = Arc::new(ScriptedProvider {
            model: "gpt-primary-real",
            mode: ScriptMode::Quota402,
            calls: AtomicUsize::new(0),
        });
        let secondary = Arc::new(ScriptedProvider {
            model: "claude-secondary-real",
            mode: ScriptMode::Ok("ok"),
            calls: AtomicUsize::new(0),
        });

        // Without fallback configured, 402 fails directly with zero extra calls.
        let single = ResilientProviderChain::new(vec![ProviderProfile::new(
            "alias.primary",
            Arc::clone(&primary) as Arc<dyn LlmProvider>,
            WindowTokens::default(),
        )]);
        assert!(matches!(
            single.complete("sys", "user", LlmBudget::default()).await,
            Err(ProviderError::QuotaExhausted { status: 402, .. })
        ));
        assert_eq!(primary.calls.load(Ordering::Relaxed), 1);

        let single_429 = ResilientProviderChain::new(vec![ProviderProfile::new(
            "alias.rl",
            Arc::new(ScriptedProvider {
                model: "gpt-rl-real",
                mode: ScriptMode::RateLimit429,
                calls: AtomicUsize::new(0),
            }) as Arc<dyn LlmProvider>,
            WindowTokens::default(),
        )]);
        assert!(matches!(
            single_429
                .complete("sys", "user", LlmBudget::default())
                .await,
            Err(ProviderError::RateLimited { status: 429, .. })
        ));

        // With explicit secondary configured, falls back once and records actual model ID.
        let chain = ResilientProviderChain::new(vec![
            ProviderProfile::new(
                "alias.primary",
                Arc::clone(&primary) as Arc<dyn LlmProvider>,
                WindowTokens::default(),
            ),
            ProviderProfile::new(
                "alias.secondary",
                Arc::clone(&secondary) as Arc<dyn LlmProvider>,
                WindowTokens::default(),
            ),
        ]);
        let res = chain
            .complete("sys", "user", LlmBudget::default())
            .await
            .unwrap();
        assert_eq!(res.text, "ok");
        assert_eq!(res.call.actual_model, "claude-secondary-real");
        assert!(res.call.used_fallback);
        assert_eq!(res.fallbacks.len(), 1);
        assert_eq!(res.fallbacks[0].from_model, "gpt-primary-real");
        assert_eq!(res.fallbacks[0].to_model, "claude-secondary-real");
    }
}
