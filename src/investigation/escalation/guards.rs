//! Deterministic code-level loop guards and semantic outcome fingerprints (ADR 0056 rule 1).

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::hash::{sha256_canonical_json, sha256_hex_bytes};
use super::types::LoopGuardKind;

/// Failure-loop threshold (3 identical call+error signatures).
pub const FAILURE_LOOP_THRESHOLD: u32 = 3;
/// Stagnation warning/exhaustion thresholds at multipliers 1, 3, 6 of base 5.
pub const STAGNATION_TIER_THRESHOLDS: [u32; 3] = [5, 15, 30];

const VOLATILE_KEYS: &[&str] = &[
    "__requestverificationtoken",
    "_token",
    "authenticity_token",
    "cache_buster",
    "created_at",
    "csrf",
    "csrf_token",
    "csrf-token",
    "csrfmiddlewaretoken",
    "csrftoken",
    "expires_at",
    "generated_at",
    "nonce",
    "request_id",
    "timestamp",
    "timestamps",
    "trace_id",
    "updated_at",
    "xsrf",
    "xsrf-token",
    "xsrf_token",
];

/// Computes the canonical `(tool_id, args)` identity string used by loop guards.
#[must_use]
pub fn canonical_call_key(tool_id: &str, args: &Value) -> String {
    let args_hash = sha256_canonical_json(args);
    format!("{tool_id}|{args_hash}")
}

/// `sha256` hex of canonical JSON arguments (exposed for trace/audit records).
#[must_use]
pub fn canonical_args_sha256(args: &Value) -> String {
    sha256_canonical_json(args)
}

/// Pre-execution loop-guard block decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopGuardStop {
    /// Guard kind that stopped this call.
    pub kind: LoopGuardKind,
    /// Operator/model-readable reason.
    pub reason: String,
}

/// Post-execution loop-guard outcome signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopGuardOutcome {
    /// No guard intervention needed.
    Continue,
    /// Stagnation warning tier reached (tier 1 at 5, tier 2 at 15 repetitions).
    WarnStagnation {
        /// Warning tier (1 or 2).
        tier: u8,
        /// Current unchanged semantic outcome count.
        count: u32,
    },
    /// Guard requires stopping the branch (failure/poll -> `Blocked`, stagnation -> `Exhausted`).
    StopLoop(LoopGuardStop),
}

/// Failure loop guard: 3 identical call signatures returning same error class stop retries.
#[derive(Debug, Default)]
pub struct FailureLoopGuard {
    streaks: HashMap<String, (String, u32)>,
    stopped: HashSet<String>,
}

impl FailureLoopGuard {
    /// Pre-dispatch check: returns block stop if this call signature already tripped guard.
    #[must_use]
    pub fn check(&self, tool_id: &str, args: &Value) -> Option<LoopGuardStop> {
        let key = canonical_call_key(tool_id, args);
        if self.stopped.contains(&key) {
            return Some(LoopGuardStop {
                kind: LoopGuardKind::FailureLoop,
                reason: format!(
                    "failure loop already stopped for `{tool_id}` with identical arguments (sha256 {})",
                    canonical_args_sha256(args)
                ),
            });
        }
        None
    }

    /// Records execution outcome (`None` error class = success, which resets streak).
    pub fn record(
        &mut self,
        tool_id: &str,
        args: &Value,
        error_class: Option<&str>,
    ) -> Option<LoopGuardStop> {
        let key = canonical_call_key(tool_id, args);
        let Some(class) = error_class else {
            self.streaks.remove(&key);
            return None;
        };
        if !self.streaks.contains_key(&key) && self.streaks.len() >= 512 {
            return None;
        }
        let entry = self
            .streaks
            .entry(key.clone())
            .or_insert_with(|| (class.to_owned(), 0));
        if entry.0.as_str() == class {
            entry.1 = entry.1.saturating_add(1);
        } else {
            class.clone_into(&mut entry.0);
            entry.1 = 1;
        }
        if entry.1 >= FAILURE_LOOP_THRESHOLD {
            self.stopped.insert(key);
            return Some(LoopGuardStop {
                kind: LoopGuardKind::FailureLoop,
                reason: format!(
                    "failure loop: `{tool_id}` failed {0} times with same arguments (sha256 {1}) and error class `{class}`",
                    entry.1,
                    canonical_args_sha256(args)
                ),
            });
        }
        None
    }
}

#[derive(Debug)]
struct PollChain {
    key: String,
    result_fp: String,
    reads: u32,
    sleeps: u32,
}

/// Poll loop guard: 3 identical read results separated by sleeps stop polling branch.
#[derive(Debug, Default)]
pub struct PollLoopGuard {
    chain: Option<PollChain>,
    stopped_keys: HashSet<String>,
}

impl PollLoopGuard {
    /// Checks whether a poll key has already been stopped.
    #[must_use]
    pub fn is_stopped_key(&self, key: &str) -> bool {
        self.stopped_keys.contains(key)
    }

    /// Records one read observation; `had_sleep_before` marks a timer/delay since prior read.
    pub fn record_read(
        &mut self,
        key: &str,
        result_fp: &str,
        had_sleep_before: bool,
    ) -> Option<LoopGuardStop> {
        let same = self
            .chain
            .as_ref()
            .is_some_and(|c| c.key == key && c.result_fp == result_fp);
        if same {
            if let Some(c) = self.chain.as_mut() {
                c.reads = c.reads.saturating_add(1);
                if had_sleep_before {
                    c.sleeps = c.sleeps.saturating_add(1);
                }
            }
        } else {
            self.chain = Some(PollChain {
                key: key.to_owned(),
                result_fp: result_fp.to_owned(),
                reads: 1,
                sleeps: 0,
            });
        }
        let should_stop = self
            .chain
            .as_ref()
            .is_some_and(|c| c.reads >= 3 && c.sleeps >= 2);
        if should_stop {
            self.stopped_keys.insert(key.to_owned());
            return Some(LoopGuardStop {
                kind: LoopGuardKind::PollLoop,
                reason: "poll loop: 3 identical results with sleeps; supply a new parameter, hypothesis or operator input"
                    .to_owned(),
            });
        }
        None
    }
}

#[derive(Debug)]
struct Streak {
    fp: String,
    count: u32,
    last_tier: u8,
}

/// Stagnation verdict for one branch streak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagnationVerdict {
    /// Below first threshold.
    Continue,
    /// Warning tier reached (1 at 5, 2 at 15).
    Warn {
        /// Tier number (1 or 2).
        tier: u8,
        /// Repetition count.
        count: u32,
    },
    /// Tier 3 threshold (30) reached; branch must end as `exhausted` (`stagnant`).
    ExhaustStagnant {
        /// Repetition count.
        count: u32,
    },
    /// Branch already exhausted by stagnation.
    AlreadyExhausted,
}

/// Semantic-outcome stagnation guard across varying input arguments on a branch.
#[derive(Debug, Default)]
pub struct StagnationGuard {
    streaks: HashMap<String, Streak>,
}

impl StagnationGuard {
    /// Records semantic outcome fingerprint on `branch_key` (inputs intentionally not hashed).
    pub fn record(&mut self, branch_key: &str, fingerprint: &str) -> StagnationVerdict {
        if !self.streaks.contains_key(branch_key) && self.streaks.len() >= 128 {
            return StagnationVerdict::Continue;
        }
        let entry = self
            .streaks
            .entry(branch_key.to_owned())
            .or_insert_with(|| Streak {
                fp: fingerprint.to_owned(),
                count: 0,
                last_tier: 0,
            });
        if entry.fp != fingerprint {
            fingerprint.clone_into(&mut entry.fp);
            entry.count = 0;
            entry.last_tier = 0;
        }
        entry.count = entry.count.saturating_add(1);
        let count = entry.count;
        if entry.last_tier >= 3 {
            return StagnationVerdict::AlreadyExhausted;
        }
        if count >= STAGNATION_TIER_THRESHOLDS[2] {
            entry.last_tier = 3;
            return StagnationVerdict::ExhaustStagnant { count };
        }
        if count >= STAGNATION_TIER_THRESHOLDS[1] && entry.last_tier < 2 {
            entry.last_tier = 2;
            return StagnationVerdict::Warn { tier: 2, count };
        }
        if count >= STAGNATION_TIER_THRESHOLDS[0] && entry.last_tier < 1 {
            entry.last_tier = 1;
            return StagnationVerdict::Warn { tier: 1, count };
        }
        StagnationVerdict::Continue
    }
}

fn is_volatile_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    VOLATILE_KEYS.contains(&lower.as_str()) || lower.ends_with("_csrf") || lower.ends_with("_nonce")
}

fn clean_volatile_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let hidden_input = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden"));
            let mut clean = serde_json::Map::new();
            for (k, v) in map {
                if is_volatile_key(k) || (hidden_input && k == "value") {
                    continue;
                }
                clean.insert(k.clone(), clean_volatile_json(v));
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(clean_volatile_json).collect()),
        other => other.clone(),
    }
}

/// Semantic outcome fingerprint for structured JSON/DOM/query values.
///
/// Removes CSRF tokens, nonces, timestamps and `type: "hidden"` input values
/// recursively before canonical JSON SHA-256 hashing (never raw body hashes).
#[must_use]
pub fn semantic_fingerprint_json(value: &Value) -> String {
    let cleaned = clean_volatile_json(value);
    sha256_canonical_json(&cleaned)
}

fn redact_quoted_attr(tag: &str, attr_lower: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{attr_lower}={quote}");
        if let Some(start) = lower.find(&needle) {
            let val_start = start + needle.len();
            if let Some(end_rel) = tag[val_start..].find(quote) {
                let val_end = val_start + end_rel;
                let mut out = String::with_capacity(tag.len());
                out.push_str(&tag[..val_start]);
                out.push_str("<redacted>");
                out.push_str(&tag[val_end..]);
                return out;
            }
        }
    }
    tag.to_owned()
}

fn normalise_html_volatiles(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find('<') {
        let start = pos + rel;
        out.push_str(&html[pos..start]);
        let Some(end_rel) = lower[start..].find('>') else {
            out.push_str(&html[start..]);
            return out.split_whitespace().collect::<Vec<_>>().join(" ");
        };
        let end = start + end_rel + 1;
        let tag = &html[start..end];
        let tag_l = &lower[start..end];
        if tag_l.starts_with("<input") && tag_l.contains("type") && tag_l.contains("hidden") {
            out.push_str(&redact_quoted_attr(tag, "value"));
        } else if tag_l.starts_with("<meta") && tag_l.contains("csrf") {
            out.push_str(&redact_quoted_attr(tag, "content"));
        } else {
            out.push_str(tag);
        }
        pos = end;
    }
    out.push_str(&html[pos..]);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Semantic outcome fingerprint for HTML/HTTP text (strips hidden input values and
/// CSRF meta contents, collapses formatting whitespace, then hashes SHA-256).
#[must_use]
pub fn semantic_fingerprint_html(html: &str) -> String {
    let norm = normalise_html_volatiles(html);
    sha256_hex_bytes(norm.as_bytes())
}

/// Inputs to post-execution loop-guard evaluation (grouped to keep signatures small).
#[derive(Debug, Clone, Copy)]
pub struct ToolOutcomeInput<'a> {
    /// Tool identifier called.
    pub tool_id: &'a str,
    /// Arguments passed to the tool.
    pub args: &'a Value,
    /// Typed error class string on failure, `None` on success.
    pub error_class: Option<&'a str>,
    /// Structured observation payload for semantic fingerprinting.
    pub semantic: Option<&'a Value>,
    /// Hypothesis/branch grouping key for stagnation.
    pub branch_key: &'a str,
    /// Whether a timer or sleep preceded this read.
    pub had_sleep_before: bool,
    /// Whether the call is a read-only poll candidate.
    pub is_pollable_read: bool,
}

/// Combined per-mission loop guard engine used by orchestrator dispatch paths.
#[derive(Debug, Default)]
pub struct LoopGuards {
    failure: FailureLoopGuard,
    poll: PollLoopGuard,
    stagnation: StagnationGuard,
}

impl LoopGuards {
    /// Pre-dispatch check across failure-loop and stopped-poll sets.
    #[must_use]
    pub fn check_tool(&self, tool_id: &str, args: &Value) -> Option<LoopGuardStop> {
        if let Some(stop) = self.failure.check(tool_id, args) {
            return Some(stop);
        }
        let key = canonical_call_key(tool_id, args);
        if self.poll.is_stopped_key(&key) {
            return Some(LoopGuardStop {
                kind: LoopGuardKind::PollLoop,
                reason: "poll loop already stopped for this identical read signature".to_owned(),
            });
        }
        None
    }

    /// Records tool outcome after execution and evaluates guards in deterministic order.
    pub fn record_tool_outcome(&mut self, input: &ToolOutcomeInput<'_>) -> LoopGuardOutcome {
        let ToolOutcomeInput {
            tool_id,
            args,
            error_class,
            semantic,
            branch_key,
            had_sleep_before,
            is_pollable_read,
        } = *input;
        if let Some(stop) = self.failure.record(tool_id, args, error_class) {
            return LoopGuardOutcome::StopLoop(stop);
        }
        let Some(value) = semantic else {
            return LoopGuardOutcome::Continue;
        };
        if error_class.is_some() {
            return LoopGuardOutcome::Continue;
        }
        if is_pollable_read {
            let fp = semantic_fingerprint_json(value);
            let key = canonical_call_key(tool_id, args);
            if let Some(stop) = self.poll.record_read(&key, &fp, had_sleep_before) {
                return LoopGuardOutcome::StopLoop(stop);
            }
        }
        let fp = semantic_fingerprint_json(value);
        match self.stagnation.record(branch_key, &fp) {
            StagnationVerdict::Warn { tier, count } => {
                LoopGuardOutcome::WarnStagnation { tier, count }
            }
            StagnationVerdict::ExhaustStagnant { count } => {
                LoopGuardOutcome::StopLoop(LoopGuardStop {
                    kind: LoopGuardKind::Stagnant,
                    reason: format!(
                        "stagnant: semantic outcome unchanged after {count} acquisitions"
                    ),
                })
            }
            StagnationVerdict::Continue | StagnationVerdict::AlreadyExhausted => {
                LoopGuardOutcome::Continue
            }
        }
    }
}
