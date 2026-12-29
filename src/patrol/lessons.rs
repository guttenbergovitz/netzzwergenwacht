//! Evidence-gated operational lessons in shadow mode (ADR 0062).
//!
//! Lessons are extracted deterministically from terminal, evidence-backed outcomes
//! — never from free-form model summaries or pending findings. Evidence rows are
//! idempotent by `(source_kind, source_id)` and retracted via `withdrawn_at_unix_secs`
//! whenever a disposition changes. Visibility is strictly scoped to one
//! [`ApplicationId`], and prompt injection stays disabled unless `LessonMode::Inject`
//! is selected explicitly.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::memory::ApplicationId;
use crate::intelligence::NonceEnvelope;

/// Maximum characters allowed in a rendered lesson `action`.
pub const MAX_LESSON_ACTION_CHARS: usize = 320;

/// Maximum number of lessons selected for one run.
pub const MAX_SELECTED_LESSONS: usize = 8;

/// Maximum characters allowed in a rendered lesson prompt block.
pub const MAX_LESSON_BLOCK_CHARS: usize = 1_800;

/// Rollout switch governing operational lessons (default: `Off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonMode {
    /// No selection, no diagnostics logging and no prompt change.
    #[default]
    Off,
    /// Extract, select and record diagnostics without modifying model prompts.
    Shadow,
    /// Append the bounded, code-owned block framed as untrusted historical context.
    Inject,
}

/// Lesson polarity ordered by selection preference (`Positive` < `Negative` < `Caution`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonKind {
    /// Confirmed defect or reproduced verification result.
    Positive,
    /// Waived, false-positive or operator-rejected disposition.
    Negative,
    /// Previously confirmed finding whose latest verification was inconclusive.
    Caution,
}

/// Terminal or non-terminal outcome driving lesson extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LessonDisposition<'a> {
    /// Finding confirmed by deterministic evidence.
    Confirmed,
    /// Finding reproduced on verification.
    Reproduced,
    /// Explicitly waived with a recorded reason.
    Waived {
        /// Prior disposition reason label (preserved on truncation).
        reason: &'a str,
    },
    /// Marked false positive by operator disposition.
    FalsePositive {
        /// Prior disposition reason label.
        reason: &'a str,
    },
    /// Explicitly rejected by operator disposition.
    Rejected {
        /// Prior disposition reason label.
        reason: &'a str,
    },
    /// Latest completed verification returned `inconclusive`.
    RetestInconclusive,
    /// Latest completed verification returned `not_established`.
    NotEstablished,
    /// No terminal outcome yet: refused cleanly (no mint, no retraction).
    Pending,
    /// Still open: refused cleanly (no mint, no retraction).
    Open,
}

/// Input to [`LessonStore::apply_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LessonOutcomeInput<'a> {
    /// Canonical single-origin application identifier.
    pub app_id: &'a ApplicationId,
    /// Number of origins represented by the run (must be `1` to mint new lessons).
    pub origin_count: usize,
    /// Concise cue (for example a rule ID or defect family).
    pub cue: &'a str,
    /// Short factual summary (sanitised before storage).
    pub summary: &'a str,
    /// Evidence row kind (for example `"finding"` or `"retest"`).
    pub source_kind: &'a str,
    /// Unique identifier within `source_kind`.
    pub source_id: &'a str,
    /// Disposition outcome driving extraction or retraction.
    pub disposition: LessonDisposition<'a>,
    /// Unix timestamp in seconds supplied by caller clock.
    pub now_unix_secs: u64,
}

/// Error returned when an outcome fails the ADR 0062 extraction gate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LessonError {
    /// Cue, summary, source kind or source ID was blank.
    #[error("lesson gate refused blank {0}")]
    EmptyField(&'static str),
}

/// Single evidence link backing an [`OperationalLesson`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonEvidence {
    /// Evidence source category.
    pub source_kind: String,
    /// Evidence source identifier (unique with `source_kind` per lesson).
    pub source_id: String,
    /// Timestamp when evidence was recorded.
    pub recorded_at_unix_secs: u64,
    /// Timestamp when evidence was withdrawn due to a changed disposition, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_at_unix_secs: Option<u64>,
}

/// Evidence-gated operational lesson scoped to one [`ApplicationId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalLesson {
    /// Deterministic identifier derived from `(kind, app_id, cue, action)`.
    pub lesson_id: String,
    /// Owning single-origin application identifier.
    pub app_id: ApplicationId,
    /// Polarity classification.
    pub kind: LessonKind,
    /// Rule or pattern cue.
    pub cue: String,
    /// Sanitised, bounded action guidance (`<= 320` chars).
    pub action: String,
    /// Unique idempotent evidence links supporting or retracted from this lesson.
    pub evidence: Vec<LessonEvidence>,
    /// `true` once live support drops to zero.
    pub retired: bool,
    /// Unix timestamp of the latest update.
    pub updated_at_unix_secs: u64,
}

impl OperationalLesson {
    /// Number of non-withdrawn evidence links currently backing this lesson.
    #[must_use]
    pub fn live_support(&self) -> usize {
        self.evidence
            .iter()
            .filter(|e| e.withdrawn_at_unix_secs.is_none())
            .count()
    }
}

/// Result of running [`LessonStore::render_for_mode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LessonSelectionOutput {
    /// Mode used to produce this result.
    pub mode: LessonMode,
    /// Selected lesson identifiers (populated in `Shadow` and `Inject`).
    pub selected_ids: Vec<String>,
    /// Kinds corresponding to `selected_ids`.
    pub selected_kinds: Vec<LessonKind>,
    /// Live support counts corresponding to `selected_ids`.
    pub selected_support: Vec<usize>,
    /// Character count of the block that would be (or was) rendered.
    pub rendered_chars: usize,
    /// Prompt block (always `None` in `Off` and `Shadow`).
    pub rendered_block: Option<String>,
}

/// Persistent collection of operational lessons stored alongside `ApplicationMemory`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonStore {
    /// Stored lessons (active and retired).
    #[serde(default)]
    pub lessons: Vec<OperationalLesson>,
}

impl LessonStore {
    /// Extracts, updates or retracts lessons for one disposition outcome.
    ///
    /// Returns `Ok(Some(lesson_id))` when a single-origin outcome minted or updated a
    /// lesson, or `Ok(None)` for pending/open outcomes or multi-origin runs (where
    /// retraction against existing lessons still runs).
    ///
    /// # Errors
    ///
    /// Returns [`LessonError::EmptyField`] if `cue`, `summary`, `source_kind` or
    /// `source_id` is empty after trimming.
    pub fn apply_outcome(
        &mut self,
        input: &LessonOutcomeInput<'_>,
    ) -> Result<Option<String>, LessonError> {
        let cue = clean_text(input.cue);
        let summary = clean_text(input.summary);
        let source_kind = clean_text(input.source_kind);
        let source_id = clean_text(input.source_id);
        if cue.is_empty() {
            return Err(LessonError::EmptyField("cue"));
        }
        if summary.is_empty() {
            return Err(LessonError::EmptyField("summary"));
        }
        if source_kind.is_empty() {
            return Err(LessonError::EmptyField("source_kind"));
        }
        if source_id.is_empty() {
            return Err(LessonError::EmptyField("source_id"));
        }

        let Some((kind, action)) = classify_disposition(input.disposition, &cue, &summary) else {
            return Ok(None);
        };
        let target_id = derive_lesson_id(kind, input.app_id, &cue, &action);

        // Retract stale live evidence pointing at any other lesson for this exact source.
        for lesson in &mut self.lessons {
            if lesson.lesson_id == target_id {
                continue;
            }
            for ev in &mut lesson.evidence {
                if ev.source_kind == source_kind
                    && ev.source_id == source_id
                    && ev.withdrawn_at_unix_secs.is_none()
                {
                    ev.withdrawn_at_unix_secs = Some(input.now_unix_secs);
                    lesson.updated_at_unix_secs = input.now_unix_secs;
                }
            }
            if lesson.live_support() == 0 {
                lesson.retired = true;
            }
        }

        // Multi-origin portfolio runs never mint new lessons (ADR 0062 rule 3).
        if input.origin_count != 1 {
            return Ok(None);
        }

        if let Some(existing) = self.lessons.iter_mut().find(|l| l.lesson_id == target_id) {
            if let Some(ev) = existing
                .evidence
                .iter_mut()
                .find(|e| e.source_kind == source_kind && e.source_id == source_id)
            {
                // Restore withdrawn evidence if re-confirmed; idempotent when already live.
                ev.withdrawn_at_unix_secs = None;
            } else {
                existing.evidence.push(LessonEvidence {
                    source_kind,
                    source_id,
                    recorded_at_unix_secs: input.now_unix_secs,
                    withdrawn_at_unix_secs: None,
                });
            }
            existing.retired = false;
            existing.updated_at_unix_secs = input.now_unix_secs;
            return Ok(Some(target_id));
        }

        self.lessons.push(OperationalLesson {
            lesson_id: target_id.clone(),
            app_id: input.app_id.clone(),
            kind,
            cue,
            action,
            evidence: vec![LessonEvidence {
                source_kind,
                source_id,
                recorded_at_unix_secs: input.now_unix_secs,
                withdrawn_at_unix_secs: None,
            }],
            retired: false,
            updated_at_unix_secs: input.now_unix_secs,
        });
        Ok(Some(target_id))
    }

    /// Selects up to [`MAX_SELECTED_LESSONS`] active lessons strictly for `app_id`.
    #[must_use]
    pub fn select_for_app(&self, app_id: &ApplicationId) -> Vec<&OperationalLesson> {
        let mut eligible: Vec<&OperationalLesson> = self
            .lessons
            .iter()
            .filter(|l| l.app_id == *app_id && !l.retired && l.live_support() > 0)
            .collect();
        eligible.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| b.live_support().cmp(&a.live_support()))
                .then_with(|| b.updated_at_unix_secs.cmp(&a.updated_at_unix_secs))
                .then_with(|| a.lesson_id.cmp(&b.lesson_id))
        });
        eligible.truncate(MAX_SELECTED_LESSONS);
        eligible
    }

    /// Renders or shadow-logs lessons for `app_id` according to `mode`.
    ///
    /// In `LessonMode::Off` nothing is selected or rendered. In `LessonMode::Shadow`
    /// selection metadata is recorded without mutating any prompt. In `LessonMode::Inject`
    /// the bounded block (`<= 1,800` chars) is framed as untrusted historical context
    /// when `envelope` is supplied (ADR 0052).
    #[must_use]
    pub fn render_for_mode(
        &self,
        app_id: &ApplicationId,
        mode: LessonMode,
        envelope: Option<&NonceEnvelope>,
    ) -> LessonSelectionOutput {
        if mode == LessonMode::Off {
            return LessonSelectionOutput {
                mode,
                selected_ids: Vec::new(),
                selected_kinds: Vec::new(),
                selected_support: Vec::new(),
                rendered_chars: 0,
                rendered_block: None,
            };
        }
        let selected = self.select_for_app(app_id);
        let selected_ids: Vec<String> = selected.iter().map(|l| l.lesson_id.clone()).collect();
        let selected_kinds: Vec<LessonKind> = selected.iter().map(|l| l.kind).collect();
        let selected_support: Vec<usize> = selected.iter().map(|l| l.live_support()).collect();
        let raw_block = render_bounded_block(&selected);
        let rendered_chars = raw_block.chars().count();
        let rendered_block = match mode {
            LessonMode::Off | LessonMode::Shadow => None,
            LessonMode::Inject => {
                if raw_block.is_empty() {
                    None
                } else {
                    Some(match envelope {
                        Some(env) => env.frame_fields(
                            &[("historical_lessons", &raw_block)],
                            crate::intelligence::DEFAULT_FIELD_BYTE_CAP,
                            crate::intelligence::DEFAULT_TURN_BYTE_CAP,
                        ),
                        None => raw_block,
                    })
                }
            }
        };
        LessonSelectionOutput {
            mode,
            selected_ids,
            selected_kinds,
            selected_support,
            rendered_chars,
            rendered_block,
        }
    }
}

fn classify_disposition(
    disposition: LessonDisposition<'_>,
    cue: &str,
    summary: &str,
) -> Option<(LessonKind, String)> {
    match disposition {
        LessonDisposition::Confirmed => Some((
            LessonKind::Positive,
            cap_action(&format!("Confirmed {cue}: {summary}"), ""),
        )),
        LessonDisposition::Reproduced => Some((
            LessonKind::Positive,
            cap_action(&format!("Reproduced {cue} on verification: {summary}"), ""),
        )),
        LessonDisposition::Waived { reason } => {
            let suffix = format!(" (prior waived: {})", clean_text(reason));
            Some((
                LessonKind::Negative,
                cap_action(
                    &format!("Do not re-report {cue} without new evidence: {summary}"),
                    &suffix,
                ),
            ))
        }
        LessonDisposition::FalsePositive { reason } => {
            let suffix = format!(" (prior false_positive: {})", clean_text(reason));
            Some((
                LessonKind::Negative,
                cap_action(
                    &format!("Do not re-report {cue} without new evidence: {summary}"),
                    &suffix,
                ),
            ))
        }
        LessonDisposition::Rejected { reason } => {
            let suffix = format!(" (prior rejected: {})", clean_text(reason));
            Some((
                LessonKind::Negative,
                cap_action(
                    &format!("Do not re-report {cue} without new evidence: {summary}"),
                    &suffix,
                ),
            ))
        }
        LessonDisposition::RetestInconclusive => Some((
            LessonKind::Caution,
            cap_action(
                &format!("Recheck {cue} before reporting: prior verification was inconclusive"),
                "",
            ),
        )),
        LessonDisposition::NotEstablished => Some((
            LessonKind::Caution,
            cap_action(
                &format!("Recheck {cue} before reporting: prior verification was not_established"),
                "",
            ),
        )),
        LessonDisposition::Pending | LessonDisposition::Open => None,
    }
}

fn cap_action(prefix: &str, suffix: &str) -> String {
    let suffix_len = suffix.chars().count();
    if suffix_len >= MAX_LESSON_ACTION_CHARS {
        return suffix.chars().take(MAX_LESSON_ACTION_CHARS).collect();
    }
    let prefix_budget = MAX_LESSON_ACTION_CHARS - suffix_len;
    let clipped: String = prefix.chars().take(prefix_budget).collect();
    format!("{clipped}{suffix}")
}

fn clean_text(input: &str) -> String {
    input
        .chars()
        .filter(|ch| !ch.is_control() || *ch == ' ')
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn derive_lesson_id(kind: LessonKind, app_id: &ApplicationId, cue: &str, action: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{kind:?}\0{}\0{cue}\0{action}", app_id.0).as_bytes());
    let digest = hasher.finalize();
    format!(
        "lsn-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

fn render_bounded_block(selected: &[&OperationalLesson]) -> String {
    let mut out = String::new();
    for lesson in selected {
        let line = format!(
            "- [{:?}, support={}] {}\n",
            lesson.kind,
            lesson.live_support(),
            lesson.action
        );
        if out.chars().count() + line.chars().count() > MAX_LESSON_BLOCK_CHARS {
            break;
        }
        out.push_str(&line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str) -> ApplicationId {
        ApplicationId(id.to_owned())
    }

    #[test]
    fn refuses_blank_fields_and_ignores_pending_or_open() {
        let mut store = LessonStore::default();
        let a = app("app-1");
        assert!(
            store
                .apply_outcome(&LessonOutcomeInput {
                    app_id: &a,
                    origin_count: 1,
                    cue: "   ",
                    summary: "summary",
                    source_kind: "finding",
                    source_id: "f-1",
                    disposition: LessonDisposition::Confirmed,
                    now_unix_secs: 100,
                })
                .is_err()
        );
        assert_eq!(
            store
                .apply_outcome(&LessonOutcomeInput {
                    app_id: &a,
                    origin_count: 1,
                    cue: "sec.headers.csp",
                    summary: "Missing CSP",
                    source_kind: "finding",
                    source_id: "f-1",
                    disposition: LessonDisposition::Pending,
                    now_unix_secs: 100,
                })
                .unwrap(),
            None
        );
        assert_eq!(store.lessons.len(), 0);
    }

    #[test]
    fn idempotent_extraction_retraction_and_retirement_work_correctly() {
        let mut store = LessonStore::default();
        let a = app("app-1");
        let confirmed = LessonOutcomeInput {
            app_id: &a,
            origin_count: 1,
            cue: "sec.headers.csp",
            summary: "Missing CSP",
            source_kind: "finding",
            source_id: "f-1",
            disposition: LessonDisposition::Confirmed,
            now_unix_secs: 100,
        };
        let id1 = store.apply_outcome(&confirmed).unwrap().unwrap();
        let id2 = store.apply_outcome(&confirmed).unwrap().unwrap();
        assert_eq!(id1, id2);
        assert_eq!(store.lessons[0].live_support(), 1);

        // Reversed disposition withdraws evidence from positive lesson and retires it.
        let neg_id = store
            .apply_outcome(&LessonOutcomeInput {
                disposition: LessonDisposition::FalsePositive {
                    reason: "set-by-cdn",
                },
                now_unix_secs: 200,
                ..confirmed
            })
            .unwrap()
            .unwrap();
        assert_ne!(id1, neg_id);
        let old = store.lessons.iter().find(|l| l.lesson_id == id1).unwrap();
        assert_eq!(old.live_support(), 0);
        assert!(old.retired);
        assert_eq!(old.evidence[0].withdrawn_at_unix_secs, Some(200));

        // Multi-origin run does not mint new lessons, but still retracts stale ones.
        let multi = store
            .apply_outcome(&LessonOutcomeInput {
                origin_count: 2,
                disposition: LessonDisposition::RetestInconclusive,
                now_unix_secs: 300,
                ..confirmed
            })
            .unwrap();
        assert_eq!(multi, None);
        let neg = store
            .lessons
            .iter()
            .find(|l| l.lesson_id == neg_id)
            .unwrap();
        assert!(neg.retired);
        assert_eq!(neg.live_support(), 0);
    }

    #[test]
    fn enforces_single_origin_isolation_modes_and_caps() {
        let mut store = LessonStore::default();
        let app_a = app("app-a");
        let app_b = app("app-b");
        let long_summary = "x".repeat(400);
        let _ = store
            .apply_outcome(&LessonOutcomeInput {
                app_id: &app_a,
                origin_count: 1,
                cue: "a11y.images.alt",
                summary: &long_summary,
                source_kind: "finding",
                source_id: "f-long",
                disposition: LessonDisposition::Waived {
                    reason: "decorative",
                },
                now_unix_secs: 100,
            })
            .unwrap();
        assert!(store.lessons[0].action.chars().count() <= MAX_LESSON_ACTION_CHARS);
        assert!(
            store.lessons[0]
                .action
                .ends_with("(prior waived: decorative)")
        );

        for i in 0..10 {
            let _ = store
                .apply_outcome(&LessonOutcomeInput {
                    app_id: &app_a,
                    origin_count: 1,
                    cue: "perf.cwv.lcp",
                    summary: &format!("Slow LCP case {i}"),
                    source_kind: "finding",
                    source_id: &format!("f-{i}"),
                    disposition: LessonDisposition::Confirmed,
                    now_unix_secs: 100 + i,
                })
                .unwrap();
        }
        assert_eq!(store.select_for_app(&app_b).len(), 0);
        assert_eq!(store.select_for_app(&app_a).len(), MAX_SELECTED_LESSONS);

        let off = store.render_for_mode(&app_a, LessonMode::Off, None);
        assert_eq!(off.selected_ids.len(), 0);
        assert!(off.rendered_block.is_none());

        let shadow = store.render_for_mode(&app_a, LessonMode::Shadow, None);
        assert_eq!(shadow.selected_ids.len(), MAX_SELECTED_LESSONS);
        assert!(shadow.rendered_block.is_none());
        assert!(shadow.rendered_chars > 0);
        assert!(shadow.rendered_chars <= MAX_LESSON_BLOCK_CHARS);

        let env = NonceEnvelope::generate().unwrap();
        let injected = store.render_for_mode(&app_a, LessonMode::Inject, Some(&env));
        let block = injected.rendered_block.unwrap();
        assert!(block.starts_with(env.open_tag()));
        assert!(block.ends_with(env.close_tag()));
    }
}
