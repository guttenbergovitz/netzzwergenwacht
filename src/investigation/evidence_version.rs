//! Evidence-version-bound reports and optimistic narrative writes (ADR 0054).
//!
//! Binds generated investigation narratives to the exact canonical set of cited
//! [`EvidenceRef`]s, hypothesis statuses and waiver IDs they were derived from.
//! Merely displaying a report never changes its version. Stale or unversioned
//! reports are labelled honestly via [`NarrativeFreshness`] without recomputing
//! stored deterministic verdicts.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::model::HypothesisStatus;
use crate::domain::EvidenceRef;

/// Version and digest metadata attached to generated narrative reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVersionStamp {
    /// Monotonic version of the cited evidence set (`0` = unversioned legacy report).
    #[serde(default)]
    pub evidence_version: u64,
    /// Lowercase SHA-256 hex digest over sorted cited refs, hypothesis states and waivers.
    #[serde(default)]
    pub evidence_digest: String,
    /// `true` when generated without a full snapshot; cannot be marked complete.
    #[serde(default)]
    pub partial_capture: bool,
}

/// Freshness state computed when reading a generated narrative against current evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NarrativeFreshness {
    /// Narrative matches the current evidence-set version and had a complete snapshot.
    Current {
        /// Matching evidence-set version.
        version: u64,
    },
    /// Cited evidence advanced after this narrative was written.
    Stale {
        /// Version the narrative was derived from.
        report_version: u64,
        /// Current authoritative evidence-set version.
        current_version: u64,
    },
    /// Legacy report lacking `evidence_version` (defaults to `0`).
    Unversioned,
    /// Narrative was derived from a partial or omitted snapshot.
    PartialCapture {
        /// Version recorded at generation time.
        version: u64,
    },
}

/// Error returned when an optimistic report write fails version checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VersionConflictError {
    /// Writer read an older or mismatched evidence version.
    #[error("evidence version conflict: expected {expected}, current is {actual}")]
    Conflict {
        /// Version supplied by the writer.
        expected: u64,
        /// Current version held by storage.
        actual: u64,
    },
}

/// Computes a canonical, order-independent SHA-256 hex digest over cited evidence inputs.
#[must_use]
pub fn compute_evidence_digest(
    refs: &[EvidenceRef],
    hypothesis_revs: &[(&str, HypothesisStatus)],
    waiver_ids: &[&str],
) -> String {
    let mut ref_keys: Vec<String> = refs
        .iter()
        .map(|r| format!("{:?}\0{}", r.source, r.detail))
        .collect();
    ref_keys.sort();
    ref_keys.dedup();

    let mut hyp_keys: Vec<String> = hypothesis_revs
        .iter()
        .map(|(id, status)| format!("{id}\0{status:?}"))
        .collect();
    hyp_keys.sort();
    hyp_keys.dedup();

    let mut waivers: Vec<&str> = waiver_ids.to_vec();
    waivers.sort_unstable();
    waivers.dedup();

    let mut hasher = Sha256::new();
    hasher.update(b"refs\n");
    for k in &ref_keys {
        hasher.update(k.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"hyps\n");
    for k in &hyp_keys {
        hasher.update(k.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"waivers\n");
    for w in &waivers {
        hasher.update(w.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Evaluates honest freshness of a stored narrative relative to `current_version`.
#[must_use]
pub const fn evaluate_narrative_freshness(
    stamp: &EvidenceVersionStamp,
    current_version: u64,
) -> NarrativeFreshness {
    if stamp.evidence_version == 0 {
        return NarrativeFreshness::Unversioned;
    }
    if stamp.partial_capture {
        return NarrativeFreshness::PartialCapture {
            version: stamp.evidence_version,
        };
    }
    if stamp.evidence_version != current_version {
        return NarrativeFreshness::Stale {
            report_version: stamp.evidence_version,
            current_version,
        };
    }
    NarrativeFreshness::Current {
        version: stamp.evidence_version,
    }
}

/// Optimistic-concurrency container binding one generated report to its evidence version.
#[derive(Debug, Clone)]
pub struct VersionedReportSlot<T> {
    current_version: u64,
    current_digest: String,
    stored_stamp: EvidenceVersionStamp,
    stored_report: Option<T>,
}

impl<T> VersionedReportSlot<T> {
    /// Creates a new slot starting at `evidence_version = 1`.
    #[must_use]
    pub fn new(initial_digest: String) -> Self {
        Self {
            current_version: 1,
            current_digest: initial_digest,
            stored_stamp: EvidenceVersionStamp::default(),
            stored_report: None,
        }
    }

    /// Current authoritative evidence-set version.
    #[must_use]
    pub const fn current_version(&self) -> u64 {
        self.current_version
    }

    /// Advances `current_version` only when the canonical digest actually changed.
    pub fn advance_evidence(&mut self, new_digest: String) -> bool {
        if new_digest == self.current_digest {
            return false;
        }
        self.current_digest = new_digest;
        self.current_version = self.current_version.saturating_add(1);
        true
    }

    /// Writes `report` optimistically, rejecting stale writers without mutating stored data.
    ///
    /// # Errors
    ///
    /// Returns [`VersionConflictError::Conflict`] when `expected_version` does not match
    /// [`Self::current_version`].
    pub fn write_report(
        &mut self,
        expected_version: u64,
        report: T,
        partial_capture: bool,
    ) -> Result<EvidenceVersionStamp, VersionConflictError> {
        if expected_version != self.current_version {
            return Err(VersionConflictError::Conflict {
                expected: expected_version,
                actual: self.current_version,
            });
        }
        let stamp = EvidenceVersionStamp {
            evidence_version: self.current_version,
            evidence_digest: self.current_digest.clone(),
            partial_capture,
        };
        self.stored_stamp = stamp.clone();
        self.stored_report = Some(report);
        Ok(stamp)
    }

    /// Reads the stored report together with its [`NarrativeFreshness`] without mutation.
    #[must_use]
    pub fn read(&self) -> Option<(&T, NarrativeFreshness)> {
        let report = self.stored_report.as_ref()?;
        Some((
            report,
            evaluate_narrative_freshness(&self.stored_stamp, self.current_version),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::EvidenceSource;

    #[test]
    fn canonical_digest_ignores_input_order_and_duplicates() {
        let r1 = EvidenceRef::new(EvidenceSource::HttpBody, "a");
        let r2 = EvidenceRef::new(EvidenceSource::HttpHeaders, "b");
        let d1 = compute_evidence_digest(
            &[r1.clone(), r2.clone(), r1.clone()],
            &[
                ("h2", HypothesisStatus::Rejected),
                ("h1", HypothesisStatus::Supported),
            ],
            &["w2", "w1"],
        );
        let d2 = compute_evidence_digest(
            &[r2, r1],
            &[
                ("h1", HypothesisStatus::Supported),
                ("h2", HypothesisStatus::Rejected),
            ],
            &["w1", "w2", "w1"],
        );
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn optimistic_write_rejects_stale_version_and_marks_stale_on_read() {
        let r1 = EvidenceRef::new(EvidenceSource::HttpBody, "one");
        let r2 = EvidenceRef::new(EvidenceSource::HttpBody, "two");
        let d1 = compute_evidence_digest(std::slice::from_ref(&r1), &[], &[]);
        let d2 = compute_evidence_digest(&[r1, r2], &[], &[]);

        let mut slot = VersionedReportSlot::new(d1.clone());
        let stamp = slot.write_report(1, "v1-narrative", false).unwrap();
        assert_eq!(stamp.evidence_version, 1);
        assert!(!slot.advance_evidence(d1));
        assert_eq!(slot.current_version(), 1);
        assert_eq!(
            slot.read().unwrap().1,
            NarrativeFreshness::Current { version: 1 }
        );

        assert!(slot.advance_evidence(d2));
        assert_eq!(slot.current_version(), 2);
        let conflict = slot.write_report(1, "stale-overwrite", false).unwrap_err();
        assert_eq!(
            conflict,
            VersionConflictError::Conflict {
                expected: 1,
                actual: 2
            }
        );
        let (stored, freshness) = slot.read().unwrap();
        assert_eq!(*stored, "v1-narrative");
        assert_eq!(
            freshness,
            NarrativeFreshness::Stale {
                report_version: 1,
                current_version: 2
            }
        );
    }

    #[test]
    fn legacy_zero_and_partial_stamps_are_labelled_honestly() {
        let legacy = EvidenceVersionStamp::default();
        assert_eq!(
            evaluate_narrative_freshness(&legacy, 3),
            NarrativeFreshness::Unversioned
        );
        let partial = EvidenceVersionStamp {
            evidence_version: 2,
            evidence_digest: "abc".to_owned(),
            partial_capture: true,
        };
        assert_eq!(
            evaluate_narrative_freshness(&partial, 2),
            NarrativeFreshness::PartialCapture { version: 2 }
        );
    }
}
