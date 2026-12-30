//! Self-describing evidence bundle export and offline verification (ADR 0059).
//!
//! Exports permitted audit artefacts into a deterministic ZIP archive (stored
//! method `0`, readable by standard ZIP tools) containing `manifest.json`,
//! `index.json` and regular files under `evidence/`. Writes atomically to a
//! temporary file in the destination directory, flushes and `fsync`s, verifies
//! the archive in place, and only then renames it into place.
//!
//! The offline verifier reads archives **in place without extracting them**,
//! requires no network, database or configuration, enforces strict resource
//! bounds before parsing deeply, and reports two separate verdicts that must
//! never be conflated:
//! - [`ConsistencyStatus`] (`internal_consistency`): byte-level and linkage
//!   consistency inside the archive. A rebuilt archive with altered evidence
//!   and updated manifest also passes this check.
//! - [`ExternalDigestStatus`] (`external_digest`): comparison of the whole
//!   archive's SHA-256 against an independently supplied digest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Path of the bundle manifest inside the ZIP archive.
pub const MANIFEST_PATH: &str = "manifest.json";

/// Path of the claim-to-evidence linkage index inside the ZIP archive.
pub const INDEX_PATH: &str = "index.json";

/// Required path prefix for all bundled evidence artefacts.
pub const EVIDENCE_PREFIX: &str = "evidence/";

/// Current manifest and index format version.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Default cap on the total archive file size (128 MiB).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;

/// Default cap on the number of archive entries.
pub const DEFAULT_MAX_ENTRIES: usize = 4_096;

/// Default cap on the expanded byte size of a single archive entry (16 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;

/// Default cap on the sum of expanded bytes across all entries (128 MiB).
pub const DEFAULT_MAX_TOTAL_EXPANDED_BYTES: u64 = 128 * 1024 * 1024;

/// Default cap on `manifest.json` size (4 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Default cap on `index.json` size (4 MiB).
pub const DEFAULT_MAX_INDEX_BYTES: u64 = 4 * 1024 * 1024;

/// Default cap on JSON nesting depth for any `.json` entry.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_VERSION_MADE_BY_UNIX: u16 = 0x0314;
const ZIP_VERSION_NEEDED: u16 = 20;
const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_FLAG_UTF8: u16 = 0x0800;
const ZIP_METHOD_STORED: u16 = 0;
const ZIP_MOD_DATE_1980: u16 = 0x0021;
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
const UNIX_REGULAR_FILE: u32 = 0o100_000;
const UNIX_REGULAR_FILE_ATTRS: u32 = 0o100_644 << 16;
const DOS_DIRECTORY_ATTR: u32 = 0x10;
const MAX_EOCD_COMMENT_LEN: usize = 65_535;
const LOCAL_HEADER_LEN: usize = 30;
const CENTRAL_HEADER_LEN: usize = 46;
const EOCD_LEN: usize = 22;

const FORBIDDEN_PROBE_KEYS: &[&str] = &[
    "body",
    "body_text",
    "response_body",
    "raw_body",
    "marker",
    "marker_value",
    "owner_marker_value",
    "other_marker_value",
    "refusal_marker_value",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api_key",
    "apikey",
    "credential",
    "credentials",
    "secret",
    "password",
    "token",
    "headers",
    "raw_headers",
];

const MARKER_OBSERVATION_KEYS: &[&str] = &["owner_marker", "other_marker", "refusal_marker"];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resource bounds enforced by the offline verifier and post-export self-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyLimits {
    /// Maximum archive file size in bytes.
    pub max_archive_bytes: u64,
    /// Maximum number of ZIP entries permitted.
    pub max_entries: usize,
    /// Maximum expanded bytes permitted for any single entry.
    pub max_entry_bytes: u64,
    /// Maximum sum of expanded bytes across all entries.
    pub max_total_expanded_bytes: u64,
    /// Maximum byte size of `manifest.json`.
    pub max_manifest_bytes: u64,
    /// Maximum byte size of `index.json`.
    pub max_index_bytes: u64,
    /// Maximum brace/bracket nesting depth inside any `.json` entry.
    pub max_json_depth: usize,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_expanded_bytes: DEFAULT_MAX_TOTAL_EXPANDED_BYTES,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }
}

/// Classification of an entry passed to the exporter so privacy guards apply strictly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Rendered report artefact (JSON, Markdown, HTML, SARIF).
    Report,
    /// Permitted `EvidenceSnapshot` serialisation or public-page excerpt.
    SnapshotExcerpt,
    /// Probe metadata (`ProbeExchange` / `ProbeOutcome` summary — never bodies or raw markers).
    ProbeSummary,
    /// Any other permitted artefact stored under `evidence/`.
    OtherEvidence,
}

/// Input artefact supplied to [`export_bundle_atomic`].
#[derive(Debug, Clone, Copy)]
pub struct BundleInputEntry<'a> {
    /// Relative, slash-separated path starting with `evidence/`.
    pub path: &'a str,
    /// IANA media type of the stored bytes.
    pub media_type: &'a str,
    /// Exact raw bytes to store.
    pub bytes: &'a [u8],
    /// Semantic kind used to enforce export privacy rules.
    pub kind: EntryKind,
}

/// Metadata written into `manifest.json`.
#[derive(Debug, Clone, Copy)]
pub struct BundleMetadata<'a> {
    /// Version of the exporter binary/library.
    pub exporter_version: &'a str,
    /// Version or identifier of the diagnostic rule-set/instruments.
    pub rule_set_version: &'a str,
    /// Creation timestamp (informational metadata only, never authenticity proof).
    pub created_at_unix_secs: u64,
    /// Run identifier associated with the bundled evidence.
    pub run_id: &'a str,
    /// Snapshot identifier associated with the bundled evidence.
    pub snapshot_id: &'a str,
}

/// Manifest stored at `manifest.json` inside an evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Manifest format version (`1`).
    pub format_version: u32,
    /// Exporter version string.
    pub exporter_version: String,
    /// Rule-set / instrument metadata version string.
    pub rule_set_version: String,
    /// Creation timestamp in Unix seconds (metadata only, never proof of authenticity).
    pub created_at_unix_secs: u64,
    /// Run identifier for the exported audit or investigation.
    pub run_id: String,
    /// Snapshot identifier referenced by this bundle.
    pub snapshot_id: String,
    /// Ordered list of all artefacts stored under `evidence/`.
    pub entries: Vec<ManifestEntry>,
}

/// Single declared artefact inside [`Manifest::entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Relative slash-separated path under `evidence/`.
    pub path: String,
    /// Media type of the exact stored bytes.
    pub media_type: String,
    /// Exact byte length of the stored entry.
    pub byte_length: u64,
    /// Lowercase hexadecimal SHA-256 digest of the exact stored bytes.
    pub sha256: String,
}

/// Kind of claim linked by `index.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    /// Deterministic or verified audit finding.
    Finding,
    /// Investigation hypothesis.
    Hypothesis,
    /// Active access-control probe result.
    Probe,
}

/// Linkage record connecting a report claim to bundled artefacts and `EvidenceRef` IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimEvidenceLink {
    /// Claim category.
    pub claim_kind: ClaimKind,
    /// Identifier of the finding, hypothesis or probe.
    pub claim_id: String,
    /// `EvidenceRef` or source identifiers cited by the claim.
    pub evidence_refs: Vec<String>,
    /// Bundle entry paths (under `evidence/`) backing this claim.
    pub bundle_paths: Vec<String>,
}

/// Index stored at `index.json` linking findings and hypotheses to bundled files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndex {
    /// Index format version (`1`).
    pub format_version: u32,
    /// Ordered linkage entries.
    pub links: Vec<ClaimEvidenceLink>,
}

/// Summary returned after a bundle has been written, verified and atomically renamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    /// Final bundle path on disk.
    pub path: PathBuf,
    /// Lowercase hex SHA-256 digest of the complete archive file.
    pub sha256: String,
    /// Number of declared evidence entries (excluding `manifest.json` and `index.json`).
    pub entry_count: usize,
    /// Total archive size in bytes.
    pub archive_bytes: u64,
}

/// Result of checking internal consistency inside an evidence bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsistencyStatus {
    /// Every entry, digest, length, layout rule and index reference passed.
    Pass,
    /// One or more archive, layout, digest or linkage checks failed.
    Fail,
}

/// Result of comparing the archive file's SHA-256 against an external trusted digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalDigestStatus {
    /// Whole-bundle SHA-256 matched `--sha256`.
    Matched,
    /// Whole-bundle SHA-256 did not match `--sha256`.
    Mismatched,
    /// No independent digest was supplied; internal consistency only.
    Absent,
}

/// Single verification failure recorded without leaking entry contents or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyIssue {
    /// Archive member path implicated in the failure, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Concise explanation of the invariant violation.
    pub reason: String,
}

/// Output produced by [`verify_bundle`].
///
/// Prints digests, paths, counts and concise error reasons only — never
/// response bodies, header values or secret strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Whether the archive is internally self-consistent.
    pub internal_consistency: ConsistencyStatus,
    /// Comparison of whole-file SHA-256 against the caller-supplied digest.
    pub external_digest: ExternalDigestStatus,
    /// Computed lowercase SHA-256 of the bundle file, when readable within bounds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    /// Normalised external SHA-256 supplied by the caller, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Format version declared in `manifest.json`, when parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_version: Option<u32>,
    /// Run identifier declared in `manifest.json`, when parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Snapshot identifier declared in `manifest.json`, when parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    /// Number of declared evidence entries under `evidence/`.
    pub entry_count: usize,
    /// Number of claim-to-evidence links in `index.json`.
    pub link_count: usize,
    /// Verification issues found (empty when `internal_consistency` is `Pass`).
    pub issues: Vec<VerifyIssue>,
}

impl VerifyReport {
    /// Returns `true` when internal consistency passed.
    #[must_use]
    pub const fn is_consistent(&self) -> bool {
        matches!(self.internal_consistency, ConsistencyStatus::Pass)
    }

    /// Returns `true` when internal consistency passed and the external digest did not mismatch.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.is_consistent() && !matches!(self.external_digest, ExternalDigestStatus::Mismatched)
    }

    fn failed(
        bundle_sha256: Option<String>,
        expected_sha256: Option<String>,
        external_digest: ExternalDigestStatus,
        issues: Vec<VerifyIssue>,
    ) -> Self {
        Self {
            internal_consistency: ConsistencyStatus::Fail,
            external_digest,
            bundle_sha256,
            expected_sha256,
            format_version: None,
            run_id: None,
            snapshot_id: None,
            entry_count: 0,
            link_count: 0,
            issues,
        }
    }
}

/// Errors produced when validating or atomically exporting an evidence bundle.
#[derive(Debug, thiserror::Error)]
pub enum BundleExportError {
    /// An entry path violated layout or safety invariants.
    #[error("invalid bundle entry path `{path}`: {reason}")]
    InvalidPath {
        /// Offending path string.
        path: String,
        /// Reason for rejection.
        reason: String,
    },
    /// Two entries declared the same archive path.
    #[error("duplicate bundle entry path `{0}`")]
    DuplicatePath(String),
    /// A probe summary violated ADR 0051 / ADR 0059 privacy invariants.
    #[error("probe summary `{path}` rejected: {reason}")]
    ProbePrivacyViolation {
        /// Offending probe entry path.
        path: String,
        /// Reason for rejection.
        reason: String,
    },
    /// An index link referenced a path missing from the manifest.
    #[error("index link `{claim_id}` references missing bundle path `{path}`")]
    DanglingIndexPath {
        /// Claim identifier owning the dangling reference.
        claim_id: String,
        /// Unresolved path string.
        path: String,
    },
    /// An entry or the archive exceeded configured bounds.
    #[error("bundle size limit exceeded: {0}")]
    LimitExceeded(String),
    /// Serialisation failed.
    #[error("failed to serialise bundle metadata: {0}")]
    Serialise(String),
    /// Underlying filesystem error.
    #[error("bundle filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Post-write verification failed before rename.
    #[error("post-export verification failed with {0} issue(s)")]
    VerificationFailed(usize),
}

/// Input/usage errors returned by [`verify_bundle`] and [`validate_sha256_arg`].
///
/// Maps to CLI exit code `2`.
#[derive(Debug, thiserror::Error)]
pub enum BundleIoError {
    /// The caller-supplied `--sha256` argument is not 64 hex characters.
    #[error("invalid --sha256 digest: expected 64 hexadecimal characters")]
    InvalidDigestFormat,
    /// The bundle file could not be opened or read.
    #[error("failed to read bundle `{path}`: {source}")]
    ReadFailed {
        /// Bundle path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    bytes_to_lower_hex(&digest)
}

/// Computes the standard IEEE 802.3 CRC-32 checksum used by ZIP archives.
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Validates and normalises a 64-character hexadecimal SHA-256 digest string.
///
/// # Errors
///
/// Returns [`BundleIoError::InvalidDigestFormat`] if `raw` is not 64 ASCII hex digits.
pub fn validate_sha256_arg(raw: &str) -> Result<String, BundleIoError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BundleIoError::InvalidDigestFormat);
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Exports an evidence bundle atomically and verifies it in place before rename.
///
/// Writes to a newly created temporary file inside the destination directory,
/// flushes and calls `sync_all`, runs [`verify_bundle`] on the temp file (checking
/// ZIP structure, CRCs, manifest digests and index linkage), and only then renames
/// it onto `dest_path`. On any error, the temporary file is removed and
/// `dest_path` is untouched.
///
/// # Errors
///
/// Returns [`BundleExportError`] on invalid paths, probe privacy violations,
/// dangling index references, exceeded bounds, I/O errors or failed self-verification.
pub fn export_bundle_atomic(
    dest_path: &Path,
    metadata: &BundleMetadata<'_>,
    entries: &[BundleInputEntry<'_>],
    links: &[ClaimEvidenceLink],
    limits: &VerifyLimits,
) -> Result<ExportSummary, BundleExportError> {
    let ordered_entries = validate_and_order_entries(entries, limits)?;
    let ordered_links = validate_and_order_links(links, &ordered_entries)?;

    let mut manifest_entries = Vec::with_capacity(ordered_entries.len());
    let mut zip_members: Vec<(&str, &[u8])> = Vec::with_capacity(ordered_entries.len() + 2);
    for entry in &ordered_entries {
        let byte_length = u64::try_from(entry.bytes.len()).map_err(|_| {
            BundleExportError::LimitExceeded(format!("entry `{}` exceeds u64 length", entry.path))
        })?;
        manifest_entries.push(ManifestEntry {
            path: entry.path.to_owned(),
            media_type: entry.media_type.to_owned(),
            byte_length,
            sha256: sha256_hex(entry.bytes),
        });
    }

    let manifest = Manifest {
        format_version: MANIFEST_FORMAT_VERSION,
        exporter_version: metadata.exporter_version.to_owned(),
        rule_set_version: metadata.rule_set_version.to_owned(),
        created_at_unix_secs: metadata.created_at_unix_secs,
        run_id: metadata.run_id.to_owned(),
        snapshot_id: metadata.snapshot_id.to_owned(),
        entries: manifest_entries,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| BundleExportError::Serialise(err.to_string()))?;
    check_bytes_limit(
        MANIFEST_PATH,
        manifest_bytes.len(),
        limits.max_manifest_bytes,
    )?;

    let index = BundleIndex {
        format_version: MANIFEST_FORMAT_VERSION,
        links: ordered_links,
    };
    let index_bytes = serde_json::to_vec_pretty(&index)
        .map_err(|err| BundleExportError::Serialise(err.to_string()))?;
    check_bytes_limit(INDEX_PATH, index_bytes.len(), limits.max_index_bytes)?;

    zip_members.push((MANIFEST_PATH, &manifest_bytes));
    zip_members.push((INDEX_PATH, &index_bytes));
    for entry in &ordered_entries {
        zip_members.push((entry.path, entry.bytes));
    }

    if zip_members.len() > limits.max_entries || zip_members.len() > usize::from(u16::MAX) {
        return Err(BundleExportError::LimitExceeded(format!(
            "entry count {} exceeds limit",
            zip_members.len()
        )));
    }

    let archive = write_stored_zip(&zip_members)?;
    let archive_bytes = u64::try_from(archive.len())
        .map_err(|_| BundleExportError::LimitExceeded("archive exceeds u64 length".to_owned()))?;
    if archive_bytes > limits.max_archive_bytes {
        return Err(BundleExportError::LimitExceeded(format!(
            "archive size {archive_bytes} exceeds cap {}",
            limits.max_archive_bytes
        )));
    }
    let archive_sha256 = sha256_hex(&archive);

    let temp_path = create_temp_sibling_path(dest_path);
    let write_and_verify = (|| -> Result<(), BundleExportError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(&archive)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);

        let report = verify_bundle(&temp_path, Some(&archive_sha256), limits)
            .map_err(|err| BundleExportError::Serialise(err.to_string()))?;
        if !report.is_ok() || report.external_digest != ExternalDigestStatus::Matched {
            return Err(BundleExportError::VerificationFailed(report.issues.len()));
        }
        fs::rename(&temp_path, dest_path)?;
        Ok(())
    })();

    if let Err(err) = write_and_verify {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    Ok(ExportSummary {
        path: dest_path.to_path_buf(),
        sha256: archive_sha256,
        entry_count: ordered_entries.len(),
        archive_bytes,
    })
}

/// Verifies an evidence bundle in place without extracting any file to disk.
///
/// # Errors
///
/// Returns [`BundleIoError`] only for unreadable files or malformed `expected_sha256`
/// arguments (mapping to CLI exit code `2`). All archive, layout, bound, digest
/// and linkage failures are returned inside [`VerifyReport`] (mapping to exit code `1`).
pub fn verify_bundle(
    path: &Path,
    expected_sha256: Option<&str>,
    limits: &VerifyLimits,
) -> Result<VerifyReport, BundleIoError> {
    let normalised_expected = match expected_sha256 {
        Some(raw) => Some(validate_sha256_arg(raw)?),
        None => None,
    };

    let file = File::open(path).map_err(|source| BundleIoError::ReadFailed {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file
        .metadata()
        .map_err(|source| BundleIoError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;

    if meta.len() > limits.max_archive_bytes {
        let digest_status = match normalised_expected {
            Some(_) => ExternalDigestStatus::Mismatched,
            None => ExternalDigestStatus::Absent,
        };
        return Ok(VerifyReport::failed(
            None,
            normalised_expected,
            digest_status,
            vec![VerifyIssue {
                path: None,
                reason: format!(
                    "archive size {} bytes exceeds maximum {} bytes",
                    meta.len(),
                    limits.max_archive_bytes
                ),
            }],
        ));
    }

    let mut archive = Vec::new();
    file.take(limits.max_archive_bytes.saturating_add(1))
        .read_to_end(&mut archive)
        .map_err(|source| BundleIoError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;

    if u64::try_from(archive.len()).unwrap_or(u64::MAX) > limits.max_archive_bytes {
        let digest_status = match normalised_expected {
            Some(_) => ExternalDigestStatus::Mismatched,
            None => ExternalDigestStatus::Absent,
        };
        return Ok(VerifyReport::failed(
            None,
            normalised_expected,
            digest_status,
            vec![VerifyIssue {
                path: None,
                reason: format!(
                    "archive exceeded maximum {} bytes while reading",
                    limits.max_archive_bytes
                ),
            }],
        ));
    }

    let bundle_sha256 = sha256_hex(&archive);
    let external_digest = match &normalised_expected {
        Some(expected) if *expected == bundle_sha256 => ExternalDigestStatus::Matched,
        Some(_) => ExternalDigestStatus::Mismatched,
        None => ExternalDigestStatus::Absent,
    };

    let mut issues = Vec::new();
    let Some(entries) = parse_stored_zip(&archive, limits, &mut issues) else {
        return Ok(VerifyReport::failed(
            Some(bundle_sha256),
            normalised_expected,
            external_digest,
            issues,
        ));
    };

    let (format_version, run_id, snapshot_id, entry_count, link_count) =
        verify_logical_contents(&entries, limits, &mut issues);

    let internal_consistency = if issues.is_empty() {
        ConsistencyStatus::Pass
    } else {
        ConsistencyStatus::Fail
    };

    Ok(VerifyReport {
        internal_consistency,
        external_digest,
        bundle_sha256: Some(bundle_sha256),
        expected_sha256: normalised_expected,
        format_version,
        run_id,
        snapshot_id,
        entry_count,
        link_count,
        issues,
    })
}

fn verify_logical_contents(
    entries: &BTreeMap<String, &[u8]>,
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> (Option<u32>, Option<String>, Option<String>, usize, usize) {
    let Some(&manifest_bytes) = entries.get(MANIFEST_PATH) else {
        issues.push(VerifyIssue {
            path: Some(MANIFEST_PATH.to_owned()),
            reason: "missing required manifest.json".to_owned(),
        });
        return (None, None, None, 0, 0);
    };
    if u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX) > limits.max_manifest_bytes {
        issues.push(VerifyIssue {
            path: Some(MANIFEST_PATH.to_owned()),
            reason: format!(
                "manifest.json size {} exceeds cap {}",
                manifest_bytes.len(),
                limits.max_manifest_bytes
            ),
        });
        return (None, None, None, 0, 0);
    }
    if let Err(reason) = check_json_depth(manifest_bytes, limits.max_json_depth) {
        issues.push(VerifyIssue {
            path: Some(MANIFEST_PATH.to_owned()),
            reason,
        });
        return (None, None, None, 0, 0);
    }

    let manifest: Manifest = match serde_json::from_slice(manifest_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            issues.push(VerifyIssue {
                path: Some(MANIFEST_PATH.to_owned()),
                reason: format!("invalid manifest JSON: {err}"),
            });
            return (None, None, None, 0, 0);
        }
    };

    if manifest.format_version != MANIFEST_FORMAT_VERSION {
        issues.push(VerifyIssue {
            path: Some(MANIFEST_PATH.to_owned()),
            reason: format!(
                "unsupported manifest format_version {} (expected {MANIFEST_FORMAT_VERSION})",
                manifest.format_version
            ),
        });
    }

    let declared_paths = verify_manifest_entries(&manifest, entries, limits, issues);

    for name in entries.keys() {
        if name != MANIFEST_PATH && name != INDEX_PATH && !declared_paths.contains(name.as_str()) {
            issues.push(VerifyIssue {
                path: Some(name.clone()),
                reason: "archive entry is not declared in manifest.json".to_owned(),
            });
        }
    }

    let link_count = verify_index_contents(entries, &declared_paths, limits, issues);

    (
        Some(manifest.format_version),
        Some(manifest.run_id),
        Some(manifest.snapshot_id),
        manifest.entries.len(),
        link_count,
    )
}

fn verify_manifest_entries<'a>(
    manifest: &'a Manifest,
    entries: &BTreeMap<String, &[u8]>,
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> BTreeSet<&'a str> {
    let mut declared_paths = BTreeSet::new();
    for entry in &manifest.entries {
        if let Err(reason) = validate_evidence_path(&entry.path) {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason,
            });
            continue;
        }
        if !declared_paths.insert(entry.path.as_str()) {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason: "duplicate entry in manifest.json".to_owned(),
            });
            continue;
        }
        let Some(bytes) = entries.get(entry.path.as_str()) else {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason: "declared in manifest.json but missing from archive".to_owned(),
            });
            continue;
        };
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len != entry.byte_length {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason: format!(
                    "byte_length mismatch: manifest declares {}, archive contains {actual_len}",
                    entry.byte_length
                ),
            });
        }
        let actual_sha = sha256_hex(bytes);
        if actual_sha != entry.sha256 {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason: format!(
                    "sha256 mismatch: manifest declares {}, archive computed {actual_sha}",
                    entry.sha256
                ),
            });
        }
        if Path::new(&entry.path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            && let Err(reason) = check_json_depth(bytes, limits.max_json_depth)
        {
            issues.push(VerifyIssue {
                path: Some(entry.path.clone()),
                reason,
            });
        }
    }
    declared_paths
}

fn verify_index_contents(
    entries: &BTreeMap<String, &[u8]>,
    declared_paths: &BTreeSet<&str>,
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> usize {
    let Some(index_bytes) = entries.get(INDEX_PATH) else {
        issues.push(VerifyIssue {
            path: Some(INDEX_PATH.to_owned()),
            reason: "missing required index.json".to_owned(),
        });
        return 0;
    };
    if u64::try_from(index_bytes.len()).unwrap_or(u64::MAX) > limits.max_index_bytes {
        issues.push(VerifyIssue {
            path: Some(INDEX_PATH.to_owned()),
            reason: format!(
                "index.json size {} exceeds cap {}",
                index_bytes.len(),
                limits.max_index_bytes
            ),
        });
        return 0;
    }
    if let Err(reason) = check_json_depth(index_bytes, limits.max_json_depth) {
        issues.push(VerifyIssue {
            path: Some(INDEX_PATH.to_owned()),
            reason,
        });
        return 0;
    }
    let index: BundleIndex = match serde_json::from_slice(index_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            issues.push(VerifyIssue {
                path: Some(INDEX_PATH.to_owned()),
                reason: format!("invalid index JSON: {err}"),
            });
            return 0;
        }
    };
    if index.format_version != MANIFEST_FORMAT_VERSION {
        issues.push(VerifyIssue {
            path: Some(INDEX_PATH.to_owned()),
            reason: format!(
                "unsupported index format_version {} (expected {MANIFEST_FORMAT_VERSION})",
                index.format_version
            ),
        });
    }
    for link in &index.links {
        if link.claim_id.trim().is_empty() {
            issues.push(VerifyIssue {
                path: Some(INDEX_PATH.to_owned()),
                reason: "index link has empty claim_id".to_owned(),
            });
        }
        for path in &link.bundle_paths {
            if !declared_paths.contains(path.as_str()) {
                issues.push(VerifyIssue {
                    path: Some(path.clone()),
                    reason: format!(
                        "index link `{}` cites path missing from manifest.json",
                        link.claim_id
                    ),
                });
            }
        }
    }
    index.links.len()
}

fn validate_and_order_entries<'a>(
    entries: &[BundleInputEntry<'a>],
    limits: &VerifyLimits,
) -> Result<Vec<BundleInputEntry<'a>>, BundleExportError> {
    let mut ordered: Vec<BundleInputEntry<'a>> = entries.to_vec();
    ordered.sort_by(|a, b| a.path.cmp(b.path));

    let mut seen = BTreeSet::new();
    let mut total_bytes = 0u64;
    for entry in &ordered {
        validate_evidence_path(entry.path).map_err(|reason| BundleExportError::InvalidPath {
            path: entry.path.to_owned(),
            reason,
        })?;
        if !seen.insert(entry.path) {
            return Err(BundleExportError::DuplicatePath(entry.path.to_owned()));
        }
        check_bytes_limit(entry.path, entry.bytes.len(), limits.max_entry_bytes)?;
        total_bytes = total_bytes.saturating_add(
            u64::try_from(entry.bytes.len()).unwrap_or(limits.max_total_expanded_bytes + 1),
        );
        if total_bytes > limits.max_total_expanded_bytes {
            return Err(BundleExportError::LimitExceeded(format!(
                "total expanded size {total_bytes} exceeds cap {}",
                limits.max_total_expanded_bytes
            )));
        }
        if Path::new(entry.path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            check_json_depth(entry.bytes, limits.max_json_depth).map_err(|reason| {
                BundleExportError::LimitExceeded(format!("{}: {reason}", entry.path))
            })?;
        }
        if entry.kind == EntryKind::ProbeSummary {
            validate_probe_summary_json(entry.bytes, entry.path, limits.max_json_depth)?;
        }
    }
    Ok(ordered)
}

fn validate_and_order_links(
    links: &[ClaimEvidenceLink],
    ordered_entries: &[BundleInputEntry<'_>],
) -> Result<Vec<ClaimEvidenceLink>, BundleExportError> {
    let valid_paths: BTreeSet<&str> = ordered_entries.iter().map(|e| e.path).collect();
    let mut out = links.to_vec();
    out.sort_by(|a, b| a.claim_id.cmp(&b.claim_id));
    for link in &out {
        for path in &link.bundle_paths {
            if !valid_paths.contains(path.as_str()) {
                return Err(BundleExportError::DanglingIndexPath {
                    claim_id: link.claim_id.clone(),
                    path: path.clone(),
                });
            }
        }
    }
    Ok(out)
}

fn validate_evidence_path(path: &str) -> Result<(), String> {
    let rest = path
        .strip_prefix(EVIDENCE_PREFIX)
        .ok_or_else(|| "path must be under `evidence/`".to_owned())?;
    if rest.is_empty() {
        return Err("path must name a file under `evidence/`".to_owned());
    }
    validate_member_path(path)
}

fn validate_member_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty member path".to_owned());
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err("absolute paths and directory entries are rejected".to_owned());
    }
    if path.contains('\\') || path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("backslashes and control characters are rejected".to_owned());
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        return Err("drive-letter absolute paths are rejected".to_owned());
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("empty, `.` or `..` path segments are rejected".to_owned());
        }
    }
    Ok(())
}

fn validate_probe_summary_json(
    bytes: &[u8],
    path: &str,
    max_depth: usize,
) -> Result<(), BundleExportError> {
    check_json_depth(bytes, max_depth).map_err(|reason| {
        BundleExportError::ProbePrivacyViolation {
            path: path.to_owned(),
            reason,
        }
    })?;
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| BundleExportError::ProbePrivacyViolation {
            path: path.to_owned(),
            reason: format!("probe summary must be valid JSON: {err}"),
        })?;
    check_probe_value(&value, path)
}

fn check_probe_value(value: &serde_json::Value, path: &str) -> Result<(), BundleExportError> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                let lower = key.to_ascii_lowercase();
                if FORBIDDEN_PROBE_KEYS.contains(&lower.as_str()) {
                    return Err(BundleExportError::ProbePrivacyViolation {
                        path: path.to_owned(),
                        reason: format!("forbidden probe field `{key}`"),
                    });
                }
                if MARKER_OBSERVATION_KEYS.contains(&lower.as_str()) {
                    let allowed = matches!(val.as_str(), Some("present" | "absent" | "unknown"));
                    if !allowed {
                        return Err(BundleExportError::ProbePrivacyViolation {
                            path: path.to_owned(),
                            reason: format!(
                                "field `{key}` must be a marker observation enum (`present`, `absent`, or `unknown`), never a marker value"
                            ),
                        });
                    }
                } else {
                    check_probe_value(val, path)?;
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                check_probe_value(item, path)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), String> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(format!("JSON nesting depth exceeds maximum {max_depth}"));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_bytes_limit(label: &str, actual: usize, cap: u64) -> Result<(), BundleExportError> {
    let actual_u64 = u64::try_from(actual).unwrap_or(u64::MAX);
    if actual_u64 > cap {
        return Err(BundleExportError::LimitExceeded(format!(
            "`{label}` size {actual_u64} exceeds cap {cap}"
        )));
    }
    Ok(())
}

fn create_temp_sibling_path(dest_path: &Path) -> PathBuf {
    let parent = dest_path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = format!(".nzw-bundle-{}-{seq}.tmp", std::process::id());
    dir.join(name)
}

fn write_stored_zip(members: &[(&str, &[u8])]) -> Result<Vec<u8>, BundleExportError> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in members {
        let name_bytes = name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).map_err(|_| BundleExportError::InvalidPath {
                path: name.to_owned(),
                reason: "member name exceeds ZIP u16 length".to_owned(),
            })?;
        let data_len = u32::try_from(data.len()).map_err(|_| {
            BundleExportError::LimitExceeded(format!("entry `{name}` exceeds ZIP u32 size"))
        })?;
        let local_offset = u32::try_from(out.len()).map_err(|_| {
            BundleExportError::LimitExceeded("archive offset exceeds ZIP u32 limit".to_owned())
        })?;
        let crc = crc32_ieee(data);

        // Local file header
        out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION_NEEDED.to_le_bytes());
        out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&ZIP_MOD_DATE_1980.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
        central.extend_from_slice(&ZIP_VERSION_MADE_BY_UNIX.to_le_bytes());
        central.extend_from_slice(&ZIP_VERSION_NEEDED.to_le_bytes());
        central.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
        central.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&ZIP_MOD_DATE_1980.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
        central.extend_from_slice(&UNIX_REGULAR_FILE_ATTRS.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| {
        BundleExportError::LimitExceeded(
            "central directory offset exceeds ZIP u32 limit".to_owned(),
        )
    })?;
    let cd_size = u32::try_from(central.len()).map_err(|_| {
        BundleExportError::LimitExceeded("central directory exceeds ZIP u32 limit".to_owned())
    })?;
    let entry_count = u16::try_from(members.len()).map_err(|_| {
        BundleExportError::LimitExceeded("entry count exceeds ZIP u16 limit".to_owned())
    })?;

    out.extend_from_slice(&central);
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with CD
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    Ok(out)
}

fn parse_stored_zip<'a>(
    archive: &'a [u8],
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> Option<BTreeMap<String, &'a [u8]>> {
    let eocd_pos = find_eocd(archive)?;
    let entry_count = usize::from(read_u16(archive, eocd_pos + 10));
    let entries_on_disk = usize::from(read_u16(archive, eocd_pos + 8));
    let disk_num = read_u16(archive, eocd_pos + 4);
    let cd_disk = read_u16(archive, eocd_pos + 6);
    if disk_num != 0 || cd_disk != 0 || entries_on_disk != entry_count {
        issues.push(VerifyIssue {
            path: None,
            reason: "multi-disk ZIP archives are not supported".to_owned(),
        });
        return None;
    }
    if entry_count == 0xFFFF {
        issues.push(VerifyIssue {
            path: None,
            reason: "ZIP64 archives are not supported".to_owned(),
        });
        return None;
    }
    if entry_count > limits.max_entries {
        issues.push(VerifyIssue {
            path: None,
            reason: format!(
                "archive entry count {entry_count} exceeds maximum {}",
                limits.max_entries
            ),
        });
        return None;
    }

    let cd_size = read_u32(archive, eocd_pos + 12) as usize;
    let cd_offset = read_u32(archive, eocd_pos + 16) as usize;
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end != eocd_pos)
    {
        issues.push(VerifyIssue {
            path: None,
            reason: "invalid central directory bounds".to_owned(),
        });
        return None;
    }

    let mut pos = cd_offset;
    let mut total_expanded = 0u64;
    let mut files = BTreeMap::new();
    for _ in 0..entry_count {
        let Some((name, data, next_pos)) =
            parse_central_entry(archive, pos, cd_offset, eocd_pos, limits, issues)
        else {
            pos = eocd_pos;
            break;
        };
        pos = next_pos;
        if files.contains_key(&name) {
            issues.push(VerifyIssue {
                path: Some(name),
                reason: "duplicate archive member name".to_owned(),
            });
            continue;
        }
        total_expanded =
            total_expanded.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if total_expanded > limits.max_total_expanded_bytes {
            issues.push(VerifyIssue {
                path: Some(name),
                reason: format!(
                    "total expanded size {total_expanded} exceeds cap {}",
                    limits.max_total_expanded_bytes
                ),
            });
            return None;
        }
        files.insert(name, data);
    }

    if pos != eocd_pos {
        issues.push(VerifyIssue {
            path: None,
            reason: "central directory contains trailing or unparsed entries".to_owned(),
        });
    }
    Some(files)
}

#[derive(Clone, Copy)]
struct CentralEntryMeta {
    ext_attrs: u32,
    flags: u16,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
}

fn validate_central_entry_policy(
    name: &str,
    meta: CentralEntryMeta,
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> bool {
    if let Err(reason) = validate_member_path(name) {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason,
        });
        return false;
    }
    if name != MANIFEST_PATH && name != INDEX_PATH && !name.starts_with(EVIDENCE_PREFIX) {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: "unexpected file outside declared bundle layout".to_owned(),
        });
        return false;
    }
    let unix_mode = (meta.ext_attrs >> 16) & UNIX_FILE_TYPE_MASK;
    if (unix_mode != 0 && unix_mode != UNIX_REGULAR_FILE)
        || (meta.ext_attrs & DOS_DIRECTORY_ATTR) != 0
    {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: "non-regular file or symlink entry is rejected".to_owned(),
        });
        return false;
    }
    if meta.flags & (ZIP_FLAG_ENCRYPTED | ZIP_FLAG_DATA_DESCRIPTOR) != 0 {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: "encrypted or streaming-descriptor ZIP entries are rejected".to_owned(),
        });
        return false;
    }
    if meta.method != ZIP_METHOD_STORED {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: format!(
                "unsupported ZIP compression method {} (expected stored 0)",
                meta.method
            ),
        });
        return false;
    }
    if meta.comp_size != meta.uncomp_size {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: "stored ZIP entry has mismatched compressed and uncompressed sizes".to_owned(),
        });
        return false;
    }
    if meta.uncomp_size > limits.max_entry_bytes {
        issues.push(VerifyIssue {
            path: Some(name.to_owned()),
            reason: format!(
                "declared entry size {} exceeds maximum {} bytes",
                meta.uncomp_size, limits.max_entry_bytes
            ),
        });
        return false;
    }
    true
}

fn parse_central_entry<'a>(
    archive: &'a [u8],
    pos: usize,
    cd_offset: usize,
    eocd_pos: usize,
    limits: &VerifyLimits,
    issues: &mut Vec<VerifyIssue>,
) -> Option<(String, &'a [u8], usize)> {
    if pos
        .checked_add(CENTRAL_HEADER_LEN)
        .is_none_or(|end| end > eocd_pos)
        || read_u32(archive, pos) != CENTRAL_HEADER_SIG
    {
        issues.push(VerifyIssue {
            path: None,
            reason: "corrupt central directory header".to_owned(),
        });
        return None;
    }
    let flags = read_u16(archive, pos + 8);
    let method = read_u16(archive, pos + 10);
    let crc = read_u32(archive, pos + 16);
    let comp_size = u64::from(read_u32(archive, pos + 20));
    let uncomp_size = u64::from(read_u32(archive, pos + 24));
    let name_len = usize::from(read_u16(archive, pos + 28));
    let extra_len = usize::from(read_u16(archive, pos + 30));
    let comment_len = usize::from(read_u16(archive, pos + 32));
    let ext_attrs = read_u32(archive, pos + 38);
    let local_offset = read_u32(archive, pos + 42) as usize;

    let name_start = pos + CENTRAL_HEADER_LEN;
    let next_pos = name_start
        .checked_add(name_len)
        .and_then(|v| v.checked_add(extra_len))
        .and_then(|v| v.checked_add(comment_len))?;
    if next_pos > eocd_pos {
        issues.push(VerifyIssue {
            path: None,
            reason: "central directory entry exceeds directory bounds".to_owned(),
        });
        return None;
    }

    let raw_name = &archive[name_start..name_start + name_len];
    let Ok(name_str) = std::str::from_utf8(raw_name) else {
        issues.push(VerifyIssue {
            path: None,
            reason: "non-UTF-8 archive member name".to_owned(),
        });
        return None;
    };
    let name = name_str.to_owned();

    let meta = CentralEntryMeta {
        ext_attrs,
        flags,
        method,
        comp_size,
        uncomp_size,
    };
    if !validate_central_entry_policy(&name, meta, limits, issues) {
        return None;
    }

    let data = read_local_entry_data(
        archive,
        local_offset,
        cd_offset,
        raw_name,
        crc,
        uncomp_size,
        &name,
        issues,
    )?;
    Some((name, data, next_pos))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal ZIP local-header validator keeping header fields explicit without a throwaway struct"
)]
fn read_local_entry_data<'a>(
    archive: &'a [u8],
    local_offset: usize,
    cd_offset: usize,
    expected_name: &[u8],
    expected_crc: u32,
    expected_size: u64,
    label: &str,
    issues: &mut Vec<VerifyIssue>,
) -> Option<&'a [u8]> {
    if local_offset
        .checked_add(LOCAL_HEADER_LEN)
        .is_none_or(|end| end > cd_offset)
        || read_u32(archive, local_offset) != LOCAL_HEADER_SIG
    {
        issues.push(VerifyIssue {
            path: Some(label.to_owned()),
            reason: "corrupt local file header".to_owned(),
        });
        return None;
    }
    let flags = read_u16(archive, local_offset + 6);
    let method = read_u16(archive, local_offset + 8);
    let local_crc = read_u32(archive, local_offset + 14);
    let local_comp = u64::from(read_u32(archive, local_offset + 18));
    let local_uncomp = u64::from(read_u32(archive, local_offset + 22));
    let name_len = usize::from(read_u16(archive, local_offset + 26));
    let extra_len = usize::from(read_u16(archive, local_offset + 28));

    if flags & (ZIP_FLAG_ENCRYPTED | ZIP_FLAG_DATA_DESCRIPTOR) != 0 || method != ZIP_METHOD_STORED {
        issues.push(VerifyIssue {
            path: Some(label.to_owned()),
            reason: "local header flags or compression method disagree with policy".to_owned(),
        });
        return None;
    }

    let name_start = local_offset + LOCAL_HEADER_LEN;
    let data_start = name_start.checked_add(name_len)?.checked_add(extra_len)?;
    let size_usize = usize::try_from(expected_size).ok()?;
    let data_end = data_start.checked_add(size_usize)?;
    if data_end > cd_offset || &archive[name_start..name_start + name_len] != expected_name {
        issues.push(VerifyIssue {
            path: Some(label.to_owned()),
            reason: "local file header disagrees with central directory".to_owned(),
        });
        return None;
    }
    if local_crc != expected_crc || local_comp != expected_size || local_uncomp != expected_size {
        issues.push(VerifyIssue {
            path: Some(label.to_owned()),
            reason: "local file header size or CRC disagrees with central directory".to_owned(),
        });
        return None;
    }

    let data = &archive[data_start..data_end];
    let actual_crc = crc32_ieee(data);
    if actual_crc != expected_crc {
        issues.push(VerifyIssue {
            path: Some(label.to_owned()),
            reason: format!(
                "ZIP CRC-32 mismatch: expected {expected_crc:#010x}, computed {actual_crc:#010x}"
            ),
        });
        return None;
    }
    Some(data)
}

fn find_eocd(archive: &[u8]) -> Option<usize> {
    if archive.len() < EOCD_LEN {
        return None;
    }
    let min_pos = archive
        .len()
        .saturating_sub(EOCD_LEN + MAX_EOCD_COMMENT_LEN);
    let mut pos = archive.len() - EOCD_LEN;
    loop {
        if read_u32(archive, pos) == EOCD_SIG {
            let comment_len = usize::from(read_u16(archive, pos + 20));
            if pos + EOCD_LEN + comment_len == archive.len() {
                return Some(pos);
            }
        }
        if pos == min_pos {
            return None;
        }
        pos -= 1;
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nzw-bundle-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_metadata() -> BundleMetadata<'static> {
        BundleMetadata {
            exporter_version: "0.4.1-alpha.1",
            rule_set_version: "298",
            created_at_unix_secs: 1_767_000_000,
            run_id: "run-001",
            snapshot_id: "snap-001",
        }
    }

    fn sample_probe_json() -> &'static [u8] {
        br#"{"origin":"https://example.test","probes":[{"id":"idor-1","outcome":{"result":"enforced"},"passes":[[{"step":"owner_reads_resource","actor":{"kind":"identity","name":"alice"},"path":"/doc/1","answer":{"status":"received","http_status":200,"body_bytes":42,"owner_marker":"present","other_marker":"absent","redirect_is_auth":false,"refusal_marker":"absent","throttle":"none"}}]]}]}"#
    }

    fn sample_bundle_entries() -> Vec<BundleInputEntry<'static>> {
        vec![
            BundleInputEntry {
                path: "evidence/report.json",
                media_type: "application/json",
                bytes: br#"{"summary":"Public audit report","finding_count":1}"#,
                kind: EntryKind::Report,
            },
            BundleInputEntry {
                path: "evidence/snapshot.json",
                media_type: "application/json",
                bytes: br#"{"snapshot_id":"snap-001","status_code":200}"#,
                kind: EntryKind::SnapshotExcerpt,
            },
            BundleInputEntry {
                path: "evidence/probe-summary.json",
                media_type: "application/json",
                bytes: sample_probe_json(),
                kind: EntryKind::ProbeSummary,
            },
        ]
    }

    fn sample_links() -> Vec<ClaimEvidenceLink> {
        vec![
            ClaimEvidenceLink {
                claim_kind: ClaimKind::Finding,
                claim_id: "sec.headers.missing_csp".to_owned(),
                evidence_refs: vec!["HttpHeaders:content-security-policy".to_owned()],
                bundle_paths: vec![
                    "evidence/report.json".to_owned(),
                    "evidence/snapshot.json".to_owned(),
                ],
            },
            ClaimEvidenceLink {
                claim_kind: ClaimKind::Probe,
                claim_id: "idor-1".to_owned(),
                evidence_refs: vec!["Probe:idor-1".to_owned()],
                bundle_paths: vec!["evidence/probe-summary.json".to_owned()],
            },
        ]
    }

    fn raw_zip_with_entries(entries: &[(&str, &[u8], u32, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, ext_attrs, declared_size) in entries {
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).unwrap();
            let declared_u32 = u32::try_from(declared_size).unwrap();
            let local_offset = u32::try_from(out.len()).unwrap();
            let crc = crc32_ieee(data);

            out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&ZIP_VERSION_NEEDED.to_le_bytes());
            out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&ZIP_MOD_DATE_1980.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&declared_u32.to_le_bytes());
            out.extend_from_slice(&declared_u32.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
            central.extend_from_slice(&ZIP_VERSION_MADE_BY_UNIX.to_le_bytes());
            central.extend_from_slice(&ZIP_VERSION_NEEDED.to_le_bytes());
            central.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
            central.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&ZIP_MOD_DATE_1980.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&declared_u32.to_le_bytes());
            central.extend_from_slice(&declared_u32.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&ext_attrs.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn round_trip_export_and_verify_matches_external_digest() {
        let dir = unique_test_dir("roundtrip");
        let path = dir.join("bundle.zip");
        let summary = export_bundle_atomic(
            &path,
            &sample_metadata(),
            &sample_bundle_entries(),
            &sample_links(),
            &VerifyLimits::default(),
        )
        .unwrap();

        let report = verify_bundle(&path, Some(&summary.sha256), &VerifyLimits::default()).unwrap();
        assert_eq!(report.internal_consistency, ConsistencyStatus::Pass);
        assert_eq!(report.external_digest, ExternalDigestStatus::Matched);
        assert_eq!(report.entry_count, 3);
        assert_eq!(report.link_count, 2);
        assert_eq!(report.issues, []);

        let absent = verify_bundle(&path, None, &VerifyLimits::default()).unwrap();
        assert_eq!(absent.internal_consistency, ConsistencyStatus::Pass);
        assert_eq!(absent.external_digest, ExternalDigestStatus::Absent);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flipping_one_byte_with_recomputed_crc_fails_internal_consistency() {
        let dir = unique_test_dir("tamper-byte");
        let path = dir.join("bundle.zip");
        let summary = export_bundle_atomic(
            &path,
            &sample_metadata(),
            &sample_bundle_entries(),
            &sample_links(),
            &VerifyLimits::default(),
        )
        .unwrap();

        let original_bytes = fs::read(&path).unwrap();
        let parsed =
            parse_stored_zip(&original_bytes, &VerifyLimits::default(), &mut Vec::new()).unwrap();
        let mut altered_report = parsed["evidence/report.json"].to_vec();
        let last_digit = altered_report.len() - 2;
        altered_report[last_digit] = b'2';
        let rebuilt = write_stored_zip(&[
            (MANIFEST_PATH, parsed[MANIFEST_PATH]),
            (INDEX_PATH, parsed[INDEX_PATH]),
            (
                "evidence/probe-summary.json",
                parsed["evidence/probe-summary.json"],
            ),
            ("evidence/report.json", &altered_report),
            ("evidence/snapshot.json", parsed["evidence/snapshot.json"]),
        ])
        .unwrap();
        fs::write(&path, rebuilt).unwrap();

        let report = verify_bundle(&path, Some(&summary.sha256), &VerifyLimits::default()).unwrap();
        assert_eq!(report.internal_consistency, ConsistencyStatus::Fail);
        assert_eq!(report.external_digest, ExternalDigestStatus::Mismatched);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.path.as_deref() == Some("evidence/report.json"))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuilt_self_consistent_archive_fails_original_external_digest() {
        let dir = unique_test_dir("rebuilt");
        let first = dir.join("first.zip");
        let second = dir.join("second.zip");
        let summary = export_bundle_atomic(
            &first,
            &sample_metadata(),
            &sample_bundle_entries(),
            &sample_links(),
            &VerifyLimits::default(),
        )
        .unwrap();

        let mut modified = sample_bundle_entries();
        modified[0].bytes = br#"{"summary":"Altered audit report","finding_count":9}"#;
        export_bundle_atomic(
            &second,
            &sample_metadata(),
            &modified,
            &sample_links(),
            &VerifyLimits::default(),
        )
        .unwrap();

        let report =
            verify_bundle(&second, Some(&summary.sha256), &VerifyLimits::default()).unwrap();
        assert_eq!(report.internal_consistency, ConsistencyStatus::Pass);
        assert_eq!(report.external_digest, ExternalDigestStatus::Mismatched);
        assert!(!report.is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_archives_are_rejected_without_extracting_files() {
        let dir = unique_test_dir("malformed");
        let before: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(before.len(), 0);

        let traversal =
            raw_zip_with_entries(&[("../escape.txt", b"x", UNIX_REGULAR_FILE_ATTRS, 1)]);
        let dup = raw_zip_with_entries(&[
            ("evidence/a.txt", b"1", UNIX_REGULAR_FILE_ATTRS, 1),
            ("evidence/a.txt", b"2", UNIX_REGULAR_FILE_ATTRS, 1),
        ]);
        let symlink =
            raw_zip_with_entries(&[("evidence/link", b"/etc/passwd", 0o120_777 << 16, 11)]);
        let unexpected = raw_zip_with_entries(&[("extra.txt", b"x", UNIX_REGULAR_FILE_ATTRS, 1)]);
        let deep_json = format!("{}1{}", "[".repeat(40), "]".repeat(40));
        let bomb_zip = write_stored_zip(&[("evidence/deep.json", deep_json.as_bytes())]).unwrap();
        let oversized = raw_zip_with_entries(&[(
            "evidence/big.bin",
            b"tiny",
            UNIX_REGULAR_FILE_ATTRS,
            999_999,
        )]);

        for (name, bytes) in [
            ("traversal.zip", traversal),
            ("dup.zip", dup),
            ("symlink.zip", symlink),
            ("unexpected.zip", unexpected),
            ("depth.zip", bomb_zip),
            ("oversized.zip", oversized),
        ] {
            let p = dir.join(name);
            fs::write(&p, bytes).unwrap();
            let limits = VerifyLimits {
                max_entry_bytes: 1_024,
                max_json_depth: 16,
                ..VerifyLimits::default()
            };
            let report = verify_bundle(&p, None, &limits).unwrap();
            assert_eq!(
                report.internal_consistency,
                ConsistencyStatus::Fail,
                "expected failure for {name}"
            );
            assert_ne!(report.issues, []);
        }

        let after_names: BTreeSet<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(after_names.len(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_privacy_guard_rejects_bodies_secrets_and_raw_markers() {
        let dir = unique_test_dir("probe-privacy");
        let path = dir.join("bad.zip");
        for bad_json in [
            br#"{"response_body":"<html>secret</html>"}"#.as_slice(),
            br#"{"authorization":"Bearer xyz"}"#.as_slice(),
            br#"{"owner_marker":"secret-record-token"}"#.as_slice(),
        ] {
            let entries = [BundleInputEntry {
                path: "evidence/probe.json",
                media_type: "application/json",
                bytes: bad_json,
                kind: EntryKind::ProbeSummary,
            }];
            let err = export_bundle_atomic(
                &path,
                &sample_metadata(),
                &entries,
                &[],
                &VerifyLimits::default(),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                BundleExportError::ProbePrivacyViolation { .. }
            ));
            assert!(!path.exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_matches_standard_test_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }
}
