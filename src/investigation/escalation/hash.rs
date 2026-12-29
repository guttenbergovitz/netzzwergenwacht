//! Canonical JSON and SHA-256 helpers for approval specs and loop-guard call hashes.

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::types::{ApprovalError, ApprovalSpec};

/// Hex-encoded SHA-256 over bytes.
pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// SHA-256 hex over canonical JSON (sorted object keys) of `value`.
pub(crate) fn sha256_canonical_json(value: &Value) -> String {
    let canonical = super::super::catalogue::canonical_json(value);
    let text = serde_json::to_string(&canonical).unwrap_or_else(|_| "null".to_owned());
    sha256_hex_bytes(text.as_bytes())
}

/// SHA-256 hex over canonical JSON of the canonicalised `ApprovalSpec`.
///
/// Single source of truth for `ApprovalRequest::spec_sha256` so catalogue L3
/// receipts and approval requests hash identical bytes for identical specs.
pub(crate) fn approval_spec_sha256(spec: &ApprovalSpec) -> Result<String, ApprovalError> {
    let canon = spec.canonicalised()?;
    let value =
        serde_json::to_value(&canon).map_err(|e| ApprovalError::InvalidSpec(e.to_string()))?;
    Ok(sha256_canonical_json(&value))
}
