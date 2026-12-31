//! Optional read-only source-repository correlation adapter (ADR 0067).
//!
//! Maps externally observed findings or routes to candidate source locations
//! (`file:line`, method, confidence) as an opt-in post-analysis stage outside
//! NZW's black-box core.
//!
//! # Invariants
//!
//! - **Read-only & bounded**: never modifies files, runs build scripts, or
//!   exceeds [`CorrelationBudget`] limits.
//! - **Symlink containment**: canonical paths escaping the authorised
//!   repository root are skipped and counted, never read.
//! - **Secret hygiene**: `.env*`, private keys and credential files are
//!   skipped by default and raw secret values are never returned.
//! - **Runtime authority**: every [`SourceCorrelation`] sets
//!   `unverified_by_runtime = true` so static code presence never overrides an
//!   external HTTP or browser observation.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::remediation::{RemediationHandoff, SourceCorrelationRef};

/// Default directory names skipped during bounded repository traversal.
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".turbo",
    "vendor",
];

/// Correlation mechanism used to propose a source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationMethod {
    /// Route or path literal found in source code.
    StaticRouteMatch,
    /// HTML/template marker matched in a template or component file.
    TemplateMarkerMatch,
    /// Security or cache header reference found in config/middleware.
    HeaderConfigMatch,
    /// Static asset filename or digest matched.
    AssetHashMatch,
    /// Optional agent-assisted hypothesis (never authoritative).
    AgentAssistedHypothesis,
}

/// Confidence level assigned to a source correlation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationConfidence {
    /// No credible source location found.
    Unmapped,
    /// Plausible candidate requiring developer confirmation.
    HeuristicCandidate,
    /// Exact literal match of a route, header directive or asset identifier.
    ExactMatch,
}

impl CorrelationConfidence {
    /// Stable `snake_case` label matching ADR 0066 handoff fields.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unmapped => "unmapped",
            Self::HeuristicCandidate => "heuristic_candidate",
            Self::ExactMatch => "exact_match",
        }
    }
}

/// Explicit resource bounds governing repository traversal (ADR 0067).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationBudget {
    /// Maximum number of files inspected.
    pub max_files: usize,
    /// Maximum directory recursion depth relative to repo root.
    pub max_depth: usize,
    /// Maximum bytes read from any single file.
    pub max_file_bytes: usize,
    /// Maximum aggregate bytes read across all inspected files.
    pub max_total_bytes: usize,
    /// Maximum correlations emitted per finding.
    pub max_matches_per_finding: usize,
}

impl Default for CorrelationBudget {
    fn default() -> Self {
        Self {
            max_files: 500,
            max_depth: 8,
            max_file_bytes: 128 * 1024,
            max_total_bytes: 8 * 1024 * 1024,
            max_matches_per_finding: 5,
        }
    }
}

/// Candidate source location linked alongside (never inside) external evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCorrelation {
    /// Clean Git `HEAD` commit hash when readable without spawning subprocesses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_commit: Option<String>,
    /// Canonical repository-relative path using forward slashes.
    pub path: String,
    /// Optional 1-indexed start line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u32>,
    /// Optional 1-indexed end line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u32>,
    /// Matched token, route, header name or selector (bounded, never a secret value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_or_selector: Option<String>,
    /// Matching strategy.
    pub method: CorrelationMethod,
    /// Honest correlation confidence.
    pub confidence: CorrelationConfidence,
    /// Always `true`: static source matches never override runtime observation.
    pub unverified_by_runtime: bool,
}

/// Summary accounting returned with correlations so budget limits stay visible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationReport {
    /// Clean Git `HEAD` commit hash when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_commit: Option<String>,
    /// Number of candidate files actually inspected.
    pub files_inspected: usize,
    /// Total bytes read across inspected files.
    pub bytes_read: usize,
    /// Number of entries skipped because they escaped the repo root (symlink containment).
    pub symlinks_blocked: usize,
    /// Number of secret/credential files skipped by policy.
    pub secrets_skipped: usize,
    /// `true` when any [`CorrelationBudget`] cap halted traversal early.
    pub budget_truncated: bool,
    /// Matches keyed by `finding_id`.
    pub correlations: Vec<(String, Vec<SourceCorrelation>)>,
}

/// Errors returned when validating an authorised repository root.
#[derive(Debug, thiserror::Error)]
pub enum CorrelationError {
    /// Supplied repository root does not exist or is not a directory.
    #[error("source repository root `{path}` is missing or not a directory")]
    RootNotFound {
        /// Supplied path.
        path: String,
    },
    /// Underlying filesystem error while canonicalising the root.
    #[error("failed to inspect source repository root `{path}`: {source}")]
    Io {
        /// Supplied path.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Converts [`SourceCorrelation`] entries into ADR 0066 handoff references.
#[must_use]
pub fn to_handoff_refs(items: &[SourceCorrelation]) -> Vec<SourceCorrelationRef> {
    items
        .iter()
        .map(|item| SourceCorrelationRef {
            path: item.path.clone(),
            line_start: item.line_start,
            confidence: item.confidence.as_str().to_owned(),
            unverified_by_runtime: true,
        })
        .collect()
}

/// Correlates a slice of [`RemediationHandoff`] envelopes against a local repository root.
///
/// Leaves external verdicts, `evidence_refs` and lifecycle states untouched; callers decide
/// whether to attach the returned [`SourceCorrelationRef`] projections onto handoffs.
///
/// # Errors
///
/// Returns [`CorrelationError`] when `repo_root` cannot be resolved or is not a directory.
pub fn correlate_handoffs(
    repo_root: &Path,
    handoffs: &[RemediationHandoff],
    budget: CorrelationBudget,
) -> Result<CorrelationReport, CorrelationError> {
    let canonical_root = repo_root
        .canonicalize()
        .map_err(|source| CorrelationError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;
    if !canonical_root.is_dir() {
        return Err(CorrelationError::RootNotFound {
            path: canonical_root.display().to_string(),
        });
    }

    let repo_commit = read_git_head(&canonical_root);
    let mut scan = ScannedRepo::default();
    walk_dir(&canonical_root, &canonical_root, 0, budget, &mut scan);

    let mut correlations = Vec::with_capacity(handoffs.len());
    for handoff in handoffs {
        let matches = match_handoff(
            handoff,
            &scan.files,
            repo_commit.as_deref(),
            budget.max_matches_per_finding,
        );
        correlations.push((handoff.finding_id.0.clone(), matches));
    }

    Ok(CorrelationReport {
        repo_commit,
        files_inspected: scan.files.len(),
        bytes_read: scan.bytes_read,
        symlinks_blocked: scan.symlinks_blocked,
        secrets_skipped: scan.secrets_skipped,
        budget_truncated: scan.budget_truncated,
        correlations,
    })
}

struct ScannedFile {
    rel_path: String,
    text: String,
}

#[derive(Default)]
struct ScannedRepo {
    files: Vec<ScannedFile>,
    bytes_read: usize,
    symlinks_blocked: usize,
    secrets_skipped: usize,
    budget_truncated: bool,
}

fn is_secret_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let has_secret_ext = Path::new(file_name).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("pem")
            || ext.eq_ignore_ascii_case("key")
            || ext.eq_ignore_ascii_case("p12")
            || ext.eq_ignore_ascii_case("pfx")
    });
    lower == ".env"
        || lower.starts_with(".env.")
        || has_secret_ext
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.contains("credentials")
        || lower.contains("secret")
}

fn is_text_candidate(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        return matches!(
            name.as_str(),
            "dockerfile" | "caddyfile" | "nginx.conf" | "_headers" | "netlify.toml" | "vercel.json"
        );
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "go"
            | "rb"
            | "php"
            | "java"
            | "kt"
            | "html"
            | "htm"
            | "vue"
            | "svelte"
            | "astro"
            | "twig"
            | "hbs"
            | "toml"
            | "json"
            | "yaml"
            | "yml"
            | "conf"
            | "htaccess"
            | "xml"
            | "md"
    )
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    budget: CorrelationBudget,
    scan: &mut ScannedRepo,
) {
    if depth > budget.max_depth {
        scan.budget_truncated = true;
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if scan.files.len() >= budget.max_files || scan.bytes_read >= budget.max_total_bytes {
            scan.budget_truncated = true;
            return;
        }

        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };

        if meta.file_type().is_symlink() {
            match path.canonicalize() {
                Ok(target) if target.starts_with(root) => {
                    // Symlink resolves inside authorised root; inspect via resolved target below.
                }
                _ => {
                    scan.symlinks_blocked += 1;
                    continue;
                }
            }
        }

        let Ok(canonical) = path.canonicalize() else {
            continue;
        };
        if !canonical.starts_with(root) {
            scan.symlinks_blocked += 1;
            continue;
        }

        if canonical.is_dir() {
            if IGNORED_DIRS.contains(&file_name) {
                continue;
            }
            walk_dir(root, &canonical, depth + 1, budget, scan);
            continue;
        }

        if is_secret_filename(file_name) {
            scan.secrets_skipped += 1;
            continue;
        }
        if !is_text_candidate(&canonical) {
            continue;
        }

        read_bounded_file(root, &canonical, budget, scan);
    }
}

fn read_bounded_file(root: &Path, path: &Path, budget: CorrelationBudget, scan: &mut ScannedRepo) {
    let remaining = budget.max_total_bytes.saturating_sub(scan.bytes_read);
    let read_cap = budget.max_file_bytes.min(remaining);
    if read_cap == 0 {
        scan.budget_truncated = true;
        return;
    }
    let Ok(file) = File::open(path) else {
        return;
    };
    let mut buf = Vec::new();
    let Ok(n) = file
        .take(u64::try_from(read_cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
    else {
        return;
    };
    if n == read_cap
        && path
            .metadata()
            .is_ok_and(|m| m.len() > u64::try_from(read_cap).unwrap_or(u64::MAX))
    {
        scan.budget_truncated = true;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return;
    };
    let Ok(rel) = path.strip_prefix(root) else {
        return;
    };
    let rel_path = rel.to_string_lossy().replace('\\', "/");
    scan.bytes_read += n;
    scan.files.push(ScannedFile { rel_path, text });
}

fn read_git_head(root: &Path) -> Option<String> {
    let head = fs::read_to_string(root.join(".git/HEAD")).ok()?;
    let trimmed = head.trim();
    if let Some(reference) = trimmed.strip_prefix("ref: ") {
        let ref_path = root.join(".git").join(reference);
        if !ref_path.canonicalize().ok()?.starts_with(root) {
            return None;
        }
        let sha = fs::read_to_string(ref_path).ok()?;
        let sha = sha.trim();
        return (sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| sha.to_owned());
    }
    (trimmed.len() >= 7 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| trimmed.to_owned())
}

fn header_needle(rule_id: &str) -> Option<&'static str> {
    if rule_id.contains("csp") {
        Some("content-security-policy")
    } else if rule_id.contains("hsts") {
        Some("strict-transport-security")
    } else if rule_id.contains("x_content_type") || rule_id.contains("nosniff") {
        Some("x-content-type-options")
    } else if rule_id.contains("x_frame") || rule_id.contains("frame") {
        Some("x-frame-options")
    } else if rule_id.contains("referrer") {
        Some("referrer-policy")
    } else if rule_id.contains("permissions") {
        Some("permissions-policy")
    } else if rule_id.contains("cache") {
        Some("cache-control")
    } else {
        None
    }
}

fn template_needle(rule_id: &str) -> Option<&'static str> {
    if rule_id.contains("title") {
        Some("<title")
    } else if rule_id.contains("description") {
        Some("name=\"description\"")
    } else if rule_id.contains("lang") {
        Some("<html")
    } else if rule_id.contains("canonical") {
        Some("rel=\"canonical\"")
    } else if rule_id.contains(".h1") {
        Some("<h1")
    } else {
        None
    }
}

fn route_path(target_url: &str) -> Option<String> {
    let parsed = Url::parse(target_url).ok()?;
    let path = parsed.path();
    (path != "/" && path.len() >= 2).then(|| path.to_owned())
}

fn first_matching_line(text: &str, needle_lower: &str) -> Option<u32> {
    for (idx, line) in text.lines().enumerate() {
        if line.to_ascii_lowercase().contains(needle_lower) {
            return u32::try_from(idx + 1).ok();
        }
    }
    None
}

fn match_handoff(
    handoff: &RemediationHandoff,
    files: &[ScannedFile],
    repo_commit: Option<&str>,
    max_matches: usize,
) -> Vec<SourceCorrelation> {
    let rule = handoff.rule_id.as_str();
    let mut matches = Vec::new();

    let needles: Vec<(CorrelationMethod, CorrelationConfidence, String)> = {
        let mut list = Vec::new();
        if let Some(hdr) = header_needle(rule) {
            list.push((
                CorrelationMethod::HeaderConfigMatch,
                CorrelationConfidence::ExactMatch,
                hdr.to_owned(),
            ));
        }
        if let Some(path) = route_path(&handoff.verification_spec.target_url) {
            list.push((
                CorrelationMethod::StaticRouteMatch,
                CorrelationConfidence::HeuristicCandidate,
                path.to_ascii_lowercase(),
            ));
        }
        if let Some(tpl) = template_needle(rule) {
            list.push((
                CorrelationMethod::TemplateMarkerMatch,
                CorrelationConfidence::HeuristicCandidate,
                tpl.to_owned(),
            ));
        }
        list
    };

    for (method, confidence, needle) in needles {
        for file in files {
            if matches.len() >= max_matches {
                return matches;
            }
            if let Some(line_start) = first_matching_line(&file.text, &needle) {
                matches.push(SourceCorrelation {
                    repo_commit: repo_commit.map(str::to_owned),
                    path: file.rel_path.clone(),
                    line_start: Some(line_start),
                    line_end: Some(line_start),
                    symbol_or_selector: Some(needle.clone()),
                    method,
                    confidence,
                    unverified_by_runtime: true,
                });
            }
        }
    }

    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{EvidenceLevel, FindingCategory, FindingFingerprint, RuleId, Severity};
    use crate::investigation::evidence_version::EvidenceVersionStamp;
    use crate::remediation::{FindingLifecycleState, VerificationSpec};

    fn sample_handoff(id: &str, rule: &'static str, url: &str) -> RemediationHandoff {
        let fp = FindingFingerprint(id.to_owned());
        RemediationHandoff {
            finding_id: fp.clone(),
            rule_id: RuleId::from(rule),
            category: FindingCategory::Security,
            severity: Severity::High,
            evidence_level: EvidenceLevel::Source,
            asset_node_id: None,
            lifecycle_state: FindingLifecycleState::Open,
            evidence_refs: Vec::new(),
            evidence_stamp: EvidenceVersionStamp::default(),
            reproduction_summary: String::new(),
            verification_spec: VerificationSpec {
                target_url: url.to_owned(),
                rule_id: RuleId::from(rule),
                baseline_fingerprint: fp,
                cli_command: String::new(),
                clean_room_eligible: false,
            },
            remediation_hint: None,
            source_correlations: Vec::new(),
            bundle_ref: None,
        }
    }

    fn temp_root(label: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("nzw-src-corr-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn skips_secret_files_and_blocks_escaping_symlinks() {
        let root = temp_root("safety");
        let outside = temp_root("outside");
        fs::write(root.join(".env"), "API_KEY=supersecret\n").unwrap();
        fs::write(root.join("server.key"), "PRIVATE KEY").unwrap();
        fs::write(outside.join("escape.rs"), "Content-Security-Policy").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("escape.rs"), root.join("link.rs")).unwrap();
        fs::write(
            root.join("headers.conf"),
            "add_header Content-Security-Policy \"default-src 'self'\";\n",
        )
        .unwrap();

        let handoffs = vec![sample_handoff(
            "fp-csp",
            "sec.headers.csp",
            "https://example.org/login",
        )];
        let report = correlate_handoffs(&root, &handoffs, CorrelationBudget::default()).unwrap();

        assert_eq!(report.secrets_skipped, 2);
        #[cfg(unix)]
        assert_eq!(report.symlinks_blocked, 1);
        let matches = &report.correlations[0].1;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "headers.conf");
        assert_eq!(matches[0].line_start, Some(1));
        assert_eq!(matches[0].confidence, CorrelationConfidence::ExactMatch);
        assert!(matches[0].unverified_by_runtime);

        let refs = to_handoff_refs(matches);
        assert_eq!(refs[0].confidence, "exact_match");
        assert!(refs[0].unverified_by_runtime);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn enforces_budget_caps_and_correlates_routes_and_templates() {
        let root = temp_root("match");
        fs::create_dir_all(root.join("src/routes")).unwrap();
        fs::write(
            root.join("src/routes/pricing.ts"),
            "// handler\napp.get(\"/pricing\", renderPricing);\n",
        )
        .unwrap();
        fs::write(
            root.join("src/layout.html"),
            "<!doctype html>\n<html lang=\"en\">\n<head><title>Pricing</title></head></html>\n",
        )
        .unwrap();
        fs::write(root.join("src/extra1.ts"), "export const a = 1;\n").unwrap();

        let handoffs = vec![sample_handoff(
            "fp-1",
            "such.meta.title",
            "https://example.org/pricing",
        )];
        let full = correlate_handoffs(&root, &handoffs, CorrelationBudget::default()).unwrap();
        assert!(!full.budget_truncated);
        let found = &full.correlations[0].1;
        assert!(found.iter().any(|m| m.path == "src/routes/pricing.ts"
            && m.method == CorrelationMethod::StaticRouteMatch
            && m.line_start == Some(2)));
        assert!(found.iter().any(|m| m.path == "src/layout.html"
            && m.method == CorrelationMethod::TemplateMarkerMatch
            && m.line_start == Some(3)));

        let tight = CorrelationBudget {
            max_files: 1,
            ..CorrelationBudget::default()
        };
        let limited = correlate_handoffs(&root, &handoffs, tight).unwrap();
        assert!(limited.budget_truncated);
        assert_eq!(limited.files_inspected, 1);

        let _ = fs::remove_dir_all(&root);
    }
}
