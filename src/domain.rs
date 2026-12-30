//! Core domain types and invariants for `NetzZwergenWacht`.
//!
//! This module stays strictly free of transport, browser, persistence, and LLM
//! concerns so all layers can share validated contracts without coupling.

mod browser_observations;
pub mod browser_timeline;
pub mod cross_context_graph;
pub mod diagnostics_lifecycle;
pub mod functional_intelligence;
pub mod performance_rendering;
pub mod presentation_accessibility;
pub mod rendered_content;
pub mod security_privacy;
pub mod seo_structured_data;

use crate::brigade::DwarfId;
use schemars::JsonSchema;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use thiserror::Error;
use url::{Host, Url};

pub use self::browser_observations::AccessibilityTreeSummary;
pub use self::browser_observations::AxeEvidence;
pub use self::browser_observations::AxeViolation;
pub use self::browser_observations::BehaviouralA11yObs;
pub use self::browser_observations::BrokenImageObs;
pub use self::browser_observations::BrowserEvidence;
pub use self::browser_observations::ConsentBannerObs;
pub use self::browser_observations::ConsoleErrorEvent;
pub use self::browser_observations::CoverageSummary;
pub use self::browser_observations::CpuProfileSummary;
pub use self::browser_observations::CpuScriptSample;
pub use self::browser_observations::FailedNetworkRequest;
pub use self::browser_observations::LighthouseMetrics;
pub use self::browser_observations::MeasurementProvenance;
pub use self::browser_observations::PerformanceRuntimeObs;
pub use self::browser_observations::PrivacyStorageSummary;
pub use self::browser_observations::RenderedImageObs;
pub use self::browser_observations::ResourceCoverageEntry;
pub use self::browser_observations::ResourceTimingObs;
pub use self::browser_observations::ViewportLayoutObs;
pub use browser_timeline::*;
pub use cross_context_graph::*;
pub use diagnostics_lifecycle::*;
pub use functional_intelligence::*;
pub use performance_rendering::*;
pub use presentation_accessibility::*;
pub use rendered_content::*;
pub use security_privacy::*;
pub use seo_structured_data::*;

/// Policy governing whether private or loopback targets are permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetPolicy {
    /// Reject loopback, link-local, and private network addresses (default).
    #[default]
    PublicOnly,
    /// Permit private/loopback targets (for explicit local testing only).
    AllowPrivate,
}

/// Supported target URL schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetScheme {
    /// Unencrypted HTTP (`http://`).
    Http,
    /// TLS-encrypted HTTPS (`https://`).
    Https,
}

/// Validation errors when constructing an [`AuditTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetError {
    /// The input URL was empty or whitespace-only.
    #[error("target URL must not be empty")]
    Empty,
    /// The URL could not be parsed according to RFC 3986.
    #[error("invalid target URL: {0}")]
    InvalidUrl(String),
    /// The URL did not use `http://` or `https://`.
    #[error("target URL must use http:// or https://")]
    UnsupportedScheme,
    /// The URL contained embedded username or password credentials.
    #[error("target URL must not contain embedded credentials")]
    EmbeddedCredentials,
    /// The URL authority did not contain a valid host.
    #[error("target URL must contain a non-empty host")]
    MissingHost,
    /// The target IP address is forbidden under [`TargetPolicy::PublicOnly`].
    #[error("target IP {0} is not permitted under PublicOnly policy")]
    ForbiddenIp(IpAddr),
}

/// Validated external audit target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuditTarget {
    #[serde(serialize_with = "serialize_redacted_url_str")]
    url: String,
    scheme: TargetScheme,
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct RawAuditTarget {
    url: String,
}

impl<'de> Deserialize<'de> for AuditTarget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawAuditTarget::deserialize(deserializer)?;
        Self::parse(&raw.url, TargetPolicy::PublicOnly).map_err(serde::de::Error::custom)
    }
}

/// Deserialises an [`AuditTarget`] embedded in an already-recorded historical artefact
/// (such as [`crate::analysis::AuditReport`]).
///
/// Offline records written by an explicit `--allow-private` run legitimately contain
/// loopback or private targets; live network code must always revalidate against the
/// active [`TargetPolicy`].
pub(crate) fn deserialize_recorded_target<'de, D>(deserializer: D) -> Result<AuditTarget, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = RawAuditTarget::deserialize(deserializer)?;
    AuditTarget::parse(&raw.url, TargetPolicy::AllowPrivate).map_err(serde::de::Error::custom)
}

impl AuditTarget {
    /// Parses and validates an external HTTP(S) target URL under `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`TargetError`] if the URL is empty, malformed, uses a scheme
    /// other than `http`/`https`, contains embedded credentials, lacks a host,
    /// or resolves to a forbidden IP literal under [`TargetPolicy::PublicOnly`].
    pub fn parse(raw: &str, policy: TargetPolicy) -> Result<Self, TargetError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(TargetError::Empty);
        }

        let parsed = Url::parse(trimmed).map_err(|e| TargetError::InvalidUrl(e.to_string()))?;

        let scheme = match parsed.scheme() {
            "http" => TargetScheme::Http,
            "https" => TargetScheme::Https,
            _ => return Err(TargetError::UnsupportedScheme),
        };

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TargetError::EmbeddedCredentials);
        }

        let host = match parsed.host() {
            Some(Host::Domain(domain)) if !domain.is_empty() => domain.to_ascii_lowercase(),
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                if policy == TargetPolicy::PublicOnly && is_forbidden_ip(ip) {
                    return Err(TargetError::ForbiddenIp(ip));
                }
                v4.to_string()
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                if policy == TargetPolicy::PublicOnly && is_forbidden_ip(ip) {
                    return Err(TargetError::ForbiddenIp(ip));
                }
                format!("[{v6}]")
            }
            _ => return Err(TargetError::MissingHost),
        };

        let port = parsed.port_or_known_default().unwrap_or(match scheme {
            TargetScheme::Http => 80,
            TargetScheme::Https => 443,
        });

        Ok(Self {
            url: parsed.into(),
            scheme,
            host,
            port,
        })
    }

    /// Returns the canonicalised URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// Returns the validated URL scheme.
    #[must_use]
    pub const fn scheme(&self) -> TargetScheme {
        self.scheme
    }

    /// Returns the normalised target host (lowercased domain or IP literal).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective target port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// Complete web origin `(scheme, host, effective_port)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Origin {
    /// Scheme (`http` or `https`).
    pub scheme: TargetScheme,
    /// Normalised host.
    pub host: String,
    /// Effective port (e.g. `80`, `443`, `8443`).
    pub port: u16,
}

impl Origin {
    /// Extracts the [`Origin`] of a validated [`AuditTarget`].
    #[must_use]
    pub fn from_target(target: &AuditTarget) -> Self {
        Self {
            scheme: target.scheme(),
            host: target.host().to_owned(),
            port: target.port(),
        }
    }

    /// Returns a canonical `scheme://host:port` string representation.
    #[must_use]
    pub fn canonical_string(&self) -> String {
        let scheme = match self.scheme {
            TargetScheme::Http => "http",
            TargetScheme::Https => "https",
        };
        format!("{scheme}://{}:{}", self.host, self.port)
    }
}

/// Explicit investigation scope enforcing origin, additional origins, and SSRF policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvestigationScope {
    /// Primary authorised origin.
    pub primary_origin: Origin,
    /// Explicitly authorised additional origins.
    #[serde(default)]
    pub additional_origins: Vec<Origin>,
    /// Network SSRF policy.
    pub policy: TargetPolicy,
    /// Whether third-party subresource requests are allowed during browser runs.
    pub allow_third_party_subresources: bool,
}

impl InvestigationScope {
    /// Builds a strict single-origin scope for `target`.
    #[must_use]
    pub fn for_target(target: &AuditTarget, policy: TargetPolicy) -> Self {
        Self {
            primary_origin: Origin::from_target(target),
            additional_origins: Vec::new(),
            policy,
            allow_third_party_subresources: true,
        }
    }

    /// Returns `true` if `candidate` matches `primary_origin` or an explicitly
    /// authorised additional origin.
    #[must_use]
    pub fn permits_target(&self, candidate: &AuditTarget) -> bool {
        let origin = Origin::from_target(candidate);
        origin == self.primary_origin || self.additional_origins.contains(&origin)
    }
}

/// Returns `true` if `ip` belongs to a loopback, private, link-local,
/// unspecified, CGNAT, or multicast range that must be blocked for SSRF defence.
#[must_use]
pub const fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

const fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        // "This network" 0.0.0.0/8
        || octets[0] == 0
        // CGNAT 100.64.0.0/10
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // IETF Protocol Assignments 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // Benchmarking 198.18.0.0/15
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        // Reserved / future use 240.0.0.0/4
        || octets[0] >= 240
}

const fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique local addresses fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Deprecated site-local fec0::/10
        || (segs[0] & 0xffc0) == 0xfec0
        // NAT64 well-known prefix 64:ff9b::/96
        || (segs[0] == 0x0064
            && segs[1] == 0xff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0)
        // Local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1)
        // 6to4 2002::/16
        || segs[0] == 0x2002
        // Teredo 2001:0000::/32 (may embed arbitrary IPv4 endpoints)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
}

/// Explicit resource bounds governing an audit run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionBudget {
    /// End-to-end deadline for the entire audit collection stage (including DNS and redirects).
    pub audit_timeout: Duration,
    /// Per-request HTTP timeout.
    pub http_timeout: Duration,
    /// Maximum number of HTTP redirects to follow.
    pub max_redirects: usize,
    /// Maximum response payload size in bytes.
    pub max_response_bytes: usize,
    /// Maximum concurrent collection tasks.
    pub max_concurrency: usize,
}

impl ExecutionBudget {
    /// Maximum allowed end-to-end audit timeout in seconds.
    pub const MAX_AUDIT_TIMEOUT_SECS: u64 = 3_600;
    /// Maximum allowed per-request HTTP timeout in seconds.
    pub const MAX_HTTP_TIMEOUT_SECS: u64 = 3_600;
    /// Maximum allowed HTTP redirect hops.
    pub const MAX_REDIRECTS: usize = 100;
    /// Maximum allowed single HTTP response payload size in bytes (100 MiB).
    pub const MAX_RESPONSE_BYTES: usize = 100 * 1024 * 1024;
    /// Maximum allowed concurrent collection tasks.
    pub const MAX_CONCURRENCY: usize = 64;
}

impl Default for ExecutionBudget {
    fn default() -> Self {
        Self {
            audit_timeout: Duration::from_secs(60),
            http_timeout: Duration::from_secs(30),
            max_redirects: 5,
            max_response_bytes: 10 * 1024 * 1024, // 10 MiB
            max_concurrency: 4,
        }
    }
}

/// Strongly typed rule identifier, for example `sec.headers.csp`.
///
/// Identifiers declared as `&'static str` constants are stored without allocation. The field is
/// private so every identifier enters through [`RuleId::new`], which is the one place a format
/// check can be added. Serialised form is the plain string.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct RuleId(std::borrow::Cow<'static, str>);

impl RuleId {
    /// Wraps `id`. Pass a `&'static str` constant to avoid allocating.
    #[must_use]
    pub fn new(id: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self(id.into())
    }

    /// The identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&'static str> for RuleId {
    fn from(id: &'static str) -> Self {
        Self::new(id)
    }
}

impl From<String> for RuleId {
    fn from(id: String) -> Self {
        Self::new(id)
    }
}

impl PartialEq<str> for RuleId {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for RuleId {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Stable cross-run finding fingerprint for regression tracking.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingFingerprint(pub String);

impl FindingFingerprint {
    /// Computes a deterministic 64-bit FNV-1a hex fingerprint for a finding.
    #[must_use]
    pub fn compute(host: &str, rule_id: &RuleId, subject_detail: &str) -> Self {
        const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0100_0000_01b3;

        let mut hash = FNV_OFFSET_BASIS;
        for part in [
            host.as_bytes(),
            b"|",
            rule_id.as_str().as_bytes(),
            b"|",
            subject_detail.as_bytes(),
        ] {
            for &byte in part {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(FNV_PRIME);
            }
        }
        Self(format!("{hash:016x}"))
    }
}

/// Evidence capability level required or used by an observation or rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLevel {
    /// Level 1: HTTP responses and original HTML without JavaScript execution.
    Source,
    /// Level 2: Browser-rendered DOM, computed styles, accessibility tree, and layout.
    Rendered,
    /// Level 3: Controlled browser interaction, keyboard navigation, and focus management.
    Behavioural,
}

/// Epistemic classification of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Verified by an exact deterministic rule over captured evidence.
    Deterministic,
    /// Pattern or threshold indicator with documented assumptions.
    Heuristic,
    /// Cross-domain correlation inferred from multiple findings.
    Inferred,
    /// Optional LLM-generated synthesis; never authoritative.
    AiInterpretation,
}

/// Logical audit domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    /// HTTP status, redirects, and endpoint reliability.
    Reliability,
    /// Transport security, headers, cookies, and authorised security checks.
    Security,
    /// Load timing, Core Web Vitals, and resource efficiency.
    Performance,
    /// Semantic HTML, heading hierarchy, and document integrity.
    Semantics,
    /// Machine-verifiable accessibility checks (never proof of legal compliance).
    Accessibility,
    /// Search metadata, structured data, and crawl directives.
    Seo,
    /// Text structure, readability metrics, and freshness signals.
    Content,
    /// Layout overflow, broken assets, and responsive integrity.
    Visual,
    /// Browser runtime, console errors, and failed subresource requests.
    Browser,
}

pub use nzw_contracts::finding::{Confidence, Severity};

/// Explicit outcome counts aggregated across [`CheckStatus`] items.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckTally {
    /// Checks that passed.
    pub passed: usize,
    /// Checks that failed.
    pub failed: usize,
    /// Checks skipped because preconditions did not apply.
    pub skipped: usize,
    /// Checks whose required evidence was unavailable.
    pub unavailable: usize,
}

impl CheckTally {
    /// Checks that were actually evaluated (`passed + failed`).
    #[must_use]
    pub const fn evaluated(self) -> usize {
        self.passed + self.failed
    }

    /// Total checks across all four states.
    #[must_use]
    pub const fn total(self) -> usize {
        self.passed + self.failed + self.skipped + self.unavailable
    }
}

impl<'a> FromIterator<&'a CheckStatus> for CheckTally {
    fn from_iter<I: IntoIterator<Item = &'a CheckStatus>>(iter: I) -> Self {
        let mut tally = Self::default();
        for status in iter {
            match status {
                CheckStatus::Passed { .. } => tally.passed += 1,
                CheckStatus::Failed { .. } => tally.failed += 1,
                CheckStatus::Skipped { .. } => tally.skipped += 1,
                CheckStatus::Unavailable { .. } => tally.unavailable += 1,
            }
        }
        tally
    }
}

/// Typed measurement unit preventing stringly-typed unit drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementUnit {
    /// Duration in milliseconds.
    Milliseconds,
    /// Size in bytes.
    Bytes,
    /// Dimensionless integer count.
    Count,
}

/// Explicit representation of a measurement that never conflates failure with zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Measurement<T> {
    /// Successfully captured measurement with explicit unit.
    Measured {
        /// Measured value.
        value: T,
        /// Typed measurement unit.
        unit: MeasurementUnit,
    },
    /// Measurement could not be obtained (for example missing tool or unsupported target).
    Unavailable {
        /// Human-readable explanation of why the measurement was unavailable.
        reason: String,
    },
    /// Measurement collection attempted and failed.
    Failed {
        /// Error description.
        error: String,
    },
    /// Measurement was intentionally skipped (for example disabled by budget or policy).
    Skipped {
        /// Reason the check was skipped.
        reason: String,
    },
}

/// Typed source location within an [`EvidenceSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    /// Final HTTP status code.
    HttpStatus,
    /// Final resolved URL after redirects.
    HttpFinalUrl,
    /// HTTP redirect chain.
    HttpRedirectChain,
    /// HTTP response headers.
    HttpHeaders,
    /// HTTP exchange timing measurement.
    HttpTiming,
    /// Raw or parsed HTTP response body / HTML document.
    HttpBody,
    /// TLS peer certificate metadata.
    TlsCertificate,
    /// Headless browser runtime events (console, failed requests).
    BrowserRuntime,
    /// Lighthouse performance report.
    LighthouseReport,
    /// axe-core rendered accessibility report.
    AxeReport,
    /// Browser viewport layout and visual asset observations.
    VisualLayout,
    /// Request of an access control probe. It is kept in the probe report, not in a snapshot.
    ProbeExchange,
}

/// Bounded `cargo`-style source excerpt pinpointing observed evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceExcerpt {
    /// Location label (for example the audited URL or header source).
    #[serde(serialize_with = "serialize_redacted_url_str")]
    pub location: String,
    /// 1-based line number within the captured source, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-based column number within the captured source, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Compact single-line source excerpt to display.
    pub snippet: String,
    /// 0-based character start offset within `snippet` for caret underlining.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_start: Option<usize>,
    /// Character length of the caret underline within `snippet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_len: Option<usize>,
    /// Concise annotation placed beside the caret underline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional concise remediation hint (`= help: ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

/// Reference linking a finding back to an artefact inside an [`EvidenceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceRef {
    /// Typed source within the snapshot.
    pub source: EvidenceSource,
    /// Specific observed detail or excerpt.
    pub detail: String,
    /// Optional bounded `cargo`-style source excerpt for diagnostic display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<EvidenceExcerpt>,
}

impl EvidenceRef {
    /// Constructs a new [`EvidenceRef`] without an attached source excerpt.
    #[must_use]
    pub fn new(source: EvidenceSource, detail: impl Into<String>) -> Self {
        Self {
            source,
            detail: detail.into(),
            excerpt: None,
        }
    }

    /// Attaches a bounded [`EvidenceExcerpt`] to this reference.
    #[must_use]
    pub fn with_excerpt(mut self, excerpt: EvidenceExcerpt) -> Self {
        self.excerpt = Some(excerpt);
        self
    }
}

/// Normalised audit finding emitted by a deterministic or heuristic analyser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Stable cross-run fingerprint for regression diffing.
    #[serde(default)]
    pub fingerprint: FindingFingerprint,
    /// Stable rule identifier (for example `netz.http.status_error`).
    pub rule_id: RuleId,
    /// Audit domain category.
    pub category: FindingCategory,
    /// Evidence capability level used to produce this finding.
    pub evidence_level: EvidenceLevel,
    /// Epistemic classification.
    pub kind: FindingKind,
    /// Impact severity.
    pub severity: Severity,
    /// Confidence in the finding.
    pub confidence: Confidence,
    /// Concise human-readable title.
    pub title: String,
    /// Detailed explanation grounded in observed facts.
    pub summary: String,
    /// Traceability references into [`EvidenceSnapshot`].
    pub evidence_refs: Vec<EvidenceRef>,
    /// Optional actionable remediation guidance.
    pub remediation: Option<String>,
}

/// Execution status of an individual rule or check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CheckStatus {
    /// Check ran against valid evidence and passed.
    Passed {
        /// Rule identifier.
        rule_id: RuleId,
        /// Evidence level evaluated.
        evidence_level: EvidenceLevel,
    },
    /// Check ran against valid evidence and emitted one or more findings.
    Failed {
        /// Rule identifier.
        rule_id: RuleId,
        /// Evidence level evaluated.
        evidence_level: EvidenceLevel,
    },
    /// Check was skipped because required evidence was absent or disabled.
    Skipped {
        /// Rule identifier.
        rule_id: RuleId,
        /// Evidence level required.
        evidence_level: EvidenceLevel,
        /// Reason the check was skipped.
        reason: String,
    },
    /// Check could not be evaluated due to missing capability or tool.
    Unavailable {
        /// Rule identifier.
        rule_id: RuleId,
        /// Evidence level required.
        evidence_level: EvidenceLevel,
        /// Reason the check was unavailable.
        reason: String,
    },
}

impl CheckStatus {
    /// The rule ran against valid evidence and found nothing to report.
    #[must_use]
    pub fn passed(rule_id: impl Into<RuleId>, evidence_level: EvidenceLevel) -> Self {
        Self::Passed {
            rule_id: rule_id.into(),
            evidence_level,
        }
    }

    /// The rule ran against valid evidence and emitted at least one finding.
    #[must_use]
    pub fn failed(rule_id: impl Into<RuleId>, evidence_level: EvidenceLevel) -> Self {
        Self::Failed {
            rule_id: rule_id.into(),
            evidence_level,
        }
    }

    /// The rule did not run because required evidence was absent or disabled.
    #[must_use]
    pub fn skipped(
        rule_id: impl Into<RuleId>,
        evidence_level: EvidenceLevel,
        reason: impl Into<String>,
    ) -> Self {
        Self::Skipped {
            rule_id: rule_id.into(),
            evidence_level,
            reason: reason.into(),
        }
    }

    /// The rule could not run because a capability or external tool was missing.
    #[must_use]
    pub fn unavailable(
        rule_id: impl Into<RuleId>,
        evidence_level: EvidenceLevel,
        reason: impl Into<String>,
    ) -> Self {
        Self::Unavailable {
            rule_id: rule_id.into(),
            evidence_level,
            reason: reason.into(),
        }
    }
}

/// Output produced by a single Zwerg analyser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AnalyserResult {
    /// Stable dwarf identifier.
    pub dwarf_id: DwarfId,
    /// Normalised findings produced by this analyser.
    pub findings: Vec<Finding>,
    /// Per-rule execution statuses.
    pub checks: Vec<CheckStatus>,
}

impl AnalyserResult {
    /// Rule identifiers that emitted a finding but recorded no executed check.
    ///
    /// A finding needs a `Passed` or `Failed` status for its rule, otherwise the check tally
    /// would claim the rule was skipped or never ran while it was reporting. `Passed` is
    /// legitimate for informational inventories (for example `str.tech.inventory`), which
    /// observe facts rather than defects.
    #[must_use]
    pub fn findings_without_executed_check(&self) -> Vec<&RuleId> {
        let mut missing: Vec<&RuleId> = self
            .findings
            .iter()
            .map(|finding| &finding.rule_id)
            .filter(|rule_id| {
                !self.checks.iter().any(|check| {
                    matches!(
                        check,
                        CheckStatus::Passed { rule_id: id, .. }
                            | CheckStatus::Failed { rule_id: id, .. }
                        if id == *rule_id
                    )
                })
            })
            .collect();
        missing.sort();
        missing.dedup();
        missing
    }
}

/// Single HTTP header observed in a response (name lowercased).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
pub struct HttpHeader {
    /// Lowercased header name.
    pub name: String,
    /// Raw header value (lossy UTF-8 if non-ASCII). Cookie values are redacted on write.
    pub value: String,
}

impl Serialize for HttpHeader {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("HttpHeader", 2)?;
        state.serialize_field("name", &self.name)?;
        if self.name.eq_ignore_ascii_case("set-cookie") {
            state.serialize_field("value", &redact_set_cookie_value(&self.value))?;
        } else {
            state.serialize_field("value", &self.value)?;
        }
        state.end()
    }
}

/// Replaces only the cookie value in a `Set-Cookie` header line, keeping its name and attributes.
#[must_use]
pub fn redact_set_cookie_value(raw: &str) -> String {
    let Some((name_part, attrs)) = raw.split_once(';') else {
        let name = raw.split('=').next().unwrap_or("cookie").trim();
        return format!("{name}=<redacted>");
    };
    let name = name_part.split('=').next().unwrap_or("cookie").trim();
    format!("{name}=<redacted>;{attrs}")
}

/// Whether a query parameter name typically carries credentials or session tokens.
#[must_use]
pub fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let exact = [
        "token",
        "auth",
        "secret",
        "key",
        "sig",
        "code",
        "sid",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "access_token",
        "id_token",
        "refresh_token",
        "csrf",
        "jwt",
        "credential",
        "session",
        "session_id",
        "signature",
    ];
    exact.contains(&lower.as_str())
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
}

/// Redacts sensitive query values and removes URL fragments for persisted evidence and views.
#[must_use]
pub fn redacted_url(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw) {
        parsed.set_fragment(None);
        if let Some(query) = parsed.query() {
            let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .map(|(k, v)| {
                    if is_sensitive_query_key(&k) {
                        (k, "redacted".to_owned())
                    } else {
                        (k, v)
                    }
                })
                .collect();
            if pairs.iter().any(|(_, v)| v == "redacted") {
                parsed
                    .query_pairs_mut()
                    .clear()
                    .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            }
        }
        return parsed.to_string();
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.split(['?', '#']).next().unwrap_or(raw).to_owned()
    } else {
        raw.to_owned()
    }
}

pub(crate) fn serialize_redacted_url_str<S>(value: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&redacted_url(value))
}

/// Single redirect hop followed during HTTP collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RedirectHop {
    /// URL requested in this hop.
    #[serde(serialize_with = "serialize_redacted_url_str")]
    pub from_url: String,
    /// HTTP redirect status code (for example `301`, `302`).
    pub status_code: u16,
    /// Resolved target URL from the `Location` header.
    #[serde(serialize_with = "serialize_redacted_url_str")]
    pub to_url: String,
}

/// Evidence captured from a single bounded HTTP collection pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpEvidence {
    /// Final URL after following allowed redirects.
    #[serde(serialize_with = "serialize_redacted_url_str")]
    pub final_url: String,
    /// HTTP status code of the final response.
    pub status_code: u16,
    /// Ordered redirect chain followed before the final response.
    pub redirect_chain: Vec<RedirectHop>,
    /// Response headers from the final response.
    pub headers: Vec<HttpHeader>,
    /// Total elapsed wall-clock time for the HTTP exchange.
    pub elapsed_ms: Measurement<u64>,
    /// Captured response body bytes count.
    pub body_bytes: usize,
    /// Whether the body was truncated at `ExecutionBudget::max_response_bytes`.
    pub body_truncated: bool,
    /// Lossy UTF-8 body text in memory; never serialised into persisted reports (ADR 0021, ADR 0028).
    #[serde(default, skip_serializing)]
    pub body_text: String,
}

impl HttpEvidence {
    /// Returns body text when its content was retained alongside this evidence.
    ///
    /// Persisted reports omit `body_text`; an empty `body_text` with positive `body_bytes` therefore
    /// means "content not retained", never "empty body measured" (ADR 0021 point 2).
    #[must_use]
    pub fn retained_body_text(&self) -> Option<&str> {
        if self.body_text.is_empty() && self.body_bytes > 0 {
            None
        } else {
            Some(&self.body_text)
        }
    }

    /// Returns all header values matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|h| h.name == needle)
            .map(|h| h.value.as_str())
            .collect()
    }

    /// Returns the first header value matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn first_header_value(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|h| h.name == needle)
            .map(|h| h.value.as_str())
    }

    /// Parses advertised ALPN protocol tokens from `Alt-Svc` headers (for example `"h3"`, `"h2"`).
    #[must_use]
    pub fn alt_svc_protocols(&self) -> Vec<String> {
        let mut protocols = Vec::new();
        for raw in self.header_values("alt-svc") {
            for entry in raw.split(',') {
                if let Some((proto, _)) = entry.trim().split_once('=') {
                    let clean = proto.trim();
                    if !clean.is_empty() && !protocols.iter().any(|p| p == clean) {
                        protocols.push(clean.to_owned());
                    }
                }
            }
        }
        protocols
    }

    /// Returns `true` when `Alt-Svc` advertises HTTP/3 (`h3` or `h3-*`).
    #[must_use]
    pub fn supports_http3_alt_svc(&self) -> bool {
        self.alt_svc_protocols()
            .iter()
            .any(|p| p == "h3" || p.starts_with("h3-"))
    }
}

/// Typed classification of HTTP/TLS transport errors for deterministic diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransportErrorKind {
    /// DNS resolution failure.
    DnsFailure,
    /// TCP connection refused.
    ConnectionRefused,
    /// Request or connect timeout exceeded.
    Timeout,
    /// TLS handshake failure without a more specific certificate cause.
    TlsHandshake,
    /// Peer X.509 certificate is expired or not yet valid.
    CertificateExpired,
    /// Peer X.509 certificate is self-signed.
    CertificateSelfSigned,
    /// Peer X.509 certificate SAN does not match the requested hostname.
    CertificateHostnameMismatch,
    /// Peer X.509 certificate chain is not trusted by root store.
    CertificateUntrusted,
    /// Redirect limit exceeded.
    RedirectLimit,
    /// Unclassified transport failure.
    Other,
}

impl TransportErrorKind {
    /// Stable `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsFailure => "dns_failure",
            Self::ConnectionRefused => "connection_refused",
            Self::Timeout => "timeout",
            Self::TlsHandshake => "tls_handshake",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateSelfSigned => "certificate_self_signed",
            Self::CertificateHostnameMismatch => "certificate_hostname_mismatch",
            Self::CertificateUntrusted => "certificate_untrusted",
            Self::RedirectLimit => "redirect_limit",
            Self::Other => "other",
        }
    }
}

/// Classifies a transport/TLS error message into a typed [`TransportErrorKind`].
#[must_use]
pub fn classify_transport_error_message(message: &str) -> TransportErrorKind {
    let lower = message.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        return TransportErrorKind::Timeout;
    }
    if lower.contains("dns") || lower.contains("failed to lookup address") {
        return TransportErrorKind::DnsFailure;
    }
    if lower.contains("connection refused") {
        return TransportErrorKind::ConnectionRefused;
    }
    if lower.contains("expired") || lower.contains("not yet valid") {
        return TransportErrorKind::CertificateExpired;
    }
    if lower.contains("self signed") || lower.contains("self-signed") {
        return TransportErrorKind::CertificateSelfSigned;
    }
    if lower.contains("not valid for name") || lower.contains("hostname") {
        return TransportErrorKind::CertificateHostnameMismatch;
    }
    if lower.contains("unknown issuer") || lower.contains("invalid peer certificate") {
        return TransportErrorKind::CertificateUntrusted;
    }
    if lower.contains("tls") || lower.contains("handshake") || lower.contains("certificate") {
        return TransportErrorKind::TlsHandshake;
    }
    if lower.contains("redirect") {
        return TransportErrorKind::RedirectLimit;
    }
    TransportErrorKind::Other
}

/// Result of a DNS CAA lookup for the audited hostname.
///
/// The variants separate "no records were published" from "the lookup did not
/// produce a usable answer". Only [`CaaLookupOutcome::RecordsObserved`] and
/// [`CaaLookupOutcome::NoRecordsObserved`] are successful observations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaaLookupOutcome {
    /// No lookup was performed, for example because external DNS is disabled.
    #[default]
    NotAttempted,
    /// The resolver answered with one or more CAA records.
    RecordsObserved,
    /// The resolver answered successfully and no direct CAA records were observed for the queried hostname.
    NoRecordsObserved,
    /// The resolver reported that the name does not exist.
    NameDoesNotExist,
    /// The resolver reported a server-side failure.
    ServerFailure,
    /// The resolver refused the query.
    Refused,
    /// The query exceeded its time budget.
    Timeout,
    /// The resolver response could not be parsed or was not a DNS answer.
    InvalidResponse,
    /// The configured resolver cannot be used for this host.
    Unsupported,
    /// Target policy or resolver policy blocked the lookup.
    PolicyBlocked,
}

/// Rendered SEO/indexability signals captured from the live browser DOM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RenderedSeoSignals {
    /// Trimmed `document.title`, if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Trimmed text of the first `<h1>`, if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h1: Option<String>,
    /// Resolved `<link rel="canonical">` `href`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    /// Trimmed `<meta name="robots">` `content`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_robots: Option<String>,
}

/// TLS peer certificate evidence extracted from the `rustls` handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsEvidence {
    /// Subject distinguished name of the leaf certificate.
    pub subject: String,
    /// Issuer distinguished name of the leaf certificate.
    pub issuer: String,
    /// Certificate `notBefore` timestamp in seconds since the Unix epoch, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_unix_secs: Option<i64>,
    /// Certificate `notAfter` timestamp in seconds since the Unix epoch.
    pub not_after_unix_secs: i64,
    /// Signed days remaining until expiry (negative when already expired).
    pub days_until_expiry: i64,
    /// Bounded sample of Subject Alternative Name (SAN) DNS entries (up to 32).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub san_entries: Vec<String>,
    /// Public key algorithm OID or name (`id-ecPublicKey`, `rsaEncryption`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_algorithm: Option<String>,
    /// Signature algorithm OID or name (`ecdsa-with-SHA256`, `sha256WithRSAEncryption`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    /// Whether the certificate is self-signed (`subject == issuer`).
    #[serde(default)]
    pub self_signed: bool,
    /// DNS CAA records discovered for the target host/domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa_records: Vec<String>,
    /// Whether DNS CAA lookup was attempted and succeeded.
    #[serde(default)]
    pub caa_query_succeeded: bool,
    /// Explicit outcome of the DNS CAA lookup, including failure and policy states.
    #[serde(default)]
    pub caa_lookup_outcome: CaaLookupOutcome,
    /// Configured DNS-over-HTTPS endpoint used for the CAA lookup, when attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caa_doh_endpoint: Option<String>,
    /// Negotiated TLS protocol version (for example `"TLSv1.3"` or `"TLSv1.2"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Negotiated TLS cipher suite name (for example `"TLS_AES_128_GCM_SHA256"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_cipher: Option<String>,
    /// DNS resolution latency in milliseconds for the target host lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_elapsed_ms: Option<u64>,
    /// Whether a full TLS handshake completed (`false` for `ServerHello`-only probes).
    #[serde(default)]
    pub handshake_completed: bool,
    /// Provenance of the protocol/cipher observation (for example
    /// `"independent_tcp_server_hello_probe"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_provenance: Option<String>,
}

/// Outcome of an individual collector stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CollectorOutcome<T> {
    /// Collection completed within budget.
    Captured {
        /// Captured artefact.
        data: T,
    },
    /// Collection partially succeeded (for example payload truncated at budget cap).
    Partial {
        /// Partially captured artefact.
        data: T,
        /// Warnings explaining what was truncated or degraded.
        warnings: Vec<String>,
    },
    /// Collection failed after the instrument started; downstream analysers must treat evidence as absent.
    Failed {
        /// Failure reason.
        error: String,
    },
    /// Required instrument, binary, or runtime capability is unavailable, so acquisition could not run.
    Unavailable {
        /// Why the required capability is unavailable.
        reason: String,
    },
    /// Collection was skipped by configuration, policy, or execution budget.
    Skipped {
        /// Reason collection was skipped.
        reason: String,
    },
}

impl<T> Default for CollectorOutcome<T> {
    fn default() -> Self {
        Self::Skipped {
            reason: "not collected".to_owned(),
        }
    }
}

/// Outcome class of a collector, without its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    /// Evidence was captured completely.
    Captured,
    /// Evidence was captured with warnings.
    Partial,
    /// Collection failed after execution started.
    Failed,
    /// Required instrument or capability was unavailable.
    Unavailable,
    /// Collection was skipped by policy, operator choice, or budget.
    Skipped,
}

impl CollectorState {
    /// Stable lower-case label, identical to the serialised form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Captured => "captured",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
            Self::Skipped => "skipped",
        }
    }
}

impl std::fmt::Display for CollectorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<T> CollectorOutcome<T> {
    /// Returns a compact `(state, detail)` summary without cloning the payload.
    #[must_use]
    pub fn status_summary(&self) -> (CollectorState, Option<String>) {
        match self {
            Self::Captured { .. } => (CollectorState::Captured, None),
            Self::Partial { warnings, .. } => (CollectorState::Partial, Some(warnings.join("; "))),
            Self::Failed { error } => (CollectorState::Failed, Some(error.clone())),
            Self::Unavailable { reason } => (CollectorState::Unavailable, Some(reason.clone())),
            Self::Skipped { reason } => (CollectorState::Skipped, Some(reason.clone())),
        }
    }
}

/// Classification of a single third-party link reachability outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalLinkStatus {
    /// Final response was 2xx.
    Success,
    /// Final response was 3xx after the redirect limit was honoured.
    Redirect,
    /// Final response was 4xx.
    ClientError,
    /// Final response was 5xx.
    ServerError,
    /// The request exceeded the per-request timeout.
    Timeout,
    /// DNS, TLS, connection, or other transport failure.
    Error,
}

/// One observed third-party link reachability check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalLinkCheck {
    /// Checked absolute URL (fragment stripped).
    pub url: String,
    /// Classified outcome.
    pub status: ExternalLinkStatus,
    /// Final HTTP status code, when a response was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Bounded failure detail (never includes request payload content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Bounded reachability evidence for external links found on the audited page.
///
/// This is third-party evidence: it records what the auditor observed when
/// contacting other hosts, never a property of the target origin itself.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ExternalLinksEvidence {
    /// Origin host the checked links were considered external to.
    pub origin_host: String,
    /// External links offered by the page (before per-host and global caps).
    pub offered: usize,
    /// Reachability checks retained (bounded by the collector cap).
    pub checks: Vec<ExternalLinkCheck>,
    /// Links refused because their scheme was not `http(s)`.
    pub refused_untrusted: usize,
    /// Whether candidate links remained after the global check cap was reached.
    pub checks_truncated: bool,
}

/// User-agent profile used for bounded same-origin response comparison (ADR 0035).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserAgentProfile {
    /// Default `NetzZwergenWacht` auditor user-agent.
    Default,
    /// Desktop Chromium browser user-agent.
    DesktopBrowser,
    /// Mobile Safari browser user-agent.
    MobileBrowser,
    /// Search engine crawler user-agent.
    SearchCrawler,
    /// AI agent / LLM crawler user-agent.
    AiAgent,
}

/// Comparison result for one [`UserAgentProfile`] fetch against a baseline profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserAgentComparison {
    /// Profile tested.
    pub profile: UserAgentProfile,
    /// Observed HTTP status code (`None` if request failed).
    pub status_code: Option<u16>,
    /// Captured body byte count.
    pub body_bytes: usize,
    /// Primary-content `SimHash`, if sufficient text was captured.
    pub main_simhash: Option<u64>,
    /// Whether this profile received a 401/403/406/429 refusal.
    pub blocked_or_refused: bool,
    /// Whether this profile diverged materially from the baseline response.
    pub cloaking_suspected: bool,
}

/// Immutable snapshot of all collected evidence for a single target audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceSnapshot {
    /// Validated audit target.
    pub target: AuditTarget,
    /// Capture timestamp in seconds since the Unix epoch.
    pub captured_at_unix_secs: u64,
    /// HTTP collection outcome.
    pub http: CollectorOutcome<HttpEvidence>,
    /// TLS certificate collection outcome.
    pub tls: CollectorOutcome<TlsEvidence>,
    /// Level 2 browser runtime and visual layout outcome.
    #[serde(default)]
    pub browser: CollectorOutcome<BrowserEvidence>,
    /// Level 2 Lighthouse performance outcome.
    #[serde(default)]
    pub lighthouse: CollectorOutcome<LighthouseMetrics>,
    /// Level 2 axe-core accessibility outcome.
    #[serde(default)]
    pub axe: CollectorOutcome<AxeEvidence>,
    /// Optional, policy-gated third-party external link reachability checks.
    #[serde(default)]
    pub external_links: CollectorOutcome<ExternalLinksEvidence>,
    /// Optional, bounded same-origin user-agent comparison captures (ADR 0035).
    #[serde(default)]
    pub user_agent_comparisons: CollectorOutcome<Vec<UserAgentComparison>>,
}

#[cfg(test)]
mod tests;
