//! The probe file: the scope an operator permits and the intent they declare.
//!
//! Everything here is checked before the first request. A [`ProbePlan`] can only hold requests to
//! its own origin and below its own path prefixes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::domain::{AuditTarget, Origin, TargetError, TargetPolicy, TargetScheme};

/// Headers that would change where a request goes or how it is framed, not who makes it.
const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Name of an identity in a probe file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct IdentityName(String);

impl IdentityName {
    /// Accepts a name of ASCII letters, digits, `-` and `_`, so it is safe to print anywhere.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::InvalidName`] for anything else.
    pub fn new(name: &str) -> Result<Self, PlanError> {
        checked_name(name).map(Self)
    }
}

impl fmt::Display for IdentityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn checked_name(name: &str) -> Result<String, PlanError> {
    let valid = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(name.to_owned())
    } else {
        Err(PlanError::InvalidName)
    }
}

/// Why a probe file or its credentials were refused.
///
/// No message repeats a value from the file that could be a credential pasted into the wrong place.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// The file is not TOML of the expected shape.
    #[error("the probe file is not valid{}: {message}", .line.map_or_default(|n| format!(" at line {n}")))]
    Syntax {
        /// 1-based line of the problem, when known.
        line: Option<usize>,
        /// Parser message, or a general one when the message quotes the file.
        message: String,
    },
    /// A probe or identity name has unsupported characters or length.
    #[error("names of probes and identities need 1 to 64 ASCII letters, digits, `-` or `_`")]
    InvalidName,
    /// The origin is not an acceptable target.
    #[error("the origin in scope is refused: {0}")]
    Origin(TargetError),
    /// The origin holds more than scheme, host and port.
    #[error("the origin in scope must be only a scheme, a host and an optional port")]
    OriginHasPath,
    /// Credentials would travel unencrypted to a public address.
    #[error("an `http` origin sends credentials unencrypted and needs `--allow-private`")]
    Unencrypted,
    /// The scope permits no path.
    #[error("the scope needs at least one path prefix, and each must start with `/`")]
    PathPrefixes,
    /// The file has nothing to run, which must not look like a pass.
    #[error("the file defines no probes")]
    NoProbes,
    /// Two probes share an identifier.
    #[error("the probe `{0}` is defined twice")]
    DuplicateProbe(String),
    /// The header cannot carry an identity.
    #[error("the header of identity `{0}` is invalid or not allowed")]
    Header(IdentityName),
    /// A probe names an identity the file does not define.
    #[error("probe `{0}` names an identity that is not defined")]
    UnknownIdentity(String),
    /// Owner and other are the same identity.
    #[error("probe `{0}` uses the same identity as owner and other")]
    SameIdentity(String),
    /// The markers cannot tell the two resources apart.
    #[error("probe `{0}` needs two markers that are not blank and do not contain each other")]
    Markers(String),
    /// The application could echo the marker from the request.
    #[error("probe `{0}` has a marker that occurs in a requested path")]
    MarkerInPath(String),
    /// A path is malformed or outside the scope.
    #[error("probe `{0}` has a path outside the scope")]
    OutOfScope(String),
    /// The three paths of a probe are not three resources.
    #[error("probe `{0}` needs three different paths")]
    SamePath(String),
    /// The environment variable of an identity is not set or cannot be a header value.
    #[error(
        "identity `{identity}` needs a valid header value in the environment variable `{variable}`"
    )]
    Credential {
        /// The identity.
        identity: IdentityName,
        /// The variable it names.
        variable: String,
    },
    /// Credential variable is not inside the dedicated `NZW_PROBE_` environment namespace.
    #[error(
        "value_env `{0}` must start with `NZW_PROBE_` so a probe file cannot read unrelated secrets"
    )]
    CredentialEnvName(String),
    /// A plain http probe targets a public address even with `--allow-private`.
    #[error("a plain http probe to a public IP sends credentials unencrypted; use https")]
    PublicHttp,
    /// Two identities are the same account, so a read by the other would prove nothing.
    #[error("identities `{0}` and `{1}` have the same credential")]
    SharedCredential(IdentityName, IdentityName),
    /// A declared authentication path prefix is malformed or matches every path.
    #[error(
        "refusal.auth_path_prefixes entries must start with `/`, name a non-root prefix and hold no query or fragment"
    )]
    RefusalPaths,
    /// A declared refusal marker is blank or overlaps a resource marker.
    #[error(
        "refusal.body_markers entries must be non-blank and must not overlap any resource marker"
    )]
    RefusalMarkers,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlan {
    scope: RawScope,
    identities: BTreeMap<String, RawIdentity>,
    #[serde(default)]
    refusal: RawRefusal,
    #[serde(default)]
    probes: Vec<RawProbe>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRefusal {
    #[serde(default)]
    auth_path_prefixes: Vec<String>,
    #[serde(default)]
    body_markers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    origin: String,
    path_prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    header: String,
    value_env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProbe {
    id: String,
    owner: String,
    other: String,
    resource: RawResource,
    other_resource: RawResource,
    missing_path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResource {
    path: String,
    marker: String,
}

/// A validated probe file.
#[derive(Debug, Clone)]
pub struct ProbePlan {
    origin: AuditTarget,
    identities: BTreeMap<IdentityName, IdentitySource>,
    refusal_paths: Vec<String>,
    refusal_markers: Vec<String>,
    probes: Vec<Probe>,
}

#[derive(Debug, Clone)]
struct IdentitySource {
    header: HeaderName,
    value_env: String,
}

/// One declared expectation: only `owner` may read `resource`.
#[derive(Debug, Clone)]
pub(crate) struct Probe {
    pub(crate) id: String,
    pub(crate) owner: IdentityName,
    pub(crate) other: IdentityName,
    pub(crate) resource: MarkedResource,
    pub(crate) other_resource: MarkedResource,
    pub(crate) missing: AuditTarget,
}

/// A resource and a text that only this resource contains.
#[derive(Debug, Clone)]
pub(crate) struct MarkedResource {
    pub(crate) target: AuditTarget,
    pub(crate) marker: String,
}

/// Header values of the identities, marked sensitive so that no `Debug` output shows them.
#[derive(Debug)]
pub struct Credentials(BTreeMap<IdentityName, (HeaderName, HeaderValue)>);

impl Credentials {
    pub(crate) fn get(&self, identity: &IdentityName) -> Option<(&HeaderName, &HeaderValue)> {
        self.0.get(identity).map(|(name, value)| (name, value))
    }
}

struct Scope {
    base: Url,
    origin: Origin,
    prefixes: Vec<String>,
    policy: TargetPolicy,
}

impl Scope {
    /// Resolves `path` as a request would and accepts it only inside the scope.
    fn target(&self, path: &str) -> Option<AuditTarget> {
        // A server may decode these into separators after the prefix was checked.
        let lower = path.to_ascii_lowercase();
        if !path.starts_with('/')
            || path.contains('#')
            || lower.contains("%2f")
            || lower.contains("%5c")
        {
            return None;
        }
        let url = self.base.join(path).ok()?;
        let within = self.prefixes.iter().any(|prefix| {
            url.path()
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        let target = AuditTarget::parse(url.as_str(), self.policy).ok()?;
        (within && Origin::from_target(&target) == self.origin).then_some(target)
    }
}

impl ProbePlan {
    /// Parses and validates a probe file.
    ///
    /// # Errors
    ///
    /// Returns the first [`PlanError`] found. Nothing is sent for a file that fails.
    pub fn parse(raw: &str, policy: TargetPolicy) -> Result<Self, PlanError> {
        let file: RawPlan = toml::from_str(raw).map_err(|err| syntax_error(raw, &err))?;
        let (origin, scope) = parse_scope(&file.scope, policy)?;

        let mut identities = BTreeMap::new();
        for (name, identity) in file.identities {
            let name = IdentityName::new(&name)?;
            if !identity.value_env.starts_with("NZW_PROBE_")
                || identity.value_env.len() <= "NZW_PROBE_".len()
            {
                return Err(PlanError::CredentialEnvName(identity.value_env));
            }
            let header = HeaderName::from_bytes(identity.header.as_bytes())
                .ok()
                .filter(|header| !FORBIDDEN_HEADERS.contains(&header.as_str()))
                .ok_or_else(|| PlanError::Header(name.clone()))?;
            identities.insert(
                name,
                IdentitySource {
                    header,
                    value_env: identity.value_env,
                },
            );
        }

        if file.probes.is_empty() {
            return Err(PlanError::NoProbes);
        }
        let mut seen = BTreeSet::new();
        let mut probes = Vec::with_capacity(file.probes.len());
        for raw_probe in file.probes {
            let probe = parse_probe(raw_probe, &scope, &identities)?;
            if !seen.insert(probe.id.clone()) {
                return Err(PlanError::DuplicateProbe(probe.id));
            }
            probes.push(probe);
        }
        let (refusal_paths, refusal_markers) = parse_refusal(file.refusal, &probes)?;
        Ok(Self {
            origin,
            identities,
            refusal_paths,
            refusal_markers,
            probes,
        })
    }

    /// Reads the credential of every identity through `lookup`, normally the process environment.
    ///
    /// # Errors
    ///
    /// Returns an error when a value is missing or unusable, or when two identities share one.
    pub fn resolve_credentials(
        &self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Credentials, PlanError> {
        let mut resolved: BTreeMap<IdentityName, (HeaderName, HeaderValue)> = BTreeMap::new();
        for (name, source) in &self.identities {
            let mut value = lookup(&source.value_env)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .and_then(|value| HeaderValue::from_str(&value).ok())
                .ok_or_else(|| PlanError::Credential {
                    identity: name.clone(),
                    variable: source.value_env.clone(),
                })?;
            value.set_sensitive(true);
            if let Some((twin, _)) = resolved.iter().find(|(_, (_, known))| *known == value) {
                return Err(PlanError::SharedCredential(twin.clone(), name.clone()));
            }
            resolved.insert(name.clone(), (source.header.clone(), value));
        }
        Ok(Credentials(resolved))
    }

    /// The origin every request goes to.
    #[must_use]
    pub const fn origin(&self) -> &AuditTarget {
        &self.origin
    }

    pub(crate) fn probes(&self) -> &[Probe] {
        &self.probes
    }

    pub(crate) fn refusal_paths(&self) -> &[String] {
        &self.refusal_paths
    }

    pub(crate) fn refusal_markers(&self) -> &[String] {
        &self.refusal_markers
    }
}

fn parse_refusal(
    raw: RawRefusal,
    probes: &[Probe],
) -> Result<(Vec<String>, Vec<String>), PlanError> {
    let mut paths = Vec::with_capacity(raw.auth_path_prefixes.len());
    for prefix in raw.auth_path_prefixes {
        let lower = prefix.to_ascii_lowercase();
        if !prefix.starts_with('/')
            || prefix.trim_end_matches('/').is_empty()
            || prefix.contains('?')
            || prefix.contains('#')
            || lower.contains("%2f")
            || lower.contains("%5c")
        {
            return Err(PlanError::RefusalPaths);
        }
        paths.push(prefix.trim_end_matches('/').to_owned());
    }
    for marker in &raw.body_markers {
        let overlaps = probes.iter().any(|probe| {
            let markers = [&probe.resource.marker, &probe.other_resource.marker];
            markers
                .iter()
                .any(|m| marker.contains(m.as_str()) || m.contains(marker.as_str()))
        });
        if marker.trim().is_empty() || overlaps {
            return Err(PlanError::RefusalMarkers);
        }
    }
    Ok((paths, raw.body_markers))
}

/// Describes a parser error without quoting the file, whose text may be a misplaced credential.
fn syntax_error(raw: &str, err: &toml::de::Error) -> PlanError {
    let line = err
        .span()
        .and_then(|span| raw.get(..span.start))
        .map(|before| before.matches('\n').count() + 1);
    let message = if err.message().contains('"') {
        "unexpected value".to_owned()
    } else {
        err.message().to_owned()
    };
    PlanError::Syntax { line, message }
}

fn parse_scope(raw: &RawScope, policy: TargetPolicy) -> Result<(AuditTarget, Scope), PlanError> {
    let origin = AuditTarget::parse(&raw.origin, policy).map_err(PlanError::Origin)?;
    let base = Url::parse(origin.as_str())
        .map_err(|err| PlanError::Origin(TargetError::InvalidUrl(err.to_string())))?;
    if base.path() != "/" || base.query().is_some() || base.fragment().is_some() {
        return Err(PlanError::OriginHasPath);
    }
    if origin.scheme() == TargetScheme::Http {
        if policy == TargetPolicy::PublicOnly {
            return Err(PlanError::Unencrypted);
        }
        if let Ok(ip) = origin.host().parse::<std::net::IpAddr>()
            && !crate::domain::is_forbidden_ip(ip)
        {
            return Err(PlanError::PublicHttp);
        }
    }
    if raw.path_prefixes.is_empty() || !raw.path_prefixes.iter().all(|p| p.starts_with('/')) {
        return Err(PlanError::PathPrefixes);
    }
    let scope = Scope {
        base,
        origin: Origin::from_target(&origin),
        prefixes: raw
            .path_prefixes
            .iter()
            .map(|prefix| prefix.trim_end_matches('/').to_owned())
            .collect(),
        policy,
    };
    Ok((origin, scope))
}

fn parse_probe(
    raw: RawProbe,
    scope: &Scope,
    identities: &BTreeMap<IdentityName, IdentitySource>,
) -> Result<Probe, PlanError> {
    let id = checked_name(&raw.id)?;
    let owner = IdentityName::new(&raw.owner)?;
    let other = IdentityName::new(&raw.other)?;
    if !identities.contains_key(&owner) || !identities.contains_key(&other) {
        return Err(PlanError::UnknownIdentity(id));
    }
    if owner == other {
        return Err(PlanError::SameIdentity(id));
    }

    let markers = [&raw.resource.marker, &raw.other_resource.marker];
    if markers.iter().any(|marker| marker.trim().is_empty())
        || markers[0].contains(markers[1].as_str())
        || markers[1].contains(markers[0].as_str())
    {
        return Err(PlanError::Markers(id));
    }
    let paths = [
        &raw.resource.path,
        &raw.other_resource.path,
        &raw.missing_path,
    ];
    if paths
        .iter()
        .any(|path| markers.iter().any(|marker| occurs_in_path(marker, path)))
    {
        return Err(PlanError::MarkerInPath(id));
    }

    let [Some(resource), Some(other_resource), Some(missing)] =
        paths.map(|path| scope.target(path))
    else {
        return Err(PlanError::OutOfScope(id));
    };
    if resource == other_resource || resource == missing || other_resource == missing {
        return Err(PlanError::SamePath(id));
    }
    Ok(Probe {
        id,
        owner,
        other,
        resource: MarkedResource {
            target: resource,
            marker: raw.resource.marker,
        },
        other_resource: MarkedResource {
            target: other_resource,
            marker: raw.other_resource.marker,
        },
        missing,
    })
}

/// Whether an error page that repeats the path could contain the marker.
fn occurs_in_path(marker: &str, path: &str) -> bool {
    path.contains(marker)
        || url::form_urlencoded::parse(path.as_bytes())
            .any(|(key, value)| key.contains(marker) || value.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
[scope]
origin = "https://staging.example.org"
path_prefixes = ["/api/invoices/"]

[identities.alice]
header = "Authorization"
value_env = "NZW_PROBE_TEST_ALICE"

[identities.bob]
header = "Authorization"
value_env = "NZW_PROBE_TEST_BOB"

[[probes]]
id = "invoice-read"
owner = "alice"
other = "bob"
resource = { path = "/api/invoices/1001", marker = "Alice Test Ltd" }
other_resource = { path = "/api/invoices/2001", marker = "Bob Test Ltd" }
missing_path = "/api/invoices/99999999"
"#;

    fn parse(raw: &str) -> Result<ProbePlan, PlanError> {
        ProbePlan::parse(raw, TargetPolicy::PublicOnly)
    }

    /// The error of the valid file with one text replaced.
    fn refused(from: &str, to: &str) -> PlanError {
        assert!(VALID.contains(from), "`{from}` is not in the valid file");
        parse(&VALID.replacen(from, to, 1)).unwrap_err()
    }

    #[test]
    fn a_valid_file_is_accepted() {
        let plan = parse(VALID).unwrap();
        assert_eq!(
            plan.probes()[0].resource.target.as_str(),
            "https://staging.example.org/api/invoices/1001"
        );
    }

    #[test]
    fn paths_that_leave_the_scope_are_refused() {
        for path in [
            "/admin",
            "/api/invoices-internal/1",
            "/api/invoices/../users/1",
            "/api/invoices/%2e%2e/users/1",
            "/api/invoices/..%2fusers/1",
            "/api/invoices/..%5Cusers/1",
            "//evil.example/api/invoices/1",
            "/\\\\evil.example/api/invoices/1",
            "https://evil.example/api/invoices/1",
            "api/invoices/1",
            "/api/invoices/1#x",
        ] {
            assert_eq!(
                refused("/api/invoices/1001", &path.replace('\\', "\\\\")),
                PlanError::OutOfScope("invoice-read".to_owned()),
                "{path}"
            );
        }
    }

    #[test]
    fn a_file_that_cannot_prove_anything_is_refused() {
        let id = || "invoice-read".to_owned();
        assert_eq!(
            refused("other = \"bob\"", "other = \"alice\""),
            PlanError::SameIdentity(id())
        );
        assert_eq!(
            refused("other = \"bob\"", "other = \"carol\""),
            PlanError::UnknownIdentity(id())
        );
        assert_eq!(refused("Bob Test Ltd", " "), PlanError::Markers(id()));
        assert_eq!(
            refused("Bob Test Ltd", "Alice Test Ltd"),
            PlanError::Markers(id())
        );
        assert_eq!(
            refused("Bob Test Ltd", "Test Ltd"),
            PlanError::Markers(id())
        );
        assert_eq!(
            refused("Alice Test Ltd", "1001"),
            PlanError::MarkerInPath(id())
        );
        assert_eq!(
            refused("99999999", "9?name=Alice+Test%20Ltd"),
            PlanError::MarkerInPath(id())
        );
        assert_eq!(refused("99999999", "1001"), PlanError::SamePath(id()));
        let (head, _) = VALID.split_once("[[probes]]").unwrap();
        assert_eq!(parse(head).unwrap_err(), PlanError::NoProbes);
        let (_, probe) = VALID.split_once("[[probes]]").unwrap();
        assert_eq!(
            parse(&format!("{VALID}\n[[probes]]{probe}")).unwrap_err(),
            PlanError::DuplicateProbe(id())
        );
    }

    #[test]
    fn an_unsafe_scope_is_refused() {
        assert_eq!(
            refused("https://staging.example.org", "http://staging.example.org"),
            PlanError::Unencrypted
        );
        assert_eq!(
            refused("https://staging.example.org", "https://example.org/app"),
            PlanError::OriginHasPath
        );
        assert!(matches!(
            refused("https://staging.example.org", "https://127.0.0.1"),
            PlanError::Origin(TargetError::ForbiddenIp(_))
        ));
        assert_eq!(
            refused("[\"/api/invoices/\"]", "[]"),
            PlanError::PathPrefixes
        );
        assert!(matches!(
            refused("\"Authorization\"", "\"Host\""),
            PlanError::Header(_)
        ));
    }

    #[test]
    fn credentials_require_probe_env_prefix_and_local_http() {
        for bad_env in [
            "ALICE",
            "AWS_SECRET_ACCESS_KEY",
            "NZW_LLM_API_KEY",
            "NZW_PROBE_",
        ] {
            let raw = VALID.replacen("NZW_PROBE_TEST_ALICE", bad_env, 1);
            assert!(
                matches!(parse(&raw), Err(PlanError::CredentialEnvName(_))),
                "{bad_env} must be refused"
            );
        }
        let allow_private = TargetPolicy::AllowPrivate;
        assert_eq!(
            ProbePlan::parse(
                &VALID.replace("https://staging.example.org", "http://93.184.216.34"),
                allow_private,
            )
            .unwrap_err(),
            PlanError::PublicHttp
        );
        let local = VALID.replace("https://staging.example.org", "http://127.0.0.1");
        assert!(ProbePlan::parse(&local, allow_private).is_ok());
        assert!(ProbePlan::parse(&local, TargetPolicy::PublicOnly).is_err());
    }

    #[test]
    fn refusal_contract_is_optional_and_validated() {
        let with_refusal = format!(
            "{VALID}\n[refusal]\nauth_path_prefixes = [\"/login\", \"/auth/\"]\nbody_markers = [\"Permission denied by policy\"]\n"
        );
        let plan = parse(&with_refusal).unwrap();
        assert_eq!(
            plan.refusal_paths(),
            &["/login".to_owned(), "/auth".to_owned()]
        );
        assert_eq!(
            plan.refusal_markers(),
            &["Permission denied by policy".to_owned()]
        );
        assert_eq!(parse(VALID).unwrap().refusal_paths(), &[] as &[String]);

        for bad_prefix in ["/", "/", "login", "/login?next=1", "/login#x", "/log%2fin"] {
            let raw = format!("{VALID}\n[refusal]\nauth_path_prefixes = [\"{bad_prefix}\"]\n");
            assert_eq!(
                parse(&raw).unwrap_err(),
                PlanError::RefusalPaths,
                "{bad_prefix}"
            );
        }
        for bad_marker in ["", "   ", "Alice Test Ltd", "Alice", "Bob Test Ltd"] {
            let raw = format!("{VALID}\n[refusal]\nbody_markers = [\"{bad_marker}\"]\n");
            assert_eq!(
                parse(&raw).unwrap_err(),
                PlanError::RefusalMarkers,
                "{bad_marker}"
            );
        }
        let unknown = format!("{VALID}\n[refusal]\nsecret_marker = \"value\"\n");
        assert!(matches!(parse(&unknown), Err(PlanError::Syntax { .. })));
    }

    #[test]
    fn a_misplaced_credential_is_not_repeated_in_the_error() {
        for (from, to) in [
            ("value_env = \"NZW_PROBE_TEST_ALICE\"", "value = \"s3cr3t\""),
            (
                "[identities.alice]\nheader = \"Authorization\"\nvalue_env = \"NZW_PROBE_TEST_ALICE\"",
                "[identities]\nalice = \"s3cr3t\"",
            ),
            (
                "value_env = \"NZW_PROBE_TEST_ALICE\"",
                "value_env = \"s3cr3t",
            ),
        ] {
            let error = refused(from, to);
            assert!(matches!(error, PlanError::Syntax { line: Some(_), .. }));
            assert!(!format!("{error} {error:?}").contains("s3cr3t"));
        }
    }

    #[test]
    fn credentials_must_exist_differ_and_stay_hidden() {
        let plan = parse(VALID).unwrap();
        let credentials = plan
            .resolve_credentials(|name| Some(format!("Bearer s3cr3t-{name}\n")))
            .unwrap();
        assert!(!format!("{credentials:?}").contains("s3cr3t"));
        assert!(matches!(
            plan.resolve_credentials(|_| Some("Bearer same".to_owned())),
            Err(PlanError::SharedCredential(..))
        ));
        for value in [None, Some(" "), Some("a\nb")] {
            assert!(matches!(
                plan.resolve_credentials(|_| value.map(str::to_owned)),
                Err(PlanError::Credential { .. })
            ));
        }
    }
}
