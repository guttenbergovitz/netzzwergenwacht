//! Subresource discovery and acquisition.
//!
//! A page's scripts, stylesheets and images are diagnostic objects in their own right, and a
//! stylesheet referenced by every page should be acquired once rather than once per page. This
//! module turns page observations into deduplicated resource references and records what an
//! acquisition actually observed.
//!
//! Bodies are counted and discarded. Reconnaissance needs to know that a resource exists, what it
//! claims to be and how large it is; it does not need to retain a copy of it, and retaining binary
//! payloads would turn a cache into a liability.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::analysis::document::DocumentObservations;
use crate::domain::{AuditTarget, Origin, TargetPolicy};

/// Kind of subresource discovered on a page.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// External JavaScript referenced by `<script src>`.
    #[default]
    Script,
    /// Stylesheet referenced by `<link rel="stylesheet">`.
    Stylesheet,
    /// Image referenced by `<img src>`.
    Image,
    /// Font preloaded/prefetched via `<link rel="preload" as="font">`.
    Font,
    /// Web App Manifest referenced by `<link rel="manifest">`.
    Manifest,
}

impl ResourceKind {
    /// Stable lowercase label used in reports and evidence references.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Manifest => "manifest",
        }
    }
}

/// A discovered subresource that belongs to the crawl's origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRef {
    /// Absolute, fragment-free URL.
    pub url: AuditTarget,
    /// Resource family the reference was discovered as.
    pub kind: ResourceKind,
}

/// One page-to-resource reference observed during a crawl.
///
/// The edge records that a page referenced a resource. It does not assert that the resource was
/// acquired, nor that its acquisition succeeded: a reference and an observation are different
/// facts, and a failed resource still has dependents that need remediation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PageResourceEdge {
    /// Page that referenced the resource.
    pub page_url: String,
    /// Referenced resource URL.
    pub resource_url: String,
    /// Resource family the reference was discovered as.
    pub kind: ResourceKind,
}

/// What happened to a discovered resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatus {
    /// Acquired; the observation carries the response facts.
    #[default]
    Fetched,
    /// Acquisition was attempted and failed.
    Failed,
    /// Never acquired because the crawl deadline or resource bound was reached.
    SkippedBudget,
}

/// Extracts same-origin CSS `@import` stylesheets and `@font-face` font URLs
/// from a CSS body sample resolved against `css_url`.
#[must_use]
pub fn discover_css_dependencies(
    css_url: &AuditTarget,
    css_sample: &str,
    policy: TargetPolicy,
) -> Vec<ResourceRef> {
    let Ok(base) = Url::parse(css_url.as_str()) else {
        return Vec::new();
    };
    let base_origin = Origin::from_target(css_url);
    let mut seen = std::collections::HashSet::new();
    let mut deps = Vec::new();

    for line in css_sample.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("@import")
            && let Some(raw_url) = extract_css_url_token(trimmed)
        {
            push_css_dep(
                &base,
                &base_origin,
                raw_url,
                ResourceKind::Stylesheet,
                policy,
                &mut seen,
                &mut deps,
            );
        }
    }

    let lower_all = css_sample.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel_idx) = lower_all[cursor..].find("@font-face") {
        let start = cursor + rel_idx;
        let Some(open_rel) = lower_all[start..].find('{') else {
            break;
        };
        let block_start = start + open_rel + 1;
        let Some(close_rel) = lower_all[block_start..].find('}') else {
            break;
        };
        let block = &css_sample[block_start..block_start + close_rel];
        let mut url_cursor = 0usize;
        while let Some(u_rel) = block[url_cursor..].to_ascii_lowercase().find("url(") {
            let u_start = url_cursor + u_rel;
            if let Some(raw_url) = extract_css_url_token(&block[u_start..]) {
                push_css_dep(
                    &base,
                    &base_origin,
                    raw_url,
                    ResourceKind::Font,
                    policy,
                    &mut seen,
                    &mut deps,
                );
            }
            url_cursor = u_start + 4;
        }
        cursor = block_start + close_rel + 1;
    }

    deps
}

/// Extracts same-origin ES module script dependencies (`import`, `export ... from`,
/// and dynamic `import('...')`) from a JavaScript body sample resolved against `js_url`.
///
/// Bare package specifiers (such as `"react"`) are ignored because only relative
/// (`./`, `../`, `/`) or explicit `http(s)://` references identify fetchable URLs.
#[must_use]
pub fn discover_js_dependencies(
    js_url: &AuditTarget,
    js_sample: &str,
    policy: TargetPolicy,
) -> Vec<ResourceRef> {
    let Ok(base) = Url::parse(js_url.as_str()) else {
        return Vec::new();
    };
    let base_origin = Origin::from_target(js_url);
    let mut seen = std::collections::HashSet::new();
    let mut deps = Vec::new();

    for spec in extract_js_module_specifiers(js_sample) {
        if !(spec.starts_with("./")
            || spec.starts_with("../")
            || spec.starts_with('/')
            || spec.starts_with("http://")
            || spec.starts_with("https://"))
        {
            continue;
        }
        push_css_dep(
            &base,
            &base_origin,
            spec,
            ResourceKind::Script,
            policy,
            &mut seen,
            &mut deps,
        );
    }
    deps
}

/// Module specifiers of `import ... from "x"`, `import "x"`, `export ... from "x"` and
/// `import("x")` in a JavaScript sample.
///
/// The scan skips string, template and comment contents, so code quoted inside a string is not
/// mistaken for a dependency, and it does not rely on line breaks or optional spaces, so
/// minified bundles (`import{a}from"./a.js";import"./b.js"`) are read like formatted code.
/// ponytail: a lexical scan, not a parser; regular-expression literals containing quotes can
/// confuse it. A real JavaScript tokenizer is the upgrade if that shows up in practice.
fn extract_js_module_specifiers(js_sample: &str) -> Vec<&str> {
    let bytes = js_sample.as_bytes();
    let mut specs = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i = js_sample[i..].find('\n').map_or(bytes.len(), |n| i + n);
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = js_sample[i + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |n| i + 2 + n + 2);
            }
            quote @ (b'\'' | b'"' | b'`') => i = skip_js_string(bytes, i + 1, quote),
            _ => {
                let keyword = ["import", "export"]
                    .into_iter()
                    .find(|k| js_keyword_at(bytes, i, k));
                if let Some(keyword) = keyword {
                    let (spec, next) = js_clause_specifier(js_sample, i + keyword.len());
                    specs.extend(spec);
                    i = next;
                } else {
                    i += 1;
                }
            }
        }
    }
    specs
}

/// Index just past the string that starts after `quote` at `start`.
fn skip_js_string(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b if b == quote => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

/// Whether `keyword` starts at `i` as a whole identifier, not as part of `a.import` or `reimport`.
fn js_keyword_at(bytes: &[u8], i: usize, keyword: &str) -> bool {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    bytes[i..].starts_with(keyword.as_bytes())
        && (i == 0 || !(ident(bytes[i - 1]) || bytes[i - 1] == b'.'))
        && bytes.get(i + keyword.len()).is_none_or(|&b| !ident(b))
}

/// The specifier of the clause after `import`/`export` at `start`, and where scanning resumes.
///
/// Handles `import "x"`, `import("x")` and `... from "x"` within the same statement; a
/// statement ends at `;` or a line break, and the search is bounded so a stray keyword cannot
/// swallow the rest of the file.
fn js_clause_specifier(src: &str, start: usize) -> (Option<&str>, usize) {
    let bytes = src.as_bytes();
    let mut i = start;
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'(') => return (extract_quoted_specifier(src[i + 1..].trim_start()), i + 1),
        Some(b'\'' | b'"') => return (extract_quoted_specifier(&src[i..]), i),
        _ => {}
    }
    let end = (i + 512).min(bytes.len());
    let mut j = i;
    while j < end {
        match bytes[j] {
            b';' | b'\n' => break,
            quote @ (b'\'' | b'"' | b'`') => j = skip_js_string(bytes, j + 1, quote),
            _ if js_keyword_at(bytes, j, "from") => {
                let rest = src[j + 4..].trim_start();
                return (extract_quoted_specifier(rest), j + 4);
            }
            _ => j += 1,
        }
    }
    (None, j.max(i))
}

fn extract_quoted_specifier(snippet: &str) -> Option<&str> {
    let quote = snippet.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let rest = &snippet[1..];
    let end = rest.find(quote)?;
    let inner = rest[..end].trim();
    (!inner.is_empty()).then_some(inner)
}

fn extract_css_url_token(snippet: &str) -> Option<&str> {
    let lower = snippet.to_ascii_lowercase();
    if let Some(idx) = lower.find("url(") {
        let rest = &snippet[idx + 4..];
        let end = rest.find(')')?;
        let inner = rest[..end]
            .trim()
            .trim_matches(|c| c == '\'' || c == '"')
            .trim();
        if !inner.is_empty() {
            return Some(inner);
        }
    }
    for quote in ['"', '\''] {
        if let Some(start) = snippet.find(quote) {
            let rest = &snippet[start + 1..];
            if let Some(end) = rest.find(quote) {
                let inner = rest[..end].trim();
                if !inner.is_empty() {
                    return Some(inner);
                }
            }
        }
    }
    None
}

fn push_css_dep(
    base: &Url,
    base_origin: &Origin,
    raw: &str,
    kind: ResourceKind,
    policy: TargetPolicy,
    seen: &mut std::collections::HashSet<String>,
    deps: &mut Vec<ResourceRef>,
) {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("data:") || lower.starts_with("blob:") || lower.starts_with('#') {
        return;
    }
    let Ok(mut resolved) = base.join(raw) else {
        return;
    };
    resolved.set_fragment(None);
    if !matches!(resolved.scheme(), "http" | "https") {
        return;
    }
    let Ok(target) = AuditTarget::parse(resolved.as_str(), policy) else {
        return;
    };
    if Origin::from_target(&target) != *base_origin {
        return;
    }
    if seen.insert(target.as_str().to_owned()) {
        deps.push(ResourceRef { url: target, kind });
    }
}

/// Compact content-level signals extracted from a bounded JS/CSS body sample
/// during acquisition (the raw payload is discarded immediately).
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent observed facts in a serialised JSON contract; not a state machine"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceContentSignals {
    /// True when a >= 10 KiB JS/CSS sample appears unminified (multiline / low density).
    pub unminified: bool,
    /// True when a `sourceMappingURL=` comment was observed.
    pub has_source_map_ref: bool,
    /// `Some(true)` when the referenced `.map` URL returned HTTP 200; `Some(false)` when non-200; `None` if not probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map_exposed: Option<bool>,
    /// True when a CSS `@font-face` block lacks a `font-display:` descriptor.
    pub missing_font_display: bool,
    /// True when a CSS stylesheet has unbalanced `{}` braces outside strings and comments.
    #[serde(default)]
    pub unbalanced_braces: bool,
    /// True when the inspected sample was the whole decoded body. When false, signals that
    /// describe the whole file (an unclosed block, a missing descriptor, a trailing source map
    /// comment) are unknown rather than absent, and the rules built on them do not pass.
    #[serde(default)]
    pub sample_complete: bool,
}

/// One resource acquisition, recorded from what the response actually showed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceObservation {
    /// Absolute URL of the resource.
    pub url: String,
    /// Resource family the reference was discovered as.
    pub kind: ResourceKind,
    /// Whether the resource was acquired.
    pub status: ResourceStatus,
    /// Response status code, when a response was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Declared `Content-Type`, verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Declared `Content-Encoding`, verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// Bytes read from the body, which is discarded immediately afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<u64>,
    /// Declared `Cache-Control`, verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
    /// Whether the response carried an `ETag`; `None` when no response was received, so an
    /// unacquired or failed resource never claims the header was absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag_present: Option<bool>,
    /// Whether the response carried `Last-Modified`; `None` when no response was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified_present: Option<bool>,
    /// Whether the read stopped at the byte cap, so `byte_len` is a lower bound.
    pub truncated: bool,
    /// Failure reason, when acquisition failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Compact content signals extracted from bounded JS/CSS body inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_signals: Option<ResourceContentSignals>,
    /// 64-bit FNV-1a hash of the streamed body for duplicate asset detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<u64>,
    /// Binary magic-byte sniffed MIME type when recognised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffed_mime: Option<String>,
    /// Intrinsic `(width, height)` pixel dimensions parsed from image headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_dimensions: Option<(u32, u32)>,
}

impl ResourceObservation {
    /// Builds an observation for a resource that was never acquired.
    #[must_use]
    pub fn skipped(reference: &ResourceRef, status: ResourceStatus) -> Self {
        Self {
            url: reference.url.as_str().to_owned(),
            kind: reference.kind,
            status,
            ..Self::default()
        }
    }
}

/// Resource accounting for one crawl.
///
/// `external_refused` counts references to other origins that were discovered but not acquired.
/// Reconnaissance stays inside the authorised origin; an external dependency is recorded as
/// present, never fetched on the strength of a link alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCoverage {
    /// Distinct same-origin resources discovered across all inspected pages.
    pub discovered_resources: usize,
    /// Resources handed to an acquisition worker.
    pub fetched_resources: usize,
    /// Resources whose acquisition failed.
    pub failed_resources: usize,
    /// Resources left unacquired because the resource bound was reached.
    pub skipped_resources: usize,
    /// Resources whose acquisition was cancelled when the crawl deadline expired.
    pub cancelled_resources: usize,
    /// Resources whose body read stopped at the byte cap.
    pub truncated_resources: usize,
    /// Cross-origin references discovered but deliberately not acquired.
    pub external_refused: usize,
    /// Configured resource bound for this crawl.
    pub max_resources: usize,
}

/// Extracts distinct same-origin subresource references from one page.
///
/// Relative URLs are resolved against `base` and fragments are dropped. References to other
/// origins are counted in `external_refused` rather than returned: the caller decides policy, and
/// this function never widens the acquisition scope on its own.
#[must_use]
pub fn discover_page_resources(
    base: &AuditTarget,
    observations: &DocumentObservations,
    policy: TargetPolicy,
) -> (Vec<ResourceRef>, usize) {
    let Ok(base_url) = Url::parse(base.as_str()) else {
        return (Vec::new(), 0);
    };
    let base_origin = Origin::from_target(base);
    let mut seen = std::collections::HashSet::new();
    let mut references = Vec::new();
    let mut external_refused = 0usize;

    let candidates = observations
        .scripts
        .iter()
        .filter_map(|script| script.src.as_deref().map(|src| (src, ResourceKind::Script)))
        .chain(
            observations
                .stylesheets
                .iter()
                .map(|sheet| (sheet.href.as_str(), ResourceKind::Stylesheet)),
        )
        .chain(
            observations
                .images
                .iter()
                .filter_map(|image| image.src.as_deref().map(|src| (src, ResourceKind::Image))),
        )
        .chain(
            observations
                .font_urls
                .iter()
                .map(|url| (url.as_str(), ResourceKind::Font)),
        )
        .chain(
            observations
                .srcset_urls
                .iter()
                .map(|url| (url.as_str(), ResourceKind::Image)),
        )
        .chain(
            observations
                .manifest_urls
                .iter()
                .map(|url| (url.as_str(), ResourceKind::Manifest)),
        );

    for (raw, kind) in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("data:") || lower.starts_with("blob:") || lower.starts_with('#') {
            continue;
        }
        let Ok(mut resolved) = base_url.join(trimmed) else {
            continue;
        };
        resolved.set_fragment(None);
        if !matches!(resolved.scheme(), "http" | "https") {
            continue;
        }
        let Ok(target) = AuditTarget::parse(resolved.as_str(), policy) else {
            continue;
        };
        if Origin::from_target(&target) != base_origin {
            external_refused = external_refused.saturating_add(1);
            continue;
        }
        if !seen.insert(target.as_str().to_owned()) {
            continue;
        }
        references.push(ResourceRef { url: target, kind });
    }

    (references, external_refused)
}

const RULE_RESOURCE_CONTENT_TYPE: &str = "perf.resources.content_type_mismatch";
const RULE_RESOURCE_UNCOMPRESSED: &str = "perf.resources.uncompressed_text_asset";
const RULE_RESOURCE_OVERSIZED: &str = "perf.resources.oversized_asset";
const RULE_RESOURCE_LEGACY_FORMAT: &str = "perf.resources.legacy_asset_format";
const RULE_RESOURCE_WEAK_CACHING: &str = "perf.resources.weak_caching";
const RULE_RESOURCE_UNMINIFIED: &str = "perf.resources.unminified_text_asset";
const RULE_RESOURCE_SOURCE_MAP: &str = "sec.resources.source_map_reference";
const RULE_RESOURCE_SOURCE_MAP_EXPOSED: &str = "sec.resources.source_map_exposed";
const RULE_RESOURCE_FONT_DISPLAY: &str = "perf.resources.missing_font_display";
const RULE_RESOURCE_DUPLICATE: &str = "perf.resources.duplicate_assets";
const RULE_RESOURCE_IMAGE_DIMENSIONS: &str = "perf.resources.oversized_image_dimensions";
const RULE_RESOURCE_CSS_SYNTAX: &str = "str.resources.css_unbalanced_braces";

/// Extracts and validates a same-origin `sourceMappingURL=` target from `sample`.
#[must_use]
pub fn extract_source_map_url(
    base_url: &AuditTarget,
    sample: &str,
    policy: TargetPolicy,
) -> Option<AuditTarget> {
    let idx = sample.rfind("sourceMappingURL=")?;
    let raw = sample[idx + "sourceMappingURL=".len()..]
        .lines()
        .next()?
        .trim()
        .trim_end_matches("*/")
        .trim();
    if raw.is_empty() || raw.starts_with("data:") || raw.starts_with("blob:") {
        return None;
    }
    let base = Url::parse(base_url.as_str()).ok()?;
    let mut resolved = base.join(raw).ok()?;
    resolved.set_fragment(None);
    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }
    let target = AuditTarget::parse(resolved.as_str(), policy).ok()?;
    (Origin::from_target(&target) == Origin::from_target(base_url)).then_some(target)
}

/// Extracts compact content-level signals from a bounded, decoded JS/CSS body sample.
///
/// `sample_complete` says whether `sample` is the whole body. A truncated sample can still prove
/// an extra closing brace, but not that a block is left open or that a descriptor is missing.
#[must_use]
pub fn inspect_text_resource(
    kind: ResourceKind,
    byte_len: u64,
    sample: &str,
    sample_complete: bool,
) -> ResourceContentSignals {
    let text_kind = matches!(kind, ResourceKind::Script | ResourceKind::Stylesheet);
    if !text_kind {
        return ResourceContentSignals::default();
    }
    let line_count = sample.lines().count();
    let avg_line_len = sample.len().checked_div(line_count).unwrap_or(sample.len());
    let unminified = byte_len >= 10_240 && line_count >= 40 && avg_line_len < 100;
    let has_source_map_ref = sample.contains("sourceMappingURL=");
    let lower = if kind == ResourceKind::Stylesheet {
        sample.to_ascii_lowercase()
    } else {
        String::new()
    };
    let missing_font_display = sample_complete
        && kind == ResourceKind::Stylesheet
        && lower.contains("@font-face")
        && !lower.contains("font-display");
    let unbalanced_braces = kind == ResourceKind::Stylesheet
        && match css_brace_balance(sample) {
            BraceBalance::ExtraClosing => true,
            BraceBalance::Open => sample_complete,
            BraceBalance::Balanced => false,
        };

    ResourceContentSignals {
        unminified,
        has_source_map_ref,
        source_map_exposed: None,
        missing_font_display,
        unbalanced_braces,
        sample_complete,
    }
}

/// Checks whether CSS has unbalanced `{}` braces outside `/* ... */` comments
/// and single/double-quoted strings.
#[must_use]
pub fn has_unbalanced_css_braces(css: &str) -> bool {
    css_brace_balance(css) != BraceBalance::Balanced
}

/// How the `{}` braces of a CSS text balance, outside comments and strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BraceBalance {
    Balanced,
    /// A `}` closed more than was opened: a definite error even in a prefix of the file.
    ExtraClosing,
    /// A block is still open at the end: an error only if the text is the whole file.
    Open,
}

fn css_brace_balance(css: &str) -> BraceBalance {
    let bytes = css.as_bytes();
    let mut depth: isize = 0;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            in_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth < 0 {
                return BraceBalance::ExtraClosing;
            }
        }
        i += 1;
    }
    if depth == 0 {
        BraceBalance::Balanced
    } else {
        BraceBalance::Open
    }
}

#[derive(Default)]
struct ResourceBuckets {
    mime_mismatches: Vec<String>,
    uncompressed: Vec<String>,
    oversized: Vec<String>,
    legacy_formats: Vec<String>,
    weak_caching: Vec<String>,
    unminified: Vec<String>,
    source_maps: Vec<String>,
    source_maps_exposed: Vec<String>,
    missing_font_display: Vec<String>,
    duplicates: Vec<String>,
    oversized_image_dimensions: Vec<String>,
    css_syntax_errors: Vec<String>,
}

fn collect_resource_buckets(fetched: &[&ResourceObservation]) -> ResourceBuckets {
    let mut buckets = ResourceBuckets::default();
    let mut by_hash: std::collections::BTreeMap<(ResourceKind, u64), Vec<String>> =
        std::collections::BTreeMap::new();

    for res in fetched {
        let declared_ct = res
            .content_type
            .as_deref()
            .map_or_default(str::to_ascii_lowercase);
        let effective_ct = res
            .sniffed_mime
            .as_deref()
            .map_or_else(|| declared_ct.clone(), str::to_ascii_lowercase);
        if !effective_ct.is_empty() && !content_type_matches_kind(res.kind, &effective_ct) {
            buckets.mime_mismatches.push(format!(
                "{} ({} -> {effective_ct})",
                res.url,
                res.kind.label()
            ));
        }

        let bytes = res.byte_len.unwrap_or(0);
        if bytes >= 512
            && let Some(hash) = res.content_hash
        {
            by_hash
                .entry((res.kind, hash))
                .or_default()
                .push(res.url.clone());
        }
        let is_compressed = res
            .content_encoding
            .as_deref()
            .is_some_and(|enc| !enc.trim().is_empty() && !enc.eq_ignore_ascii_case("identity"));
        if matches!(res.kind, ResourceKind::Script | ResourceKind::Stylesheet)
            && bytes >= 10_240
            && !is_compressed
        {
            buckets
                .uncompressed
                .push(format!("{} ({bytes} B)", res.url));
        }

        let size_limit = match res.kind {
            ResourceKind::Script => 256_000,
            ResourceKind::Stylesheet => 102_400,
            ResourceKind::Image => 512_000,
            ResourceKind::Font => 307_200,
            ResourceKind::Manifest => 65_536,
        };
        if bytes > size_limit {
            buckets
                .oversized
                .push(format!("{} ({} {} B)", res.url, res.kind.label(), bytes));
        }

        if is_legacy_asset(res.kind, &effective_ct, bytes) {
            buckets
                .legacy_formats
                .push(format!("{} ({effective_ct})", res.url));
        }

        let weak_cc = res.cache_control.as_deref().is_none_or(|cc| {
            let lower = cc.to_ascii_lowercase();
            lower.contains("no-store") || lower.contains("no-cache") || lower.contains("max-age=0")
        });
        if weak_cc {
            buckets.weak_caching.push(res.url.clone());
        }

        if let Some((w, h)) = res.image_dimensions
            && (w > 2560 || h > 2560 || u64::from(w) * u64::from(h) > 4_194_304)
        {
            buckets
                .oversized_image_dimensions
                .push(format!("{} ({w}x{h}px)", res.url));
        }

        if let Some(signals) = res.content_signals {
            if signals.unminified {
                buckets.unminified.push(format!("{} ({bytes} B)", res.url));
            }
            if signals.has_source_map_ref {
                buckets.source_maps.push(res.url.clone());
            }
            if signals.source_map_exposed == Some(true) {
                buckets.source_maps_exposed.push(res.url.clone());
            }
            if signals.missing_font_display {
                buckets.missing_font_display.push(res.url.clone());
            }
            if signals.unbalanced_braces {
                buckets.css_syntax_errors.push(res.url.clone());
            }
        }
    }

    for ((kind, _hash), mut urls) in by_hash {
        urls.sort();
        urls.dedup();
        if urls.len() >= 2 {
            buckets
                .duplicates
                .push(format!("{} [{}]", urls.join(", "), kind.label()));
        }
    }
    buckets
}

fn skipped_resource_result() -> crate::domain::AnalyserResult {
    use crate::brigade::DwarfId;
    use crate::domain::{AnalyserResult, CheckStatus, EvidenceLevel};

    let checks = [
        RULE_RESOURCE_CONTENT_TYPE,
        RULE_RESOURCE_UNCOMPRESSED,
        RULE_RESOURCE_OVERSIZED,
        RULE_RESOURCE_LEGACY_FORMAT,
        RULE_RESOURCE_WEAK_CACHING,
        RULE_RESOURCE_UNMINIFIED,
        RULE_RESOURCE_SOURCE_MAP,
        RULE_RESOURCE_SOURCE_MAP_EXPOSED,
        RULE_RESOURCE_FONT_DISPLAY,
        RULE_RESOURCE_DUPLICATE,
        RULE_RESOURCE_IMAGE_DIMENSIONS,
        RULE_RESOURCE_CSS_SYNTAX,
    ]
    .into_iter()
    .map(|rule| {
        CheckStatus::skipped(
            rule,
            EvidenceLevel::Source,
            "no fetched 200 OK subresources available".to_owned(),
        )
    })
    .collect();

    AnalyserResult {
        dwarf_id: DwarfId::Leistungs,
        findings: Vec::new(),
        checks,
    }
}

fn referenced_page_count(urls: &[String], page_resources: &[PageResourceEdge]) -> usize {
    urls.iter()
        .filter_map(|entry| entry.split(' ').next())
        .flat_map(|res_url| {
            page_resources
                .iter()
                .filter(move |edge| edge.resource_url == res_url)
                .map(|edge| edge.page_url.as_str())
        })
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

type ResourceRuleSpec<'a> = (
    &'static str,
    crate::domain::Severity,
    &'static str,
    &'static str,
    &'static str,
    &'a [String],
);

fn resource_rule_specs(buckets: &ResourceBuckets) -> [ResourceRuleSpec<'_>; 12] {
    use crate::domain::Severity;
    [
        (
            RULE_RESOURCE_CONTENT_TYPE,
            Severity::Medium,
            "Subresource Content-Type mismatches",
            "Fetched subresources declared a MIME type inconsistent with their element role",
            "Serve JS, CSS, image, and font assets with accurate Content-Type headers.",
            &buckets.mime_mismatches,
        ),
        (
            RULE_RESOURCE_UNCOMPRESSED,
            Severity::Medium,
            "Uncompressed JS/CSS subresources",
            "Text subresources >= 10 KiB were served without gzip/brotli Content-Encoding",
            "Enable Brotli or gzip compression for JavaScript and CSS assets.",
            &buckets.uncompressed,
        ),
        (
            RULE_RESOURCE_OVERSIZED,
            Severity::Medium,
            "Oversized static subresources",
            "Subresources exceeded family byte budgets (JS >250 KiB, CSS >100 KiB, Font >300 KiB, Image >500 KiB)",
            "Code-split scripts, purge unused CSS, subset fonts, and resize/compress heavy images.",
            &buckets.oversized,
        ),
        (
            RULE_RESOURCE_LEGACY_FORMAT,
            Severity::Low,
            "Legacy image or font asset formats",
            "Assets used legacy formats (JPEG/PNG/GIF >= 20 KiB or TTF/OTF/EOT) instead of WebP/AVIF or WOFF2",
            "Prefer AVIF/WebP for raster images and WOFF2 for web fonts.",
            &buckets.legacy_formats,
        ),
        (
            RULE_RESOURCE_WEAK_CACHING,
            Severity::Low,
            "Static subresources without durable caching",
            "Fetched static assets lacked a durable Cache-Control policy (missing, no-cache, no-store, or max-age=0)",
            "Serve versioned static assets with long-lived Cache-Control headers.",
            &buckets.weak_caching,
        ),
        (
            RULE_RESOURCE_UNMINIFIED,
            Severity::Low,
            "Unminified JS/CSS subresources",
            "Text JS/CSS subresources >= 10 KiB appeared unminified based on line density",
            "Minify production JavaScript and CSS bundles before deployment.",
            &buckets.unminified,
        ),
        (
            RULE_RESOURCE_SOURCE_MAP,
            Severity::Low,
            "Source map references in production assets",
            "Static JS/CSS assets declared a `sourceMappingURL=` directive",
            "Strip public `sourceMappingURL` comments or restrict `.map` artefacts to internal symbol servers.",
            &buckets.source_maps,
        ),
        (
            RULE_RESOURCE_SOURCE_MAP_EXPOSED,
            Severity::High,
            "Publicly reachable source maps (.map) verified",
            "Referenced `.map` files returned HTTP 200 OK on public request",
            "Remove `.map` files from public web roots or enforce authentication on symbol servers.",
            &buckets.source_maps_exposed,
        ),
        (
            RULE_RESOURCE_FONT_DISPLAY,
            Severity::Low,
            "CSS `@font-face` blocks missing `font-display`",
            "Stylesheets declared `@font-face` rules without a `font-display` strategy",
            "Add `font-display: swap` (or `optional`) to `@font-face` declarations to avoid invisible text (FOIT).",
            &buckets.missing_font_display,
        ),
        (
            RULE_RESOURCE_DUPLICATE,
            Severity::Low,
            "Duplicate static subresources across distinct URLs",
            "Distinct URLs served byte-identical payloads (same FNV-1a content hash)",
            "Deduplicate identical bundles, stylesheets, images, or fonts to a single canonical URL.",
            &buckets.duplicates,
        ),
        (
            RULE_RESOURCE_IMAGE_DIMENSIONS,
            Severity::Medium,
            "Oversized intrinsic image dimensions",
            "Raster images exceeded 2560px in width/height or 4 megapixels",
            "Resize high-resolution images to match rendered display dimensions and serve responsive `srcset` variants.",
            &buckets.oversized_image_dimensions,
        ),
        (
            RULE_RESOURCE_CSS_SYNTAX,
            Severity::Medium,
            "Stylesheets with unbalanced braces",
            "CSS stylesheets contained unclosed or unmatched `{}` blocks",
            "Fix CSS syntax errors so downstream rules are not silently dropped by browsers.",
            &buckets.css_syntax_errors,
        ),
    ]
}

/// Evaluates fetched JS, CSS, image, and font [`ResourceObservation`] records
/// for MIME mismatches, missing compression, oversized payloads, legacy formats,
/// and weak cache directives.
#[must_use]
pub fn analyse_resource_observations(
    resources: &[ResourceObservation],
    page_resources: &[PageResourceEdge],
) -> crate::domain::AnalyserResult {
    analyse_resource_observations_with_coverage(resources, page_resources, true)
}

/// Evaluates fetched JS, CSS, image, and font [`ResourceObservation`] records
/// while respecting resource acquisition completeness (`coverage_complete`).
///
/// When `coverage_complete` is `false` or any observation failed, was truncated,
/// or was skipped, rules without observed violations emit [`crate::domain::CheckStatus::Skipped`]
/// instead of [`crate::domain::CheckStatus::Passed`] ("absence of evidence is not evidence of absence").
#[must_use]
pub fn analyse_resource_observations_with_coverage(
    resources: &[ResourceObservation],
    page_resources: &[PageResourceEdge],
    coverage_complete: bool,
) -> crate::domain::AnalyserResult {
    use crate::brigade::DwarfId;
    use crate::domain::AnalyserResult;

    let mut findings = Vec::new();
    let mut checks = Vec::new();

    let all_observations_complete = coverage_complete
        && resources
            .iter()
            .all(|r| r.status == ResourceStatus::Fetched && !r.truncated);
    let fetched: Vec<&ResourceObservation> = resources
        .iter()
        .filter(|r| r.status == ResourceStatus::Fetched && r.http_status == Some(200))
        .collect();
    if fetched.is_empty() {
        return skipped_resource_result();
    }
    let buckets = collect_resource_buckets(&fetched);
    // Rules about a whole file need every text resource's full, decoded body; a truncated or
    // undecodable sample leaves them unknown, so they must not pass.
    let text_samples_complete = fetched
        .iter()
        .filter(|r| matches!(r.kind, ResourceKind::Stylesheet | ResourceKind::Script))
        .all(|r| r.content_signals.is_some_and(|s| s.sample_complete));

    for (rule_id, severity, title, summary_prefix, remediation, items) in
        resource_rule_specs(&buckets)
    {
        let whole_file_rule = matches!(
            rule_id,
            RULE_RESOURCE_CSS_SYNTAX | RULE_RESOURCE_FONT_DISPLAY | RULE_RESOURCE_SOURCE_MAP
        );
        emit_resource_rule(
            rule_id,
            severity,
            title,
            summary_prefix,
            remediation,
            items,
            page_resources,
            all_observations_complete && (!whole_file_rule || text_samples_complete),
            &mut findings,
            &mut checks,
        );
    }

    AnalyserResult {
        dwarf_id: DwarfId::Leistungs,
        findings,
        checks,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Rule emitter forwards rule metadata, finding text and evidence references without an intermediate struct"
)]
fn emit_resource_rule(
    rule_id: &'static str,
    severity: crate::domain::Severity,
    title: &str,
    summary_prefix: &str,
    remediation: &str,
    items: &[String],
    page_resources: &[PageResourceEdge],
    all_observations_complete: bool,
    findings: &mut Vec<crate::domain::Finding>,
    checks: &mut Vec<crate::domain::CheckStatus>,
) {
    use crate::domain::{
        CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
        FindingCategory, FindingFingerprint, FindingKind, RuleId,
    };

    if items.is_empty() {
        if all_observations_complete {
            checks.push(CheckStatus::passed(
                rule_id.to_owned(),
                EvidenceLevel::Source,
            ));
        } else {
            checks.push(CheckStatus::skipped(
                rule_id,
                EvidenceLevel::Source,
                "resource acquisition incomplete; cannot assert full pass".to_owned(),
            ));
        }
        return;
    }

    let sample = items.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
    let pages_impacted = referenced_page_count(items, page_resources);
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id),
        category: FindingCategory::Performance,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!("{title} ({})", items.len()),
        summary: format!(
            "{summary_prefix} across {} asset(s) (referenced by {pages_impacted} page(s)): {sample}.",
            items.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpHeaders,
            format!("count={}; sample={sample}", items.len()),
        )],
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

fn content_type_matches_kind(kind: ResourceKind, ct: &str) -> bool {
    match kind {
        ResourceKind::Script => ct.contains("javascript") || ct.contains("ecmascript"),
        ResourceKind::Stylesheet => ct.contains("text/css"),
        ResourceKind::Image => ct.starts_with("image/"),
        ResourceKind::Font => {
            ct.starts_with("font/")
                || ct.contains("application/font")
                || ct.contains("vnd.ms-fontobject")
                || ct.contains("octet-stream")
        }
        ResourceKind::Manifest => ct.contains("json"),
    }
}

fn is_legacy_asset(kind: ResourceKind, ct: &str, bytes: u64) -> bool {
    match kind {
        ResourceKind::Image => {
            bytes >= 20_480
                && (ct.contains("image/jpeg")
                    || ct.contains("image/png")
                    || ct.contains("image/gif")
                    || ct.contains("image/bmp"))
        }
        ResourceKind::Font => {
            ct.contains("font/ttf")
                || ct.contains("font/otf")
                || ct.contains("font/sfnt")
                || ct.contains("vnd.ms-fontobject")
        }
        ResourceKind::Script | ResourceKind::Stylesheet | ResourceKind::Manifest => false,
    }
}

#[cfg(test)]
mod tests;
