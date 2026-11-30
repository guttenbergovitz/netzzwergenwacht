//! `StrukturZwerg` — deterministic platform technology detection.
//!
//! Matches a curated signature table against Source evidence already present in
//! the snapshot (response headers, `Set-Cookie` names, `meta[name=generator]`,
//! and script/stylesheet origins). Detection is indicator matching: every match
//! is a positive observation with traced signals, never a claim about the
//! complete technology stack.

use crate::analysis::document::DocumentObservations;
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

/// Rule identifier for the technology inventory check.
pub const RULE_INVENTORY: &str = "str.tech.inventory";

/// All rule identifiers owned by technology detection.
pub const ALL_RULES: &[&str] = &[RULE_INVENTORY];

/// Maximum number of technology findings retained per page.
const MAX_TECHNOLOGY_FINDINGS: usize = 16;

/// Maximum number of evidence refs retained per technology finding.
const MAX_SIGNALS_PER_FINDING: usize = 8;

/// Logical category of a detected technology.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TechnologyCategory {
    /// Content management system.
    Cms,
    /// E-commerce platform or plugin.
    Ecommerce,
    /// Web application framework.
    Framework,
    /// Analytics or tag-management service.
    Analytics,
    /// Content delivery network.
    Cdn,
    /// Web application firewall.
    Waf,
    /// Hosting / edge platform.
    Hosting,
    /// Server-side implementation language runtime.
    Language,
    /// Consent management platform.
    Consent,
}

/// Where a detection signal was observed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SignalSource {
    /// `<meta name="generator" content="...">`.
    MetaGenerator,
    /// HTTP response header.
    ResponseHeader,
    /// `<script src="...">` origin or path.
    ScriptOrigin,
    /// `<link rel="stylesheet" href="...">` origin or path.
    StylesheetOrigin,
    /// `Set-Cookie` response header cookie name.
    CookieName,
    /// Structural marker observed in the captured HTML body.
    HtmlMarker,
}

/// A single observed signal that contributed to a technology match.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct DetectedSignal {
    /// Where the signal was observed.
    pub source: SignalSource,
    /// Bounded observed detail (header line, path, cookie name).
    pub detail: String,
}

/// One detected technology with all observed signals and aggregated confidence.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct TechnologyMatch {
    /// Detected technology name (for example `"WordPress"`).
    pub technology: &'static str,
    /// Logical technology category.
    pub category: TechnologyCategory,
    /// Highest confidence across the matched signals.
    pub confidence: Confidence,
    /// Observed signals that produced this match (bounded).
    pub signals: Vec<DetectedSignal>,
}

/// A curated, case-insensitive detection signature over observed evidence.
struct TechnologySignature {
    technology: &'static str,
    category: TechnologyCategory,
    source: SignalSource,
    /// Header name (`ResponseHeader`) or cookie-name prefix (`CookieName`); empty otherwise.
    subject: &'static str,
    /// Case-insensitive substring matcher; empty means "header present" (`ResponseHeader` only).
    matcher: &'static str,
    confidence: Confidence,
}

/// Curated signature table. Each entry matches only what it observes; confidence
/// reflects how specific the signal is (a bare cookie-name prefix is weaker than
/// a vendor-specific header or asset path).
const SIGNATURES: &[TechnologySignature] = &[
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "wordpress",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/wp-content/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/wp-includes/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::StylesheetOrigin,
        subject: "",
        matcher: "/wp-content/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::CookieName,
        subject: "wordpress_",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "WordPress",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-redirect-by",
        matcher: "wordpress",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "drupal",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-drupal-cache",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-drupal-dynamic-cache",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-generator",
        matcher: "drupal",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::CookieName,
        subject: "SESS",
        matcher: "",
        confidence: Confidence::Low,
    },
    TechnologySignature {
        technology: "Drupal",
        category: TechnologyCategory::Cms,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/sites/default/files/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Joomla",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "joomla",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Joomla",
        category: TechnologyCategory::Cms,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/media/system/js/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "WooCommerce",
        category: TechnologyCategory::Ecommerce,
        source: SignalSource::CookieName,
        subject: "woocommerce_",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Shopify",
        category: TechnologyCategory::Ecommerce,
        source: SignalSource::ResponseHeader,
        subject: "x-shopify-stage",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Shopify",
        category: TechnologyCategory::Ecommerce,
        source: SignalSource::ResponseHeader,
        subject: "x-shopify-request-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Shopify",
        category: TechnologyCategory::Ecommerce,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "cdn.shopify.com",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Next.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/_next/static/",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Next.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::ResponseHeader,
        subject: "x-nextjs-cache",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "ASP.NET",
        category: TechnologyCategory::Framework,
        source: SignalSource::CookieName,
        subject: "ASP.NET_SessionId",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "ASP.NET",
        category: TechnologyCategory::Framework,
        source: SignalSource::ResponseHeader,
        subject: "x-powered-by",
        matcher: "asp.net",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "ASP.NET",
        category: TechnologyCategory::Framework,
        source: SignalSource::ResponseHeader,
        subject: "x-aspnet-version",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Django",
        category: TechnologyCategory::Framework,
        source: SignalSource::CookieName,
        subject: "sessionid",
        matcher: "",
        confidence: Confidence::Low,
    },
    TechnologySignature {
        technology: "Google Tag Manager",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "googletagmanager.com/gtm.js",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Google Analytics",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "google-analytics.com/analytics.js",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Google Analytics",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "googletagmanager.com/gtag/js",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Matomo",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/matomo.js",
        confidence: Confidence::Low,
    },
    TechnologySignature {
        technology: "Matomo",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/piwik.js",
        confidence: Confidence::Low,
    },
    TechnologySignature {
        technology: "Cloudflare",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "cf-ray",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Cloudflare",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "cf-cache-status",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Cloudflare",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "cloudflare",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Vercel",
        category: TechnologyCategory::Hosting,
        source: SignalSource::ResponseHeader,
        subject: "x-vercel-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Vercel",
        category: TechnologyCategory::Hosting,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "vercel",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Netlify",
        category: TechnologyCategory::Hosting,
        source: SignalSource::ResponseHeader,
        subject: "x-nf-request-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Netlify",
        category: TechnologyCategory::Hosting,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "netlify",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "PHP",
        category: TechnologyCategory::Language,
        source: SignalSource::ResponseHeader,
        subject: "x-powered-by",
        matcher: "php",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "PHP",
        category: TechnologyCategory::Language,
        source: SignalSource::CookieName,
        subject: "PHPSESSID",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Plausible",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "plausible.io/js/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Microsoft Clarity",
        category: TechnologyCategory::Analytics,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "clarity.ms/tag/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Cookiebot",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "consent.cookiebot.com",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "OneTrust",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "cdn.cookielaw.org",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Didomi",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "sdk.didomi.io",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Usercentrics",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "app.usercentrics.eu",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Osano",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "cmp.osano.com",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Sourcepoint",
        category: TechnologyCategory::Consent,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "cdn.privacy-mgmt.com",
        confidence: Confidence::High,
    },
    // --- WAFs ---
    TechnologySignature {
        technology: "Cloudflare WAF",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "cf-mitigated",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Cloudflare WAF",
        category: TechnologyCategory::Waf,
        source: SignalSource::CookieName,
        subject: "__cf_bm",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "AWS WAF",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "x-amzn-waf-action",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "AWS WAF",
        category: TechnologyCategory::Waf,
        source: SignalSource::CookieName,
        subject: "aws-waf-token",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Imperva",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "x-iinfo",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Imperva",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "x-cdn",
        matcher: "incapsula",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Imperva",
        category: TechnologyCategory::Waf,
        source: SignalSource::CookieName,
        subject: "incap_ses_",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Sucuri",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "x-sucuri-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Sucuri",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "sucuri",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Akamai Kona",
        category: TechnologyCategory::Waf,
        source: SignalSource::ResponseHeader,
        subject: "akamai-grn",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Akamai Kona",
        category: TechnologyCategory::Waf,
        source: SignalSource::CookieName,
        subject: "ak_bmsc",
        matcher: "",
        confidence: Confidence::Medium,
    },
    // --- Additional CDNs ---
    TechnologySignature {
        technology: "Fastly",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "x-fastly-request-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Fastly",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "x-served-by",
        matcher: "cache-",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "AWS CloudFront",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "x-amz-cf-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "AWS CloudFront",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "via",
        matcher: "cloudfront",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Akamai",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "x-akamai-transformed",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Akamai",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "akamaighost",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "BunnyCDN",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "server",
        matcher: "bunnycdn",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "BunnyCDN",
        category: TechnologyCategory::Cdn,
        source: SignalSource::ResponseHeader,
        subject: "cdn-pullzone",
        matcher: "",
        confidence: Confidence::High,
    },
    // --- Additional CMSs ---
    TechnologySignature {
        technology: "Ghost",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "ghost",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Ghost",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-ghost-cache-status",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "TYPO3",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "typo3",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "TYPO3",
        category: TechnologyCategory::Cms,
        source: SignalSource::StylesheetOrigin,
        subject: "",
        matcher: "typo3temp/",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Webflow",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "webflow",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Webflow",
        category: TechnologyCategory::Cms,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "data-wf-domain=",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Wix",
        category: TechnologyCategory::Cms,
        source: SignalSource::ResponseHeader,
        subject: "x-wix-request-id",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Squarespace",
        category: TechnologyCategory::Cms,
        source: SignalSource::CookieName,
        subject: "SS_MID",
        matcher: "",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Hugo",
        category: TechnologyCategory::Cms,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "hugo",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Astro",
        category: TechnologyCategory::Framework,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "astro",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Astro",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "<astro-island",
        confidence: Confidence::High,
    },
    // --- Frontend & Full-Stack Frameworks ---
    TechnologySignature {
        technology: "Next.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "__next_data__",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Nuxt.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/_nuxt/",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Nuxt.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "__nuxt__",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "React",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "data-reactroot",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "React",
        category: TechnologyCategory::Framework,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "react-dom",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Vue.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "data-v-",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Vue.js",
        category: TechnologyCategory::Framework,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "vue.runtime",
        confidence: Confidence::Medium,
    },
    TechnologySignature {
        technology: "Angular",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "ng-version=",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "SvelteKit",
        category: TechnologyCategory::Framework,
        source: SignalSource::ScriptOrigin,
        subject: "",
        matcher: "/_app/immutable/",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "SvelteKit",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "data-sveltekit-",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Gatsby",
        category: TechnologyCategory::Framework,
        source: SignalSource::MetaGenerator,
        subject: "",
        matcher: "gatsby",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Gatsby",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "___gatsby",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Remix",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "__remixcontext",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "Laravel",
        category: TechnologyCategory::Framework,
        source: SignalSource::CookieName,
        subject: "laravel_session",
        matcher: "",
        confidence: Confidence::High,
    },
    TechnologySignature {
        technology: "HTMX",
        category: TechnologyCategory::Framework,
        source: SignalSource::HtmlMarker,
        subject: "",
        matcher: "hx-get=",
        confidence: Confidence::Medium,
    },
];

/// Detects technologies from `http` headers/cookies and, when available, document signals.
///
/// Returns one match per technology with all observed signals. No match is ever a
/// claim of absence: unmatched technologies are simply not reported.
#[must_use]
pub fn detect(
    http: Option<&HttpEvidence>,
    obs: Option<&DocumentObservations>,
) -> Vec<TechnologyMatch> {
    let mut by_technology: std::collections::BTreeMap<&'static str, TechnologyMatch> =
        std::collections::BTreeMap::new();
    for signature in SIGNATURES {
        let Some(detail) = match_signal(signature, http, obs) else {
            continue;
        };
        let entry = by_technology
            .entry(signature.technology)
            .or_insert_with(|| TechnologyMatch {
                technology: signature.technology,
                category: signature.category,
                confidence: Confidence::Low,
                signals: Vec::new(),
            });
        entry.confidence = entry.confidence.max(signature.confidence);
        if entry.signals.len() < MAX_SIGNALS_PER_FINDING {
            entry.signals.push(DetectedSignal {
                source: signature.source,
                detail,
            });
        }
    }
    by_technology.into_values().collect()
}

/// Evaluates the technology inventory rule over `http` and `obs`.
///
/// The rule is `Skipped` without HTTP evidence, `Passed` otherwise. Each detected
/// technology is reported as one informational finding carrying its observed
/// signals as evidence refs; nothing is claimed about undetected technologies.
#[must_use]
pub fn analyse(http: Option<&HttpEvidence>, obs: Option<&DocumentObservations>) -> AnalyserResult {
    let Some(http) = http else {
        return AnalyserResult {
            dwarf_id: DwarfId::Struktur,
            findings: Vec::new(),
            checks: vec![CheckStatus::Skipped {
                rule_id: RuleId::new(RULE_INVENTORY),
                evidence_level: EvidenceLevel::Source,
                reason: "HTTP evidence unavailable; technology detection requires response headers"
                    .to_owned(),
            }],
        };
    };
    let matches = detect(Some(http), obs);
    let findings = matches
        .into_iter()
        .take(MAX_TECHNOLOGY_FINDINGS)
        .map(|m| Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_INVENTORY),
            category: FindingCategory::Semantics,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: m.confidence,
            title: format!(
                "Technology observed: {} ({})",
                m.technology,
                category_label(m.category)
            ),
            summary: format!(
                "Deterministic indicator matching observed at least one `{}` signal ({}) on the target. \
                 This identifies a technology in use, not the complete stack.",
                m.technology,
                m.signals
                    .iter()
                    .map(|s| signal_label(s.source))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            evidence_refs: m
                .signals
                .iter()
                .map(|s| {
                    EvidenceRef::new(signal_evidence_source(s.source), s.detail.clone())
                })
                .collect(),
            remediation: None,
        })
        .collect();
    AnalyserResult {
        dwarf_id: DwarfId::Struktur,
        findings,
        checks: vec![CheckStatus::Passed {
            rule_id: RuleId::new(RULE_INVENTORY),
            evidence_level: EvidenceLevel::Source,
        }],
    }
}

/// Matches one signature against the observed evidence, returning the observed detail.
fn match_signal(
    signature: &TechnologySignature,
    http: Option<&HttpEvidence>,
    obs: Option<&DocumentObservations>,
) -> Option<String> {
    match signature.source {
        SignalSource::ResponseHeader => http?
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(signature.subject))
            .find(|h| {
                signature.matcher.is_empty()
                    || h.value.to_ascii_lowercase().contains(signature.matcher)
            })
            .map(|h| format!("{}: {}", h.name, h.value)),
        SignalSource::CookieName => http?
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| {
                h.value
                    .split('=')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            })
            .find(|name| name.starts_with(signature.subject))
            .map(|name| format!("set-cookie name: {name}")),
        SignalSource::MetaGenerator => obs
            .and_then(|o| o.meta_generator.as_deref())
            .filter(|g| g.to_ascii_lowercase().contains(signature.matcher))
            .map(|g| format!("meta[name=generator]: {g}")),
        SignalSource::ScriptOrigin => obs.and_then(|o| {
            o.scripts
                .iter()
                .filter_map(|s| s.src.as_deref())
                .find(|src| src.to_ascii_lowercase().contains(signature.matcher))
                .map(|src| format!("script src: {src}"))
        }),
        SignalSource::StylesheetOrigin => obs.and_then(|o| {
            o.stylesheets
                .iter()
                .find(|s| s.href.to_ascii_lowercase().contains(signature.matcher))
                .map(|s| format!("stylesheet href: {}", s.href))
        }),
        SignalSource::HtmlMarker => {
            let body = http?.body_text.as_bytes();
            let needle = signature.matcher.as_bytes();
            (!needle.is_empty()
                && body
                    .windows(needle.len())
                    .any(|w| w.eq_ignore_ascii_case(needle)))
            .then(|| format!("html marker: {}", signature.matcher))
        }
    }
}

/// Human-readable label for a [`TechnologyCategory`].
const fn category_label(category: TechnologyCategory) -> &'static str {
    match category {
        TechnologyCategory::Cms => "CMS",
        TechnologyCategory::Ecommerce => "e-commerce",
        TechnologyCategory::Framework => "framework",
        TechnologyCategory::Analytics => "analytics",
        TechnologyCategory::Cdn => "CDN",
        TechnologyCategory::Waf => "WAF",
        TechnologyCategory::Hosting => "hosting",
        TechnologyCategory::Language => "language runtime",
        TechnologyCategory::Consent => "consent platform",
    }
}

/// Human-readable label for a [`SignalSource`].
const fn signal_label(source: SignalSource) -> &'static str {
    match source {
        SignalSource::MetaGenerator => "generator meta",
        SignalSource::ResponseHeader => "response header",
        SignalSource::ScriptOrigin => "script origin",
        SignalSource::StylesheetOrigin => "stylesheet origin",
        SignalSource::CookieName => "cookie name",
        SignalSource::HtmlMarker => "HTML marker",
    }
}

/// Maps a [`SignalSource`] to the [`EvidenceSource`] variant it was observed from.
const fn signal_evidence_source(source: SignalSource) -> EvidenceSource {
    match source {
        SignalSource::MetaGenerator
        | SignalSource::ScriptOrigin
        | SignalSource::StylesheetOrigin
        | SignalSource::HtmlMarker => EvidenceSource::HttpBody,
        SignalSource::ResponseHeader | SignalSource::CookieName => EvidenceSource::HttpHeaders,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::document::DocumentObservations;
    use crate::domain::{HttpHeader, Measurement, MeasurementUnit};

    fn http_with(headers: Vec<(&str, &str)>, body: &str) -> HttpEvidence {
        HttpEvidence {
            final_url: "https://example.com/".to_owned(),
            status_code: 200,
            redirect_chain: Vec::new(),
            headers: headers
                .into_iter()
                .map(|(name, value)| HttpHeader {
                    name: name.to_owned(),
                    value: value.to_owned(),
                })
                .collect(),
            elapsed_ms: Measurement::Measured {
                value: 10,
                unit: MeasurementUnit::Milliseconds,
            },
            body_bytes: body.len(),
            body_truncated: false,
            body_text: body.to_owned(),
        }
    }

    fn find<'a>(matches: &'a [TechnologyMatch], tech: &str) -> &'a TechnologyMatch {
        matches
            .iter()
            .find(|m| m.technology == tech)
            .unwrap_or_else(|| panic!("technology {tech} not detected in {matches:?}"))
    }

    #[test]
    fn detects_wordpress_from_generator_paths_and_headers() {
        let http = http_with(
            vec![
                ("x-redirect-by", "WordPress"),
                ("content-type", "text/html"),
            ],
            "",
        );
        let obs = DocumentObservations::from_html(
            r#"<html><head>
                <meta name="generator" content="WordPress 6.5">
                <script src="/wp-content/themes/x/main.js"></script>
                <link rel="stylesheet" href="/wp-content/themes/x/style.css">
                </head><body></body></html>"#,
        );

        let matches = detect(Some(&http), Some(&obs));
        let wp = find(&matches, "WordPress");
        assert_eq!(wp.category, TechnologyCategory::Cms);
        assert_eq!(wp.confidence, Confidence::High);
        assert!(wp.signals.len() >= 4, "signals: {:?}", wp.signals);
        assert!(
            wp.signals
                .iter()
                .any(|s| s.source == SignalSource::MetaGenerator)
        );
        assert!(
            wp.signals
                .iter()
                .any(|s| s.source == SignalSource::ResponseHeader)
        );
    }

    #[test]
    fn detects_cloudflare_from_headers_without_document() {
        let http = http_with(vec![("cf-ray", "8abc123WAW"), ("server", "cloudflare")], "");
        let matches = detect(Some(&http), None);
        let cf = find(&matches, "Cloudflare");
        assert_eq!(cf.confidence, Confidence::High);
        assert_eq!(cf.signals.len(), 2);
    }

    #[test]
    fn matches_cookie_name_prefixes() {
        let http = http_with(
            vec![
                ("set-cookie", "wordpress_logged_in_1=xyz; Path=/; HttpOnly"),
                ("set-cookie", "woocommerce_cart_hash=abc; Path=/"),
                ("set-cookie", "sessionid=def; Path=/"),
            ],
            "",
        );
        let matches = detect(Some(&http), None);
        assert_eq!(find(&matches, "WordPress").confidence, Confidence::Medium);
        assert_eq!(find(&matches, "WooCommerce").confidence, Confidence::Medium);
        assert_eq!(find(&matches, "Django").confidence, Confidence::Low);
        assert!(!matches.iter().any(|m| m.technology == "Drupal"));
    }

    #[test]
    fn detects_script_origin_signatures() {
        let obs = DocumentObservations::from_html(
            r#"<html><head>
                <script src="/_next/static/chunks/main.js"></script>
                <script src="https://cdn.shopify.com/s/files/1/0001/x.js"></script>
                <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>
                <script src="/matomo.js"></script>
                </head><body></body></html>"#,
        );
        let matches = detect(None, Some(&obs));
        assert_eq!(find(&matches, "Next.js").confidence, Confidence::High);
        assert_eq!(find(&matches, "Shopify").confidence, Confidence::High);
        assert_eq!(
            find(&matches, "Google Tag Manager").confidence,
            Confidence::High
        );
        assert_eq!(find(&matches, "Matomo").confidence, Confidence::Low);
    }

    #[test]
    fn matching_is_case_insensitive() {
        let http = http_with(vec![("X-Powered-By", "Php/8.2.4")], "");
        let obs = DocumentObservations::from_html(
            r#"<html><head><meta name="generator" content="WORDPRESS 6.5"></head><body></body></html>"#,
        );
        let matches = detect(Some(&http), Some(&obs));
        assert_eq!(find(&matches, "PHP").confidence, Confidence::Medium);
        assert_eq!(find(&matches, "WordPress").confidence, Confidence::High);
    }

    #[test]
    fn confidence_is_highest_matched_signal() {
        let cache_only = http_with(vec![("x-drupal-cache", "HIT")], "");
        let matches = detect(Some(&cache_only), None);
        assert_eq!(find(&matches, "Drupal").confidence, Confidence::Medium);

        let obs = DocumentObservations::from_html(
            r#"<html><head><meta name="generator" content="Drupal 10"></head><body></body></html>"#,
        );
        let matches = detect(Some(&cache_only), Some(&obs));
        let drupal = find(&matches, "Drupal");
        assert_eq!(drupal.confidence, Confidence::High);
        assert_eq!(drupal.signals.len(), 2);
    }

    #[test]
    fn detects_analytics_and_consent_platform_signatures() {
        let obs = DocumentObservations::from_html(
            r#"<html><head>
                <script src="https://plausible.io/js/script.js"></script>
                <script src="https://www.clarity.ms/tag/abcdef"></script>
                <script src="https://cdn.cookielaw.org/consent/ot.js"></script>
                <script src="https://sdk.didomi.io/sdk.js"></script>
                </head><body></body></html>"#,
        );
        let matches = detect(None, Some(&obs));
        assert_eq!(find(&matches, "Plausible").confidence, Confidence::Medium);
        assert_eq!(
            find(&matches, "Microsoft Clarity").confidence,
            Confidence::Medium
        );
        let onetrust = find(&matches, "OneTrust");
        assert_eq!(onetrust.category, TechnologyCategory::Consent);
        assert_eq!(onetrust.confidence, Confidence::High);
        let didomi = find(&matches, "Didomi");
        assert_eq!(didomi.category, TechnologyCategory::Consent);
    }

    #[test]
    fn no_signals_produce_passed_check_without_findings() {
        let http = http_with(vec![("content-type", "text/html")], "");
        let obs = DocumentObservations::from_html("<html><body><p>hi</p></body></html>");
        let result = analyse(Some(&http), Some(&obs));
        assert!(
            result.findings.is_empty(),
            "unexpected findings: {:?}",
            result.findings
        );
        assert!(
            matches!(result.checks.first(), Some(CheckStatus::Passed { rule_id, .. }) if rule_id.as_str() == RULE_INVENTORY)
        );
    }

    #[test]
    fn unavailable_http_skips_rule_without_claims() {
        let result = analyse(None, None);
        assert!(
            result.findings.is_empty(),
            "unexpected findings without HTTP evidence: {:?}",
            result.findings
        );
        match result.checks.first() {
            Some(CheckStatus::Skipped {
                rule_id, reason, ..
            }) => {
                assert_eq!(rule_id.as_str(), RULE_INVENTORY);
                assert!(reason.contains("HTTP"));
            }
            other => panic!("expected skipped check, got {other:?}"),
        }
    }

    #[test]
    fn analyse_emits_info_findings_with_traced_evidence() {
        let http = http_with(vec![("cf-ray", "8abc123WAW")], "");
        let obs = DocumentObservations::from_html(
            r#"<html><head><meta name="generator" content="WordPress 6.5"></head><body></body></html>"#,
        );
        let result = analyse(Some(&http), Some(&obs));
        assert_eq!(result.findings.len(), 2);
        for finding in &result.findings {
            assert_eq!(finding.severity, Severity::Info);
            assert_eq!(finding.kind, FindingKind::Heuristic);
            assert_eq!(finding.category, FindingCategory::Semantics);
            assert_eq!(finding.evidence_level, EvidenceLevel::Source);
            assert!(
                !finding.evidence_refs.is_empty(),
                "finding {} missing evidence refs",
                finding.rule_id.as_str()
            );
            assert!(finding.title.starts_with("Technology observed:"));
        }
    }

    #[test]
    fn detects_wafs_cdns_cms_and_frontend_frameworks() {
        let html = r#"<!doctype html>
<html>
  <head>
    <meta name="generator" content="Ghost 5.80">
    <script src="/_nuxt/entry.js"></script>
  </head>
  <body>
    <div id="__nuxt" ng-version="18.0.0" data-v-1234abcd>
      <script id="__NEXT_DATA__" type="application/json">{}</script>
    </div>
  </body>
</html>"#;
        let http = http_with(
            vec![
                ("x-amzn-waf-action", "ALLOW"),
                ("x-amz-cf-id", "abc123"),
                ("set-cookie", "__cf_bm=tok; Path=/; HttpOnly"),
            ],
            html,
        );
        let obs = DocumentObservations::from_html(html);
        let matches = detect(Some(&http), Some(&obs));

        let aws_waf = find(&matches, "AWS WAF");
        assert_eq!(aws_waf.category, TechnologyCategory::Waf);

        let cf_waf = find(&matches, "Cloudflare WAF");
        assert_eq!(cf_waf.category, TechnologyCategory::Waf);

        let cloudfront = find(&matches, "AWS CloudFront");
        assert_eq!(cloudfront.category, TechnologyCategory::Cdn);

        let ghost = find(&matches, "Ghost");
        assert_eq!(ghost.category, TechnologyCategory::Cms);

        assert_eq!(
            find(&matches, "Nuxt.js").category,
            TechnologyCategory::Framework
        );
        assert_eq!(
            find(&matches, "Next.js").category,
            TechnologyCategory::Framework
        );

        let angular = find(&matches, "Angular");
        assert_eq!(angular.category, TechnologyCategory::Framework);

        let vue = find(&matches, "Vue.js");
        assert_eq!(vue.category, TechnologyCategory::Framework);
    }
}
