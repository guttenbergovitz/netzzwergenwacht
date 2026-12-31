//! Concrete site rules and their helpers.

use super::{
    RULE_SITE_LANGUAGE_CONSISTENCY, RULE_SITE_MISSING_DESCRIPTION_PATTERN, RULE_SITE_ORIGIN_PROBES,
    RULE_SITE_ROBOTS_AI_POLICY, RULE_SITE_SITEMAP_HYGIENE, RULE_SITE_TEMPLATE_CONSISTENCY,
    RULE_SITE_THIN_PAGE_CONCENTRATION, SiteRule, SiteRuleContext,
};
use crate::brigade::DwarfId;
use crate::discovery::PageType;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, RuleId, Severity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{
    PageFeatures, PageFeaturesTable, RULE_SITE_CONTACT_PAGE, RULE_SITE_EXPECTED_SCHEMA_TYPE,
    RULE_SITE_LLMS_TXT, RULE_SITE_MARKDOWN_RESPONSE, RULE_SITE_SITEMAP_COVERAGE,
    RULE_SITE_SITEMAP_LASTMOD_CHURN, origin_finding,
};

/// Reports `robots.txt` policies that block known AI crawlers.
///
/// This is an observation about declared policy, not a defect: the site owner may block
/// AI crawlers deliberately. It is only evaluated when `robots.txt` was actually observed,
/// because an unavailable file says nothing about policy.
pub struct SiteRobotsAiPolicyRule;

/// Flags sitemap entries that point to other origins or repeat the same URL.
pub struct SiteSitemapHygieneRule;

/// Flags exposed sensitive files and a missing `security.txt` from origin probes.
///
/// Only probes that were actually captured count; failed or skipped probes are never
/// treated as "not exposed".
pub struct SiteOriginProbesRule;

/// Validates the structure of a captured `/llms.txt` against the llmstxt.org proposal.
///
/// The proposal defines a precise Markdown outline (H1 name, optional blockquote,
/// free sections, then H2 "file list" sections whose list items carry a required
/// markdown hyperlink), so the checks are deterministic over the observed preview.
/// A truncated preview is reported explicitly; validation never claims to cover
/// bytes that were not observed.
pub struct SiteLlmsTxtRule;

/// Maps one [`LlmsTxtIssue`] to its finding, keeping `evaluate` focused on outcomes.
pub(super) fn llms_txt_issue_finding(issue: &LlmsTxtIssue, status_code: u16) -> Finding {
    let (severity, title, summary, remediation): (Severity, String, String, &str) = match issue.kind
    {
        "missing_h1" => (
            Severity::Medium,
            "llms.txt lacks the required H1 project name".to_owned(),
            format!(
                "The llms.txt proposal makes the H1 name the only required section; \
                     the observed file starts with: {}",
                issue.detail
            ),
            "Open llms.txt with a single `# Project name` heading.",
        ),
        "heading_outside_outline" => (
            Severity::Low,
            "llms.txt heading outside the specified outline".to_owned(),
            format!(
                "The specified outline is one H1 plus H2 file-list sections; observed: {}",
                issue.detail
            ),
            "Restructure headings to a single H1 followed by `##` sections.",
        ),
        "list_item_without_link" => (
            Severity::Low,
            "llms.txt file-list item without the required markdown link".to_owned(),
            format!(
                "Each list item under an H2 section must carry a `[name](url)` hyperlink; \
                     observed: {}",
                issue.detail
            ),
            "Add markdown hyperlinks to every file-list entry.",
        ),
        "invalid_link_target" => (
            Severity::Low,
            "llms.txt hyperlink target is not a usable URL".to_owned(),
            format!(
                "Hyperlink targets should start with `https://`, `http://`, or `/`; observed: {}",
                issue.detail
            ),
            "Point file-list links at fetchable absolute or root-relative URLs.",
        ),
        "oversized" => (
            Severity::Low,
            "llms.txt is larger than 100 KiB".to_owned(),
            format!(
                "The file should stay small enough to fit in an agent's context; observed {} bytes.",
                issue.detail
            ),
            "Move detail behind linked files and keep llms.txt as a curated index.",
        ),
        "truncated_preview" => (
            Severity::Info,
            "llms.txt validation covered a bounded prefix".to_owned(),
            format!(
                "The body is {} bytes but only the bounded preview was observed; \
                     structural checks cover the observed prefix only.",
                issue.detail
            ),
            "No action required; re-run with a larger preview budget for full coverage.",
        ),
        other => (
            Severity::Info,
            format!("llms.txt observation: {other}"),
            issue.detail.clone(),
            "Review the file against the llms.txt proposal.",
        ),
    };
    origin_finding(
        RULE_SITE_LLMS_TXT,
        FindingCategory::Seo,
        severity,
        title,
        summary,
        EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("/llms.txt={status_code} {}", issue.detail),
        ),
        remediation,
    )
}

/// Maximum number of invalid-link issues retained per file.
pub(super) const LLMS_TXT_MAX_INVALID_LINKS: usize = 16;

/// Body size beyond which an llms.txt is flagged as too large for agent context.
pub(super) const LLMS_TXT_MAX_BODY_BYTES: usize = 100 * 1024;

/// A single structural issue observed in a captured llms.txt preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LlmsTxtIssue {
    /// Stable machine-readable issue kind.
    pub(super) kind: &'static str,
    /// Bounded observed detail (offending line, size, or state).
    pub(super) detail: String,
}

/// Validates a captured llms.txt preview against the llmstxt.org outline.
///
/// Checks run over the observed `preview` only. When `body_bytes` exceeds the
/// preview length, a `truncated_preview` issue records that the tail was not
/// observed; absence findings are never extended beyond observed bytes.
pub(super) fn validate_llms_txt(preview: &str, body_bytes: usize) -> Vec<LlmsTxtIssue> {
    let mut issues = Vec::new();
    let mut invalid_links = 0usize;
    let mut seen_h1 = false;
    let mut h2_seen = false;

    for line in preview.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("# ") || trimmed.starts_with("#\t") {
            if seen_h1 {
                issues.push(LlmsTxtIssue {
                    kind: "heading_outside_outline",
                    detail: "multiple H1 headings".to_owned(),
                });
            } else if h2_seen {
                issues.push(LlmsTxtIssue {
                    kind: "heading_outside_outline",
                    detail: "H1 appears after an H2 section".to_owned(),
                });
            }
            seen_h1 = true;
        } else if let Some(rest) = trimmed.strip_prefix("##") {
            if rest.starts_with('#') {
                issues.push(LlmsTxtIssue {
                    kind: "heading_outside_outline",
                    detail: format!("heading deeper than H2: {trimmed}"),
                });
            }
            if !seen_h1 {
                issues.push(LlmsTxtIssue {
                    kind: "heading_outside_outline",
                    detail: "H2 section appears before the H1".to_owned(),
                });
            }
            h2_seen = true;
        } else if (trimmed.starts_with("- ") || trimmed.starts_with("* "))
            && h2_seen
            && !trimmed.contains("](")
        {
            issues.push(LlmsTxtIssue {
                kind: "list_item_without_link",
                detail: truncate_detail(trimmed),
            });
        }

        // Extract markdown hyperlink targets `[name](url)` on any line.
        let mut rest = trimmed;
        while let Some(open) = rest.find("](") {
            let after_open = &rest[open + 2..];
            let Some(close) = after_open.find(')') else {
                break;
            };
            let target = after_open[..close].trim();
            if !target.starts_with("http://")
                && !target.starts_with("https://")
                && !target.starts_with('/')
                && invalid_links < LLMS_TXT_MAX_INVALID_LINKS
            {
                invalid_links += 1;
                issues.push(LlmsTxtIssue {
                    kind: "invalid_link_target",
                    detail: format!("target `{target}`"),
                });
            }
            rest = &after_open[close..];
        }
    }

    if !seen_h1 {
        let first: String = preview
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .chars()
            .take(80)
            .collect();
        issues.push(LlmsTxtIssue {
            kind: "missing_h1",
            detail: if first.is_empty() {
                "file is empty".to_owned()
            } else {
                format!("first line: {first}")
            },
        });
    }
    if body_bytes > LLMS_TXT_MAX_BODY_BYTES {
        issues.push(LlmsTxtIssue {
            kind: "oversized",
            detail: format!("{body_bytes} bytes"),
        });
    }
    if body_bytes > preview.len() {
        issues.push(LlmsTxtIssue {
            kind: "truncated_preview",
            detail: format!("{body_bytes} bytes"),
        });
    }
    issues
}

/// Trims an observed line to a bounded detail string.
pub(super) fn truncate_detail(line: &str) -> String {
    let mut detail: String = line.chars().take(80).collect();
    if line.chars().count() > 80 {
        detail.push('…');
    }
    detail
}

/// Flags inconsistent or missing `<html lang>` declarations across indexable pages
/// that do not declare `hreflang` alternates.
pub struct SiteLanguageConsistencyRule;

/// Flags systemic omission of `<meta name="description">` across indexable pages.
pub struct SiteMissingDescriptionPatternRule;

/// Flags high concentration of thin-content editorial/indexable pages (< 100 visible words),
/// aligned with `inh.content.thin_content` and excluding functional utility pages (`auth`, `legal`, `contact`, `form`, `support`).
pub struct SiteThinPageConcentrationRule;

/// Group of pages sharing the same structural chrome fingerprint (likely rendered by the same template).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateCluster {
    /// Shared 64-bit chrome fingerprint.
    pub chrome_fingerprint: u64,
    /// Sorted URLs belonging to this template cluster.
    pub urls: Vec<String>,
    /// Dominant [`PageType`] observed across cluster members.
    pub dominant_page_type: PageType,
}

/// Clusters pages in `table` by their `chrome_fingerprint`.
#[must_use]
pub fn cluster_templates(table: &PageFeaturesTable) -> Vec<TemplateCluster> {
    let mut grouped: BTreeMap<u64, Vec<&PageFeatures>> = BTreeMap::new();
    for page in table.iter() {
        if let Some(fp) = page.chrome_fingerprint {
            grouped.entry(fp).or_default().push(page);
        }
    }

    let mut clusters: Vec<TemplateCluster> = grouped
        .into_iter()
        .map(|(fp, members)| {
            let mut type_counts: BTreeMap<String, (PageType, usize)> = BTreeMap::new();
            for m in &members {
                let key = format!("{:?}", m.classification.page_type);
                let entry = type_counts
                    .entry(key)
                    .or_insert((m.classification.page_type, 0));
                entry.1 += 1;
            }
            let dominant_page_type = type_counts
                .into_values()
                .max_by_key(|(_, count)| *count)
                .map_or(PageType::Unknown, |(pt, _)| pt);
            let urls = members.into_iter().map(|m| m.url.clone()).collect();
            TemplateCluster {
                chrome_fingerprint: fp,
                urls,
                dominant_page_type,
            }
        })
        .collect();

    clusters.sort_by(|a, b| {
        b.urls
            .len()
            .cmp(&a.urls.len())
            .then_with(|| a.chrome_fingerprint.cmp(&b.chrome_fingerprint))
    });
    clusters
}

/// Flags inconsistent `<meta name="description">` presence across indexable pages
/// sharing the same template chrome fingerprint.
pub struct SiteTemplateConsistencyRule;

impl SiteRule for SiteRobotsAiPolicyRule {
    fn id(&self) -> &'static str {
        RULE_SITE_ROBOTS_AI_POLICY
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        use crate::discovery::robots::{AiCrawlerPolicy, RobotsOutcome};

        let Some(robots) = ctx
            .robots_evidence
            .filter(|r| r.outcome == RobotsOutcome::Observed)
        else {
            return;
        };
        let blocked: Vec<&str> = robots
            .ai_crawler_policies
            .iter()
            .filter(|s| s.policy == AiCrawlerPolicy::Disallowed)
            .map(|s| s.user_agent.as_str())
            .collect();
        if blocked.is_empty() {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
            return;
        }
        findings.push(origin_finding(
            self.id(),
            FindingCategory::Seo,
            Severity::Info,
            format!("robots.txt blocks {} AI crawler(s)", blocked.len()),
            format!(
                "`Disallow: /` applies to: {}. AI search and answer engines will not use this content.",
                blocked.join(", ")
            ),
            EvidenceRef::new(EvidenceSource::HttpBody, format!("robots.txt blocked={}", blocked.join(","))),
            "Confirm the block is intentional; allow AI crawlers you want to be cited by.",
        ));
        checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
    }
}

impl SiteRule for SiteSitemapHygieneRule {
    fn id(&self) -> &'static str {
        RULE_SITE_SITEMAP_HYGIENE
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        if ctx.sitemap_evidences.is_empty() {
            return;
        }
        let cross_origin: usize = ctx
            .sitemap_evidences
            .iter()
            .map(|s| s.cross_origin_locs)
            .sum();
        let duplicates: usize = ctx.sitemap_evidences.iter().map(|s| s.duplicate_locs).sum();
        if cross_origin == 0 && duplicates == 0 {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
            return;
        }
        let severity = if cross_origin > 0 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(origin_finding(
            self.id(),
            FindingCategory::Seo,
            severity,
            "Sitemap contains foreign-origin or duplicate URLs".to_owned(),
            format!(
                "{cross_origin} <loc> entr(ies) point to another origin and {duplicates} repeat an earlier URL."
            ),
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("sitemap cross_origin={cross_origin} duplicates={duplicates}"),
            ),
            "Keep only canonical same-origin URLs, each listed once, in the sitemap.",
        ));
        checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
    }
}

impl SiteRule for SiteOriginProbesRule {
    fn id(&self) -> &'static str {
        RULE_SITE_ORIGIN_PROBES
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Sicherheits
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        use crate::domain::CollectorOutcome;

        let Some(probes) = ctx.origin_probes else {
            return;
        };
        let mut failed = false;
        for probe in &probes.well_known {
            let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) =
                &probe.outcome
            else {
                continue;
            };
            let is_html = data
                .content_type
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
            let ok = (200..300).contains(&data.status_code);
            let sensitive = probe.path.ends_with("/.env") || probe.path.ends_with("/.git/config");
            if sensitive && ok && !is_html {
                failed = true;
                findings.push(origin_finding(
                    self.id(),
                    FindingCategory::Security,
                    Severity::High,
                    format!("Sensitive file {} is publicly readable", probe.path),
                    format!(
                        "GET {} returned HTTP {} with a non-HTML body.",
                        probe.path, data.status_code
                    ),
                    EvidenceRef::new(
                        EvidenceSource::HttpBody,
                        format!("{}={}", probe.path, data.status_code),
                    ),
                    "Remove the file from the web root and rotate any secrets it contained.",
                ));
            } else if probe.path.ends_with("/security.txt") && data.status_code == 404 {
                failed = true;
                findings.push(origin_finding(
                    self.id(),
                    FindingCategory::Security,
                    Severity::Low,
                    "No security.txt published".to_owned(),
                    "`/.well-known/security.txt` returned HTTP 404 (RFC 9116).".to_owned(),
                    EvidenceRef::new(EvidenceSource::HttpBody, format!("{}=404", probe.path)),
                    "Publish a security.txt with a contact and expiry date.",
                ));
            }
        }
        checks.push(if failed {
            CheckStatus::failed(self.id(), EvidenceLevel::Source)
        } else {
            CheckStatus::passed(self.id(), EvidenceLevel::Source)
        });
    }
}

impl SiteRule for SiteLlmsTxtRule {
    fn id(&self) -> &'static str {
        RULE_SITE_LLMS_TXT
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        use crate::domain::CollectorOutcome;

        let Some(probes) = ctx.origin_probes else {
            return;
        };
        let Some(probe) = probes.well_known.iter().find(|p| p.path == "/llms.txt") else {
            return;
        };
        let rule_id = RuleId::new(self.id());
        let push_unavailable = |checks: &mut Vec<CheckStatus>, reason: String| {
            checks.push(CheckStatus::unavailable(
                RULE_SITE_LLMS_TXT,
                EvidenceLevel::Source,
                reason,
            ));
        };

        let data = match &probe.outcome {
            CollectorOutcome::Captured { data } => data,
            CollectorOutcome::Partial { data, warnings } => {
                // Partial captures carry the same bounded preview; the truncation
                // itself is surfaced by the validator when body_bytes exceed it.
                let _ = warnings;
                data
            }
            CollectorOutcome::Failed { error } => {
                push_unavailable(checks, format!("llms.txt probe failed: {error}"));
                return;
            }
            CollectorOutcome::Unavailable { reason } => {
                push_unavailable(checks, format!("llms.txt probe unavailable: {reason}"));
                return;
            }
            CollectorOutcome::Skipped { reason } => {
                push_unavailable(checks, format!("llms.txt probe skipped: {reason}"));
                return;
            }
        };

        let is_html = data
            .content_type
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
        let ok = (200..300).contains(&data.status_code);

        if ok && is_html {
            findings.push(origin_finding(
                self.id(),
                FindingCategory::Seo,
                Severity::Info,
                "llms.txt endpoint serves HTML; presence unverifiable".to_owned(),
                format!(
                    "GET /llms.txt returned HTTP {} with an HTML content type, which is typical of \
                     SPA catch-all routes. The body was not validated as llms.txt.",
                    data.status_code
                ),
                EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!(
                        "/llms.txt={} content-type={:?}",
                        data.status_code, data.content_type
                    ),
                ),
                "Serve llms.txt as text/markdown, or configure the router to return 404 for it.",
            ));
        } else if ok {
            for issue in validate_llms_txt(&data.body_preview, data.body_bytes) {
                findings.push(llms_txt_issue_finding(&issue, data.status_code));
            }
        } else if data.status_code == 404 {
            findings.push(origin_finding(
                self.id(),
                FindingCategory::Seo,
                Severity::Info,
                "llms.txt not published".to_owned(),
                "GET /llms.txt returned HTTP 404. The file is optional; when present it gives \
                 agents a curated, LLM-readable entry point to the site."
                    .to_owned(),
                EvidenceRef::new(EvidenceSource::HttpBody, "/llms.txt=404".to_owned()),
                "Consider publishing an llms.txt with an H1 name and H2 file-list sections.",
            ));
        } else {
            push_unavailable(
                checks,
                format!(
                    "llms.txt probe returned unexpected status {}",
                    data.status_code
                ),
            );
            return;
        }

        checks.push(
            if findings
                .iter()
                .any(|f| f.rule_id.as_str() == RULE_SITE_LLMS_TXT)
            {
                CheckStatus::failed(rule_id, EvidenceLevel::Source)
            } else {
                CheckStatus::passed(rule_id, EvidenceLevel::Source)
            },
        );
    }
}

/// Checks whether the origin responds with `text/markdown` when sent `Accept: text/markdown`.
#[derive(Debug, Default)]
pub struct SiteMarkdownResponseRule;

impl SiteRule for SiteMarkdownResponseRule {
    fn id(&self) -> &'static str {
        RULE_SITE_MARKDOWN_RESPONSE
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        use crate::domain::CollectorOutcome;

        let Some(probes) = ctx.origin_probes else {
            return;
        };
        let Some(outcome) = probes.markdown_response.as_ref() else {
            return;
        };
        let rule_id = RuleId::new(self.id());
        let data = match outcome {
            CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
            CollectorOutcome::Failed { error } => {
                checks.push(CheckStatus::unavailable(
                    RULE_SITE_MARKDOWN_RESPONSE,
                    EvidenceLevel::Source,
                    format!("markdown negotiation probe failed: {error}"),
                ));
                return;
            }
            CollectorOutcome::Unavailable { reason } => {
                checks.push(CheckStatus::unavailable(
                    RULE_SITE_MARKDOWN_RESPONSE,
                    EvidenceLevel::Source,
                    format!("markdown negotiation probe unavailable: {reason}"),
                ));
                return;
            }
            CollectorOutcome::Skipped { reason } => {
                checks.push(CheckStatus::unavailable(
                    RULE_SITE_MARKDOWN_RESPONSE,
                    EvidenceLevel::Source,
                    format!("markdown negotiation probe skipped: {reason}"),
                ));
                return;
            }
        };

        let ct_lower = data
            .content_type
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_2xx = (200..300).contains(&data.status_code);
        if is_2xx && ct_lower.contains("text/markdown") {
            checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
            return;
        }
        if data.status_code >= 500 {
            findings.push(origin_finding(
                self.id(),
                FindingCategory::Seo,
                Severity::Low,
                format!(
                    "Origin returned HTTP {} on Accept: text/markdown",
                    data.status_code
                ),
                format!(
                    "GET / with `Accept: text/markdown` failed with HTTP {} instead of negotiating cleanly or falling back to HTML.",
                    data.status_code
                ),
                EvidenceRef::new(
                    EvidenceSource::HttpHeaders,
                    format!("accept=text/markdown status={}", data.status_code),
                ),
                "Handle `Accept: text/markdown` gracefully by serving Markdown or falling back to `text/html` (never 5xx).",
            ));
        } else {
            findings.push(origin_finding(
                self.id(),
                FindingCategory::Seo,
                Severity::Info,
                "Origin does not serve text/markdown via content negotiation".to_owned(),
                format!(
                    "GET / with `Accept: text/markdown` returned HTTP {} with `content-type: {}`. Serving clean Markdown is optional and helps automated agents consume content cheaply.",
                    data.status_code,
                    data.content_type.as_deref().unwrap_or("absent")
                ),
                EvidenceRef::new(
                    EvidenceSource::HttpHeaders,
                    format!(
                        "accept=text/markdown status={} content-type={}",
                        data.status_code,
                        data.content_type.as_deref().unwrap_or("absent")
                    ),
                ),
                "Consider supporting `Accept: text/markdown` on key pages or publishing an `/llms.txt` index.",
            ));
        }
        checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
    }
}

/// Checks whether indexable crawled pages are listed in `sitemap.xml`.
#[derive(Debug, Default)]
pub struct SiteSitemapCoverageRule;

impl SiteRule for SiteSitemapCoverageRule {
    fn id(&self) -> &'static str {
        RULE_SITE_SITEMAP_COVERAGE
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        if ctx.sitemap_evidences.is_empty() {
            return;
        }
        let indexable: Vec<&PageFeatures> = ctx
            .pages
            .iter()
            .filter(|p| p.indexable && p.status_code == Some(200))
            .collect();
        if indexable.len() < 3 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than 3 indexable HTTP 200 pages observed".to_owned(),
            ));
            return;
        }
        let missing: Vec<&str> = indexable
            .iter()
            .filter(|p| !p.in_sitemap)
            .map(|p| p.url.as_str())
            .collect();
        if missing.is_empty() {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
            return;
        }
        let sample = missing
            .iter()
            .take(5)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(origin_finding(
            self.id(),
            FindingCategory::Seo,
            Severity::Low,
            format!(
                "Indexable pages missing from sitemap.xml ({}/{})",
                missing.len(),
                indexable.len()
            ),
            format!(
                "{} of {} indexable HTTP 200 page(s) were not listed in `sitemap.xml` (for example: {sample}).",
                missing.len(),
                indexable.len()
            ),
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("sitemap_missing={};indexable={}", missing.len(), indexable.len()),
            ),
            "Include all canonical, indexable HTTP 200 pages in `sitemap.xml`.",
        ));
        checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
    }
}

/// Checks whether `sitemap.xml` `<lastmod>` dates are overwhelmingly stamped with one build date.
#[derive(Debug, Default)]
pub struct SiteSitemapLastmodChurnRule;

impl SiteRule for SiteSitemapLastmodChurnRule {
    fn id(&self) -> &'static str {
        RULE_SITE_SITEMAP_LASTMOD_CHURN
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        if ctx.sitemap_evidences.is_empty() {
            return;
        }
        let mut by_day: BTreeMap<&str, usize> = BTreeMap::new();
        let mut total = 0usize;
        for sitemap in ctx.sitemap_evidences {
            for entry in &sitemap.urls {
                let Some(raw) = entry.lastmod.as_deref().map(str::trim) else {
                    continue;
                };
                if raw.len() < 10 {
                    continue;
                }
                let day = &raw[..10];
                if day.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                    total += 1;
                    *by_day.entry(day).or_insert(0) += 1;
                }
            }
        }
        if total < 5 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than 5 sitemap entries with <lastmod> dates".to_owned(),
            ));
            return;
        }
        let Some((top_day, top_count)) = by_day.into_iter().max_by_key(|(_, c)| *c) else {
            return;
        };
        if top_count.saturating_mul(10) >= total.saturating_mul(9) {
            findings.push(origin_finding(
                self.id(),
                FindingCategory::Seo,
                Severity::Info,
                format!("Sitemap <lastmod> dates cluster on {top_day} ({top_count}/{total})"),
                format!(
                    "{top_count} of {total} sitemap `<lastmod>` timestamps share the single date `{top_day}`, suggesting synthetic build-time stamping."
                ),
                EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!("lastmod_top_day={top_day};count={top_count};total={total}"),
                ),
                "Update `<lastmod>` only when a page's substantive content actually changes.",
            ));
            checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
        } else {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
        }
    }
}

/// Checks whether at least one crawled page is classified as a contact page.
#[derive(Debug, Default)]
pub struct SiteContactPageRule;

impl SiteRule for SiteContactPageRule {
    fn id(&self) -> &'static str {
        RULE_SITE_CONTACT_PAGE
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Inhalts
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        if ctx.pages.len() < 3 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than 3 crawled pages available for contact-page detection".to_owned(),
            ));
            return;
        }
        let has_contact = ctx
            .pages
            .iter()
            .any(|p| p.classification.page_type == PageType::Contact);
        if has_contact {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
            return;
        }
        findings.push(origin_finding(
            self.id(),
            FindingCategory::Content,
            Severity::Info,
            "No contact page detected among crawled pages".to_owned(),
            format!(
                "None of the {} crawled page(s) matched the contact-page classifier (`PageType::Contact`). Clear contact details strengthen trust signals (E-E-A-T).",
                ctx.pages.len()
            ),
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("contact_pages=0;crawled_pages={}", ctx.pages.len()),
            ),
            "Ensure a reachable contact page with clear contact methods is linked from site navigation or the footer.",
        ));
        checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
    }
}

/// Checks whether high-confidence classified pages include matching Schema.org types.
#[derive(Debug, Default)]
pub struct SiteExpectedSchemaTypeRule;

impl SiteRule for SiteExpectedSchemaTypeRule {
    fn id(&self) -> &'static str {
        RULE_SITE_EXPECTED_SCHEMA_TYPE
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        let mut evaluated = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for page in ctx.pages.iter().filter(|p| p.indexable) {
            if page.classification.confidence != Confidence::High {
                continue;
            }
            let expected: &[&str] = match page.classification.page_type {
                PageType::Homepage => &["WebSite", "Organization", "LocalBusiness"],
                PageType::Contact => &["ContactPage", "Organization", "LocalBusiness"],
                PageType::Article => &["Article", "BlogPosting", "NewsArticle", "TechArticle"],
                _ => continue,
            };
            evaluated += 1;
            let matched = page
                .schema_types
                .iter()
                .any(|t| expected.iter().any(|e| t.eq_ignore_ascii_case(e)));
            if !matched {
                missing.push(format!(
                    "{} (expected one of {})",
                    page.url,
                    expected.join("/")
                ));
            }
        }
        if evaluated == 0 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "no high-confidence indexable homepage, contact or article pages observed"
                    .to_owned(),
            ));
            return;
        }
        if missing.is_empty() {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
            return;
        }
        let sample = missing
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        findings.push(origin_finding(
            self.id(),
            FindingCategory::Seo,
            Severity::Info,
            format!(
                "High-confidence pages missing expected Schema.org type ({}/{evaluated})",
                missing.len()
            ),
            format!(
                "{} of {evaluated} high-confidence classified page(s) lack matching JSON-LD schema: {sample}.",
                missing.len()
            ),
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("schema_type_missing={};evaluated={evaluated}", missing.len()),
            ),
            "Add matching JSON-LD structured data (`WebSite`/`Organization`, `ContactPage`, or `Article`) for key page types.",
        ));
        checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
    }
}

impl SiteRule for SiteLanguageConsistencyRule {
    fn id(&self) -> &'static str {
        RULE_SITE_LANGUAGE_CONSISTENCY
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        let indexable: Vec<&PageFeatures> = ctx.pages.indexable_pages().collect();
        if indexable.len() < 3 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than three indexable pages in PageFeaturesTable".to_owned(),
            ));
            return;
        }

        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut missing_lang_urls: Vec<&str> = Vec::new();
        for page in &indexable {
            match page
                .lang
                .as_deref()
                .map(|l| l.split('-').next().unwrap_or(l).trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
            {
                Some(primary) => *counts.entry(primary).or_default() += 1,
                None => missing_lang_urls.push(page.url.as_str()),
            }
        }

        let has_hreflang = indexable.iter().any(|p| p.hreflang_count > 0);
        let distinct_langs = counts.len();
        let inconsistent = (!has_hreflang && distinct_langs > 1)
            || (!counts.is_empty() && !missing_lang_urls.is_empty());

        if inconsistent {
            let summary_langs: Vec<String> =
                counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(self.id()),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: "Inconsistent <html lang> declarations across site pages".to_owned(),
                summary: format!(
                    "Observed languages [{}] with {} indexable page(s) missing `<html lang>` (hreflang_present={has_hreflang}).",
                    summary_langs.join(", "),
                    missing_lang_urls.len()
                ),
                evidence_refs: missing_lang_urls
                    .iter()
                    .take(5)
                    .map(|u| EvidenceRef::new(EvidenceSource::HttpBody, format!("missing_lang={u}")))
                    .collect(),
                remediation: Some(
                    "Declare a consistent `<html lang>` attribute on every indexable page and pair multilingual variants with `hreflang`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
        } else {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
        }
    }
}

impl SiteRule for SiteMissingDescriptionPatternRule {
    fn id(&self) -> &'static str {
        RULE_SITE_MISSING_DESCRIPTION_PATTERN
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        let indexable: Vec<&PageFeatures> = ctx.pages.indexable_pages().collect();
        if indexable.len() < 3 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than three indexable pages in PageFeaturesTable".to_owned(),
            ));
            return;
        }

        let missing: Vec<&str> = indexable
            .iter()
            .filter(|p| {
                p.meta_description
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
            })
            .map(|p| p.url.as_str())
            .collect();

        if missing.len() * 2 >= indexable.len() {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(self.id()),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: format!(
                    "Systemic missing meta description ({}/{} indexable pages)",
                    missing.len(),
                    indexable.len()
                ),
                summary: format!(
                    "{} of {} indexable pages lack `<meta name=\"description\">`.",
                    missing.len(),
                    indexable.len()
                ),
                evidence_refs: missing
                    .iter()
                    .take(5)
                    .map(|u| EvidenceRef::new(EvidenceSource::HttpBody, (*u).to_owned()))
                    .collect(),
                remediation: Some(
                    "Add unique, descriptive `<meta name=\"description\">` tags across page templates."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
        } else {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
        }
    }
}

impl SiteRule for SiteThinPageConcentrationRule {
    fn id(&self) -> &'static str {
        RULE_SITE_THIN_PAGE_CONCENTRATION
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Inhalts
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        let measured: Vec<(&str, usize)> = ctx
            .pages
            .indexable_pages()
            .filter(|p| {
                !matches!(
                    p.classification.page_type,
                    PageType::Auth
                        | PageType::Legal
                        | PageType::Contact
                        | PageType::Form
                        | PageType::Support
                )
            })
            .filter_map(|p| p.word_count.map(|wc| (p.url.as_str(), wc)))
            .collect();
        if measured.len() < 3 {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "fewer than three content-bearing indexable pages with measured word_count"
                    .to_owned(),
            ));
            return;
        }

        let thin: Vec<(&str, usize)> = measured
            .iter()
            .copied()
            .filter(|&(_, wc)| wc < 100)
            .collect();

        if thin.len() >= 3 && thin.len() * 10 >= measured.len() * 3 {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(self.id()),
                category: FindingCategory::Content,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Heuristic,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                title: format!(
                    "High concentration of thin-content pages ({}/{})",
                    thin.len(),
                    measured.len()
                ),
                summary: format!(
                    "{} of {} content-bearing indexable pages contain fewer than 100 visible words.",
                    thin.len(),
                    measured.len()
                ),
                evidence_refs: thin
                    .iter()
                    .take(5)
                    .map(|(u, wc)| {
                        EvidenceRef::new(EvidenceSource::HttpBody, format!("{u} (words={wc})"))
                    })
                    .collect(),
                remediation: Some(
                    "Enrich thin indexable pages with substantive primary content or mark utility pages `noindex`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
        } else {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
        }
    }
}

impl SiteRule for SiteTemplateConsistencyRule {
    fn id(&self) -> &'static str {
        RULE_SITE_TEMPLATE_CONSISTENCY
    }

    fn dwarf(&self) -> DwarfId {
        DwarfId::Such
    }

    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    ) {
        let clusters: Vec<TemplateCluster> = cluster_templates(ctx.pages)
            .into_iter()
            .filter(|c| c.urls.len() >= 3)
            .collect();
        if clusters.is_empty() {
            checks.push(CheckStatus::skipped(
                self.id(),
                EvidenceLevel::Source,
                "no template cluster with at least three pages".to_owned(),
            ));
            return;
        }

        let mut inconsistent_clusters = Vec::new();
        for cluster in &clusters {
            let mut with_desc = 0usize;
            let mut without_desc = 0usize;
            for url in &cluster.urls {
                if let Some(page) = ctx.pages.get(url)
                    && page.indexable
                {
                    if page
                        .meta_description
                        .as_deref()
                        .is_some_and(|d| !d.trim().is_empty())
                    {
                        with_desc += 1;
                    } else {
                        without_desc += 1;
                    }
                }
            }
            if with_desc > 0 && without_desc > 0 {
                inconsistent_clusters.push(format!(
                    "chrome={:016x} ({with_desc} with desc, {without_desc} missing)",
                    cluster.chrome_fingerprint
                ));
            }
        }

        if inconsistent_clusters.is_empty() {
            checks.push(CheckStatus::passed(self.id(), EvidenceLevel::Source));
        } else {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(self.id()),
                category: FindingCategory::Seo,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: format!(
                    "Inconsistent template metadata across {} chrome cluster(s)",
                    inconsistent_clusters.len()
                ),
                summary: format!(
                    "Template cluster(s) sharing identical chrome have inconsistent `<meta name=\"description\">` coverage: {}.",
                    inconsistent_clusters.join("; ")
                ),
                evidence_refs: inconsistent_clusters
                    .iter()
                    .take(5)
                    .map(|c| EvidenceRef::new(EvidenceSource::HttpBody, c.clone()))
                    .collect(),
                remediation: Some(
                    "Ensure every page rendered from a shared template populates `<meta name=\"description\">`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(self.id(), EvidenceLevel::Source));
        }
    }
}
