//! Themes: the findings of one cause, grouped for a reader who cannot check each rule.
//!
//! The engine decides which theme a rule belongs to, next to the rule catalogue, as it decides
//! the quality domain (ADR 0046). An interface only shows the grouping. A theme's severity is
//! the highest of its findings; it is never an average and never a score (ADR 0041).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::finding::Severity;
use crate::workbench::FindingView;

/// A theme of findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    /// Security headers.
    SecurityHeaders,
    /// Transport and TLS.
    TransportAndTls,
    /// Cookies.
    Cookies,
    /// Page and form security.
    PageAndFormSecurity,
    /// Privacy and tracking.
    PrivacyAndTracking,
    /// Availability and redirects.
    AvailabilityAndRedirects,
    /// Broken links and crawl.
    BrokenLinksAndCrawl,
    /// Page weight and assets.
    PageWeightAndAssets,
    /// Caching and delivery.
    CachingAndDelivery,
    /// Core Web Vitals and runtime.
    WebVitalsAndRuntime,
    /// Text alternatives and media.
    TextAlternativesAndMedia,
    /// Keyboard and interaction.
    KeyboardAndInteraction,
    /// Forms and labels.
    FormsAndLabels,
    /// Structure and semantics.
    StructureAndSemantics,
    /// HTML structure.
    HtmlStructure,
    /// Search metadata.
    SearchMetadata,
    /// Indexing and crawling.
    IndexingAndCrawling,
    /// Language and localisation.
    LanguageAndLocalisation,
    /// Content quality.
    ContentQuality,
    /// Layout and responsiveness.
    LayoutAndResponsiveness,
    /// Images and media rendering.
    ImagesAndMediaRendering,
    /// Browser errors.
    BrowserErrors,
    /// Interaction behaviour.
    InteractionBehaviour,
    /// A rule that no theme claims yet. The rule catalogue test keeps this empty for the
    /// rules the engine declares.
    Other,
}

impl Theme {
    /// Every theme, `Other` last.
    pub const ALL: [Self; 24] = [
        Self::SecurityHeaders,
        Self::TransportAndTls,
        Self::Cookies,
        Self::PageAndFormSecurity,
        Self::PrivacyAndTracking,
        Self::AvailabilityAndRedirects,
        Self::BrokenLinksAndCrawl,
        Self::PageWeightAndAssets,
        Self::CachingAndDelivery,
        Self::WebVitalsAndRuntime,
        Self::TextAlternativesAndMedia,
        Self::KeyboardAndInteraction,
        Self::FormsAndLabels,
        Self::StructureAndSemantics,
        Self::HtmlStructure,
        Self::SearchMetadata,
        Self::IndexingAndCrawling,
        Self::LanguageAndLocalisation,
        Self::ContentQuality,
        Self::LayoutAndResponsiveness,
        Self::ImagesAndMediaRendering,
        Self::BrowserErrors,
        Self::InteractionBehaviour,
        Self::Other,
    ];

    /// The words for the theme.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SecurityHeaders => "Security headers",
            Self::TransportAndTls => "Transport and TLS",
            Self::Cookies => "Cookies",
            Self::PageAndFormSecurity => "Page and form security",
            Self::PrivacyAndTracking => "Privacy and tracking",
            Self::AvailabilityAndRedirects => "Availability and redirects",
            Self::BrokenLinksAndCrawl => "Broken links and crawl",
            Self::PageWeightAndAssets => "Page weight and assets",
            Self::CachingAndDelivery => "Caching and delivery",
            Self::WebVitalsAndRuntime => "Core Web Vitals and runtime",
            Self::TextAlternativesAndMedia => "Text alternatives and media",
            Self::KeyboardAndInteraction => "Keyboard and interaction",
            Self::FormsAndLabels => "Forms and labels",
            Self::StructureAndSemantics => "Structure and semantics",
            Self::HtmlStructure => "HTML structure",
            Self::SearchMetadata => "Search metadata",
            Self::IndexingAndCrawling => "Indexing and crawling",
            Self::LanguageAndLocalisation => "Language and localisation",
            Self::ContentQuality => "Content quality",
            Self::LayoutAndResponsiveness => "Layout and responsiveness",
            Self::ImagesAndMediaRendering => "Images and media rendering",
            Self::BrowserErrors => "Browser errors",
            Self::InteractionBehaviour => "Interaction behaviour",
            Self::Other => "Other",
        }
    }
}

/// What one theme holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeTally {
    /// The theme.
    pub theme: Theme,
    /// Findings in it.
    pub findings: usize,
    /// Distinct pages those findings were raised on.
    pub pages: usize,
    /// The highest severity among them.
    pub worst: Severity,
}

/// The themes that hold findings, in the printed order: worst severity first, then most findings,
/// then by theme name. A theme without findings is not listed, and the counts add up to the number of
/// findings given.
#[must_use]
pub fn theme_tallies<'a>(findings: impl IntoIterator<Item = &'a FindingView>) -> Vec<ThemeTally> {
    let mut held: BTreeMap<Theme, (usize, BTreeSet<&str>, Severity)> = BTreeMap::new();
    for finding in findings {
        let entry = held
            .entry(finding.theme)
            .or_insert_with(|| (0, BTreeSet::new(), finding.severity));
        entry.0 += 1;
        entry.1.insert(finding.page_url.as_str());
        entry.2 = entry.2.max(finding.severity);
    }
    let mut tallies: Vec<ThemeTally> = held
        .into_iter()
        .map(|(theme, (findings, pages, worst))| ThemeTally {
            theme,
            findings,
            pages: pages.len(),
            worst,
        })
        .collect();
    tallies.sort_by_key(|t| (Reverse(t.worst), Reverse(t.findings), t.theme.label()));
    tallies
}

/// The order themes are listed in, in words, for a screen to print.
pub const THEME_ORDER_POLICY: [&str; 3] = [
    "Worst severity first.",
    "Then the theme with the most findings.",
    "Then by theme name.",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Confidence;
    use crate::verdict::QualityDomain;

    fn finding(theme: Theme, page: &str, severity: Severity) -> FindingView {
        FindingView {
            page_url: page.to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme,
            rule_id: "r".to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence: Confidence::High,
            title: String::new(),
            summary: String::new(),
            remediation: None,
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    #[test]
    fn every_theme_has_its_own_words_and_other_comes_last() {
        let labels: BTreeSet<_> = Theme::ALL.into_iter().map(Theme::label).collect();
        assert_eq!(labels.len(), Theme::ALL.len());
        assert_eq!(Theme::ALL.last(), Some(&Theme::Other));
    }

    #[test]
    fn the_counts_of_the_themes_add_up_to_the_findings_and_the_worst_severity_is_the_maximum() {
        let all = vec![
            finding(Theme::SecurityHeaders, "a", Severity::Medium),
            finding(Theme::SecurityHeaders, "b", Severity::High),
            finding(Theme::SecurityHeaders, "a", Severity::Low),
            finding(Theme::Cookies, "a", Severity::Low),
            finding(Theme::Other, "c", Severity::Info),
        ];
        let tallies = theme_tallies(&all);
        assert_eq!(tallies.iter().map(|t| t.findings).sum::<usize>(), all.len());
        let headers = tallies
            .iter()
            .find(|t| t.theme == Theme::SecurityHeaders)
            .expect("held");
        assert_eq!(
            (headers.findings, headers.pages, headers.worst),
            (3, 2, Severity::High)
        );
    }

    #[test]
    fn equal_severity_and_count_ties_follow_theme_label_alphabetically() {
        // Enum order puts SecurityHeaders before Cookies, label order puts Cookies first.
        let all = vec![
            finding(Theme::SecurityHeaders, "a", Severity::Medium),
            finding(Theme::Cookies, "a", Severity::Medium),
        ];
        let tallies = theme_tallies(&all);
        assert_eq!(tallies.len(), 2);
        assert_eq!(tallies[0].theme, Theme::Cookies);
        assert_eq!(tallies[1].theme, Theme::SecurityHeaders);
    }

    #[test]
    fn themes_are_listed_worst_first_then_by_size_then_by_name_and_empty_ones_are_not_listed() {
        let all = vec![
            finding(Theme::Cookies, "a", Severity::Low),
            finding(Theme::Cookies, "b", Severity::Low),
            finding(Theme::HtmlStructure, "a", Severity::Low),
            finding(Theme::SecurityHeaders, "a", Severity::Critical),
        ];
        let order: Vec<_> = theme_tallies(&all).into_iter().map(|t| t.theme).collect();
        assert_eq!(
            order,
            [Theme::SecurityHeaders, Theme::Cookies, Theme::HtmlStructure]
        );
        assert_eq!(theme_tallies(&Vec::<FindingView>::new()).len(), 0);
    }
}
