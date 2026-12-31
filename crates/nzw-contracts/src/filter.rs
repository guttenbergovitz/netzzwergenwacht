//! Which findings a view lets through.
//!
//! The Findings screen and the export both use this, so a file holds exactly what the screen
//! shows for the same filter.

use serde::{Deserialize, Serialize};

use crate::finding::Severity;
use crate::theme::Theme;
use crate::verdict::QualityDomain;
use crate::workbench::FindingView;

/// Whether waived findings are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverFilter {
    /// Waived and unwaived findings.
    #[default]
    Any,
    /// Only the findings an active waiver suppressed.
    Waived,
    /// Only the findings no waiver suppressed.
    NotWaived,
}

impl WaiverFilter {
    /// Every choice, in the order a filter lists them.
    pub const ALL: [Self; 3] = [Self::Any, Self::Waived, Self::NotWaived];

    /// The words for the choice.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Any => "Waived and not waived",
            Self::Waived => "Waived only",
            Self::NotWaived => "Not waived only",
        }
    }
}

/// Which findings are visible.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FindingFilter {
    /// Only this severity, when set.
    pub severity: Option<Severity>,
    /// Only this quality domain, when set.
    pub domain: Option<QualityDomain>,
    /// Only this theme, when set.
    pub theme: Option<Theme>,
    /// Only rules whose identifier contains this text, ignoring case.
    pub rule: String,
    /// Only pages whose URL contains this text, ignoring case.
    pub url: String,
    /// Whether waived findings are listed.
    pub waiver: WaiverFilter,
}

fn contains_ignoring_case(haystack: &str, needle: &str) -> bool {
    needle.is_empty() || haystack.to_lowercase().contains(&needle.to_lowercase())
}

impl FindingFilter {
    /// Whether the filter lets a finding through.
    #[must_use]
    pub fn admits(&self, finding: &FindingView) -> bool {
        self.severity.is_none_or(|s| s == finding.severity)
            && self.domain.is_none_or(|d| d == finding.domain)
            && self.theme.is_none_or(|t| t == finding.theme)
            && contains_ignoring_case(&finding.rule_id, self.rule.trim())
            && contains_ignoring_case(&finding.page_url, self.url.trim())
            && match self.waiver {
                WaiverFilter::Any => true,
                WaiverFilter::Waived => finding.waiver.is_some(),
                WaiverFilter::NotWaived => finding.waiver.is_none(),
            }
    }

    /// Whether the filter restricts nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The filter in words, for a file or a screen to say what it holds. Empty when it
    /// restricts nothing.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(severity) = self.severity {
            parts.push(format!("severity {severity:?}"));
        }
        if let Some(domain) = self.domain {
            parts.push(format!("domain {}", domain.label()));
        }
        if let Some(theme) = self.theme {
            parts.push(format!("theme {}", theme.label()));
        }
        if !self.rule.trim().is_empty() {
            parts.push(format!("rule contains \"{}\"", self.rule.trim()));
        }
        if !self.url.trim().is_empty() {
            parts.push(format!("URL contains \"{}\"", self.url.trim()));
        }
        if self.waiver != WaiverFilter::Any {
            parts.push(self.waiver.label().to_lowercase());
        }
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Confidence;
    use crate::workbench::WaiverView;

    fn finding(rule: &str, page: &str, severity: Severity, domain: QualityDomain) -> FindingView {
        FindingView {
            page_url: page.to_owned(),
            finding_index: 0,
            domain,
            theme: Theme::Other,
            rule_id: rule.to_owned(),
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
    fn an_empty_filter_admits_everything_and_describes_nothing() {
        let any = finding(
            "sec.csp",
            "https://x.test/a",
            Severity::High,
            QualityDomain::SurfaceSecurity,
        );
        assert!(FindingFilter::default().admits(&any));
        assert!(FindingFilter::default().is_empty());
        assert_eq!(FindingFilter::default().describe(), "");
    }

    #[test]
    fn conditions_combine_and_text_ignores_case_and_surrounding_space() {
        let csp = finding(
            "sec.csp",
            "https://x.test/B",
            Severity::High,
            QualityDomain::SurfaceSecurity,
        );
        let by = |filter: FindingFilter| filter.admits(&csp);
        assert!(by(FindingFilter {
            rule: " SEC.CSP ".to_owned(),
            ..FindingFilter::default()
        }));
        assert!(by(FindingFilter {
            url: "/b".to_owned(),
            ..FindingFilter::default()
        }));
        assert!(!by(FindingFilter {
            severity: Some(Severity::Low),
            ..FindingFilter::default()
        }));
        assert!(!by(FindingFilter {
            severity: Some(Severity::High),
            domain: Some(QualityDomain::Accessibility),
            ..FindingFilter::default()
        }));
    }

    #[test]
    fn the_waiver_choice_picks_waived_or_unwaived_findings() {
        let mut waived = finding("r", "p", Severity::Low, QualityDomain::Privacy);
        waived.waiver = Some(WaiverView {
            reason: "x".to_owned(),
            expires_at_unix_secs: 1,
        });
        let plain = finding("r", "p", Severity::Low, QualityDomain::Privacy);
        let only = |waiver| FindingFilter {
            waiver,
            ..FindingFilter::default()
        };
        assert!(
            only(WaiverFilter::Waived).admits(&waived)
                && !only(WaiverFilter::Waived).admits(&plain)
        );
        assert!(
            only(WaiverFilter::NotWaived).admits(&plain)
                && !only(WaiverFilter::NotWaived).admits(&waived)
        );
    }

    #[test]
    fn a_theme_narrows_the_findings_and_is_named_in_the_description() {
        let mut headers = finding(
            "sec.csp",
            "p",
            Severity::High,
            QualityDomain::SurfaceSecurity,
        );
        headers.theme = Theme::SecurityHeaders;
        let cookies = finding(
            "sec.cookies.x",
            "p",
            Severity::High,
            QualityDomain::SurfaceSecurity,
        );
        let filter = FindingFilter {
            theme: Some(Theme::SecurityHeaders),
            ..FindingFilter::default()
        };
        assert!(filter.admits(&headers) && !filter.admits(&cookies));
        assert_eq!(filter.describe(), "theme Security headers");
        assert!(!filter.is_empty());
    }

    #[test]
    fn a_filter_is_described_in_words_for_a_file_to_state() {
        let filter = FindingFilter {
            severity: Some(Severity::High),
            domain: Some(QualityDomain::SurfaceSecurity),
            rule: "csp".to_owned(),
            ..FindingFilter::default()
        };
        assert_eq!(
            filter.describe(),
            "severity High; domain Surface Security; rule contains \"csp\""
        );
    }
}
