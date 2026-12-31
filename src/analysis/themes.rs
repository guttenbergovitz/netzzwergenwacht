//! Which theme a rule belongs to.
//!
//! The mapping is by the first two parts of the rule identifier, `family.group`, so a new rule
//! in a known group needs nothing and a new group needs a decision. The rule catalogue test
//! fails for a declared rule that no theme claims (ADR 0046).

use nzw_contracts::theme::Theme;

/// The first two dot-separated parts of a rule identifier, or the whole of it when it has fewer.
fn group_of(rule_id: &str) -> &str {
    rule_id
        .match_indices('.')
        .nth(1)
        .map_or(rule_id, |(end, _)| &rule_id[..end])
}

/// The theme of a rule. A rule whose group no theme claims is [`Theme::Other`].
#[must_use]
pub fn theme_for_rule(rule_id: &str) -> Theme {
    match group_of(rule_id) {
        "sec.headers" | "sec.csp" | "sec.exposure" => Theme::SecurityHeaders,
        "sec.tls" | "sec.transport" => Theme::TransportAndTls,
        "sec.cookies" => Theme::Cookies,
        "sec.access" | "sec.dom" | "sec.forms" | "sec.integrity" | "sec.resources"
        | "sec.deploy" => Theme::PageAndFormSecurity,
        "sec.privacy" | "adblock.easylist" | "adblock.easyprivacy" | "browser.analytics" => {
            Theme::PrivacyAndTracking
        }
        "netz.http" | "netz.url" | "netz.redirect" => Theme::AvailabilityAndRedirects,
        "netz.links" | "graph.links" | "graph.crawl" | "graph.resources" => {
            Theme::BrokenLinksAndCrawl
        }
        "perf.assets" | "perf.images" | "perf.font" | "perf.css" | "perf.js" | "perf.resources"
        | "perf.waterfall" => Theme::PageWeightAndAssets,
        "perf.cache" | "perf.http" => Theme::CachingAndDelivery,
        "perf.lcp" | "perf.cls" | "perf.inp" | "perf.runtime" | "perf.browser" | "perf.dom" => {
            Theme::WebVitalsAndRuntime
        }
        "a11y.images" | "a11y.media" => Theme::TextAlternativesAndMedia,
        "a11y.focus" | "a11y.interactive" | "a11y.behavioural" | "a11y.motion" => {
            Theme::KeyboardAndInteraction
        }
        "a11y.forms" => Theme::FormsAndLabels,
        "a11y.doc" | "a11y.tables" | "a11y.links" | "a11y.iframes" | "a11y.aria"
        | "a11y.rendered" | "a11y.ax" | "a11y.structure" => Theme::StructureAndSemantics,
        "str.doc" | "str.forms" | "str.headings" | "str.html" | "str.interactive"
        | "str.landmarks" | "str.nav" | "str.resources" | "str.tech" => Theme::HtmlStructure,
        "such.meta" | "such.canonical" | "such.social" | "such.schema" | "graph.schema"
        | "graph.seo" | "site.seo" | "site.schema" | "such.ax" | "site.ax" => Theme::SearchMetadata,
        "such.indexability" | "such.crawl" | "such.feeds" | "such.url" | "graph.url"
        | "site.robots" | "site.sitemap" | "site.origin" => Theme::IndexingAndCrawling,
        "such.i18n" | "inh.i18n" | "inh.language" | "graph.i18n" | "site.i18n" => {
            Theme::LanguageAndLocalisation
        }
        "inh.content" | "inh.integrity" | "inh.trust" | "site.trust" | "inh.ax"
        | "graph.content" | "site.content" => Theme::ContentQuality,
        "vis.layout" | "vis.mobile" | "vis.rendered" | "browser.layout" => {
            Theme::LayoutAndResponsiveness
        }
        "vis.images" | "vis.assets" | "vis.media" => Theme::ImagesAndMediaRendering,
        "browser.console" | "browser.js" | "browser.network" | "browser.runtime" => {
            Theme::BrowserErrors
        }
        "browser.interaction" | "func.interaction" => Theme::InteractionBehaviour,
        _ => Theme::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_placed_by_its_family_and_group() {
        assert_eq!(theme_for_rule("sec.headers.csp"), Theme::SecurityHeaders);
        assert_eq!(
            theme_for_rule("sec.csp.unsafe_inline"),
            Theme::SecurityHeaders
        );
        assert_eq!(theme_for_rule("sec.tls.expiry"), Theme::TransportAndTls);
        assert_eq!(
            theme_for_rule("a11y.images.alt"),
            Theme::TextAlternativesAndMedia
        );
        assert_eq!(
            theme_for_rule("perf.cache.control"),
            Theme::CachingAndDelivery
        );
        assert_eq!(
            theme_for_rule("such.meta.description"),
            Theme::SearchMetadata
        );
        assert_eq!(
            theme_for_rule("browser.network.failed_requests"),
            Theme::BrowserErrors
        );
        assert_eq!(
            theme_for_rule("adblock.easylist.match"),
            Theme::PrivacyAndTracking
        );
    }

    #[test]
    fn a_rule_in_an_unknown_group_or_with_no_group_is_other() {
        assert_eq!(theme_for_rule("future.group.rule"), Theme::Other);
        assert_eq!(theme_for_rule("sec"), Theme::Other);
        assert_eq!(theme_for_rule(""), Theme::Other);
    }

    #[test]
    fn the_group_is_the_first_two_parts() {
        assert_eq!(group_of("a.b.c.d"), "a.b");
        assert_eq!(group_of("a.b"), "a.b");
        assert_eq!(group_of("a"), "a");
    }
}
