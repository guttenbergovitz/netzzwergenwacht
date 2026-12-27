//! Subresources of a run: scripts, stylesheets, images, fonts and manifests the pages refer to.
//!
//! The engine records, for each, whether it was acquired and what the response showed. A fact the
//! response did not show stays unknown on this screen: a resource that was never acquired does
//! not read as one without an `ETag`, and a body cut at the byte cap is a lower bound.

use dioxus::prelude::*;
use nzw_contracts::workbench::{ResourceKindView, ResourceStatusView, ResourceView};

use crate::components::{Panel, Select};

/// How many resources the table lists. A longer list says how many are not shown.
pub const RESOURCE_LIST_LIMIT: usize = 100;

/// The most resources the explorer asks the service for.
pub const RESOURCE_READ_LIMIT: usize = 5_000;

const KINDS: [ResourceKindView; 5] = [
    ResourceKindView::Script,
    ResourceKindView::Stylesheet,
    ResourceKindView::Image,
    ResourceKindView::Font,
    ResourceKindView::Manifest,
];

/// The words for a kind.
#[must_use]
pub const fn kind_label(kind: ResourceKindView) -> &'static str {
    match kind {
        ResourceKindView::Script => "Scripts",
        ResourceKindView::Stylesheet => "Stylesheets",
        ResourceKindView::Image => "Images",
        ResourceKindView::Font => "Fonts",
        ResourceKindView::Manifest => "Manifests",
    }
}

/// The words for whether a resource was acquired.
#[must_use]
pub const fn status_label(status: ResourceStatusView) -> &'static str {
    match status {
        ResourceStatusView::Fetched => "Fetched",
        ResourceStatusView::Failed => "Failed",
        ResourceStatusView::SkippedBudget => "Not acquired (bound reached)",
    }
}

/// How many resources of one kind ended each way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindTally {
    /// The kind.
    pub kind: ResourceKindView,
    /// Acquired.
    pub fetched: usize,
    /// Attempted and failed.
    pub failed: usize,
    /// Never acquired.
    pub skipped: usize,
}

/// The tally of each kind that has resources, in a fixed order.
#[must_use]
pub fn tallies(resources: &[ResourceView]) -> Vec<KindTally> {
    KINDS
        .into_iter()
        .filter_map(|kind| {
            let count = |status| {
                resources
                    .iter()
                    .filter(|r| r.kind == kind && r.status == status)
                    .count()
            };
            let tally = KindTally {
                kind,
                fetched: count(ResourceStatusView::Fetched),
                failed: count(ResourceStatusView::Failed),
                skipped: count(ResourceStatusView::SkippedBudget),
            };
            (tally.fetched + tally.failed + tally.skipped > 0).then_some(tally)
        })
        .collect()
}

/// A header that may or may not have been sent. `None` means the response did not show it, which
/// is not the same as absent.
#[must_use]
pub const fn sent_words(sent: Option<bool>) -> &'static str {
    match sent {
        Some(true) => "sent",
        Some(false) => "not sent",
        None => "not observed",
    }
}

/// A body size in bytes, as a lower bound when reading stopped at the cap.
#[must_use]
pub fn size_words(resource: &ResourceView) -> String {
    match (resource.byte_len, resource.truncated) {
        (None, _) => "not observed".to_owned(),
        (Some(bytes), true) => format!("at least {bytes} B"),
        (Some(bytes), false) => format!("{bytes} B"),
    }
}

/// The pages that refer to a subresource, or `not recorded` when none were stored.
#[must_use]
pub fn referring_pages_words(resource: &ResourceView) -> String {
    if resource.referring_pages.is_empty() {
        return "not recorded".to_owned();
    }
    let joined = resource.referring_pages.join(", ");
    if resource.referring_pages_truncated {
        format!("{joined}, and more")
    } else {
        joined
    }
}

/// The resources of a run and what was observed about each.
#[component]
pub fn ResourcesPanel(resources: Vec<ResourceView>, truncated: bool) -> Element {
    let mut kind = use_signal(|| 0_usize);
    let shown_kind = kind().checked_sub(1).and_then(|i| KINDS.get(i).copied());
    let mut options = vec!["All kinds".to_owned()];
    options.extend(KINDS.iter().map(|k| kind_label(*k).to_owned()));
    let rows: Vec<&ResourceView> = resources
        .iter()
        .filter(|r| shown_kind.is_none_or(|k| r.kind == k))
        .collect();
    let hidden = rows.len().saturating_sub(RESOURCE_LIST_LIMIT);
    let total = resources.len();
    rsx! {
        Panel { title: "Resources".to_owned(),
            if resources.is_empty() {
                p { "The run recorded no subresources." }
            } else {
                p { "{total} subresource(s) read." }
                if truncated {
                    p { class: "nzw-notice",
                        "The run has more subresources than the {RESOURCE_READ_LIMIT} read, so these counts are not complete."
                    }
                }
                table { class: "nzw-table",
                    caption { "By kind" }
                    thead {
                        tr {
                            th { scope: "col", "Kind" }
                            th { scope: "col", "Fetched" }
                            th { scope: "col", "Failed" }
                            th { scope: "col", "Not acquired" }
                        }
                    }
                    tbody {
                        for tally in tallies(&resources) {
                            tr { key: "{kind_label(tally.kind)}",
                                td { "{kind_label(tally.kind)}" }
                                td { "{tally.fetched}" }
                                td { "{tally.failed}" }
                                td { "{tally.skipped}" }
                            }
                        }
                    }
                }
                Select {
                    id: "resource-kind".to_owned(),
                    label: "Show".to_owned(),
                    options,
                    selected: kind(),
                    onchange: move |index| kind.set(index),
                }
                table { class: "nzw-table",
                    caption { "Resources" }
                    thead {
                        tr {
                            th { scope: "col", "Status" }
                            th { scope: "col", "URL" }
                            th { scope: "col", "HTTP" }
                            th { scope: "col", "Type" }
                            th { scope: "col", "Size" }
                            th { scope: "col", "Cache-Control" }
                            th { scope: "col", "ETag" }
                            th { scope: "col", "Last-Modified" }
                        }
                    }
                    tbody {
                        for (index , resource) in rows.iter().take(RESOURCE_LIST_LIMIT).enumerate() {
                            tr { key: "{index}",
                                td { "{status_label(resource.status)}" }
                                td { code { "{resource.url}" } }
                                td {
                                    if let Some(status) = resource.http_status {
                                        "{status}"
                                    } else {
                                        "not observed"
                                    }
                                }
                                td { "{resource.content_type.as_deref().unwrap_or(\"not observed\")}" }
                                td { "{size_words(resource)}" }
                                td { "{resource.cache_control.as_deref().unwrap_or(\"not observed\")}" }
                                td { "{sent_words(resource.etag_present)}" }
                                td { "{sent_words(resource.last_modified_present)}" }
                            }
                            if let Some(error) = resource.error.as_ref() {
                                tr { key: "{index}-error",
                                    td { colspan: "8", "Failed: {error}" }
                                }
                            }
                            if !resource.referring_pages.is_empty() {
                                tr { key: "{index}-pages",
                                    td { colspan: "8", "Referenced on: {referring_pages_words(resource)}" }
                                }
                            }
                        }
                    }
                }
                if hidden > 0 {
                    p { class: "nzw-notice", "{hidden} more are not shown." }
                }
            }
            p { class: "nzw-hint",
                "Whether each collector succeeded on each page is not stored."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(url: &str, kind: ResourceKindView, status: ResourceStatusView) -> ResourceView {
        ResourceView {
            url: url.to_owned(),
            kind,
            status,
            http_status: None,
            content_type: None,
            content_encoding: None,
            byte_len: None,
            cache_control: None,
            etag_present: None,
            last_modified_present: None,
            truncated: false,
            error: None,
            sniffed_mime: None,
            image_dimensions: None,
            referring_pages: Vec::new(),
            referring_pages_truncated: false,
        }
    }

    fn render(resources: Vec<ResourceView>, truncated: bool) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            resources: Vec<ResourceView>,
            truncated: bool,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| rsx! { ResourcesPanel { resources: p.resources, truncated: p.truncated } },
            P {
                resources,
                truncated,
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn what_the_response_did_not_show_is_not_observed_and_never_absent() {
        assert_eq!(sent_words(None), "not observed");
        assert_eq!(sent_words(Some(false)), "not sent");
        assert_eq!(sent_words(Some(true)), "sent");
        let mut cut = resource("u", ResourceKindView::Script, ResourceStatusView::Fetched);
        assert_eq!(size_words(&cut), "not observed");
        cut.byte_len = Some(10);
        assert_eq!(size_words(&cut), "10 B");
        cut.truncated = true;
        assert_eq!(size_words(&cut), "at least 10 B");
    }

    #[test]
    fn the_tally_counts_each_kind_by_how_it_ended_and_skips_kinds_with_none() {
        use ResourceKindView::{Image, Script};
        use ResourceStatusView::{Failed, Fetched, SkippedBudget};
        let list = vec![
            resource("a", Script, Fetched),
            resource("b", Script, Failed),
            resource("c", Script, SkippedBudget),
            resource("d", Image, Fetched),
        ];
        assert_eq!(
            tallies(&list),
            [
                KindTally {
                    kind: Script,
                    fetched: 1,
                    failed: 1,
                    skipped: 1
                },
                KindTally {
                    kind: Image,
                    fetched: 1,
                    failed: 0,
                    skipped: 0
                },
            ]
        );
    }

    #[test]
    fn a_resource_that_was_never_acquired_shows_nothing_it_did_not_observe() {
        let skipped = resource(
            "https://x.test/a.js",
            ResourceKindView::Script,
            ResourceStatusView::SkippedBudget,
        );
        let html = render(vec![skipped], false);
        assert!(html.contains("Not acquired (bound reached)"), "{html}");
        assert!(html.contains("https://x.test/a.js"), "{html}");
        assert!(
            !html.contains("not sent"),
            "no header is claimed absent: {html}"
        );
        assert!(html.contains("not observed"), "{html}");
        assert!(
            html.contains("Whether each collector succeeded on each page is not stored"),
            "{html}"
        );
    }

    #[test]
    fn a_failed_resource_shows_why_and_a_cut_body_is_a_lower_bound() {
        let mut failed = resource(
            "https://x.test/b.css",
            ResourceKindView::Stylesheet,
            ResourceStatusView::Failed,
        );
        failed.error = Some("connection reset".to_owned());
        failed.referring_pages = vec![
            "https://x.test/".to_owned(),
            "https://x.test/about".to_owned(),
        ];
        let mut big = resource(
            "https://x.test/c.png",
            ResourceKindView::Image,
            ResourceStatusView::Fetched,
        );
        big.byte_len = Some(2_048);
        big.truncated = true;
        big.http_status = Some(200);
        big.etag_present = Some(true);
        big.referring_pages = vec!["https://x.test/".to_owned()];
        big.referring_pages_truncated = true;
        let html = render(vec![failed, big], true);
        assert!(html.contains("Failed: connection reset"), "{html}");
        assert!(
            html.contains("Referenced on: https://x.test/, https://x.test/about"),
            "{html}"
        );
        assert!(
            html.contains("Referenced on: https://x.test/, and more"),
            "{html}"
        );
        assert!(html.contains("at least 2048 B"), "{html}");
        assert!(html.contains("<td>sent</td>"), "{html}");
        assert!(html.contains("more subresources than the"), "{html}");
    }

    #[test]
    fn a_long_list_says_how_many_it_leaves_out_and_an_empty_run_says_so() {
        let many: Vec<_> = (0..RESOURCE_LIST_LIMIT + 3)
            .map(|i| {
                resource(
                    &format!("https://x.test/{i:03}.js"),
                    ResourceKindView::Script,
                    ResourceStatusView::Fetched,
                )
            })
            .collect();
        let html = render(many, false);
        assert!(html.contains("3 more are not shown."), "{html}");
        assert!(
            !html.contains(&format!("{:03}.js", RESOURCE_LIST_LIMIT + 1)),
            "{html}"
        );
        let empty = render(Vec::new(), false);
        assert!(
            empty.contains("The run recorded no subresources."),
            "{empty}"
        );
    }
}
