use super::*;

#[test]
fn counts_consent_markers_in_executable_inline_scripts_only() {
    let html = r#"<!doctype html><html><head>
        <script>
            window.dataLayer = window.dataLayer || [];
            function gtag(){dataLayer.push(arguments);}
            gtag('consent', 'default', {'analytics_storage': 'denied'});
            gtag("consent", "update", {'ad_storage': 'granted'});
            window.__tcfapi('addEventListener', 2, function(){});
            dataLayer.push({'consentMode': {'region': 'EEA'}});
        </script>
        <script type="application/ld+json">{"name": "dataLayer __tcfapi gtag('consent' decoy"}</script>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>
        </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    assert_eq!(obs.consent_wiring.tcf_api, 1);
    assert_eq!(obs.consent_wiring.gtag_consent, 2);
    assert!(
        obs.consent_wiring.data_layer >= 3,
        "{:?}",
        obs.consent_wiring
    );
    assert_eq!(obs.consent_wiring.consent_mode, 1);
    assert!(obs.consent_wiring.total() >= 7);
}

#[test]
fn consent_wiring_counts_zero_for_plain_documents() {
    let obs = DocumentObservations::from_html(
        "<html><head><script src=\"/app.js\"></script></head><body><p>hi</p></body></html>",
    );
    assert_eq!(obs.consent_wiring, ConsentWiringCounts::default());
}

#[test]
fn extracts_shared_observations_in_single_parse() {
    let html = r#"<!doctype html><html lang="en-GB"><head>
        <title>Test Page</title>
        <meta name="description" content="Desc">
        <link rel="canonical" href="https://example.org/">
    </head><body>
        <header><nav><a href="/home">Home</a></nav></header>
        <main>
            <h1 id="dup">Title</h1>
            <h2 id="dup">Sub</h2>
            <img src="/a.png" alt="Logo">
            <form><label for="email">Email</label><input id="email" type="email"></form>
        </main>
        <footer>Footer</footer>
    </body></html>"#;

    let obs = DocumentObservations::from_html(html);
    assert_eq!(obs.title.as_deref(), Some("Test Page"));
    assert_eq!(obs.html_lang.as_deref(), Some("en-GB"));
    assert_eq!(obs.duplicate_ids, vec!["dup"]);
    assert_eq!(obs.headings.len(), 2);
    assert_eq!(obs.landmarks.main_count, 1);
    assert_eq!(obs.images.len(), 1);
    assert_eq!(obs.form_controls.len(), 1);
    assert!(obs.label_for_ids.contains("email"));
}

#[test]
fn excludes_non_focusable_aria_hidden_honeypot_inputs_only() {
    let html = r#"<!doctype html><html lang="en"><body>
        <form>
            <input type="text" name="website" tabindex="-1" aria-hidden="true">
            <input type="text" name="still_focusable" aria-hidden="true">
            <input type="email" id="real">
        </form>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    assert_eq!(obs.form_controls.len(), 2);
}

#[test]
fn extracts_rich_slice_1_observations() {
    let html = r##"<!doctype html><html lang="en-GB"><head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Rich Page</title>
        <link rel="icon" href="/favicon.ico">
        <link rel="alternate" hreflang="en" href="https://example.org/en">
        <link rel="alternate" hreflang="x-default" href="https://example.org/">
        <meta property="og:title" content="OG Rich">
        <meta name="twitter:card" content="summary_large_image">
        <link rel="stylesheet" href="https://cdn.example.org/app.css" integrity="sha384-abc">
        <script src="https://cdn.example.org/app.js" defer></script>
        <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite"}</script>
    </head><body>
        <a href="#main-content">Skip to main content</a>
        <a href="https://external.example.com/" target="_blank" rel="noopener">External</a>
        <main id="main-content">
            <img src="/hero.webp" alt="Hero" width="800" height="600" loading="eager">
            <form action="/submit" method="POST"><input type="text" aria-label="Name"></form>
        </main>
    </body></html>"##;

    let obs = DocumentObservations::from_html(html);
    assert!(obs.charset_declared);
    assert_eq!(
        obs.viewport_meta.as_deref(),
        Some("width=device-width, initial-scale=1")
    );
    assert!(obs.has_favicon);
    assert!(obs.has_skip_link);
    assert_eq!(obs.hreflang_count, 2);
    assert_eq!(obs.hreflangs[0].lang, "en");
    assert_eq!(obs.json_ld_count, 1);
    assert!(obs.json_ld_blocks[0].contains("WebSite"));
    assert_eq!(obs.social_meta.og_title.as_deref(), Some("OG Rich"));
    assert_eq!(
        obs.social_meta.twitter_card.as_deref(),
        Some("summary_large_image")
    );
    assert_eq!(obs.stylesheets.len(), 1);
    assert_eq!(obs.stylesheets[0].integrity.as_deref(), Some("sha384-abc"));
    assert_eq!(obs.scripts.len(), 2);
    assert!(obs.scripts[0].is_defer);
    assert_eq!(obs.links.len(), 2);
    assert_eq!(obs.links[1].rel.as_deref(), Some("noopener"));
    assert_eq!(obs.images[0].width.as_deref(), Some("800"));
    assert_eq!(obs.images[0].height.as_deref(), Some("600"));
    assert_eq!(obs.images[0].loading.as_deref(), Some("eager"));
    assert_eq!(obs.forms.len(), 1);
    assert_eq!(obs.forms[0].method.as_deref(), Some("post"));
    assert!(obs.visible_text_sample.contains("Skip to main content"));
}

#[test]
fn extracts_wave5_accessibility_and_trust_observations() {
    let html = r#"<!doctype html><html lang="en-GB"><head>
        <meta http-equiv="refresh" content="5;url=/next">
        <meta name="author" content="Krzysztof">
    </head><body>
        <table><tr><td>Cell</td></tr></table>
        <table role="presentation"><tr><td>Layout</td></tr></table>
        <iframe src="/embed"></iframe>
        <iframe src="/ok" title="Embedded map"></iframe>
        <div tabindex="2">Jump</div>
        <video autoplay src="/clip.mp4"></video>
        <video autoplay muted src="/bg.mp4"></video>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    assert_eq!(obs.meta_refresh.as_deref(), Some("5;url=/next"));
    assert_eq!(obs.tables_without_headers, 1);
    assert_eq!(obs.iframes_without_title, 1);
    assert_eq!(obs.positive_tabindex_count, 1);
    assert_eq!(obs.autoplay_unmuted_media, 1);
    assert_eq!(obs.author_or_date_signal, Some("meta"));
}

#[test]
fn attributes_link_regions_from_semantic_ancestors() {
    let html = r#"<html><body>
        <header><a href="/logo">Logo</a><nav><a href="/nav">Nav</a></nav></header>
        <main><a href="/article">Article</a></main>
        <aside><a href="/related">Related</a></aside>
        <footer><a href="/privacy">Privacy</a></footer>
        <div><a href="/other">Other</a></div>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let regions: Vec<(&str, LinkRegion)> = obs
        .links
        .iter()
        .map(|l| (l.href.as_str(), l.region))
        .collect();
    assert_eq!(
        regions,
        vec![
            ("/logo", LinkRegion::Header),
            ("/nav", LinkRegion::Nav),
            ("/article", LinkRegion::Main),
            ("/related", LinkRegion::Aside),
            ("/privacy", LinkRegion::Footer),
            ("/other", LinkRegion::Body),
        ]
    );
}
