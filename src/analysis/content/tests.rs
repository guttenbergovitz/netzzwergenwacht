use super::*;
use crate::domain::{AuditTarget, HttpHeader, Measurement, MeasurementUnit, TargetPolicy};

fn http_with_body(body: &str, headers: Vec<(&str, &str)>) -> (HttpEvidence, DocumentObservations) {
    let _ = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let http = HttpEvidence {
        final_url: "https://example.com/".to_owned(),
        status_code: 200,
        redirect_chain: Vec::new(),
        headers: headers
            .into_iter()
            .map(|(n, v)| HttpHeader {
                name: n.to_owned(),
                value: v.to_owned(),
            })
            .collect(),
        elapsed_ms: Measurement::Measured {
            value: 10,
            unit: MeasurementUnit::Milliseconds,
        },
        body_bytes: body.len(),
        body_truncated: false,
        body_text: body.to_owned(),
    };
    let obs = DocumentObservations::from_html(body);
    (http, obs)
}

#[test]
fn flags_very_thin_content_and_ignores_scripts() {
    let html = "<html><body><script>var x = 'one two three four five';</script><p>Hello world</p></body></html>";
    let (http, obs) = http_with_body(html, Vec::new());
    assert_eq!(obs.visible_word_count, 2);
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_THIN_CONTENT && f.severity == Severity::Medium)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_FRESHNESS_HEADERS)
    );
}

#[test]
fn detects_duplicate_paragraphs_without_source_newlines() {
    let paragraph =
        "This paragraph contains enough words to be considered substantial during the audit.";
    let html = format!("<main><p>{paragraph}</p><p>{paragraph}</p></main>");
    let (http, obs) = http_with_body(&html, vec![]);
    assert!(
        analyse(&http, &obs)
            .findings
            .iter()
            .any(|finding| finding.rule_id.as_str() == RULE_DUPLICATE_PARAGRAPHS)
    );
}

#[test]
fn passes_for_substantive_content_with_last_modified() {
    let html = r#"<html lang="en"><body><main>
        <h1>Comprehensive Web Quality Audit Guide</h1>
        <p>This is a clear and unique first paragraph with substantive content about web quality and diagnostic capabilities.
        We explore various aspects of automated testing and verification procedures that ensure optimal user experience.</p>
        <p>Here is another distinct paragraph discussing different diagnostic capabilities and metrics that matter most.
        Performance monitoring helps identify bottlenecks while accessibility testing ensures inclusive design principles.</p>
        <p>The third paragraph covers performance monitoring and accessibility considerations thoroughly with detailed examples.
        Security headers and content policies protect users from various attack vectors and ensure data integrity.</p>
        <p>Fourth paragraph explores security headers and privacy compliance requirements in detail with practical guidance.
        Regular audits help maintain standards compliance and catch regressions early in the development lifecycle.</p>
        <p>Additional content paragraph provides even more context about quality assurance methodologies and best practices.
        Automated testing combined with manual review creates a comprehensive quality assurance strategy.</p>
    </main><footer><a href="/privacy">Privacy</a> | <a href="/terms">Terms</a></footer></body></html>"#;
    let (http, obs) = http_with_body(
        html,
        vec![("last-modified", "Tue, 24 Nov 2026 12:00:00 GMT")],
    );
    let res = analyse(&http, &obs);
    for f in &res.findings {
        eprintln!("Finding: {} - {}", f.rule_id.as_str(), f.title);
    }
    assert_eq!(res.findings.len(), 0);
}

#[test]
fn flags_placeholder_title_h1_match_and_missing_legal_links() {
    let words = vec!["content"; 110].join(" ");
    let html = format!(
        "<html><head><title>Same Headline</title></head><body><h1>Same Headline</h1><p>Lorem ipsum {words}</p></body></html>"
    );
    let (http, obs) = http_with_body(
        &html,
        vec![("last-modified", "Tue, 24 Nov 2026 12:00:00 GMT")],
    );
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_PLACEHOLDER)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TITLE_H1_MATCH)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_LEGAL_LINKS)
    );
}

#[test]
fn flags_mojibake_unrendered_markup_stale_copyright_and_dense_readability() {
    let long_sentence = vec!["word"; 130].join(" ");
    let html = format!(
        "<html><body><p>Broken Ã¤ {{user.name}} [object Object] {long_sentence}</p><footer>© 2021 Acme</footer></body></html>"
    );
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MOJIBAKE));
    assert!(ids.contains(&RULE_UNRENDERED_MARKUP));
    assert!(ids.contains(&RULE_STALE_COPYRIGHT));
    assert!(ids.contains(&RULE_READABILITY));
}

#[test]
fn flags_missing_author_or_date_on_substantive_content() {
    let words = vec!["Substantive editorial sentence with clear structure."; 30].join(" ");
    let html = format!("<html><body><main><p>{words}</p></main></body></html>");
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_AUTHOR_OR_DATE)
    );
}

#[test]
fn flags_low_text_to_html_ratio_and_incomplete_ax_signals() {
    let padding = "<div><span></span></div>".repeat(150);
    let words = vec!["word"; 160].join(" ");
    let html = format!("<html><body>{padding}<p>{words}</p></body></html>");
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_AX_SIGNALS));
    let tiny_text_html = format!("<html><body>{padding}<p>hi</p></body></html>");
    let (http2, obs2) = http_with_body(&tiny_text_html, Vec::new());
    let res2 = analyse(&http2, &obs2);
    assert!(
        res2.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TEXT_TO_HTML_RATIO)
    );
}

#[test]
fn flags_unresolved_i18n_keys_and_placeholder_contacts() {
    let html = r#"<html><body>
        <p>Welcome to i18n.home.hero_title and common.nav.submit</p>
        <a href="mailto:test@example.com">Contact test@example.com</a>
    </body></html>"#;
    let (http, obs) = http_with_body(html, Vec::new());
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_UNRESOLVED_I18N_KEY));
    assert!(ids.contains(&RULE_PLACEHOLDER_CONTACT));
}

#[test]
fn flags_all_caps_headings_and_double_escaped_entities() {
    let html = r"<html><body>
        <h1>WELCOME TO OUR PLATFORM</h1>
        <p>Price is &amp;amp; details &amp;nbsp; follow.</p>
    </body></html>";
    let (http, obs) = http_with_body(html, Vec::new());
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_ALL_CAPS_HEADINGS));
    assert!(ids.contains(&RULE_DOUBLE_ESCAPED_ENTITIES));
}

#[test]
fn flags_language_mismatch_link_density_and_repeated_headings() {
    let html = r#"<html lang="en"><body>
        <h2>Read More</h2><h2>Read More</h2><h2>Read More</h2>
        <p>To jest polski tekst który nie pasuje do zadeklarowanego języka oraz zawiera wiele słów dla testu oraz przez niego jest wykrywany aby sprawdzić język.</p>
        <a href="/a">One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen</a>
        <a href="/b">Sixteen seventeen eighteen nineteen twenty twentyone twentytwo twentythree twentyfour twentyfive</a>
        <a href="/c">Twentysix twentyseven twentyeight twentynine thirty thirtyone thirtytwo thirtythree thirtyfour thirtyfive</a>
        <a href="/d">Alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron</a>
    </body></html>"#;
    let (http, obs) = http_with_body(html, Vec::new());
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_LANGUAGE_MISMATCH));
    assert!(ids.contains(&RULE_EXCESSIVE_LINK_DENSITY));
    assert!(ids.contains(&RULE_REPEATED_HEADINGS));
}

#[test]
fn repeated_headings_summary_is_deterministic_across_insertion_orders() {
    let html_a = "<html><body>\
        <h2>Zebra card</h2><h2>Zebra card</h2><h2>Zebra card</h2>\
        <h2>Alpha card</h2><h2>Alpha card</h2><h2>Alpha card</h2>\
    </body></html>";
    let html_b = "<html><body>\
        <h2>Alpha card</h2><h2>Alpha card</h2><h2>Alpha card</h2>\
        <h2>Zebra card</h2><h2>Zebra card</h2><h2>Zebra card</h2>\
    </body></html>";
    let (http_a, obs_a) = http_with_body(html_a, Vec::new());
    let (http_b, obs_b) = http_with_body(html_b, Vec::new());
    let finding_a = analyse(&http_a, &obs_a)
        .findings
        .into_iter()
        .find(|f| f.rule_id.as_str() == RULE_REPEATED_HEADINGS)
        .expect("repeated headings finding");
    let finding_b = analyse(&http_b, &obs_b)
        .findings
        .into_iter()
        .find(|f| f.rule_id.as_str() == RULE_REPEATED_HEADINGS)
        .expect("repeated headings finding");
    assert_eq!(finding_a.title, finding_b.title);
    assert_eq!(finding_a.summary, finding_b.summary);
    assert!(finding_a.summary.contains("alpha card"));
}

#[test]
fn flags_unlinked_international_phone_numbers() {
    let html = "<html><body><p>Call us at +48 123 456 789 today.</p></body></html>";
    let (http, obs) = http_with_body(html, Vec::new());
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_UNLINKED_PHONE_NUMBERS)
    );

    let linked_html =
        "<html><body><p>Call <a href=\"tel:+48123456789\">+48 123 456 789</a>.</p></body></html>";
    let (http2, obs2) = http_with_body(linked_html, Vec::new());
    let res2 = analyse(&http2, &obs2);
    assert!(
        !res2
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_UNLINKED_PHONE_NUMBERS)
    );
}

#[test]
fn flags_bloated_ax_token_weight() {
    let padding = "<div><span></span></div>".repeat(3500);
    let html = format!("<html><body><p>Short text.</p>{padding}</body></html>");
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_AX_TOKEN_WEIGHT)
    );
}

#[test]
fn stale_copyright_handles_multibyte_utf8_at_slice_boundary() {
    // Place '—' (3 UTF-8 bytes) across byte offset idx + 32 from "©".
    let padding = "a".repeat(28); // "© " (3 bytes) + 28 bytes = 31 -> '—' spans 31..34.
    let html = format!("<html><body><p>© {padding}— 2020 Example</p></body></html>");
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    assert!(res.checks.iter().any(|c| match c {
        CheckStatus::Passed { rule_id, .. }
        | CheckStatus::Failed { rule_id, .. }
        | CheckStatus::Skipped { rule_id, .. }
        | CheckStatus::Unavailable { rule_id, .. } => rule_id.as_str() == RULE_STALE_COPYRIGHT,
    }));
}

#[test]
fn flags_keyword_stuffing_and_typography_issues() {
    let filler = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega";
    let stuffed_body = format!(
        "widgets widgets widgets widgets widgets widgets widgets widgets widgets widgets {filler} {filler} {filler} {filler}"
    );
    let html = format!(
        r#"<!doctype html><html lang="en"><body><main><p>{stuffed_body}  with -- bad "straight" and “curly” quotes .</p></main></body></html>"#
    );
    let (http, obs) = http_with_body(&html, Vec::new());
    let res = analyse(&http, &obs);
    let kw = res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_KEYWORD_STUFFING)
        .expect("keyword stuffing must trigger");
    assert!(
        kw.summary.contains(".4% > 5.0%")
            || kw.summary.contains(".0% > 5.0%")
            || !kw.summary.contains("5% > 5%")
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TYPOGRAPHY)
    );

    // Pure numeric tokens (e.g. years like "2025" in archives/reports) must not trigger keyword stuffing.
    let years_body = format!(
        "2025 2025 2025 2025 2025 2025 2025 2025 2025 2025 {filler} {filler} {filler} {filler}"
    );
    let years_html = format!(
        r#"<!doctype html><html lang="en"><body><main><p>{years_body}</p></main></body></html>"#
    );
    let (y_http, y_obs) = http_with_body(&years_html, Vec::new());
    let y_res = analyse(&y_http, &y_obs);
    assert!(
        !y_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_KEYWORD_STUFFING)
    );

    // French colon/semicolon spacing must not trigger space_before_punctuation.
    let french = r#"<!doctype html><html lang="fr"><body><main><p>Bonjour tout le monde : voici un texte typographique français parfaitement formaté ; nous présentons des phrases claires et lisibles pour tous les lecteurs !</p></main></body></html>"#;
    let (fr_http, fr_obs) = http_with_body(french, Vec::new());
    let fr_res = analyse(&fr_http, &fr_obs);
    assert!(
        !fr_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TYPOGRAPHY)
    );
}
