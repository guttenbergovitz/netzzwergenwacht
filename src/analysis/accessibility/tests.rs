use super::*;

#[test]
fn detects_missing_lang_alt_label_and_broken_aria_ref() {
    let html = r#"<html><body>
        <img src="/logo.png">
        <input type="text" id="name">
        <button aria-labelledby="missing-id"></button>
        <a href="/empty"></a>
    </body></html>"#;

    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_DOC_LANG));
    assert!(ids.contains(&RULE_IMAGE_ALT));
    assert!(ids.contains(&RULE_FORM_LABELS));
    assert!(ids.contains(&RULE_ARIA_REFS));
    assert!(ids.contains(&RULE_INTERACTIVE_NAMES));
    assert!(res.checks.iter().any(|c| {
        matches!(
            c,
            CheckStatus::Unavailable {
                evidence_level: EvidenceLevel::Rendered,
                ..
            }
        )
    }));
}

#[test]
fn allows_decorative_empty_alt() {
    let html = r#"<html lang="en"><body><img src="/dot.png" alt=""></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_IMAGE_ALT)
    );
}

#[test]
fn emits_findings_for_axe_violations_and_passes_when_clean() {
    use crate::domain::AxeViolation;
    let html = r#"<html lang="en"><body><p>Hello</p></body></html>"#;
    let obs = DocumentObservations::from_html(html);

    let clean_axe = CollectorOutcome::Captured {
        data: AxeEvidence {
            axe_version: "4.10.0".to_owned(),
            violations: Vec::new(),
            passes_count: 10,
            incomplete_count: 0,
        },
    };
    let clean_res = analyse_with_axe(&obs, &clean_axe);
    assert!(clean_res.checks.iter().any(|c| {
        matches!(c, CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_RENDERED_AXE)
    }));

    let failing_axe = CollectorOutcome::Captured {
        data: AxeEvidence {
            axe_version: "4.10.0".to_owned(),
            violations: vec![AxeViolation {
                id: "color-contrast".to_owned(),
                impact: Some("serious".to_owned()),
                description: "Elements must meet minimum color contrast ratio thresholds"
                    .to_owned(),
                help_url: "https://dequeuniversity.com/rules/axe/4.10/color-contrast".to_owned(),
                nodes_count: 3,
                target_selectors: Vec::new(),
            }],
            passes_count: 9,
            incomplete_count: 0,
        },
    };
    let failing_res = analyse_with_axe(&obs, &failing_axe);
    assert!(
        failing_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "a11y.rendered.axe.color-contrast"
                && !f.evidence_refs.is_empty())
    );
    assert_eq!(
        failing_res.findings_without_executed_check(),
        Vec::<&str>::new()
    );

    let incomplete_axe = CollectorOutcome::Captured {
        data: AxeEvidence {
            axe_version: "4.10.0".to_owned(),
            violations: Vec::new(),
            passes_count: 5,
            incomplete_count: 2,
        },
    };
    let incomplete_res = analyse_with_axe(&obs, &incomplete_axe);
    assert!(incomplete_res.checks.iter().any(|c| {
        matches!(c, CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RENDERED_AXE)
    }));

    let empty_passes_axe = CollectorOutcome::Captured {
        data: AxeEvidence {
            axe_version: "4.10.0".to_owned(),
            violations: Vec::new(),
            passes_count: 0,
            incomplete_count: 0,
        },
    };
    let empty_res = analyse_with_axe(&obs, &empty_passes_axe);
    assert!(empty_res.checks.iter().any(|c| {
        matches!(c, CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RENDERED_AXE)
    }));
}

#[test]
fn flags_wave5_table_iframe_tabindex_and_autoplay_issues() {
    let html = r#"<html lang="en"><body>
        <table><tr><td>No header</td></tr></table>
        <iframe src="/widget"></iframe>
        <button tabindex="3">Jump</button>
        <video autoplay src="/promo.mp4"></video>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_TABLE_HEADERS));
    assert!(ids.contains(&RULE_IFRAME_TITLE));
    assert!(ids.contains(&RULE_POSITIVE_TABINDEX));
    assert!(ids.contains(&RULE_AUTOPLAY_MEDIA));
}

#[test]
fn flags_ax_tree_missing_names_and_hidden_focusable() {
    let obs = DocumentObservations::from_html("<html lang=\"en\"><body></body></html>");
    let browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            ax_tree: Some(crate::domain::AccessibilityTreeSummary {
                total_nodes: 20,
                ignored_nodes: 2,
                interactive_without_name: 3,
                hidden_focusable_count: 1,
                truncated: false,
            }),
            ..BrowserEvidence::default()
        },
    };
    let res = analyse_with_browser(&obs, &CollectorOutcome::default(), &browser);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_AX_MISSING_NAME));
    assert!(ids.contains(&RULE_AX_HIDDEN_FOCUSABLE));
}

#[test]
fn flags_missing_captions_suspicious_alt_and_ambiguous_links() {
    let html = r#"<html lang="en"><body>
        <video controls src="/demo.mp4"></video>
        <img src="/pic.jpg" alt="IMG_001.jpg">
        <a href="/post">Read more</a>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MEDIA_CAPTIONS));
    assert!(ids.contains(&RULE_SUSPICIOUS_ALT));
    assert!(ids.contains(&RULE_AMBIGUOUS_LINKS));
}

#[test]
fn flags_missing_or_generic_title_and_high_ax_ignored_ratio() {
    let obs = DocumentObservations::from_html(
        r#"<html lang="en"><head><title>Home</title></head><body></body></html>"#,
    );
    let browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            ax_tree: Some(crate::domain::AccessibilityTreeSummary {
                total_nodes: 100,
                ignored_nodes: 94,
                interactive_without_name: 0,
                hidden_focusable_count: 0,
                truncated: false,
            }),
            ..BrowserEvidence::default()
        },
    };
    let res = analyse_with_browser(&obs, &CollectorOutcome::default(), &browser);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_GENERIC_PAGE_TITLE));
    assert!(ids.contains(&RULE_AX_HIGH_IGNORED_RATIO));
}

#[test]
fn flags_behavioural_focus_trap_missing_indicator_and_unreached_controls() {
    let obs = DocumentObservations::from_html(
        r#"<html lang="en"><head><title>Dashboard</title></head><body></body></html>"#,
    );
    let browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            behavioural_a11y: Some(crate::domain::BehaviouralA11yObs {
                tab_stops_observed: 0,
                tabbable_candidates: 5,
                focus_trap_detected: true,
                missing_focus_indicator_count: 2,
                open_dialogs_count: 1,
                dialog_escape_closed: Some(false),
                focus_sequence: vec!["button#trap@10,10".to_owned()],
                tab_budget_exhausted: false,
                modal_focus_escaped: true,
                obscured_focus_count: 1,
                focus_lost_after_dialog_close: Some(true),
                skip_link_effective: Some(false),
                unfocusable_aria_controls_count: 2,
                escape_dismissed_modal: Some(false),
                focus_restored_after_modal: Some(false),
                live_region_count: 0,
                aria_invalid_count: 0,
            }),
            ..BrowserEvidence::default()
        },
    };
    let res = analyse_with_browser(&obs, &CollectorOutcome::default(), &browser);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_BEHAVIOURAL));
    assert!(ids.contains(&RULE_BEHAVIOURAL_FOCUS_TRAP));
    assert!(ids.contains(&RULE_BEHAVIOURAL_FOCUS_INDICATOR));
    assert!(ids.contains(&RULE_BEHAVIOURAL_UNREACHED_CONTROLS));
    assert!(ids.contains(&RULE_BEHAVIOURAL_MODAL_CONTAINMENT));
    assert!(ids.contains(&RULE_BEHAVIOURAL_OBSCURED_FOCUS));
    assert!(ids.contains(&RULE_BEHAVIOURAL_SKIP_LINK_EFFECTIVE));
    assert!(ids.contains(&RULE_BEHAVIOURAL_KEYBOARD_ACTIVATION));
}

#[test]
fn flags_native_low_contrast_elements() {
    let obs = DocumentObservations::default();
    let browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            low_contrast_elements: Some(vec!["p [Light text] contrast 2.10:1 < 4.5:1".to_owned()]),
            ..BrowserEvidence::default()
        },
    };
    let res = analyse_with_browser(&obs, &CollectorOutcome::default(), &browser);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_NATIVE_CONTRAST));
}

#[test]
fn flags_aria_hidden_focus_autocomplete_input_types_and_list_nesting() {
    let dirty = r#"<!doctype html><html lang="en"><head><title>Form</title></head><body>
        <div aria-hidden="true"><button>Trap</button><a href="/x" tabindex="-1">OK</a></div>
        <form>
            <label for="u_email">Email</label><input id="u_email" name="email" type="text">
            <label for="u_phone">Phone</label><input id="u_phone" name="phone" type="tel" autocomplete="tel">
        </form>
        <ul><div>Bad child</div><li>Good item</li></ul>
        <div><li>Orphan</li></div>
    </body></html>"#;
    let obs = DocumentObservations::from_html(dirty);
    assert_eq!(obs.aria_hidden_focusables, 1);
    assert_eq!(obs.list_nesting_issues, 2);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_ARIA_HIDDEN_FOCUS));
    assert!(ids.contains(&RULE_FORM_AUTOCOMPLETE));
    assert!(ids.contains(&RULE_FORM_INPUT_TYPES));
    assert!(ids.contains(&RULE_LIST_NESTING));

    let clean = r#"<!doctype html><html lang="en"><head><title>Clean</title></head><body>
        <div aria-hidden="true"><button disabled>Disabled</button></div>
        <form><label for="e">Email</label><input id="e" name="email" type="email" autocomplete="email"></form>
        <ul><li>One</li></ul>
    </body></html>"#;
    let clean_obs = DocumentObservations::from_html(clean);
    let clean_res = analyse(&clean_obs);
    let clean_ids: Vec<&str> = clean_res
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(!clean_ids.contains(&RULE_ARIA_HIDDEN_FOCUS));
    assert!(!clean_ids.contains(&RULE_FORM_AUTOCOMPLETE));
    assert!(!clean_ids.contains(&RULE_FORM_INPUT_TYPES));
    assert!(!clean_ids.contains(&RULE_LIST_NESTING));
}

#[test]
fn flags_redundant_alt_identical_links_reduced_motion_and_aria_controls() {
    let dirty = r#"<!doctype html><html lang="en"><head><title>Wave2</title>
        <style>html { scroll-behavior: smooth; }</style>
    </head><body>
        <a href="/team"><img src="a.jpg" alt="Our team">Our team</a>
        <figure><img src="b.jpg" alt="Office photo"><figcaption>Office photo</figcaption></figure>
        <a href="/pricing">Pricing plans</a>
        <a href="/enterprise">Pricing plans</a>
        <button aria-controls="missing-drawer" aria-expanded="true">Open</button>
        <button aria-controls="lazy-menu" aria-expanded="false">Menu</button>
    </body></html>"#;
    let obs = DocumentObservations::from_html(dirty);
    assert_eq!(obs.redundant_image_alt_count, 2);
    assert_eq!(
        obs.inline_motion_css,
        crate::analysis::document::InlineMotionCss::Unguarded
    );
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_REDUNDANT_ALT));
    assert!(ids.contains(&RULE_IDENTICAL_LINKS_DIFF_DEST));
    assert!(ids.contains(&RULE_REDUCED_MOTION));
    let aria_finding = res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_ARIA_REFS)
        .expect("aria-controls missing ID must trigger");
    assert!(aria_finding.summary.contains("missing-drawer"));
    assert!(!aria_finding.summary.contains("lazy-menu"));

    let clean = r#"<!doctype html><html lang="en"><head><title>Clean</title>
        <style>html { scroll-behavior: smooth; } @media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }</style>
    </head><body>
        <a href="/team"><img src="a.jpg" alt="">Our team</a>
        <a href="/pricing">Standard pricing</a>
        <a href="/enterprise">Enterprise pricing</a>
        <button aria-controls="drawer" aria-expanded="true">Open</button>
        <div id="drawer">Panel</div>
    </body></html>"#;
    let clean_obs = DocumentObservations::from_html(clean);
    let clean_res = analyse(&clean_obs);
    let clean_ids: Vec<&str> = clean_res
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(!clean_ids.contains(&RULE_REDUNDANT_ALT));
    assert!(!clean_ids.contains(&RULE_IDENTICAL_LINKS_DIFF_DEST));
    assert!(!clean_ids.contains(&RULE_REDUCED_MOTION));
    assert!(!clean_ids.contains(&RULE_ARIA_REFS));
}

#[test]
fn validates_bcp47_html_lang_syntax() {
    for bad in ["english", "en_GB", "123", "en-", "e"] {
        let html = format!(
            r#"<!doctype html><html lang="{bad}"><head><title>T</title></head><body></body></html>"#
        );
        let res = analyse(&DocumentObservations::from_html(&html));
        let lang_finding = res
            .findings
            .iter()
            .find(|f| f.rule_id.as_str() == RULE_DOC_LANG)
            .expect("invalid BCP-47 lang must fail");
        assert!(lang_finding.title.contains("Invalid"));
    }
    for good in ["en", "en-GB", "de-DE", "pl", "zh-Hant-TW"] {
        let html = format!(
            r#"<!doctype html><html lang="{good}"><head><title>T</title></head><body></body></html>"#
        );
        let res = analyse(&DocumentObservations::from_html(&html));
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule_id.as_str() == RULE_DOC_LANG),
            "expected valid BCP-47 tag `{good}` to pass"
        );
    }
}
