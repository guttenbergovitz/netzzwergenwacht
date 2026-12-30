use super::*;
use crate::domain::{
    AuditTarget, BrokenImageObs, BrowserEvidence, TargetPolicy, ViewportLayoutObs,
};

fn base_snapshot(browser: CollectorOutcome<BrowserEvidence>) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::default(),
        tls: CollectorOutcome::default(),
        browser,
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

#[test]
fn skips_when_browser_evidence_missing() {
    let snap = base_snapshot(CollectorOutcome::default());
    let res = analyse(&snap);
    assert_eq!(res.dwarf_id, DwarfId::Gestaltungs);
    assert_eq!(res.findings.len(), 0);
    assert_eq!(res.checks.len(), ALL_RULES.len());
    assert!(
        res.checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Skipped { .. }))
    );
}

#[test]
fn passes_when_viewports_are_clean() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            browser_version: None,
            console_errors: Vec::new(),
            failed_requests: Vec::new(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "mobile".to_owned(),
                width: 390,
                height: 844,
                has_horizontal_overflow: false,
                broken_images: Vec::new(),
                small_text_nodes: 0,
                small_tap_targets: 0,
                screenshot_path: None,
                ..ViewportLayoutObs::default()
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    assert_eq!(res.findings.len(), 0);
    assert_eq!(res.checks.len(), ALL_RULES.len());
    assert!(res.checks.iter().all(|c| matches!(
        c,
        CheckStatus::Passed { .. } | CheckStatus::Unavailable { .. }
    )));
    assert!(
        res.checks
            .iter()
            .any(|c| matches!(c, CheckStatus::Passed { .. }))
    );
}

#[test]
fn detects_horizontal_overflow_and_broken_images() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            browser_version: None,
            console_errors: Vec::new(),
            failed_requests: Vec::new(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "mobile".to_owned(),
                width: 390,
                height: 844,
                has_horizontal_overflow: true,
                broken_images: vec![BrokenImageObs {
                    src: "https://example.com/hero.webp".to_owned(),
                    natural_width: 0,
                }],
                small_text_nodes: 0,
                small_tap_targets: 0,
                screenshot_path: None,
                ..ViewportLayoutObs::default()
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    assert_eq!(res.findings.len(), 2);
    assert!(res.findings.iter().all(|f| !f.evidence_refs.is_empty()));
}

#[test]
fn flags_missing_viewport_and_image_dimensions() {
    let snap = base_snapshot(CollectorOutcome::default());
    let obs = DocumentObservations::from_html(
        r#"<html><head><meta name="viewport" content="width=device-width, user-scalable=no"></head>
        <body><img src="/a.png" alt="A"></body></html>"#,
    );
    let res = analyse_with_document(&snap, Some(&obs));
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_VIEWPORT_META)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_IMAGE_DIMENSIONS)
    );
}

#[test]
fn flags_legacy_formats_missing_srcset_poor_filenames_hotlink_and_svg_a11y() {
    let snap = base_snapshot(CollectorOutcome::default());
    let obs = DocumentObservations::from_html(
        r#"<html><head><meta name="viewport" content="width=device-width, initial-scale=1"></head>
        <body>
            <img src="https://other.example.org/IMG_001.jpg" alt="One">
            <img src="/a.png" alt="Two">
            <img src="/b.jpeg" alt="Three">
            <svg viewBox="0 0 10 10"></svg>
        </body></html>"#,
    );
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MODERN_IMAGE_FORMATS));
    assert!(ids.contains(&RULE_IMAGE_SRCSET));
    assert!(ids.contains(&RULE_IMAGE_FILENAME));
    assert!(ids.contains(&RULE_IMAGE_HOTLINKED));
    assert!(ids.contains(&RULE_INLINE_SVG_A11Y));
}

#[test]
fn flags_oversized_distorted_and_above_fold_lazy_rendered_images() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "desktop".to_owned(),
                width: 1280,
                height: 720,
                has_horizontal_overflow: false,
                broken_images: Vec::new(),
                small_text_nodes: 0,
                small_tap_targets: 0,
                screenshot_path: None,
                ..ViewportLayoutObs::default()
            }],
            rendered_images: vec![crate::domain::RenderedImageObs {
                src: "https://example.com/hero.webp".to_owned(),
                natural_width: 1600,
                natural_height: 800,
                rendered_width: 400,
                rendered_height: 400,
                in_initial_viewport: true,
                loading: Some("lazy".to_owned()),
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_OVERSIZED_IMAGES));
    assert!(ids.contains(&RULE_ASPECT_DISTORTION));
    assert!(ids.contains(&RULE_ABOVE_FOLD_LAZY));
}

#[test]
fn flags_small_mobile_font_and_tap_targets() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "mobile".to_owned(),
                width: 390,
                height: 844,
                has_horizontal_overflow: false,
                broken_images: Vec::new(),
                small_text_nodes: 4,
                small_tap_targets: 3,
                screenshot_path: None,
                ..ViewportLayoutObs::default()
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MOBILE_SMALL_FONT));
    assert!(ids.contains(&RULE_MOBILE_TAP_TARGETS));
}

#[test]
fn flags_large_data_uri_images_and_video_without_controls_or_poster() {
    let big_data = format!("data:image/png;base64,{}", "A".repeat(4200));
    let html = format!(
        r#"<html><body><img src="{big_data}" alt="Big"><video src="/clip.mp4"></video></body></html>"#
    );
    let obs = DocumentObservations::from_html(&html);
    let snap = base_snapshot(CollectorOutcome::Skipped {
        reason: "no browser".to_owned(),
    });
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_INLINE_DATA_URI));
    assert!(ids.contains(&RULE_VIDEO_CONTROLS_POSTER));
}

#[test]
fn flags_offscreen_controls_sticky_header_and_pixelated_images() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "mobile".to_owned(),
                width: 390,
                height: 844,
                offscreen_controls: 2,
                fixed_header_height_pct: 32,
                ..ViewportLayoutObs::default()
            }],
            rendered_images: vec![crate::domain::RenderedImageObs {
                src: "https://example.com/thumb.jpg".to_owned(),
                natural_width: 100,
                natural_height: 100,
                rendered_width: 300,
                rendered_height: 300,
                in_initial_viewport: true,
                loading: None,
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_OFFSCREEN_CONTROL));
    assert!(ids.contains(&RULE_STICKY_HEADER_OBSTRUCTION));
    assert!(ids.contains(&RULE_IMAGE_PIXELATION));
}

#[test]
fn flags_hidden_downloaded_images_and_locked_maximum_scale() {
    let html = r#"<html><head><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1.0"></head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            viewports: vec![ViewportLayoutObs {
                viewport_name: "mobile".to_owned(),
                width: 390,
                height: 844,
                ..ViewportLayoutObs::default()
            }],
            rendered_images: vec![crate::domain::RenderedImageObs {
                src: "https://example.com/hidden-banner.jpg".to_owned(),
                natural_width: 1200,
                natural_height: 600,
                rendered_width: 0,
                rendered_height: 0,
                in_initial_viewport: false,
                loading: None,
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_HIDDEN_DOWNLOADED_IMAGES));
    assert!(ids.contains(&RULE_VIEWPORT_ZOOM_LOCKED));
}

#[test]
fn wcag_258_respects_24px_spacing_and_inline_exemption() {
    // 24x24px meets minimum directly.
    assert_eq!(
        count_wcag_258_violations(&[TapTargetRect {
            left: 0.0,
            top: 0.0,
            width: 24.0,
            height: 24.0,
            inline_in_text: false,
        }]),
        0
    );

    // Inline link in running text is exempt even when crowded.
    assert_eq!(
        count_wcag_258_violations(&[
            TapTargetRect {
                left: 0.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: true,
            },
            TapTargetRect {
                left: 18.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: true,
            },
        ]),
        0
    );

    // Isolated 16x16px targets >= 24px centre-to-centre apart pass spacing exemption.
    assert_eq!(
        count_wcag_258_violations(&[
            TapTargetRect {
                left: 0.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: false,
            },
            TapTargetRect {
                left: 24.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: false,
            },
        ]),
        0
    );

    // Crowded 16x16px targets (<24px centre-to-centre) both violate WCAG 2.2 SC 2.5.8.
    assert_eq!(
        count_wcag_258_violations(&[
            TapTargetRect {
                left: 0.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: false,
            },
            TapTargetRect {
                left: 18.0,
                top: 0.0,
                width: 16.0,
                height: 16.0,
                inline_in_text: false,
            },
        ]),
        2
    );
}

#[test]
fn flags_oversized_and_duplicate_inline_svgs() {
    let big_path = "M0 0 ".repeat(1100);
    let dup_svg = format!(
        "<svg aria-hidden=\"true\" viewBox=\"0 0 100 100\"><path d=\"{}\"/></svg>",
        "M1 1 ".repeat(30)
    );
    let html = format!(
        "<html><body><svg aria-hidden=\"true\"><path d=\"{big_path}\"/></svg>{dup_svg}{dup_svg}</body></html>"
    );
    let obs = DocumentObservations::from_html(&html);
    assert_eq!(obs.oversized_inline_svgs, 1);
    assert_eq!(obs.duplicate_inline_svgs, 1);
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    check_inline_svg_hygiene(&obs, &mut findings, &mut checks);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id.as_str(), RULE_INLINE_SVG_HYGIENE);
}
