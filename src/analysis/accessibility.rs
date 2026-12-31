//! `ZugänglichkeitsZwerg` — Phase 1 source-level accessibility checks.
//!
//! Evaluates statically verifiable accessibility requirements over
//! [`DocumentObservations`] and explicitly marks checks that require Level 2
//! (Rendered DOM / accessibility tree) or Level 3 (Behavioural) evidence as
//! unavailable. Automated checks are never presented as proof of WCAG or legal
//! compliance.

use crate::analysis::document::DocumentObservations;
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, AxeEvidence, BrowserEvidence, CheckStatus, CollectorOutcome, Confidence,
    EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint,
    FindingKind, RuleId, Severity,
};

const RULE_DOC_LANG: &str = "a11y.doc.lang";
const RULE_IMAGE_ALT: &str = "a11y.images.alt";
const RULE_FORM_LABELS: &str = "a11y.forms.labels";
const RULE_ARIA_REFS: &str = "a11y.aria.broken_references";
const RULE_INTERACTIVE_NAMES: &str = "a11y.interactive.accessible_name";
const RULE_TABLE_HEADERS: &str = "a11y.tables.headers";
const RULE_IFRAME_TITLE: &str = "a11y.iframes.title";
const RULE_POSITIVE_TABINDEX: &str = "a11y.focus.positive_tabindex";
const RULE_AUTOPLAY_MEDIA: &str = "a11y.media.autoplay_unmuted";
const RULE_MEDIA_CAPTIONS: &str = "a11y.media.missing_caption_track";
const RULE_SUSPICIOUS_ALT: &str = "a11y.images.suspicious_alternative_text";
const RULE_AMBIGUOUS_LINKS: &str = "a11y.links.ambiguous_accessible_name";
const RULE_RENDERED_AXE: &str = "a11y.rendered.contrast_and_axe";
const RULE_AX_MISSING_NAME: &str = "a11y.ax.missing_accessible_name";
const RULE_AX_HIDDEN_FOCUSABLE: &str = "a11y.ax.hidden_focusable_element";
const RULE_BEHAVIOURAL: &str = "a11y.behavioural.keyboard_and_focus";
const RULE_DOC_TITLE_PRESENCE: &str = "a11y.doc.title_presence";
const RULE_GENERIC_PAGE_TITLE: &str = "a11y.doc.generic_page_title";
const RULE_ARIA_SPEC_COMPLIANCE: &str = "a11y.aria.spec_compliance";
const RULE_LABEL_IN_NAME: &str = "a11y.interactive.label_in_name";
const RULE_ARIA_HIDDEN_FOCUS: &str = "a11y.aria.hidden_focus";
const RULE_FORM_AUTOCOMPLETE: &str = "a11y.forms.autocomplete";
const RULE_FORM_INPUT_TYPES: &str = "a11y.forms.input_types";
const RULE_LIST_NESTING: &str = "a11y.structure.list_nesting";
const RULE_REDUNDANT_ALT: &str = "a11y.images.redundant_alt";
const RULE_IDENTICAL_LINKS_DIFF_DEST: &str = "a11y.links.identical_text_different_dest";
const RULE_REDUCED_MOTION: &str = "a11y.motion.reduced_motion";

const AMBIGUOUS_LINK_TEXTS: &[&str] = &[
    "click here",
    "here",
    "read more",
    "learn more",
    "more",
    "link",
    "details",
    "więcej",
    "kliknij tutaj",
    "mehr",
    "weiterlesen",
];
const RULE_AX_HIGH_IGNORED_RATIO: &str = "a11y.ax.high_ignored_ratio";
const RULE_BEHAVIOURAL_FOCUS_TRAP: &str = "a11y.behavioural.focus_trap";
const RULE_BEHAVIOURAL_FOCUS_INDICATOR: &str = "a11y.behavioural.missing_focus_indicator";
const RULE_BEHAVIOURAL_UNREACHED_CONTROLS: &str = "a11y.behavioural.unreached_interactive_controls";
const RULE_BEHAVIOURAL_MODAL_CONTAINMENT: &str = "a11y.behavioural.modal_focus_containment";
const RULE_BEHAVIOURAL_OBSCURED_FOCUS: &str = "a11y.behavioural.obscured_focus";
const RULE_BEHAVIOURAL_FOCUS_RESTORATION: &str = "a11y.behavioural.focus_restoration";
const RULE_BEHAVIOURAL_SKIP_LINK_EFFECTIVE: &str = "a11y.behavioural.skip_link_effectiveness";
const RULE_BEHAVIOURAL_KEYBOARD_ACTIVATION: &str = "a11y.behavioural.keyboard_activation";
const RULE_NATIVE_CONTRAST: &str = "a11y.rendered.native_contrast";

/// Source-level rule identifiers owned by `ZugänglichkeitsZwerg`.
pub const SOURCE_RULES: &[&str] = &[
    RULE_DOC_LANG,
    RULE_IMAGE_ALT,
    RULE_FORM_LABELS,
    RULE_ARIA_REFS,
    RULE_INTERACTIVE_NAMES,
    RULE_TABLE_HEADERS,
    RULE_IFRAME_TITLE,
    RULE_POSITIVE_TABINDEX,
    RULE_AUTOPLAY_MEDIA,
    RULE_MEDIA_CAPTIONS,
    RULE_SUSPICIOUS_ALT,
    RULE_AMBIGUOUS_LINKS,
    RULE_DOC_TITLE_PRESENCE,
    RULE_GENERIC_PAGE_TITLE,
    RULE_ARIA_SPEC_COMPLIANCE,
    RULE_LABEL_IN_NAME,
    RULE_ARIA_HIDDEN_FOCUS,
    RULE_FORM_AUTOCOMPLETE,
    RULE_FORM_INPUT_TYPES,
    RULE_LIST_NESTING,
    RULE_REDUNDANT_ALT,
    RULE_IDENTICAL_LINKS_DIFF_DEST,
    RULE_REDUCED_MOTION,
];

/// Evaluates source-level accessibility checks and records higher-level gaps.
#[must_use]
pub fn analyse(obs: &DocumentObservations) -> AnalyserResult {
    analyse_with_axe(obs, &CollectorOutcome::default())
}

/// Evaluates source-level accessibility checks together with optional Level 2
/// `axe-core` evidence, while explicitly marking Level 3 behavioural checks
/// as unavailable.
#[must_use]
pub fn analyse_with_axe(
    obs: &DocumentObservations,
    axe: &CollectorOutcome<AxeEvidence>,
) -> AnalyserResult {
    analyse_with_browser(obs, axe, &CollectorOutcome::default())
}

/// Evaluates source-level accessibility checks together with optional Level 2
/// `axe-core` and Chromium Accessibility Tree evidence, while explicitly marking
/// Level 3 behavioural checks as unavailable.
#[must_use]
pub fn analyse_with_browser(
    obs: &DocumentObservations,
    axe: &CollectorOutcome<AxeEvidence>,
    browser: &CollectorOutcome<BrowserEvidence>,
) -> AnalyserResult {
    let mut findings = Vec::new();
    let mut checks = Vec::new();

    check_doc_lang(obs, &mut findings, &mut checks);
    check_image_alt(obs, &mut findings, &mut checks);
    check_form_labels(obs, &mut findings, &mut checks);
    check_aria_references(obs, &mut findings, &mut checks);
    check_interactive_names(obs, &mut findings, &mut checks);
    check_table_headers(obs, &mut findings, &mut checks);
    check_iframe_titles(obs, &mut findings, &mut checks);
    check_positive_tabindex(obs, &mut findings, &mut checks);
    check_autoplay_media(obs, &mut findings, &mut checks);
    check_media_captions(obs, &mut findings, &mut checks);
    check_suspicious_alt_text(obs, &mut findings, &mut checks);
    check_ambiguous_links(obs, &mut findings, &mut checks);
    check_doc_title_accessibility(obs, &mut findings, &mut checks);
    check_aria_spec_compliance(obs, &mut findings, &mut checks);
    check_label_in_name(obs, &mut findings, &mut checks);
    check_aria_hidden_focus(obs, &mut findings, &mut checks);
    check_form_autocomplete(obs, &mut findings, &mut checks);
    check_form_input_types(obs, &mut findings, &mut checks);
    check_list_nesting(obs, &mut findings, &mut checks);
    check_redundant_image_alt(obs, &mut findings, &mut checks);
    check_identical_links_different_dest(obs, &mut findings, &mut checks);
    check_reduced_motion(obs, &mut findings, &mut checks);

    check_axe_violations(axe, &mut findings, &mut checks);
    check_ax_tree(browser, &mut findings, &mut checks);
    check_native_contrast(browser, &mut findings, &mut checks);
    check_behavioural_a11y(browser, &mut findings, &mut checks);

    AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        findings,
        checks,
    }
}

fn check_ax_tree(
    browser: &CollectorOutcome<BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let ax = match browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            data.ax_tree.as_ref()
        }
        CollectorOutcome::Skipped { .. }
        | CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. } => None,
    };

    let Some(tree) = ax else {
        for rule in [
            RULE_AX_MISSING_NAME,
            RULE_AX_HIDDEN_FOCUSABLE,
            RULE_AX_HIGH_IGNORED_RATIO,
        ] {
            checks.push(CheckStatus::unavailable(
                rule,
                EvidenceLevel::Rendered,
                "Level 2 Chromium Accessibility Tree unavailable".to_owned(),
            ));
        }
        return;
    };

    if tree.interactive_without_name == 0 {
        checks.push(CheckStatus::passed(
            RULE_AX_MISSING_NAME,
            EvidenceLevel::Rendered,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AX_MISSING_NAME),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!(
                "Interactive AX nodes missing accessible name ({})",
                tree.interactive_without_name
            ),
            summary: format!(
                "Chromium Accessibility Tree reported {} interactive node(s) without a computed accessible name.",
                tree.interactive_without_name
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("ax_interactive_without_name={}", tree.interactive_without_name),
            )],
            remediation: Some(
                "Ensure every interactive control has a visible label, `aria-label`, or `aria-labelledby`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_AX_MISSING_NAME,
            EvidenceLevel::Rendered,
        ));
    }

    if tree.hidden_focusable_count == 0 {
        checks.push(CheckStatus::passed(
            RULE_AX_HIDDEN_FOCUSABLE,
            EvidenceLevel::Rendered,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AX_HIDDEN_FOCUSABLE),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!(
                "Focusable elements inside ignored/aria-hidden subtrees ({})",
                tree.hidden_focusable_count
            ),
            summary: format!(
                "Chromium Accessibility Tree found {} focusable node(s) inside ignored/`aria-hidden` containers.",
                tree.hidden_focusable_count
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("ax_hidden_focusable={}", tree.hidden_focusable_count),
            )],
            remediation: Some(
                "Set `tabindex=\"-1\"` or `inert` on hidden containers so keyboard users cannot focus invisible controls."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_AX_HIDDEN_FOCUSABLE,
            EvidenceLevel::Rendered,
        ));
    }

    check_ax_ignored_ratio(tree, findings, checks);
}

fn check_native_contrast(
    browser: &CollectorOutcome<BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let low_contrast = match browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            data.low_contrast_elements.as_ref()
        }
        CollectorOutcome::Skipped { .. }
        | CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. } => None,
    };

    let Some(items) = low_contrast else {
        checks.push(CheckStatus::unavailable(
            RULE_NATIVE_CONTRAST,
            EvidenceLevel::Rendered,
            "Level 2 computed contrast probe unavailable".to_owned(),
        ));
        return;
    };

    if items.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_NATIVE_CONTRAST,
            EvidenceLevel::Rendered,
        ));
    } else {
        checks.push(CheckStatus::failed(
            RULE_NATIVE_CONTRAST,
            EvidenceLevel::Rendered,
        ));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_NATIVE_CONTRAST),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Insufficient text contrast detected in rendered DOM ({})",
                items.len()
            ),
            summary: format!(
                "Computed styles showed {} visible text/control element(s) in `<main>`/`<form>` below WCAG 2.1 AA contrast thresholds (for example `{}`).",
                items.len(),
                items[0]
            ),
            evidence_refs: items
                .iter()
                .take(4)
                .map(|entry| EvidenceRef::new(EvidenceSource::BrowserRuntime, entry.clone()))
                .collect(),
            remediation: Some(
                "Increase foreground/background colour contrast to at least 4.5:1 for normal text and 3.0:1 for large text (WCAG 2.1 SC 1.4.3).".to_owned(),
            ),
        });
    }
}

fn push_behavioural_a11y_unavailable(checks: &mut Vec<CheckStatus>) {
    for rule in [
        RULE_BEHAVIOURAL,
        RULE_BEHAVIOURAL_FOCUS_TRAP,
        RULE_BEHAVIOURAL_FOCUS_INDICATOR,
        RULE_BEHAVIOURAL_UNREACHED_CONTROLS,
        RULE_BEHAVIOURAL_MODAL_CONTAINMENT,
        RULE_BEHAVIOURAL_OBSCURED_FOCUS,
        RULE_BEHAVIOURAL_FOCUS_RESTORATION,
        RULE_BEHAVIOURAL_SKIP_LINK_EFFECTIVE,
        RULE_BEHAVIOURAL_KEYBOARD_ACTIVATION,
    ] {
        checks.push(CheckStatus::unavailable(
            rule,
            EvidenceLevel::Behavioural,
            "Level 3 behavioural keyboard/focus probe unavailable".to_owned(),
        ));
    }
}

fn check_behavioural_a11y(
    browser: &CollectorOutcome<BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let beh = match browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            data.behavioural_a11y.as_ref()
        }
        CollectorOutcome::Skipped { .. }
        | CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. } => None,
    };

    let Some(obs) = beh else {
        push_behavioural_a11y_unavailable(checks);
        return;
    };

    emit_behavioural_check(
        RULE_BEHAVIOURAL_FOCUS_TRAP,
        obs.focus_trap_detected,
        Severity::High,
        "Keyboard focus trap detected during Tab traversal".to_owned(),
        format!(
            "Sequential `Tab` navigation became trapped after {} distinct stop(s).",
            obs.tab_stops_observed
        ),
        format!(
            "focus_trap_detected=true;tab_stops={}",
            obs.tab_stops_observed
        ),
        "Ensure keyboard focus can move freely past all widgets or exit modals via `Escape`.",
        findings,
        checks,
    );

    emit_behavioural_check(
        RULE_BEHAVIOURAL_FOCUS_INDICATOR,
        obs.missing_focus_indicator_count > 0,
        Severity::Medium,
        format!(
            "Focused controls without visible focus indicator ({})",
            obs.missing_focus_indicator_count
        ),
        format!(
            "{} control(s) matched `:focus-visible` with `outline: none` and no `box-shadow`.",
            obs.missing_focus_indicator_count
        ),
        format!(
            "missing_focus_indicator_count={}",
            obs.missing_focus_indicator_count
        ),
        "Preserve or style a high-contrast `:focus-visible` outline on all interactive elements.",
        findings,
        checks,
    );

    let unreached = obs.tabbable_candidates > 0
        && (obs.tab_stops_observed == 0
            || (!obs.tab_budget_exhausted
                && obs.tab_stops_observed.saturating_mul(2) < obs.tabbable_candidates));
    emit_behavioural_check(
        RULE_BEHAVIOURAL_UNREACHED_CONTROLS,
        unreached,
        if obs.tab_stops_observed == 0 {
            Severity::High
        } else {
            Severity::Medium
        },
        if obs.tab_stops_observed == 0 {
            "No tabbable controls reached during Tab traversal".to_owned()
        } else {
            format!(
                "Many interactive controls unreached during Tab traversal ({} of {})",
                obs.tabbable_candidates
                    .saturating_sub(obs.tab_stops_observed),
                obs.tabbable_candidates
            )
        },
        format!(
            "Detected {} visible interactive candidate(s), but `Tab` traversal reached {} control(s).",
            obs.tabbable_candidates, obs.tab_stops_observed
        ),
        format!(
            "tabbable_candidates={};tab_stops_observed={};budget_exhausted={}",
            obs.tabbable_candidates, obs.tab_stops_observed, obs.tab_budget_exhausted
        ),
        "Ensure interactive elements are keyboard-focusable and not blocked by `inert` or `tabindex=\"-1\"`.",
        findings,
        checks,
    );

    check_modal_and_obscured_focus(obs, findings, checks);
    emit_behavioural_summary(obs, unreached, findings, checks);
}

fn check_modal_and_obscured_focus(
    obs: &crate::domain::BehaviouralA11yObs,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.open_dialogs_count == 0 {
        checks.push(CheckStatus::skipped(
            RULE_BEHAVIOURAL_MODAL_CONTAINMENT,
            EvidenceLevel::Behavioural,
            "no open modal/dialog detected on initial load".to_owned(),
        ));
    } else {
        emit_behavioural_check(
            RULE_BEHAVIOURAL_MODAL_CONTAINMENT,
            obs.modal_focus_escaped,
            Severity::High,
            "Keyboard focus escaped open modal dialog".to_owned(),
            format!(
                "With {} open dialog(s), `Tab` traversal moved focus outside the modal container.",
                obs.open_dialogs_count
            ),
            format!(
                "open_dialogs={};modal_focus_escaped={}",
                obs.open_dialogs_count, obs.modal_focus_escaped
            ),
            "Trap Tab/Shift+Tab focus inside open modal dialogs and mark background content `inert`.",
            findings,
            checks,
        );
    }

    emit_behavioural_check(
        RULE_BEHAVIOURAL_OBSCURED_FOCUS,
        obs.obscured_focus_count > 0,
        Severity::Medium,
        format!(
            "Focused controls obscured by overlapping elements ({})",
            obs.obscured_focus_count
        ),
        format!(
            "{} focused control(s) had another element (such as a sticky header or overlay) covering their center point.",
            obs.obscured_focus_count
        ),
        format!("obscured_focus_count={}", obs.obscured_focus_count),
        "Add `scroll-margin-top` / `scroll-padding-top` or dismiss overlays so focused controls remain visible.",
        findings,
        checks,
    );

    if obs.dialog_escape_closed == Some(true) {
        emit_behavioural_check(
            RULE_BEHAVIOURAL_FOCUS_RESTORATION,
            obs.focus_lost_after_dialog_close == Some(true),
            Severity::Medium,
            "Focus lost to document body after dismissing modal".to_owned(),
            "Closing the open modal with `Escape` left `document.activeElement` on `<body>`/`<html>` instead of restoring focus.".to_owned(),
            "focus_lost_after_dialog_close=true".to_owned(),
            "Restore focus to the triggering control when a modal dialog closes.",
            findings,
            checks,
        );
    } else {
        checks.push(CheckStatus::skipped(
            RULE_BEHAVIOURAL_FOCUS_RESTORATION,
            EvidenceLevel::Behavioural,
            "no modal dialog was dismissed via Escape".to_owned(),
        ));
    }

    match obs.skip_link_effective {
        Some(effective) => emit_behavioural_check(
            RULE_BEHAVIOURAL_SKIP_LINK_EFFECTIVE,
            !effective,
            Severity::Medium,
            "Skip-to-content link did not move focus or scroll".to_owned(),
            "Activating the skip-navigation link failed to move focus or viewport scroll to its target.".to_owned(),
            "skip_link_effective=false".to_owned(),
            "Ensure the skip link `href` matches an existing landmark `id` with `tabindex=\"-1\"` if non-interactive.",
            findings,
            checks,
        ),
        None => checks.push(CheckStatus::skipped(RULE_BEHAVIOURAL_SKIP_LINK_EFFECTIVE, EvidenceLevel::Behavioural, "no skip-navigation link detected in DOM".to_owned())),
    }

    emit_behavioural_check(
        RULE_BEHAVIOURAL_KEYBOARD_ACTIVATION,
        obs.unfocusable_aria_controls_count > 0,
        Severity::High,
        format!(
            "Custom ARIA button/link controls not keyboard-focusable ({})",
            obs.unfocusable_aria_controls_count
        ),
        format!(
            "{} visible `[role=\"button\"]` or `[role=\"link\"]` element(s) lack `tabindex >= 0`.",
            obs.unfocusable_aria_controls_count
        ),
        format!(
            "unfocusable_aria_controls_count={}",
            obs.unfocusable_aria_controls_count
        ),
        "Use native `<button>`/`<a href>` elements or add `tabindex=\"0\"` with Enter/Space key handlers.",
        findings,
        checks,
    );
}

fn emit_behavioural_summary(
    obs: &crate::domain::BehaviouralA11yObs,
    unreached: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let dialog_stuck = obs.dialog_escape_closed == Some(false);
    emit_behavioural_check(
        RULE_BEHAVIOURAL,
        obs.focus_trap_detected
            || obs.missing_focus_indicator_count > 0
            || unreached
            || dialog_stuck,
        Severity::Medium,
        "Keyboard and focus management defects observed".to_owned(),
        format!(
            "Behavioural probe observed tab_stops={}, candidates={}, focus_trap={}, missing_indicators={}, dialog_escape_closed={:?}.",
            obs.tab_stops_observed,
            obs.tabbable_candidates,
            obs.focus_trap_detected,
            obs.missing_focus_indicator_count,
            obs.dialog_escape_closed
        ),
        format!(
            "tab_stops={};candidates={}",
            obs.tab_stops_observed, obs.tabbable_candidates
        ),
        "Verify sequential keyboard traversal, visible `:focus-visible` rings, and `Escape` dismissal for dialogs.",
        findings,
        checks,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "Behavioural check emitter forwards rule metadata, verdict and evidence fields without a wrapper struct"
)]
fn emit_behavioural_check(
    rule_id: &'static str,
    failed: bool,
    severity: Severity,
    title: String,
    summary: String,
    evidence_detail: String,
    remediation: &str,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if !failed {
        checks.push(CheckStatus::passed(
            rule_id.to_owned(),
            EvidenceLevel::Behavioural,
        ));
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Behavioural,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::Medium,
        title,
        summary,
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            evidence_detail,
        )],
        remediation: Some(remediation.to_owned()),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Behavioural));
}

/// Evaluates only Level 2 `axe-core` evidence without re-running source HTML checks.
#[must_use]
pub fn analyse_axe_only(axe: &CollectorOutcome<AxeEvidence>) -> AnalyserResult {
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    check_axe_violations(axe, &mut findings, &mut checks);
    AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        findings,
        checks,
    }
}

fn check_axe_violations(
    axe: &CollectorOutcome<AxeEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let (data, partial_capture) = match axe {
        CollectorOutcome::Captured { data } => (data, false),
        CollectorOutcome::Partial { data, .. } => (data, true),
        CollectorOutcome::Skipped { .. }
        | CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. } => {
            checks.push(CheckStatus::Unavailable {
                rule_id: RuleId::new(RULE_RENDERED_AXE),
                evidence_level: EvidenceLevel::Rendered,
                reason:
                    "Colour contrast, computed styles, and axe-core require Level 2 rendered DOM evidence"
                        .to_owned(),
            });
            return;
        }
    };

    if data.violations.is_empty() {
        if partial_capture || data.incomplete_count > 0 || data.passes_count == 0 {
            let reason = if partial_capture {
                "axe-core capture was partial; cannot confirm no violations".to_owned()
            } else if data.incomplete_count > 0 {
                format!(
                    "axe-core reported {} incomplete check(s) requiring manual review",
                    data.incomplete_count
                )
            } else {
                "axe-core reported zero passing assertions; cannot treat empty output as a pass"
                    .to_owned()
            };
            checks.push(CheckStatus::unavailable(
                RULE_RENDERED_AXE,
                EvidenceLevel::Rendered,
                reason,
            ));
        } else {
            checks.push(CheckStatus::passed(
                RULE_RENDERED_AXE,
                EvidenceLevel::Rendered,
            ));
        }
        return;
    }

    for violation in &data.violations {
        let axe_rule_id = RuleId::new(format!("a11y.rendered.axe.{}", violation.id));
        let severity = match violation.impact.as_deref() {
            Some("critical") => Severity::High,
            Some("serious" | "moderate") => Severity::Medium,
            _ => Severity::Low,
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: axe_rule_id.clone(),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity,
            confidence: Confidence::High,
            title: format!(
                "axe-core rule '{}' failed ({} node(s))",
                violation.id, violation.nodes_count
            ),
            summary: violation.description.clone(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::AxeReport,
                format!(
                    "axe-core {} rule '{}' affected {} node(s); help: {}",
                    data.axe_version, violation.id, violation.nodes_count, violation.help_url
                ),
            )],
            remediation: Some(format!("Review axe-core guidance: {}", violation.help_url)),
        });
        checks.push(CheckStatus::failed(axe_rule_id, EvidenceLevel::Rendered));
    }

    checks.push(CheckStatus::failed(
        RULE_RENDERED_AXE,
        EvidenceLevel::Rendered,
    ));
}

/// Builds a skipped result when source HTML is absent or truncated, preserving
/// explicit `Unavailable` markers for Level 2/3 checks.
#[must_use]
pub fn skipped_source_result(reason: &str) -> AnalyserResult {
    let mut checks: Vec<CheckStatus> = SOURCE_RULES
        .iter()
        .map(|id| CheckStatus::skipped(*id, EvidenceLevel::Source, reason.to_owned()))
        .collect();
    checks.push(CheckStatus::unavailable(
        RULE_RENDERED_AXE,
        EvidenceLevel::Rendered,
        "Level 2 rendered DOM evidence unavailable".to_owned(),
    ));
    checks.push(CheckStatus::unavailable(
        RULE_BEHAVIOURAL,
        EvidenceLevel::Behavioural,
        "Level 3 behavioural evidence unavailable".to_owned(),
    ));
    AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        findings: Vec::new(),
        checks,
    }
}

fn is_valid_bcp47_tag(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('_') {
        return false;
    }
    let mut parts = trimmed.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !matches!(primary.len(), 2 | 3) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|sub| {
        !sub.is_empty() && sub.len() <= 8 && sub.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn check_doc_lang(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    match obs.html_lang.as_deref() {
        Some(lang) if is_valid_bcp47_tag(lang) => {
            checks.push(CheckStatus::passed(RULE_DOC_LANG, EvidenceLevel::Source));
        }
        Some(lang) => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_DOC_LANG),
                category: FindingCategory::Accessibility,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: format!("Invalid <html lang> tag (`{}`)", lang.trim()),
                summary: format!(
                    "Document root `<html lang=\"{}\">` is not a syntactically valid BCP 47 language tag (WCAG 3.1.1).",
                    lang.trim()
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!("html.lang={}", lang.trim()),
                )],
                remediation: Some(
                    "Use a valid BCP 47 tag with hyphens (not underscores), e.g. `<html lang=\"en-GB\">` or `<html lang=\"pl\">`.".to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(RULE_DOC_LANG, EvidenceLevel::Source));
        }
        None => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_DOC_LANG),
                category: FindingCategory::Accessibility,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Missing <html lang> attribute".to_owned(),
                summary: "Document root `<html>` lacks a non-empty `lang` attribute for assistive technologies.".to_owned(),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    "html.lang=absent_or_empty",
                )],
                remediation: Some("Set a valid BCP 47 language tag on `<html>`, e.g. `<html lang=\"en-GB\">`.".to_owned()),
            });
            checks.push(CheckStatus::failed(RULE_DOC_LANG, EvidenceLevel::Source));
        }
    }
}

fn check_image_alt(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let missing_count = obs.images.iter().filter(|img| img.alt.is_none()).count();
    if missing_count == 0 {
        checks.push(CheckStatus::passed(RULE_IMAGE_ALT, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_IMAGE_ALT),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Images missing alt attribute ({missing_count})"),
            summary: format!(
                "{missing_count} of {} `<img>` elements lack an `alt` attribute (use `alt=\"\"` for decorative images).",
                obs.images.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("images_missing_alt={missing_count}"),
            )],
            remediation: Some(
                "Add descriptive `alt` text to informative images or `alt=\"\"` to decorative ones."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_IMAGE_ALT, EvidenceLevel::Source));
    }
}

fn check_form_labels(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let unlabelled = obs
        .form_controls
        .iter()
        .filter(|ctrl| {
            let has_for_label = ctrl
                .id
                .as_ref()
                .is_some_and(|id| obs.label_for_ids.contains(id));
            !ctrl.has_wrapping_label
                && !has_for_label
                && ctrl.aria_label.is_none()
                && ctrl.aria_labelledby.is_none()
        })
        .count();

    if unlabelled == 0 {
        checks.push(CheckStatus::passed(RULE_FORM_LABELS, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FORM_LABELS),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::High,
            confidence: Confidence::Medium,
            title: format!("Potentially unlabelled form controls ({unlabelled})"),
            summary: format!(
                "{unlabelled} form controls lack a matching `<label>`, `aria-label`, or `aria-labelledby`."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("unlabelled_controls={unlabelled}"),
            )],
            remediation: Some(
                "Associate each form control with a `<label for=\"...\">` or ARIA label."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_FORM_LABELS, EvidenceLevel::Source));
    }
}

fn check_aria_references(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut broken = Vec::new();
    for aria_ref in &obs.aria_refs {
        for target_id in &aria_ref.referenced_ids {
            if !obs.all_ids.contains(target_id) {
                broken.push(format!(
                    "{}[{}]={target_id}",
                    aria_ref.element_tag, aria_ref.attr_name
                ));
            }
        }
    }

    if broken.is_empty() {
        checks.push(CheckStatus::passed(RULE_ARIA_REFS, EvidenceLevel::Source));
    } else {
        let sample = broken
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ARIA_REFS),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Unresolved ARIA ID references ({})", broken.len()),
            summary: format!("ARIA reference attributes point to missing IDs: {sample}."),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("broken_aria_refs={sample}"),
            )],
            remediation: Some(
                "Ensure all IDs referenced by `aria-labelledby`, `aria-describedby`, `aria-controls`, and `aria-owns` exist."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_ARIA_REFS, EvidenceLevel::Source));
    }
}

fn check_aria_spec_compliance(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let total = obs.aria_validation.total_issues();
    if total == 0 {
        checks.push(CheckStatus::passed(
            RULE_ARIA_SPEC_COMPLIANCE,
            EvidenceLevel::Source,
        ));
        return;
    }

    let mut refs = Vec::new();
    if obs.aria_validation.body_aria_hidden {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            "body_aria_hidden=<body aria-hidden=\"true\">".to_owned(),
        ));
    }
    for (tag, role) in obs.aria_validation.invalid_roles.iter().take(4) {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("invalid_role=<{tag} role=\"{role}\">"),
        ));
    }
    for (tag, role, attr) in obs.aria_validation.missing_required_attrs.iter().take(4) {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("missing_required_attr=<{tag} role=\"{role}\"> lacks {attr}"),
        ));
    }
    for (tag, attr) in obs.aria_validation.unknown_aria_attrs.iter().take(4) {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("unknown_aria_attr=<{tag} {attr}>"),
        ));
    }
    for (tag, attr, val) in obs.aria_validation.invalid_attr_values.iter().take(4) {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("invalid_attr_value=<{tag} {attr}=\"{val}\">"),
        ));
    }
    for (tag, role, parent) in obs.aria_validation.missing_required_parents.iter().take(4) {
        refs.push(EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("missing_parent=<{tag} role=\"{role}\"> requires {parent}"),
        ));
    }

    let severity = if obs.aria_validation.body_aria_hidden {
        Severity::High
    } else {
        Severity::Medium
    };

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_ARIA_SPEC_COMPLIANCE),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!("WAI-ARIA 1.2 role/attribute conformance issues ({total})"),
        summary: format!(
            "Observed {} invalid role(s), {} missing required attribute(s), {} unknown `aria-*` attribute(s), {} invalid attribute value(s), {} missing required parent role(s){}.",
            obs.aria_validation.invalid_roles.len(),
            obs.aria_validation.missing_required_attrs.len(),
            obs.aria_validation.unknown_aria_attrs.len(),
            obs.aria_validation.invalid_attr_values.len(),
            obs.aria_validation.missing_required_parents.len(),
            if obs.aria_validation.body_aria_hidden {
                ", and `aria-hidden=\"true\"` on `<body>`"
            } else {
                ""
            },
        ),
        evidence_refs: refs,
        remediation: Some(
            "Use valid WAI-ARIA 1.2 roles, attribute names and values, required parent/child containers, and never set `aria-hidden=\"true\"` on `<body>`."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_ARIA_SPEC_COMPLIANCE,
        EvidenceLevel::Source,
    ));
}

fn check_label_in_name(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mismatches = &obs.aria_validation.label_in_name_mismatches;
    let rule_id = RuleId::new(RULE_LABEL_IN_NAME);
    if mismatches.is_empty() {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    }

    let refs: Vec<EvidenceRef> = mismatches
        .iter()
        .take(5)
        .map(|(tag, visible, label)| {
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("<{tag}> visible=\"{visible}\" aria-label=\"{label}\""),
            )
        })
        .collect();

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!(
            "Interactive controls violate WCAG Label in Name ({})",
            mismatches.len()
        ),
        summary: format!(
            "{} interactive control(s) have an `aria-label` that does not contain their visible text label.",
            mismatches.len()
        ),
        evidence_refs: refs,
        remediation: Some(
            "Ensure `aria-label` on buttons and links starts with or contains the visible text label."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

fn check_interactive_names(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let missing = obs.links_missing_accessible_name + obs.buttons_missing_accessible_name;
    if missing == 0 {
        checks.push(CheckStatus::passed(
            RULE_INTERACTIVE_NAMES,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_INTERACTIVE_NAMES),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: format!("Interactive controls potentially missing accessible names ({missing})"),
            summary: format!(
                "Observed {} `<a href>` and {} `<button>` elements without visible text or `aria-label`/`title`.",
                obs.links_missing_accessible_name, obs.buttons_missing_accessible_name
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "empty_links={},empty_buttons={}",
                    obs.links_missing_accessible_name, obs.buttons_missing_accessible_name
                ),
            )],
            remediation: Some(
                "Provide text content, `aria-label`, or descriptive `img[alt]` inside links and buttons."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_INTERACTIVE_NAMES,
            EvidenceLevel::Source,
        ));
    }
}

struct CountRuleSpec<'a> {
    rule_id: &'static str,
    count: usize,
    severity: Severity,
    title: String,
    summary: String,
    evidence_detail: String,
    remediation: &'a str,
}

fn check_count_rule(
    spec: CountRuleSpec<'_>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if spec.count == 0 {
        checks.push(CheckStatus::passed(spec.rule_id, EvidenceLevel::Source));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(spec.rule_id),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: spec.severity,
            confidence: Confidence::High,
            title: spec.title,
            summary: spec.summary,
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                spec.evidence_detail,
            )],
            remediation: Some(spec.remediation.to_owned()),
        });
        checks.push(CheckStatus::failed(spec.rule_id, EvidenceLevel::Source));
    }
}

fn check_table_headers(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_TABLE_HEADERS,
            count: obs.tables_without_headers,
            severity: Severity::Medium,
            title: format!(
                "Data tables without <th> headers ({})",
                obs.tables_without_headers
            ),
            summary: format!(
                "{} non-presentational <table> element(s) lack <th> header cells.",
                obs.tables_without_headers
            ),
            evidence_detail: format!("tables_without_headers={}", obs.tables_without_headers),
            remediation: "Add <th> header cells (with `scope`) to data tables, or `role=\"presentation\"` for layout tables.",
        },
        findings,
        checks,
    );
}

fn check_iframe_titles(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_IFRAME_TITLE,
            count: obs.iframes_without_title,
            severity: Severity::Medium,
            title: format!(
                "<iframe> elements missing accessible title ({})",
                obs.iframes_without_title
            ),
            summary: format!(
                "{} visible <iframe> element(s) lack a `title` or `aria-label` attribute.",
                obs.iframes_without_title
            ),
            evidence_detail: format!("iframes_without_title={}", obs.iframes_without_title),
            remediation: "Provide a descriptive `title` attribute on every non-hidden <iframe>.",
        },
        findings,
        checks,
    );
}

fn check_positive_tabindex(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_POSITIVE_TABINDEX,
            count: obs.positive_tabindex_count,
            severity: Severity::Medium,
            title: format!(
                "Positive tabindex values detected ({})",
                obs.positive_tabindex_count
            ),
            summary: format!(
                "{} element(s) use `tabindex > 0`, which disrupts natural keyboard focus order.",
                obs.positive_tabindex_count
            ),
            evidence_detail: format!("positive_tabindex_count={}", obs.positive_tabindex_count),
            remediation: "Remove positive `tabindex` values and rely on DOM order with `tabindex=\"0\"` or `-1`.",
        },
        findings,
        checks,
    );
}

fn check_autoplay_media(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_AUTOPLAY_MEDIA,
            count: obs.autoplay_unmuted_media,
            severity: Severity::Medium,
            title: format!(
                "Unmuted autoplay media elements ({})",
                obs.autoplay_unmuted_media
            ),
            summary: format!(
                "{} <video>/<audio> element(s) declare `autoplay` without `muted`.",
                obs.autoplay_unmuted_media
            ),
            evidence_detail: format!("autoplay_unmuted_media={}", obs.autoplay_unmuted_media),
            remediation: "Avoid auto-playing unmuted audio/video; require explicit user interaction or add `muted`.",
        },
        findings,
        checks,
    );
}

fn check_media_captions(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_MEDIA_CAPTIONS,
            count: obs.videos_without_captions,
            severity: Severity::Medium,
            title: format!(
                "<video> elements missing caption tracks ({})",
                obs.videos_without_captions
            ),
            summary: format!(
                "{} non-background <video> element(s) lack a `<track kind=\"captions\">` or `subtitles` element.",
                obs.videos_without_captions
            ),
            evidence_detail: format!("videos_without_captions={}", obs.videos_without_captions),
            remediation: "Add `<track kind=\"captions\" src=\"...\" srclang=\"...\">` to video elements.",
        },
        findings,
        checks,
    );
}

fn check_suspicious_alt_text(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const GENERIC_ALT: &[&str] = &[
        "image",
        "img",
        "photo",
        "picture",
        "graphic",
        "icon",
        "placeholder",
    ];
    let suspicious = obs
        .images
        .iter()
        .filter_map(|img| img.alt.as_deref())
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|lower| {
            !lower.is_empty()
                && (GENERIC_ALT.contains(&lower.as_str())
                    || std::path::Path::new(lower)
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| matches!(e, "jpg" | "jpeg" | "png" | "webp"))
                    || lower.starts_with("dsc_")
                    || lower.starts_with("img_"))
        })
        .count();
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_SUSPICIOUS_ALT,
            count: suspicious,
            severity: Severity::Low,
            title: format!("Suspicious or filename-like image alt text ({suspicious})"),
            summary: format!(
                "{suspicious} <img> element(s) use generic or filename-like `alt` text (for example `image`, `IMG_...`, `.jpg`)."
            ),
            evidence_detail: format!("suspicious_alt_count={suspicious}"),
            remediation: "Replace generic or filename `alt` attributes with meaningful descriptions (or `alt=\"\"` if decorative).",
        },
        findings,
        checks,
    );
}

fn check_ambiguous_links(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let ambiguous = obs
        .links
        .iter()
        .filter(|l| {
            let lower = l.text.trim().to_ascii_lowercase();
            AMBIGUOUS_LINK_TEXTS.contains(&lower.as_str())
        })
        .count();
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_AMBIGUOUS_LINKS,
            count: ambiguous,
            severity: Severity::Low,
            title: format!("Ambiguous generic link text ({ambiguous})"),
            summary: format!(
                "{ambiguous} link(s) use non-descriptive text such as `read more` or `click here`."
            ),
            evidence_detail: format!("ambiguous_links={ambiguous}"),
            remediation: "Use descriptive link text or provide `aria-label` so screen-reader link lists remain meaningful.",
        },
        findings,
        checks,
    );
}

fn check_doc_title_accessibility(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(title) = obs
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DOC_TITLE_PRESENCE),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Document is missing a non-empty <title>".to_owned(),
            summary: "Screen readers rely on `<title>` to announce page purpose upon navigation."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                "title=absent_or_empty",
            )],
            remediation: Some(
                "Provide a descriptive, unique `<title>` element in `<head>`.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_DOC_TITLE_PRESENCE,
            EvidenceLevel::Source,
        ));
        checks.push(CheckStatus::skipped(
            RULE_GENERIC_PAGE_TITLE,
            EvidenceLevel::Source,
            "document <title> absent".to_owned(),
        ));
        return;
    };

    checks.push(CheckStatus::passed(
        RULE_DOC_TITLE_PRESENCE,
        EvidenceLevel::Source,
    ));

    let lower = title.to_ascii_lowercase();
    let generic = matches!(
        lower.as_str(),
        "untitled" | "untitled document" | "home" | "index" | "document" | "page" | "welcome"
    );
    if generic {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_GENERIC_PAGE_TITLE),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Generic page <title> `{title}`"),
            summary: format!(
                "Page `<title>` (`{title}`) is generic and does not distinguish the page's specific topic or purpose."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("title={title}"),
            )],
            remediation: Some(
                "Use a specific `<title>` describing both the page topic and site name.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_GENERIC_PAGE_TITLE,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_GENERIC_PAGE_TITLE,
            EvidenceLevel::Source,
        ));
    }
}

fn check_ax_ignored_ratio(
    tree: &crate::domain::AccessibilityTreeSummary,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if tree.truncated || tree.total_nodes < 50 {
        checks.push(CheckStatus::skipped(
            RULE_AX_HIGH_IGNORED_RATIO,
            EvidenceLevel::Rendered,
            "AX tree too small or truncated for ignored-node ratio".to_owned(),
        ));
        return;
    }

    let pct = tree.ignored_nodes.saturating_mul(100) / tree.total_nodes;
    if pct >= 92 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_AX_HIGH_IGNORED_RATIO),
            category: FindingCategory::Accessibility,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: format!("High proportion of ignored AX tree nodes ({pct}%)"),
            summary: format!(
                "{} of {} Chromium AX tree nodes ({pct}%) are ignored, indicating heavy non-semantic wrapper or hidden DOM bloat.",
                tree.ignored_nodes, tree.total_nodes
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "ax_ignored_nodes={};ax_total_nodes={}",
                    tree.ignored_nodes, tree.total_nodes
                ),
            )],
            remediation: Some(
                "Reduce redundant wrapper elements and ensure meaningful content is exposed to assistive technologies."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_AX_HIGH_IGNORED_RATIO,
            EvidenceLevel::Rendered,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_AX_HIGH_IGNORED_RATIO,
            EvidenceLevel::Rendered,
        ));
    }
}

fn check_aria_hidden_focus(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.aria_hidden_focusables == 0 {
        checks.push(CheckStatus::passed(
            RULE_ARIA_HIDDEN_FOCUS,
            EvidenceLevel::Source,
        ));
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_ARIA_HIDDEN_FOCUS),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::High,
        confidence: Confidence::High,
        title: format!(
            "Focusable control(s) inside aria-hidden=\"true\" ({})",
            obs.aria_hidden_focusables
        ),
        summary: "Interactive elements inside an `aria-hidden=\"true\"` container remain keyboard-focusable but are hidden from assistive technologies (WCAG 4.1.2 / 2.4.3).".to_owned(),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("aria_hidden_focusables={}", obs.aria_hidden_focusables),
        )],
        remediation: Some(
            "Remove `aria-hidden=\"true\"` from containers holding interactive controls, or add `tabindex=\"-1\"` / `disabled` / `inert`.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_ARIA_HIDDEN_FOCUS,
        EvidenceLevel::Source,
    ));
}

fn is_identity_autocomplete_target(ctrl: &crate::analysis::document::FormControlObs) -> bool {
    if matches!(
        ctrl.control_type.as_deref(),
        Some("email" | "tel" | "password")
    ) {
        return true;
    }
    let key = ctrl
        .name
        .as_deref()
        .or(ctrl.id.as_deref())
        .unwrap_or_default()
        .to_ascii_lowercase();
    [
        "email",
        "phone",
        "tel",
        "first_name",
        "firstname",
        "last_name",
        "lastname",
        "postal",
        "zip",
        "username",
        "password",
    ]
    .iter()
    .any(|token| key.contains(token))
}

fn check_form_autocomplete(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let missing: Vec<&str> = obs
        .form_controls
        .iter()
        .filter(|c| {
            c.tag == "input" && c.autocomplete.is_none() && is_identity_autocomplete_target(c)
        })
        .map(|c| c.name.as_deref().or(c.id.as_deref()).unwrap_or("input"))
        .collect();
    if missing.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_FORM_AUTOCOMPLETE,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = missing
        .iter()
        .take(5)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_FORM_AUTOCOMPLETE),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: format!("Identity input(s) missing autocomplete ({})", missing.len()),
        summary: format!(
            "Personal-data form field(s) lack an `autocomplete` token (WCAG 1.3.5): {sample}."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("missing_autocomplete={sample}"),
        )],
        remediation: Some(
            "Add appropriate HTML `autocomplete` tokens (such as `email`, `tel`, `given-name`, `family-name`, `postal-code`, or `current-password`).".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_FORM_AUTOCOMPLETE,
        EvidenceLevel::Source,
    ));
}

fn check_form_input_types(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut mismatches = Vec::new();
    for ctrl in &obs.form_controls {
        if ctrl.tag != "input" {
            continue;
        }
        let is_plain_text = ctrl.control_type.as_deref().is_none_or(|t| t == "text");
        if !is_plain_text {
            continue;
        }
        let key = ctrl
            .name
            .as_deref()
            .or(ctrl.id.as_deref())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let expected = if key.contains("email") || key == "e-mail" {
            Some("email")
        } else if key.contains("phone") || key.contains("tel") || key.contains("mobile") {
            Some("tel")
        } else if key.contains("website") || key == "url" {
            Some("url")
        } else {
            None
        };
        if let Some(kind) = expected {
            mismatches.push(format!("{key}->type=\"{kind}\""));
        }
    }
    if mismatches.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_FORM_INPUT_TYPES,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = mismatches
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_FORM_INPUT_TYPES),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: format!(
            "Plain text input(s) could use semantic type ({})",
            mismatches.len()
        ),
        summary: format!(
            "Text input(s) appear to collect structured data without the matching HTML5 input type: {sample}."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("input_type_mismatches={sample}"),
        )],
        remediation: Some(
            "Use semantic HTML5 input types (`email`, `tel`, `url`) to improve assistive-technology hints and mobile keyboards.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_FORM_INPUT_TYPES,
        EvidenceLevel::Source,
    ));
}

fn check_list_nesting(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.list_nesting_issues == 0 {
        checks.push(CheckStatus::passed(
            RULE_LIST_NESTING,
            EvidenceLevel::Source,
        ));
        return;
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_LIST_NESTING),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        title: format!("Invalid HTML list nesting ({})", obs.list_nesting_issues),
        summary: "Lists (`<ul>`/`<ol>`) contain disallowed direct element children, or `<li>` elements appear outside a list container (WCAG 1.3.1).".to_owned(),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("list_nesting_issues={}", obs.list_nesting_issues),
        )],
        remediation: Some(
            "Ensure `<ul>`/`<ol>` directly contain only `<li>` (or `<script>`/`<template>`) elements, and wrap orphan `<li>` items in `<ul>`, `<ol>` or `<menu>`.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_LIST_NESTING,
        EvidenceLevel::Source,
    ));
}

fn check_redundant_image_alt(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_count_rule(
        CountRuleSpec {
            rule_id: RULE_REDUNDANT_ALT,
            count: obs.redundant_image_alt_count,
            severity: Severity::Low,
            title: format!(
                "Redundant image alt text duplicates surrounding text ({})",
                obs.redundant_image_alt_count
            ),
            summary: format!(
                "{} `<img>` element(s) repeat the exact text of their enclosing link, button, heading, or `<figcaption>`, causing screen-reader repetition.",
                obs.redundant_image_alt_count
            ),
            evidence_detail: format!(
                "redundant_image_alt_count={}",
                obs.redundant_image_alt_count
            ),
            remediation: "Set `alt=\"\"` when surrounding text already describes the image, or provide distinct descriptive alt text.",
        },
        findings,
        checks,
    );
}

fn check_identical_links_different_dest(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut by_text: std::collections::BTreeMap<String, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for link in &obs.links {
        let href = link.href.trim().trim_end_matches('/');
        if href.is_empty() || href.starts_with('#') || href.starts_with("javascript:") {
            continue;
        }
        let norm = link.text.trim().to_ascii_lowercase();
        if norm.len() < 4 || AMBIGUOUS_LINK_TEXTS.contains(&norm.as_str()) {
            continue;
        }
        by_text.entry(norm).or_default().insert(href);
    }
    let conflicts: Vec<String> = by_text
        .into_iter()
        .filter(|(_, dests)| dests.len() >= 2)
        .map(|(text, dests)| format!("{text} ({} destinations)", dests.len()))
        .collect();
    if conflicts.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_IDENTICAL_LINKS_DIFF_DEST,
            EvidenceLevel::Source,
        ));
        return;
    }
    let sample = conflicts
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_IDENTICAL_LINKS_DIFF_DEST),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: format!(
            "Identical link text points to different destinations ({})",
            conflicts.len()
        ),
        summary: format!(
            "Links with identical visible text target multiple distinct URLs (WCAG 2.4.9): {sample}."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("identical_link_conflicts={sample}"),
        )],
        remediation: Some(
            "Make link text specific to each destination (or add distinguishing `aria-label` context)."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_IDENTICAL_LINKS_DIFF_DEST,
        EvidenceLevel::Source,
    ));
}

fn check_reduced_motion(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    use crate::analysis::document::InlineMotionCss;
    match obs.inline_motion_css {
        InlineMotionCss::Absent => {
            checks.push(CheckStatus::skipped(
                RULE_REDUCED_MOTION,
                EvidenceLevel::Source,
                "no motion CSS (`scroll-behavior: smooth`, `@keyframes`, or `animation`) detected in inline <style> blocks".to_owned(),
            ));
            return;
        }
        InlineMotionCss::Guarded => {
            checks.push(CheckStatus::passed(
                RULE_REDUCED_MOTION,
                EvidenceLevel::Source,
            ));
            return;
        }
        InlineMotionCss::Unguarded => {}
    }
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_REDUCED_MOTION),
        category: FindingCategory::Accessibility,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        title: "Inline motion CSS lacks prefers-reduced-motion guard".to_owned(),
        summary: "Captured inline `<style>` block(s) declare `scroll-behavior: smooth`, `@keyframes`, or `animation` without a matching `@media (prefers-reduced-motion: reduce)` rule (WCAG 2.3.3). External stylesheets are not inspected at source level.".to_owned(),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            "inline_motion_css=true;prefers_reduced_motion=false".to_owned(),
        )],
        remediation: Some(
            "Wrap non-essential animations and smooth scrolling in `@media (prefers-reduced-motion: no-preference)` or disable them under `prefers-reduced-motion: reduce`.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_REDUCED_MOTION,
        EvidenceLevel::Source,
    ));
}

#[cfg(test)]
mod tests;
