//! Evidence view and its per-category line builders.

use crate::domain::CollectorOutcome;
use crate::domain::browser_timeline::BrowserEventDetail;
use crate::investigation::browser_timeline::{
    FailedDependencyFilter, RequestChainFilter, query_browser_timeline, query_failed_dependencies,
    query_request_chains,
};
use crate::investigation::evidence_query::{
    AccessibilityNodeFilter, ElementGeometryFilter, EvidenceQueryStatus, InteractionStepFilter,
    InteractiveElementFilter, LinkGraphFilter, MediaFontFilter, NetworkResourceFilter,
    RenderedBlockFilter, ResponsiveAnomalyFilter, RuntimeErrorFilter, SourceRenderedDiffFilter,
    StorageCookieFilter, StructuredDataFilter, ThirdPartyOriginFilter, compare_source_and_rendered,
    query_accessibility_nodes, query_application_state, query_element_geometry,
    query_indexability_authority, query_interaction_trace, query_interactive_elements,
    query_link_graph, query_media_and_fonts, query_network_resources,
    query_performance_attribution, query_rendered_content, query_responsive_comparison,
    query_runtime_errors, query_security_challenge, query_security_posture,
    query_service_worker_lifecycle, query_storage_and_cookies, query_structured_data,
    query_third_party_origins, query_tls_and_caa, query_visual_artifacts,
};
use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};
use crate::tui::state::{AppState, EvidenceCategory};
use crate::tui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

#[allow(clippy::too_many_lines)]
pub(super) fn render_evidence(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10)])
        .split(area);

    // Category selector bar (`h`/`l` or `Left`/`Right` switches category). The bar is
    // windowed so the selected family stays visible: nineteen labels never fit in one
    // terminal line, and a bar that clips the selection looks as if nothing happened.
    let budget = usize::from(chunks[0].width.saturating_sub(6)).max(12);
    let selected_pos = EvidenceCategory::ALL
        .iter()
        .position(|cat| *cat == state.evidence_category)
        .unwrap_or(0);
    let widths: Vec<usize> = EvidenceCategory::ALL
        .iter()
        .map(|cat| cat.label().chars().count() + 3)
        .collect();
    let mut start = 0;
    while start < selected_pos && widths[start..=selected_pos].iter().sum::<usize>() > budget {
        start += 1;
    }
    let mut cat_spans = Vec::new();
    let mut used = 0;
    if start > 0 {
        cat_spans.push(Span::styled("‹ ", state.theme.muted_style()));
        used += 2;
    }
    for (idx, cat) in EvidenceCategory::ALL.iter().enumerate().skip(start) {
        if used + widths[idx] + 2 > budget {
            cat_spans.push(Span::styled("›", state.theme.muted_style()));
            break;
        }
        let is_selected = *cat == state.evidence_category;
        let style = if is_selected {
            state.theme.selected_style()
        } else {
            state.theme.primary_style()
        };
        cat_spans.push(Span::styled(format!(" {} ", cat.label()), style));
        cat_spans.push(Span::styled("│", state.theme.muted_style()));
        used += widths[idx];
    }
    let cat_block = Block::default()
        .title(format!(
            " EVIDENCE FAMILIES ({}/{}) — h/l or Left/Right switches, PageUp/PageDown paginates ",
            selected_pos + 1,
            EvidenceCategory::ALL.len()
        ))
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(Line::from(cat_spans)).block(cat_block),
        chunks[0],
    );

    let Some(ref snapshot) = state.snapshot else {
        let lines = render_offline_report_evidence_fallback(state);
        let block = Block::default()
            .title(format!(
                " EVIDENCE EXPLORER / {} ",
                state.evidence_category.label()
            ))
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true));
        frame.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            chunks[1],
        );
        return;
    };

    let lines = match state.evidence_category {
        EvidenceCategory::Http => build_http_evidence_lines(snapshot),
        EvidenceCategory::Tls => build_tls_evidence_lines(snapshot),
        EvidenceCategory::RenderedContent => {
            let page = query_rendered_content(
                snapshot,
                &RenderedBlockFilter::default(),
                state.evidence_offset,
            );
            let mut out = vec![Line::from(format!(
                " Status: {} | Total blocks: {} | Offset: {} | ID census complete: {:?}",
                format_query_status(&page.status),
                page.total_matching,
                state.evidence_offset,
                page.id_census_complete
            ))];
            out.push(Line::from(
                " Note: Raw visible_text is omitted by design; SHA-256 text_fingerprint is shown.",
            ));
            out.push(Line::from(""));
            for block in &page.blocks {
                let fp = block
                    .text_fingerprint
                    .map_or("unavailable", |f| f.digest.as_str());
                out.push(Line::from(format!(
                    " Node #{:<4} [{:?}] vis={:?} words={} chars={} fp={}",
                    block.node,
                    block.kind,
                    block.visibility,
                    block.visible_word_count,
                    block.visible_char_count,
                    sanitize_line(fp, 24)
                )));
            }
            out
        }
        EvidenceCategory::SourceRenderedDiff => build_source_rendered_diff_lines(snapshot, state),
        EvidenceCategory::NetworkResources => {
            let page = query_network_resources(
                snapshot,
                &NetworkResourceFilter::default(),
                state.evidence_offset,
            );
            let mut out = vec![Line::from(format!(
                " Status: {} | Matching resources: {} | Offset: {} | Truncated: {}",
                format_query_status(&page.status),
                page.total_matching,
                state.evidence_offset,
                page.resources_truncated
            ))];
            out.push(Line::from(""));
            out.push(Line::from(
                " RESOURCE WATERFALL (Observed start_time_ms & duration_ms):",
            ));
            // The axis spans only observed start times and durations; an
            // unobserved duration must not shorten a bar or stretch the scale.
            let max_end_ms = page
                .resources
                .iter()
                .filter_map(|r| {
                    let start = r.start_time_ms?;
                    Some(match r.duration_ms {
                        Some(duration) => start.saturating_add(duration),
                        None => start,
                    })
                })
                .max()
                .unwrap_or(1)
                .max(1);
            for res in &page.resources {
                let status = res
                    .status_code
                    .map_or_else(|| String::from("---"), |c| c.to_string());
                let size_kib = res
                    .transfer_size
                    .map_or_else(|| String::from("? KiB"), |b| format!("{} KiB", b / 1024));
                let bar = build_waterfall_bar(
                    res.start_time_ms,
                    res.duration_ms,
                    max_end_ms,
                    state.theme.glyphs.bar_fill(),
                );
                out.push(Line::from(format!(
                    " {:<8} {:>3} {:>8} |{}| {}",
                    sanitize_line(&res.resource_type, 8),
                    status,
                    size_kib,
                    bar,
                    sanitize_url_for_display(&res.url, 52)
                )));
            }
            out
        }
        EvidenceCategory::BrowserTimeline => {
            if let Some(page) = query_browser_timeline(snapshot, state.evidence_offset) {
                let mut out = vec![Line::from(format!(
                    " Status: Captured | Page events: {} | Offset: {} | Truncated: {} | End: {:?}",
                    page.events.len(),
                    state.evidence_offset,
                    page.truncated,
                    page.end
                ))];
                out.push(Line::from(""));
                for ev in page.events {
                    let detail = match &ev.detail {
                        BrowserEventDetail::RequestStarted { method, origin, .. } => {
                            format!(
                                "REQ {} {}",
                                method.as_deref().unwrap_or("GET"),
                                origin.as_deref().unwrap_or("unavailable")
                            )
                        }
                        BrowserEventDetail::Redirect { status, origin, .. } => {
                            format!(
                                "REDIRECT HTTP {:?} -> {}",
                                status,
                                origin.as_deref().unwrap_or("unavailable")
                            )
                        }
                        BrowserEventDetail::Response { status, origin, .. } => {
                            format!(
                                "RESP HTTP {:?} {}",
                                status,
                                origin.as_deref().unwrap_or("unavailable")
                            )
                        }
                        BrowserEventDetail::Completed { encoded_bytes, .. } => encoded_bytes
                            .map_or_else(
                                || String::from("COMPLETED (size unobserved)"),
                                |bytes| format!("COMPLETED ({bytes} B)"),
                            ),
                        BrowserEventDetail::NetworkFailure => {
                            String::from("NET FAIL: transport error")
                        }
                        BrowserEventDetail::Cancelled => String::from("CANCELLED"),
                        BrowserEventDetail::BrowserBlocked => String::from("BROWSER BLOCKED"),
                        BrowserEventDetail::PolicyBlocked { origin, .. } => {
                            format!(
                                "POLICY BLOCKED: {}",
                                origin.as_deref().unwrap_or("unavailable")
                            )
                        }
                        BrowserEventDetail::RuntimeError { category, .. } => {
                            format!("RUNTIME {category:?}")
                        }
                    };
                    out.push(Line::from(format!(
                        " Seq {:<4} | {:<18} | {}",
                        ev.sequence,
                        format!("{:?}", ev.time),
                        detail
                    )));
                }
                out
            } else {
                vec![Line::from(
                    " Status: Unavailable / Skipped — Browser timeline was not collected for this run.",
                )]
            }
        }
        EvidenceCategory::RequestChainsAndFailures => {
            build_request_chains_and_failures_lines(snapshot, state)
        }
        EvidenceCategory::RuntimeErrors => {
            let page = query_runtime_errors(
                snapshot,
                &RuntimeErrorFilter::default(),
                state.evidence_offset,
            );
            let mut out = vec![Line::from(format!(
                " Status: {} | Matching runtime errors: {} | Offset: {}",
                format_query_status(&page.status),
                page.total_matching,
                state.evidence_offset
            ))];
            out.push(Line::from(""));
            for err in &page.console_errors {
                out.push(Line::from(format!(
                    " [{}] {} (source: {})",
                    sanitize_line(err.error_kind.as_deref().unwrap_or(&err.level), 20),
                    sanitize_line(&err.text, 80),
                    err.source_url.as_deref().map_or_else(
                        || String::from("unavailable"),
                        |u| sanitize_url_for_display(u, 40)
                    )
                )));
            }
            out
        }
        EvidenceCategory::InteractiveAndState => build_interactive_and_state_lines(snapshot, state),
        EvidenceCategory::VisualGeometryAndAx => {
            build_visual_geometry_and_ax_lines(snapshot, state)
        }
        EvidenceCategory::SecurityAndPrivacy => build_security_and_privacy_lines(snapshot, state),
        EvidenceCategory::PerformanceAndMedia => build_performance_and_media_lines(snapshot, state),
        EvidenceCategory::SeoAndStructuredData => {
            build_seo_and_structured_data_lines(snapshot, state)
        }
        EvidenceCategory::ResponsiveAndLinks => build_responsive_and_links_lines(snapshot, state),
        EvidenceCategory::VisualSwAndTlsCaa => build_visual_sw_and_tls_caa_lines(snapshot),
        EvidenceCategory::Performance => build_performance_evidence_lines(snapshot),
        EvidenceCategory::Accessibility => build_accessibility_evidence_lines(snapshot),
        EvidenceCategory::Lighthouse => build_lighthouse_evidence_lines(snapshot),
        EvidenceCategory::Axe => build_axe_evidence_lines(snapshot),
    };

    let block = Block::default()
        .title(format!(
            " EVIDENCE EXPLORER / {} ",
            state.evidence_category.label()
        ))
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

pub(super) fn format_query_status(status: &EvidenceQueryStatus) -> String {
    match status {
        EvidenceQueryStatus::Captured => String::from("Captured"),
        EvidenceQueryStatus::Partial { warnings } => {
            format!("Partial ({} warning(s))", warnings.len())
        }
        EvidenceQueryStatus::Failed { error } => format!("Failed ({})", sanitize_line(error, 60)),
        EvidenceQueryStatus::Skipped { reason } => {
            format!("Skipped ({})", sanitize_line(reason, 60))
        }
        EvidenceQueryStatus::Unavailable { reason } => {
            format!("Unavailable ({})", sanitize_line(reason, 60))
        }
    }
}

pub(super) fn build_waterfall_bar(
    start_ms: Option<u64>,
    duration_ms: Option<u64>,
    max_end_ms: u64,
    fill_ch: &str,
) -> String {
    const WIDTH: usize = 16;
    let Some(start) = start_ms else {
        return "................".to_owned();
    };
    let start_col = usize::try_from((start.saturating_mul(WIDTH as u64)) / max_end_ms)
        .unwrap_or(0)
        .min(WIDTH - 1);
    // An unobserved duration marks only the observed start instant instead of
    // inventing a plausible span.
    let end_col = match duration_ms {
        Some(duration) => {
            let span_cols =
                usize::try_from((duration.max(1).saturating_mul(WIDTH as u64)) / max_end_ms)
                    .unwrap_or(1)
                    .max(1);
            (start_col + span_cols).min(WIDTH)
        }
        None => start_col + 1,
    };
    let mut bar = String::with_capacity(WIDTH);
    for col in 0..WIDTH {
        if col >= start_col && col < end_col {
            bar.push_str(fill_ch);
        } else {
            bar.push(' ');
        }
    }
    bar
}

pub(super) fn build_http_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    match &snapshot.http {
        CollectorOutcome::Captured { data: http }
        | CollectorOutcome::Partial { data: http, .. } => {
            let mut lines = vec![
                Line::from(format!(
                    " Status: Captured | HTTP {} | Redirects: {} | Elapsed: {:?}",
                    http.status_code,
                    http.redirect_chain.len(),
                    http.elapsed_ms
                )),
                Line::from(format!(
                    " Final URL: {}",
                    sanitize_url_for_display(&http.final_url, 100)
                )),
                Line::from(format!(
                    " Body bytes: {} (truncated: {})",
                    http.body_bytes, http.body_truncated
                )),
                Line::from(""),
                Line::from(format!(" Headers ({} captured):", http.headers.len())),
            ];
            for h in http.headers.iter().take(12) {
                lines.push(Line::from(format!(
                    "  {}: {}",
                    sanitize_line(&h.name, 36),
                    sanitize_line(&h.value, 80)
                )));
            }
            lines
        }
        CollectorOutcome::Failed { error } => {
            vec![Line::from(format!(
                " Status: Failed — {}",
                sanitize_line(error, 100)
            ))]
        }
        CollectorOutcome::Skipped { reason } => {
            vec![Line::from(format!(
                " Status: Skipped — {}",
                sanitize_line(reason, 100)
            ))]
        }
    }
}

pub(super) fn build_tls_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    match &snapshot.tls {
        CollectorOutcome::Captured { data: tls } | CollectorOutcome::Partial { data: tls, .. } => {
            let mut lines = vec![
                Line::from(" Status: Captured"),
                Line::from(format!(
                    " Subject:          {}",
                    sanitize_line(&tls.subject, 90)
                )),
                Line::from(format!(
                    " Issuer:           {}",
                    sanitize_line(&tls.issuer, 90)
                )),
                Line::from(format!(
                    " Valid NotBefore:  {:?} | Valid NotAfter: {} (Unix secs)",
                    tls.not_before_unix_secs, tls.not_after_unix_secs
                )),
                Line::from(format!(
                    " Days remaining:   {} | Self-signed: {}",
                    tls.days_until_expiry, tls.self_signed
                )),
                Line::from(format!(
                    " Algorithms:       pub={} sig={}",
                    sanitize_line(tls.public_key_algorithm.as_deref().unwrap_or("unknown"), 32),
                    sanitize_line(tls.signature_algorithm.as_deref().unwrap_or("unknown"), 32)
                )),
                Line::from(format!(
                    " SAN entries ({}):  {}",
                    tls.san_entries.len(),
                    if tls.san_entries.is_empty() {
                        String::from("none")
                    } else {
                        sanitize_line(&tls.san_entries.join(", "), 80)
                    }
                )),
                Line::from(format!(
                    " DNS CAA query:    outcome={:?} | records ({}): {}",
                    tls.caa_lookup_outcome,
                    tls.caa_records.len(),
                    if tls.caa_records.is_empty() {
                        String::from("none")
                    } else {
                        sanitize_line(&tls.caa_records.join("; "), 80)
                    }
                )),
            ];
            if lines.is_empty() {
                lines.push(Line::from(" Status: Captured"));
            }
            lines
        }
        CollectorOutcome::Failed { error } => {
            vec![Line::from(format!(
                " Status: Failed — {}",
                sanitize_line(error, 100)
            ))]
        }
        CollectorOutcome::Skipped { reason } => {
            vec![Line::from(format!(
                " Status: Skipped — {}",
                sanitize_line(reason, 100)
            ))]
        }
    }
}

pub(super) fn build_source_rendered_diff_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let page = compare_source_and_rendered(
        snapshot,
        &SourceRenderedDiffFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![
        Line::from(format!(
            " Status: {} | Classification: {:?} | Roles: {} | Offset: {}",
            format_query_status(&page.status),
            page.classification,
            page.total_matching,
            state.evidence_offset
        )),
        Line::from(format!(
            " Source blocks/words: {}/{} | Rendered blocks/words: {}/{} (visible: {}) | Delta ratio: {}%%",
            page.source_total_blocks,
            page.source_total_words,
            page.rendered_total_blocks,
            page.rendered_total_words,
            page.rendered_visible_blocks,
            page.word_delta_milli
        )),
        Line::from(format!(
            " Client-only roles: {:?} | SSR-only roles: {:?}",
            page.client_only_roles, page.ssr_only_roles
        )),
        Line::from(""),
    ];
    for role in &page.roles {
        out.push(Line::from(format!(
            " [{:?}] src_blocks={} src_words={} | dom_blocks={} (vis={}, hid={}) dom_words={} | client_only={} ssr_only={}",
            role.role,
            role.source_blocks,
            role.source_words,
            role.rendered_blocks,
            role.rendered_visible_blocks,
            role.rendered_hidden_blocks,
            role.rendered_visible_words,
            role.client_only,
            role.ssr_only
        )));
    }
    out
}

pub(super) fn build_request_chains_and_failures_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let chains = query_request_chains(
        snapshot,
        &RequestChainFilter::default(),
        state.evidence_offset,
    );
    let failures = query_failed_dependencies(
        snapshot,
        &FailedDependencyFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![
        Line::from(format!(
            " Status: {} | Chains: {} | Failed dependencies: {} | Offset: {}",
            format_query_status(&chains.status),
            chains.total_matching,
            failures.total_matching,
            state.evidence_offset
        )),
        Line::from(""),
        Line::from(" MULTI-HOP REQUEST CHAINS:"),
    ];
    for chain in chains.chains.iter().take(8) {
        out.push(Line::from(format!(
            "  Req #{:<3} hops={} [{:?}] {} -> {} ({})",
            chain.request_id,
            chain.total_hops,
            chain.outcome,
            sanitize_line(chain.initial_origin.unwrap_or("?"), 28),
            sanitize_line(chain.final_origin.unwrap_or("?"), 28),
            sanitize_line(chain.endpoint_path.unwrap_or("/"), 36)
        )));
    }
    out.push(Line::from(""));
    out.push(Line::from(" FAILED DEPENDENCIES:"));
    for dep in failures.dependencies.iter().take(8) {
        out.push(Line::from(format!(
            "  Seq {:<4} [{:?}] status={:?} type={} origin={} path={}",
            dep.sequence,
            dep.category,
            dep.status_code,
            sanitize_line(dep.resource_type.unwrap_or("?"), 12),
            sanitize_line(dep.origin.unwrap_or("?"), 28),
            sanitize_line(dep.endpoint_path.unwrap_or("/"), 36)
        )));
    }
    out
}

pub(super) fn build_interactive_and_state_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let elems = query_interactive_elements(
        snapshot,
        &InteractiveElementFilter::default(),
        state.evidence_offset,
    );
    let app_state = query_application_state(snapshot);
    let trace = query_interaction_trace(
        snapshot,
        &InteractionStepFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![Line::from(format!(
        " Status: {} | Interactive controls: {} | Trace steps: {} | Offset: {}",
        format_query_status(&elems.status),
        elems.total_matching,
        trace.total_matching,
        state.evidence_offset
    ))];
    if let Some(st) = app_state.state {
        out.push(Line::from(format!(
            " App State: ready={} modal_open={} dialogs={} expanded={} disabled={} invalid_inputs={} idle={}",
            sanitize_line(&st.document_ready_state, 16),
            st.modal_open,
            st.active_dialog_count,
            st.expanded_control_count,
            st.disabled_control_count,
            st.invalid_input_count,
            st.network_idle_reached
        )));
    }
    out.push(Line::from(""));
    for el in elems.elements.iter().take(8) {
        out.push(Line::from(format!(
            "  Node #{:<4} <{}> role={} [{:?} / {:?}] vis={} focus={} named={}",
            el.node,
            sanitize_line(&el.tag, 12),
            sanitize_line(el.role.as_deref().unwrap_or("-"), 14),
            el.functional_kind,
            el.safety_class,
            el.visible,
            el.keyboard_focusable,
            el.name_present
        )));
    }
    if !trace.steps.is_empty() {
        out.push(Line::from(""));
        out.push(Line::from(format!(
            " INTERACTION TRACE (Candidate scenarios: {:?}):",
            trace.candidate_scenarios
        )));
        out.push(Line::from(format!(
            " Probe policy: {} | network suppressed: {} | steps truncated: {}",
            match trace.probe_policy {
                crate::domain::InteractionProbePolicy::PassiveOnly => "passive only",
                crate::domain::InteractionProbePolicy::RestrictedBehaviouralProbe =>
                    "restricted behavioural probe",
            },
            trace.network_requests_suppressed,
            trace.truncated
        )));
        for step in trace.steps.iter().take(6) {
            out.push(Line::from(format!(
                "  Step #{:<2} [{:?}] target={:?} changed={} focus_chg={} exp_chg={} dlg_chg={} dom_chg={}",
                step.step_index,
                step.action,
                step.target_node,
                step.state_changed,
                step.focus_changed,
                step.expanded_changed,
                step.dialog_changed,
                step.dom_fingerprint_changed
            )));
            out.push(Line::from(format!(
                "      window={} ms (start {} ms) termination={:?} observed requests={} errors={} restored={}",
                step.observation_window_ms.map_or_else(
                    || "unobserved".to_owned(),
                    |window| window.to_string()
                ),
                step.observation_started_ms.map_or_else(
                    || "unobserved".to_owned(),
                    |start| start.to_string()
                ),
                step.window_termination,
                step.requests_observed_in_window,
                step.runtime_errors_observed_in_window,
                step.restoration_succeeded.map_or_else(
                    || "not attempted".to_owned(),
                    |ok| ok.to_string()
                )
            )));
        }
    }
    out
}

pub(super) fn build_visual_geometry_and_ax_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let geom = query_element_geometry(
        snapshot,
        &ElementGeometryFilter::default(),
        state.evidence_offset,
    );
    let ax = query_accessibility_nodes(
        snapshot,
        &AccessibilityNodeFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![
        Line::from(format!(
            " Geometry Status: {} ({} elements) | AX Nodes Status: {} ({} nodes) | Offset: {}",
            format_query_status(&geom.status),
            geom.total_matching,
            format_query_status(&ax.status),
            ax.total_matching,
            state.evidence_offset
        )),
        Line::from(""),
        Line::from(" ELEMENT GEOMETRY & OVERFLOW / OCCLUSION:"),
    ];
    for el in geom.elements.iter().take(7) {
        out.push(Line::from(format!(
            "  Node #{:<4} <{}> {}x{} @ ({},{}) ovf_x={}px ovf_y={}px clipped={} occluded={}",
            el.node,
            sanitize_line(&el.tag, 12),
            el.bbox.width,
            el.bbox.height,
            el.bbox.x,
            el.bbox.y,
            el.horizontal_overflow_px,
            el.vertical_overflow_px,
            el.clipped_by_overflow,
            el.occluded_at_center
        )));
    }
    out.push(Line::from(""));
    out.push(Line::from(" ACCESSIBILITY TREE NODES:"));
    for node in ax.nodes.iter().take(7) {
        out.push(Line::from(format!(
            "  AX #{:<4} role={:<16} interactive={} focusable={} named={} ignored={}",
            node.node_index,
            sanitize_line(&node.role, 16),
            node.interactive,
            node.focusable,
            node.name_present,
            node.ignored
        )));
    }
    out
}

pub(super) fn build_security_and_privacy_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let posture = query_security_posture(snapshot);
    let challenge = query_security_challenge(snapshot);
    let storage = query_storage_and_cookies(
        snapshot,
        &StorageCookieFilter::default(),
        state.evidence_offset,
    );
    let third_party = query_third_party_origins(
        snapshot,
        &ThirdPartyOriginFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![Line::from(format!(
        " Status: {} | Cookies: {} | Storage keys: {} | 3P origins: {} | Offset: {}",
        format_query_status(&posture.status),
        storage.total_matching_cookies,
        storage.total_matching_storage_keys,
        third_party.total_matching,
        state.evidence_offset
    ))];
    if let Some(p) = posture.posture {
        out.push(Line::from(format!(
            " Headers: CSP={} (unsafe-inline={}, unsafe-eval={}) HSTS={} XCTO={} XFO={} COOP={}",
            p.csp_present,
            p.csp_unsafe_inline_script,
            p.csp_unsafe_eval_script,
            p.hsts_present,
            p.x_content_type_options_nosniff,
            p.x_frame_options_present,
            p.coop_present
        )));
    }
    if let Some(ch) = challenge.challenge {
        out.push(Line::from(format!(
            " Challenge / Bot Wall: detected={} provider={:?} blocking={} captcha_frames={}",
            ch.challenge_detected, ch.provider, ch.blocking_page_content, ch.captcha_frame_count
        )));
    }
    out.push(Line::from(""));
    for c in storage.cookies.iter().take(5) {
        out.push(Line::from(format!(
            "  Cookie {:<24} secure={} http_only={} same_site={:?} third_party={} pre_consent={}",
            sanitize_line(&c.name, 24),
            c.secure,
            c.http_only,
            c.same_site,
            c.third_party
                .map_or("unobserved".to_owned(), |v| v.to_string()),
            c.observed_before_consent
                .map_or("unobserved".to_owned(), |v| v.to_string())
        )));
    }
    for tp in third_party.origins.iter().take(5) {
        out.push(Line::from(format!(
            "  3P Origin {:<32} reqs={} scripts={} script_element_present={} sri_missing={}",
            sanitize_line(&tp.origin, 32),
            tp.total_requests,
            tp.script_requests,
            tp.capability.script_element_present_in_main_frame,
            tp.capability.script_without_sri_count
        )));
    }
    out
}

pub(super) fn build_performance_and_media_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let perf = query_performance_attribution(snapshot);
    let media = query_media_and_fonts(snapshot, &MediaFontFilter::default(), state.evidence_offset);
    let mut out = vec![Line::from(format!(
        " Perf Attribution Status: {} | Media assets: {} | Fonts: {} | Offset: {}",
        format_query_status(&perf.status),
        media.total_matching_media,
        media.total_matching_fonts,
        state.evidence_offset
    ))];
    if let Some(attr) = perf.attribution {
        if let Some(ref lcp) = attr.lcp_candidate {
            out.push(Line::from(format!(
                " LCP Candidate: <{}> render={:?}ms size={}px² origin={}",
                sanitize_line(&lcp.tag, 14),
                lcp.render_time_ms,
                lcp.size_px_sq,
                sanitize_line(lcp.resource_origin.as_deref().unwrap_or("inline/dom"), 32)
            )));
        }
        out.push(Line::from(format!(
            " CLSTotal={} ({} shift regions) | Render-blocking head: {} scripts, {} stylesheets | deferred/async: {} | confirmed bytes: {}",
            attr.total_cls_milli
                .map_or("unobserved".to_owned(), |v| format!("{v}‰")),
            attr.cls_shift_regions.len(),
            attr.render_blocking_chain.blocking_head_scripts,
            attr.render_blocking_chain.blocking_head_stylesheets,
            attr.render_blocking_chain.deferred_or_async_script_count,
            attr.render_blocking_chain
                .confirmed_blocking_transfer_bytes
                .map_or("unobserved".to_owned(), |v| v.to_string())
        )));
    }
    out.push(Line::from(""));
    for m in media.media_assets.iter().take(6) {
        out.push(Line::from(format!(
            "  Media #{:<3} <{}> {:?} natural={}x{} rendered={}x{} oversize={}‰ lazy={:?}",
            m.node,
            sanitize_line(&m.tag, 10),
            m.format_class,
            m.natural_width,
            m.natural_height,
            m.rendered_width,
            m.rendered_height,
            m.oversize_ratio_milli,
            m.loading
        )));
    }
    for f in media.font_assets.iter().take(5) {
        out.push(Line::from(format!(
            "  Font #{:<3} family={:<20} weight={:<6} display={:?} status={}",
            f.index,
            sanitize_line(&f.font_family, 20),
            sanitize_line(&f.font_weight, 6),
            f.font_display,
            sanitize_line(&f.status, 12)
        )));
    }
    out
}

pub(super) fn build_seo_and_structured_data_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let idx = query_indexability_authority(snapshot);
    let sd = query_structured_data(
        snapshot,
        &StructuredDataFilter::default(),
        state.evidence_offset,
    );
    let mut out = vec![Line::from(format!(
        " Indexability Status: {} | Structured entities: {} | Issues: {} | Offset: {}",
        format_query_status(&idx.status),
        sd.total_matching_entities,
        sd.issues.len(),
        state.evidence_offset
    ))];
    if let Some(auth) = idx.authority {
        out.push(Line::from(format!(
            " Indexable: {} | Canonical: {:?} | Conflicts: {:?}",
            auth.effectively_indexable, auth.rendered_canonical_path, auth.conflicts
        )));
    }
    if let Some(card) = sd.social_card {
        out.push(Line::from(format!(
            " Social Preview: OG complete={} (title={}, desc={}, img={}) | Twitter complete={}",
            card.og_complete,
            card.og_title_present,
            card.og_description_present,
            card.og_image_present,
            card.twitter_complete
        )));
    }
    out.push(Line::from(""));
    for ent in sd.entities.iter().take(7) {
        out.push(Line::from(format!(
            "  Entity #{:<2} [{:?}] @type={:<20} valid={} missing_required={:?}",
            ent.entity_index,
            ent.syntax,
            sanitize_line(&ent.schema_type, 20),
            ent.valid,
            ent.missing_required_fields
        )));
    }
    out
}

pub(super) fn build_responsive_and_links_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
    state: &AppState,
) -> Vec<Line<'static>> {
    let resp = query_responsive_comparison(
        snapshot,
        &ResponsiveAnomalyFilter::default(),
        state.evidence_offset,
    );
    let links = query_link_graph(snapshot, &LinkGraphFilter::default(), state.evidence_offset);
    let mut out = vec![Line::from(format!(
        " Responsive Status: {} ({} anomalies) | Link Graph: {} links | Offset: {}",
        format_query_status(&resp.status),
        resp.total_matching_anomalies,
        links.total_matching,
        state.evidence_offset
    ))];
    if let Some(summary) = links.cluster_summary {
        out.push(Line::from(format!(
            " Links Summary: internal={} external={} header/nav={} main={} footer={} empty_anchor={}",
            summary.internal_links,
            summary.external_links,
            summary.header_nav_links,
            summary.main_content_links,
            summary.footer_links,
            summary.empty_anchor_links
        )));
    }
    out.push(Line::from(""));
    for anom in resp.anomalies.iter().take(5) {
        out.push(Line::from(format!(
            "  Anomaly #{:<2} [{:?}] <{}> mobile_val={} desktop_val={}",
            anom.anomaly_index,
            anom.kind,
            sanitize_line(&anom.tag, 12),
            anom.mobile_metric_px,
            anom.desktop_metric_px
                .map_or_else(|| "unobserved".to_owned(), |value| value.to_string())
        )));
    }
    for link in links.links.iter().take(7) {
        out.push(Line::from(format!(
            "  Link #{:<3} [{:?}] same_origin={} words={} target={}{}",
            link.link_index,
            link.placement_region,
            link.same_origin,
            link.anchor_word_count,
            sanitize_line(link.target_origin.as_deref().unwrap_or(""), 24),
            sanitize_line(link.target_path.as_deref().unwrap_or("/"), 36)
        )));
    }
    out
}

pub(super) fn build_visual_sw_and_tls_caa_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    let vis = query_visual_artifacts(snapshot);
    let sw = query_service_worker_lifecycle(snapshot);
    let tls_caa = query_tls_and_caa(snapshot);
    let mut out = vec![Line::from(format!(
        " Visual Status: {} | Service Worker Status: {} | TLS/CAA Status: {}",
        format_query_status(&vis.status),
        format_query_status(&sw.status),
        format_query_status(&tls_caa.status)
    ))];
    if let Some(v) = vis.artifacts {
        out.push(Line::from(format!(
            " Screenshot SHA-256: {} ({} B) | Estimated retained-rect coverage: {}‰ ({}x{} grid, {}/{} rects{}) | Landmarks: {}",
            sanitize_line(
                v.viewport_screenshot_sha256
                    .as_deref()
                    .unwrap_or("unavailable"),
                24
            ),
            v.screenshot_byte_len
                .map_or_else(|| "unobserved".to_owned(), |bytes| bytes.to_string()),
            v.above_fold_retained_element_coverage_milli
                .map_or_else(|| "unobserved".to_owned(), |milli| milli.to_string()),
            v.coverage_grid_columns
                .map_or_else(|| "?".to_owned(), |value| value.to_string()),
            v.coverage_grid_rows
                .map_or_else(|| "?".to_owned(), |value| value.to_string()),
            v.coverage_retained_element_count
                .map_or_else(|| "?".to_owned(), |value| value.to_string()),
            v.coverage_retained_element_limit
                .map_or_else(|| "?".to_owned(), |value| value.to_string()),
            if v.coverage_elements_truncated {
                ", truncated"
            } else {
                ""
            },
            v.landmarks.len()
        )));
    }
    if let Some(s) = sw.lifecycle {
        out.push(Line::from(format!(
            " Service Worker: state={:?} controlled={} caches={} sw_requests={} manifest={}",
            s.registration_state,
            s.page_controlled,
            s.cache_storage_bucket_count,
            s.sw_served_request_count,
            s.manifest_link_present
        )));
    }
    if let Some(t) = tls_caa.diagnostics {
        out.push(Line::from(format!(
            " TLS/CAA: security_state={} SANs={} CT={:?} (SCTs={}) CAA_outcome={:?} records={}",
            sanitize_line(t.browser_security_state.as_deref().unwrap_or("unknown"), 16),
            t.leaf_certificate.as_ref().map_or(0, |c| c.san_count),
            t.leaf_certificate
                .as_ref()
                .map(|c| c.certificate_transparency_status),
            t.leaf_certificate
                .as_ref()
                .map_or(0, |c| c.signed_certificate_timestamp_count),
            t.caa_lookup_outcome,
            t.caa_records.len()
        )));
    }
    out
}

pub(super) fn build_performance_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    let browser = match &snapshot.browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => {
            return vec![Line::from(
                " Status: Skipped / Unavailable — Level 2 browser performance evidence was not collected.",
            )];
        }
    };
    let mut lines = vec![Line::from(format!(
        " Browser: {} | Rendered DOM elements: {:?} | Word count: {:?}",
        browser.browser_version.as_deref().unwrap_or("Chromium"),
        browser.rendered_dom_elements,
        browser.rendered_word_count
    ))];
    if let Some(ref perf) = browser.performance {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            " LCP: {} ms | CLS (milli, max window): {} | TTFB: {} ms",
            perf.lcp_ms
                .map_or("unobserved".to_owned(), |v| v.to_string()),
            perf.cls_thousandths
                .map_or("unobserved".to_owned(), |v| v.to_string()),
            perf.ttfb_ms
                .map_or("unobserved".to_owned(), |v| v.to_string())
        )));
        lines.push(Line::from(format!(
            " Long tasks: {} (total {} ms, max {} ms)",
            perf.long_task_count
                .map_or("unobserved".to_owned(), |v| v.to_string()),
            perf.long_task_total_ms
                .map_or("unobserved".to_owned(), |v| v.to_string()),
            perf.max_long_task_ms
                .map_or("unobserved".to_owned(), |v| v.to_string())
        )));
        let inp_summary = if !perf.event_timing_observer_installed {
            "INP: observer not installed".to_owned()
        } else if let Some(inp) = perf.inp_ms {
            format!(
                "INP: {} ms ({} interaction(s))",
                inp,
                perf.interaction_count.unwrap_or(0)
            )
        } else {
            "INP: no interaction observed".to_owned()
        };
        lines.push(Line::from(format!(" {inp_summary}")));
        let loaf_summary = if perf.loaf_observer_installed {
            format!(
                "LoAF: {} frame(s) (blocking {} ms, max {} ms)",
                perf.loaf_count.unwrap_or(0),
                perf.loaf_total_blocking_ms.unwrap_or(0),
                perf.max_loaf_ms.unwrap_or(0),
            )
        } else {
            "LoAF: observer not installed".to_owned()
        };
        lines.push(Line::from(format!(
            " {loaf_summary} | JS heap: {} | DOM delta: {}",
            perf.js_heap_used_bytes
                .map_or("unobserved".to_owned(), |b| format!(
                    "{} MiB",
                    b / (1024 * 1024)
                )),
            perf.dom_node_delta
                .map_or("unobserved".to_owned(), |d| format!("{d:+}")),
        )));
    }
    if let Some(ref cpu) = browser.cpu_profile {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            " CPU Profile: {} ms eval ({} ms sampled) — Top scripts:",
            cpu.script_eval_ms, cpu.total_sampled_ms
        )));
        for script in cpu.top_cpu_scripts.iter().take(6) {
            lines.push(Line::from(format!(
                "  {:>6} ms ({} hits)  {}",
                script.self_ms,
                script.hit_count,
                sanitize_url_for_display(&script.url, 70)
            )));
        }
    }
    if let Some(ref cov) = browser.coverage {
        let js_unused = cov.js_total_bytes.saturating_sub(cov.js_used_bytes);
        let css_unused = cov.css_total_bytes.saturating_sub(cov.css_used_bytes);
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            " Code Coverage: JS unused {}/{} B | CSS unused {}/{} B",
            js_unused, cov.js_total_bytes, css_unused, cov.css_total_bytes
        )));
    }
    lines
}

pub(super) fn build_accessibility_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    let browser = match &snapshot.browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => {
            return vec![Line::from(
                " Status: Skipped / Unavailable — Level 2 browser accessibility tree was not collected.",
            )];
        }
    };
    let mut lines = Vec::new();
    if let Some(ref ax) = browser.ax_tree {
        lines.push(Line::from(format!(
            " AX Tree: {} total nodes | {} ignored | {} hidden focusable | {} unnamed interactive controls",
            ax.total_nodes,
            ax.ignored_nodes,
            ax.hidden_focusable_count,
            ax.interactive_without_name
        )));
    } else {
        lines.push(Line::from(" AX Tree: Unavailable"));
    }
    if let Some(ref beh) = browser.behavioural_a11y {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            " Behavioural Focus Probe: {} tab stops | Trap detected: {} | Missing focus indicator: {}",
            beh.tab_stops_observed, beh.focus_trap_detected, beh.missing_focus_indicator_count
        )));
    }
    lines
}

pub(super) fn build_lighthouse_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    match &snapshot.lighthouse {
        CollectorOutcome::Captured { data: lh } | CollectorOutcome::Partial { data: lh, .. } => {
            vec![
                Line::from(" Status: Captured (Laboratory Lighthouse)"),
                Line::from(format!(" Performance Score: {:?}", lh.performance_score)),
                Line::from(format!(
                    " LCP: {:?} ms | CLS (milli): {:?} | TBT: {:?} ms",
                    lh.lcp_ms, lh.cls_milli, lh.tbt_ms
                )),
            ]
        }
        CollectorOutcome::Failed { error } => {
            vec![Line::from(format!(
                " Status: Failed — {}",
                sanitize_line(error, 100)
            ))]
        }
        CollectorOutcome::Skipped { reason } => {
            vec![Line::from(format!(
                " Status: Skipped — {}",
                sanitize_line(reason, 100)
            ))]
        }
    }
}

pub(super) fn build_axe_evidence_lines(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Vec<Line<'static>> {
    match &snapshot.axe {
        CollectorOutcome::Captured { data: axe } | CollectorOutcome::Partial { data: axe, .. } => {
            let mut lines = vec![Line::from(format!(
                " Status: Captured | Violations: {} | Passes: {} | Incomplete: {}",
                axe.violations.len(),
                axe.passes_count,
                axe.incomplete_count
            ))];
            lines.push(Line::from(""));
            for v in axe.violations.iter().take(12) {
                lines.push(Line::from(format!(
                    " [{}] {} ({} node(s)): {}",
                    sanitize_line(v.impact.as_deref().unwrap_or("unknown"), 12),
                    sanitize_line(&v.id, 32),
                    v.nodes_count,
                    sanitize_line(&v.description, 64)
                )));
            }
            lines
        }
        CollectorOutcome::Failed { error } => {
            vec![Line::from(format!(
                " Status: Failed — {}",
                sanitize_line(error, 100)
            ))]
        }
        CollectorOutcome::Skipped { reason } => {
            vec![Line::from(format!(
                " Status: Skipped — {}",
                sanitize_line(reason, 100)
            ))]
        }
    }
}

pub(super) fn push_cargo_diagnostic_lines(
    lines: &mut Vec<Line<'static>>,
    excerpt: &crate::domain::EvidenceExcerpt,
    theme: Theme,
    indent: &str,
) {
    let loc_suffix = match (excerpt.line, excerpt.column) {
        (Some(line), Some(col)) => format!(":{line}:{col}"),
        (Some(line), None) => format!(":{line}"),
        (None, _) => String::new(),
    };
    let line_label = excerpt.line.map_or_else(String::new, |l| l.to_string());
    let gutter_width = line_label.len().max(2);
    let empty_gutter = " ".repeat(gutter_width);

    lines.push(Line::from(vec![
        Span::styled(format!("{indent}--> "), theme.title_style()),
        Span::styled(
            format!("{}{loc_suffix}", sanitize_line(&excerpt.location, 96)),
            theme.muted_style(),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        format!("{indent}{empty_gutter} |"),
        theme.title_style(),
    )));
    let rendered_snippet = sanitize_line(&excerpt.snippet, 120);
    lines.push(Line::from(vec![
        Span::styled(
            format!("{indent}{line_label:>gutter_width$} | "),
            theme.title_style(),
        ),
        Span::styled(rendered_snippet.clone(), theme.primary_style()),
    ]));

    if let (Some(start), Some(len)) = (excerpt.highlight_start, excerpt.highlight_len) {
        let snippet_chars = rendered_snippet.chars().count();
        if start < snippet_chars {
            let clamped_len = len.min(snippet_chars.saturating_sub(start)).max(1);
            let spaces = " ".repeat(start);
            let carets = "^".repeat(clamped_len);
            let label_text = excerpt
                .label
                .as_deref()
                .map_or_else(String::new, |l| format!(" {}", sanitize_line(l, 64)));
            lines.push(Line::from(vec![
                Span::styled(format!("{indent}{empty_gutter} | "), theme.title_style()),
                Span::styled(
                    format!("{spaces}{carets}{label_text}"),
                    theme.severity_style(crate::domain::Severity::High),
                ),
            ]));
        }
    }

    if let Some(ref help) = excerpt.help {
        lines.push(Line::from(Span::styled(
            format!("{indent}{empty_gutter} |"),
            theme.title_style(),
        )));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{indent}{empty_gutter} = help: "),
                theme.title_style(),
            ),
            Span::styled(sanitize_line(help, 110), theme.muted_style()),
        ]));
    }
}

pub(super) fn push_matching_category_findings(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    categories: &[EvidenceCategory],
    empty_hint: &str,
) {
    let matching: Vec<&crate::tui::state::FindingRow> = state
        .findings
        .iter()
        .filter(|f| categories.contains(&f.primary_evidence_category))
        .collect();
    if matching.is_empty() {
        lines.push(Line::from(format!(" {empty_hint}")));
        return;
    }
    lines.push(Line::from(format!(
        " Matching findings in this evidence family ({}):",
        matching.len()
    )));
    for f in matching.iter().take(12) {
        lines.push(Line::from(format!(
            "   - [{:?}] {} — {}",
            f.severity,
            f.rule_id,
            sanitize_line(&f.title, 64)
        )));
        for ev in f.evidence_refs.iter().take(2) {
            lines.push(Line::from(format!(
                "       [{:?}] {}",
                ev.source,
                sanitize_line(&ev.detail, 86)
            )));
            if let Some(ref excerpt) = ev.excerpt {
                push_cargo_diagnostic_lines(lines, excerpt, state.theme, "       ");
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn render_offline_report_evidence_fallback(state: &AppState) -> Vec<Line<'static>> {
    if state.crawl_summary.is_none()
        && state.audit_report.is_none()
        && state.selected_finding().is_none()
    {
        return vec![Line::from(
            " No EvidenceSnapshot, CrawlSummary, or AuditReport loaded. Start a run from Launcher (n).",
        )];
    }

    let mut lines = Vec::new();
    if let Some(finding) = state.selected_finding()
        && finding.primary_evidence_category == state.evidence_category
    {
        lines.push(Line::from(format!(
            " Selected Finding: [{}] {} ({:?})",
            finding.rule_id,
            sanitize_line(&finding.title, 72),
            finding.severity
        )));
        lines.push(Line::from(format!(
            " Target: {}",
            sanitize_url_for_display(&finding.target_url, 90)
        )));
        for ev in finding.evidence_refs.iter().take(6) {
            lines.push(Line::from(format!(
                "   - [{:?}] {}",
                ev.source,
                sanitize_line(&ev.detail, 96)
            )));
            if let Some(ref excerpt) = ev.excerpt {
                push_cargo_diagnostic_lines(&mut lines, excerpt, state.theme, "     ");
            }
        }
        lines.push(Line::from(""));
    }

    match state.evidence_category {
        EvidenceCategory::Http => {
            if let Some(ref crawl) = state.crawl_summary {
                let cov = &crawl.coverage;
                lines.push(Line::from(format!(
                    " HTTP Crawl Coverage: discovered={} fetched={} analysed={} failed={} skipped_budget={}",
                    cov.discovered_urls,
                    cov.fetched_urls,
                    cov.analysed_urls,
                    cov.failed_urls,
                    cov.skipped_budget_urls
                )));
                let err_targets: Vec<_> = state
                    .target_rows
                    .iter()
                    .filter(|t| t.http_status.is_none_or(|s| s >= 400))
                    .take(12)
                    .collect();
                if err_targets.is_empty() {
                    lines.push(Line::from(
                        " Sampled HTTP targets: no 4xx/5xx or failed target rows recorded.",
                    ));
                } else {
                    lines.push(Line::from(format!(
                        " Targets with HTTP errors / failures ({} shown):",
                        err_targets.len()
                    )));
                    for t in err_targets {
                        let st = t
                            .http_status
                            .map_or_else(|| "ERR".to_owned(), |c| c.to_string());
                        lines.push(Line::from(format!(
                            "   - [{st}] {} ({} findings)",
                            sanitize_url_for_display(&t.display_url, 72),
                            t.findings_count.unwrap_or(0)
                        )));
                    }
                }
            } else if let Some(ref report) = state.audit_report {
                match &report.http {
                    CollectorOutcome::Captured { data: value }
                    | CollectorOutcome::Partial { data: value, .. } => {
                        lines.push(Line::from(format!(
                            " HTTP Summary: status={} final_url={} redirects={} elapsed={:?}",
                            value.status_code,
                            sanitize_url_for_display(&value.final_url, 80),
                            value.redirect_chain.len(),
                            value.elapsed_ms
                        )));
                    }
                    other => {
                        lines.push(Line::from(format!(" HTTP Summary: {other:?}")));
                    }
                }
            }
        }
        EvidenceCategory::Tls | EvidenceCategory::VisualSwAndTlsCaa => {
            let https_count = state
                .target_rows
                .iter()
                .filter(|t| t.display_url.starts_with("https://"))
                .count();
            let plaintext_count = state.target_rows.len().saturating_sub(https_count);
            lines.push(Line::from(format!(
                " Transport Scheme Coverage: https={https_count} http={plaintext_count}"
            )));
            push_matching_category_findings(
                &mut lines,
                state,
                &[EvidenceCategory::Tls, EvidenceCategory::VisualSwAndTlsCaa],
                "No TLS/Service-Worker findings recorded; run single-target `check` for full X.509 certificate details.",
            );
        }
        EvidenceCategory::NetworkResources | EvidenceCategory::RequestChainsAndFailures => {
            if let Some(ref crawl) = state.crawl_summary {
                let payload = crate::report_html::summarise_resources(&crawl.resources);
                lines.push(Line::from(format!(
                    " Subresources: {} observed | Measured payload: {} (JS: {}, CSS: {}, Img: {})",
                    crawl.resources.len(),
                    crate::report_html::format_bytes(payload.total_bytes),
                    crate::report_html::format_bytes(payload.script_bytes),
                    crate::report_html::format_bytes(payload.stylesheet_bytes),
                    crate::report_html::format_bytes(payload.image_bytes),
                )));
                for res in crate::report_html::prioritise_resources(&crawl.resources)
                    .into_iter()
                    .take(15)
                {
                    let size = res.byte_len.map_or_else(
                        || res.error.as_deref().unwrap_or("—").to_owned(),
                        crate::report_html::format_bytes,
                    );
                    let enc = res.content_encoding.as_deref().unwrap_or("none");
                    lines.push(Line::from(format!(
                        "   - [{:?}] {} ({}, enc={})",
                        res.status,
                        sanitize_url_for_display(&res.url, 66),
                        size,
                        enc
                    )));
                }
            } else {
                push_matching_category_findings(
                    &mut lines,
                    state,
                    &[
                        EvidenceCategory::NetworkResources,
                        EvidenceCategory::RequestChainsAndFailures,
                    ],
                    "No subresource waterfall or request-chain failures recorded without a live browser snapshot.",
                );
            }
        }
        EvidenceCategory::RenderedContent | EvidenceCategory::SourceRenderedDiff => {
            if let Some(ref report) = state.audit_report {
                lines.push(Line::from(if report.rendered_history.is_some() {
                    " Saved Rendered Content History: Present"
                } else {
                    " Saved Rendered Content History: Not present"
                }));
            }
            push_matching_category_findings(
                &mut lines,
                state,
                &[
                    EvidenceCategory::RenderedContent,
                    EvidenceCategory::SourceRenderedDiff,
                ],
                "No rendered-content or SSR/CSR divergence findings in this view (enable `--browser` / `--browser-sample` for live DOM blocks).",
            );
        }
        EvidenceCategory::Performance | EvidenceCategory::PerformanceAndMedia => {
            if let Some(ref crawl) = state.crawl_summary {
                let payload = crate::report_html::summarise_resources(&crawl.resources);
                lines.push(Line::from(format!(
                    " Payload Budget: total={} | uncompressed >=20KB JS/CSS={}",
                    crate::report_html::format_bytes(payload.total_bytes),
                    payload.uncompressed_heavy_count
                )));
            }
            push_matching_category_findings(
                &mut lines,
                state,
                &[
                    EvidenceCategory::Performance,
                    EvidenceCategory::PerformanceAndMedia,
                ],
                "No performance or media findings recorded in this family.",
            );
        }
        EvidenceCategory::SeoAndStructuredData | EvidenceCategory::ResponsiveAndLinks => {
            if let Some(ref crawl) = state.crawl_summary {
                lines.push(Line::from(format!(
                    " Crawl Indexability: robots={:?} | systemic_clusters={}",
                    crawl.coverage.robots,
                    crawl.systemic_issues.len()
                )));
            }
            push_matching_category_findings(
                &mut lines,
                state,
                &[
                    EvidenceCategory::SeoAndStructuredData,
                    EvidenceCategory::ResponsiveAndLinks,
                ],
                "No SEO, structured-data, or link-graph findings recorded in this family.",
            );
        }
        other => {
            push_matching_category_findings(
                &mut lines,
                state,
                &[other],
                "No findings or Level 2 collector artefacts captured for this evidence family.",
            );
        }
    }
    lines
}
