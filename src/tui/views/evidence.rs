//! Evidence view and its per-category line builders.

pub(super) mod lines;

use crate::domain::CollectorOutcome;
use crate::domain::browser_timeline::BrowserEventDetail;
use crate::investigation::browser_timeline::query_browser_timeline;
use crate::investigation::evidence_query::{
    NetworkResourceFilter, RenderedBlockFilter, RuntimeErrorFilter, query_network_resources,
    query_rendered_content, query_runtime_errors,
};
use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};
use crate::tui::state::{AppState, EvidenceCategory};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use self::lines::{
    build_accessibility_evidence_lines, build_axe_evidence_lines, build_http_evidence_lines,
    build_interactive_and_state_lines, build_lighthouse_evidence_lines,
    build_performance_and_media_lines, build_performance_evidence_lines,
    build_request_chains_and_failures_lines, build_responsive_and_links_lines,
    build_security_and_privacy_lines, build_seo_and_structured_data_lines,
    build_source_rendered_diff_lines, build_tls_evidence_lines, build_visual_geometry_and_ax_lines,
    build_visual_sw_and_tls_caa_lines, build_waterfall_bar, format_query_status,
    push_cargo_diagnostic_lines, push_matching_category_findings,
};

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
