+++
title = "Rules"
description = "Every rule identifier, grouped by theme."
weight = 3
+++

326 rules. A finding in a report carries its title, evidence and recommendation. Use an identifier with `--rule-include`, `--rule-exclude`, `.nzwignore` or a waiver.

## Security headers

- `sec.csp.missing_base_uri_restriction`
- `sec.csp.missing_form_action`
- `sec.csp.missing_object_restriction`
- `sec.csp.report_only_without_enforcement`
- `sec.csp.unsafe_eval`
- `sec.csp.wildcard_source`
- `sec.exposure.sensitive_route_discovered`
- `sec.exposure.sensitive_url_parameters`
- `sec.headers.cookies`
- `sec.headers.cors`
- `sec.headers.cross_origin_isolation`
- `sec.headers.csp`
- `sec.headers.debug_headers`
- `sec.headers.hsts`
- `sec.headers.hsts_duration`
- `sec.headers.hsts_preload`
- `sec.headers.permissions_policy`
- `sec.headers.referrer_policy`
- `sec.headers.sensitive_cache`
- `sec.headers.server_error_stack_trace`
- `sec.headers.version_disclosure`
- `sec.headers.x_content_type_options`
- `sec.headers.x_frame_options`

## Transport and TLS

- `sec.tls.certificate_expiry`
- `sec.tls.certificate_verification`
- `sec.tls.protocol_and_cipher_hygiene`
- `sec.transport.https`

## Cookies

- `sec.cookies.excessive_lifetime`
- `sec.cookies.inconsistent_attributes`
- `sec.cookies.insecure_samesite_none`
- `sec.cookies.invalid_domain_scope`
- `sec.cookies.prefix_violation`
- `sec.cookies.session_missing_httponly`

## Page and form security

- `sec.access.anonymous_read`
- `sec.access.cross_identity_read`
- `sec.deploy.localhost_leak`
- `sec.deploy.source_map_exposure`
- `sec.dom.exposed_secrets`
- `sec.dom.iframe_sandbox`
- `sec.dom.insecure_forms`
- `sec.dom.mixed_content`
- `sec.dom.subresource_integrity`
- `sec.forms.cross_origin_submission`
- `sec.forms.sensitive_get_submission`
- `sec.integrity.inline_injection_indicators`
- `sec.integrity.user_agent_divergence`
- `sec.resources.source_map_exposed`
- `sec.resources.source_map_reference`

## Privacy and tracking

- `adblock.easylist.ad_resource`
- `adblock.easyprivacy.tracker`
- `browser.analytics.tracking_bloat`
- `sec.privacy.analytics_without_consent_wiring`
- `sec.privacy.consent_banner_asymmetry`
- `sec.privacy.consent_wiring`
- `sec.privacy.persistent_identifiers`
- `sec.privacy.reject_consent_ineffective`
- `sec.privacy.storage_before_consent`
- `sec.privacy.third_party_data_flow`
- `sec.privacy.tracking_without_consent_banner`

## Availability and redirects

- `netz.http.character_encoding_mismatch`
- `netz.http.content_type_mismatch`
- `netz.http.etag_validation`
- `netz.http.http3_alt_svc`
- `netz.http.intermediary_error_response`
- `netz.http.invalid_content_encoding`
- `netz.http.invalid_content_length`
- `netz.http.range_request_support`
- `netz.http.rate_limiting_observed`
- `netz.http.redirect_chain`
- `netz.http.redirect_loop`
- `netz.http.soft_error`
- `netz.http.status_error`
- `netz.redirect.cross_origin_chain`
- `netz.redirect.https_downgrade`
- `netz.url.deep_path`
- `netz.url.query_hygiene`
- `netz.url.uppercase_path`

## Broken links and crawl

- `graph.crawl.dead_end_pages`
- `graph.crawl.deep_crawl_depth`
- `graph.crawl.orphan_candidates`
- `graph.crawl.trap_candidate`
- `graph.links.anchor_mismatch`
- `graph.links.broken_anchors`
- `graph.links.broken_internal`
- `graph.links.excessive_internal_redirects`
- `graph.links.to_non_indexable`
- `graph.links.to_redirects`
- `graph.resources.blast_radius`
- `graph.resources.heavy_shared_asset`
- `graph.resources.oversized_images`
- `graph.resources.oversized_js`
- `graph.resources.shared_failed_dependency`
- `graph.resources.third_party_concentration`
- `graph.resources.weak_caching`
- `netz.links.external_reachability`
- `netz.links.hygiene`

## Page weight and assets

- `perf.assets.font_display_swap`
- `perf.assets.lazy_loading`
- `perf.assets.preconnect`
- `perf.css.unused_code_ratio`
- `perf.font.excessive_webfonts`
- `perf.font.legacy_format`
- `perf.images.lcp_fetchpriority`
- `perf.images.unbounded_image_weight`
- `perf.js.cpu_execution_budget`
- `perf.js.long_tasks`
- `perf.js.single_script_cpu_hotspot`
- `perf.js.unused_code_ratio`
- `perf.resources.content_type_mismatch`
- `perf.resources.duplicate_assets`
- `perf.resources.legacy_asset_format`
- `perf.resources.missing_font_display`
- `perf.resources.oversized_asset`
- `perf.resources.oversized_image_dimensions`
- `perf.resources.uncompressed_text_asset`
- `perf.resources.unminified_text_asset`
- `perf.resources.weak_caching`
- `perf.waterfall.redirect_overhead`

## Caching and delivery

- `perf.cache.hashed_asset_short_ttl`
- `perf.cache.zero_max_age`
- `perf.http.cache_headers`
- `perf.http.compression`
- `perf.http.exchange_duration`
- `perf.http.payload_size`

## Core Web Vitals and runtime

- `perf.browser.core_web_vitals`
- `perf.cls.layout_shift_observed`
- `perf.dom.duplicate_scripts`
- `perf.dom.excessive_stylesheets`
- `perf.dom.inline_script_weight`
- `perf.dom.nesting_depth`
- `perf.dom.render_blocking_scripts`
- `perf.dom.render_blocking_stylesheets`
- `perf.dom.size`
- `perf.dom.third_party_scripts`
- `perf.inp.slow_interaction`
- `perf.lcp.slow_element_render`
- `perf.lcp.slow_ttfb`
- `perf.runtime.heap_and_dom_growth`
- `perf.runtime.long_animation_frames`
- `perf.runtime.rendered_dom_size`
- `perf.runtime.third_party_requests`
- `perf.runtime.total_transfer_weight`
- `perf.runtime.uncached_static_assets`
- `perf.runtime.uncompressed_text_assets`

## Text alternatives and media

- `a11y.images.alt`
- `a11y.images.redundant_alt`
- `a11y.images.suspicious_alternative_text`
- `a11y.media.autoplay_unmuted`
- `a11y.media.missing_caption_track`

## Keyboard and interaction

- `a11y.behavioural.focus_restoration`
- `a11y.behavioural.focus_trap`
- `a11y.behavioural.keyboard_activation`
- `a11y.behavioural.keyboard_and_focus`
- `a11y.behavioural.missing_focus_indicator`
- `a11y.behavioural.modal_focus_containment`
- `a11y.behavioural.obscured_focus`
- `a11y.behavioural.skip_link_effectiveness`
- `a11y.behavioural.unreached_interactive_controls`
- `a11y.focus.positive_tabindex`
- `a11y.interactive.accessible_name`
- `a11y.interactive.label_in_name`
- `a11y.motion.reduced_motion`

## Forms and labels

- `a11y.forms.autocomplete`
- `a11y.forms.input_types`
- `a11y.forms.labels`

## Structure and semantics

- `a11y.aria.broken_references`
- `a11y.aria.hidden_focus`
- `a11y.aria.spec_compliance`
- `a11y.ax.hidden_focusable_element`
- `a11y.ax.high_ignored_ratio`
- `a11y.ax.missing_accessible_name`
- `a11y.doc.generic_page_title`
- `a11y.doc.lang`
- `a11y.doc.title_presence`
- `a11y.iframes.title`
- `a11y.links.ambiguous_accessible_name`
- `a11y.links.identical_text_different_dest`
- `a11y.rendered.contrast_and_axe`
- `a11y.rendered.native_contrast`
- `a11y.structure.list_nesting`
- `a11y.tables.headers`

## HTML structure

- `str.doc.charset`
- `str.doc.container_ratio`
- `str.doc.duplicate_ids`
- `str.doc.favicon`
- `str.doc.meta_refresh`
- `str.forms.invalid_association`
- `str.forms.missing_submit_control`
- `str.headings.empty_heading`
- `str.headings.hierarchy`
- `str.html.invalid_doctype`
- `str.html.nested_interactive`
- `str.html.vnu_conformance`
- `str.interactive.native_semantics`
- `str.landmarks.duplicate_main`
- `str.landmarks.presence`
- `str.nav.skip_link`
- `str.resources.css_unbalanced_braces`
- `str.tech.inventory`

## Search metadata

- `graph.schema.dangling_entities`
- `graph.schema.entity_conflicts`
- `graph.schema.entity_identity`
- `graph.schema.local_business_per_page`
- `graph.seo.canonical_chain_or_loop`
- `graph.seo.http_https_mixed_pages`
- `graph.seo.sitemap_non_indexable`
- `graph.seo.trailing_slash_inconsistency`
- `site.ax.markdown_response`
- `site.schema.expected_type`
- `site.seo.missing_meta_description_pattern`
- `site.seo.template_metadata_consistency`
- `such.ax.content_without_js`
- `such.ax.rendering_dependency`
- `such.canonical.header_mismatch`
- `such.canonical.multiple_declarations`
- `such.meta.canonical`
- `such.meta.canonical_absolute`
- `such.meta.description`
- `such.meta.h1`
- `such.meta.multiple_titles`
- `such.meta.title`
- `such.meta.title_length`
- `such.schema.empty_json_ld_entities`
- `such.schema.entity_references`
- `such.schema.json_ld`
- `such.schema.same_as`
- `such.schema.type_requirements`
- `such.schema.video_object`
- `such.social.metadata`
- `such.social.missing_preview_image`
- `such.social.og_url_mismatch`

## Indexing and crawling

- `graph.url.slug_convention`
- `site.origin.llms_txt`
- `site.origin.well_known_probes`
- `site.robots.ai_crawler_policy`
- `site.sitemap.coverage`
- `site.sitemap.hygiene`
- `site.sitemap.lastmod_churn`
- `such.crawl.rendered_signal_mismatch`
- `such.feeds.autodiscovery`
- `such.indexability.noindex_canonical_conflict`
- `such.indexability.robots`
- `such.indexability.robots_header_conflict`
- `such.url.hygiene`

## Language and localisation

- `graph.i18n.hreflang_reciprocity`
- `graph.i18n.hreflang_targets`
- `inh.i18n.language_mismatch`
- `inh.language.mixed_paragraphs`
- `inh.language.untranslated_fragment`
- `site.i18n.language_consistency`
- `such.i18n.hreflang`
- `such.i18n.missing_self_reference`

## Content quality

- `graph.content.duplicate_metadata`
- `graph.content.exact_duplicate`
- `graph.content.near_duplicate_simhash`
- `inh.ax.machine_readable_signals`
- `inh.ax.token_weight`
- `inh.content.all_caps_headings`
- `inh.content.boilerplate_ratio`
- `inh.content.duplicate_paragraphs`
- `inh.content.empty_sections`
- `inh.content.excessive_link_density`
- `inh.content.freshness_headers`
- `inh.content.keyword_stuffing`
- `inh.content.mojibake`
- `inh.content.placeholder_text`
- `inh.content.readability`
- `inh.content.repeated_headings`
- `inh.content.stale_copyright`
- `inh.content.text_to_html_ratio`
- `inh.content.thin_content`
- `inh.content.title_h1_duplication`
- `inh.content.truncated_text`
- `inh.content.typography`
- `inh.content.unlinked_phone_numbers`
- `inh.content.unrendered_markup`
- `inh.integrity.double_escaped_entities`
- `inh.integrity.placeholder_contact`
- `inh.integrity.unresolved_translation_key`
- `inh.trust.author_or_date`
- `inh.trust.legal_links`
- `site.content.thin_page_concentration`
- `site.trust.contact_page`

## Layout and responsiveness

- `browser.layout.scroll_locked`
- `vis.layout.horizontal_overflow`
- `vis.layout.image_dimensions`
- `vis.layout.offscreen_control`
- `vis.layout.sticky_header_obstruction`
- `vis.mobile.small_font_size`
- `vis.mobile.small_tap_targets`
- `vis.mobile.viewport_meta`
- `vis.mobile.viewport_zoom_locked`
- `vis.rendered.above_fold_lazy_lcp`
- `vis.rendered.aspect_ratio_distortion`
- `vis.rendered.hidden_downloaded_images`
- `vis.rendered.oversized_images`

## Images and media rendering

- `vis.assets.broken_images`
- `vis.images.filename_quality`
- `vis.images.hotlinked`
- `vis.images.inline_data_uri`
- `vis.images.inline_svg_a11y`
- `vis.images.inline_svg_hygiene`
- `vis.images.modern_formats`
- `vis.images.pixelation_candidate`
- `vis.images.responsive_srcset`
- `vis.media.video_controls_or_poster`

## Browser errors

- `browser.console.errors`
- `browser.js.csp_violation`
- `browser.js.uncaught_exception`
- `browser.js.unhandled_rejection`
- `browser.network.cors_block`
- `browser.network.failed_requests`
- `browser.network.mixed_content_loaded`
- `browser.network.redirected_subresources`
- `browser.network.third_party_failures`
- `browser.runtime.api_failures`
- `browser.runtime.client_error_fallback`
- `browser.runtime.excessive_subresources`
- `browser.runtime.hydration_errors`
- `browser.runtime.source_rendered_divergence`
- `browser.runtime.stuck_loading_state`

## Interaction behaviour

- `browser.interaction.dead_cta_links`
- `browser.interaction.occluded_primary_controls`
- `func.interaction.runtime_error_during_probe`
- `func.interaction.trace_coverage`
- `func.interaction.unresponsive_activation`
