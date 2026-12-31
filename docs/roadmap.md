# NetzZwergenWacht Roadmap

Current state on `develop`: **326 registered diagnostic rules** across **Die Zwergenbrigade** and `ApplicationGraph`, the **Zwergenleitstand** Ratatui investigation workbench (`nzw tui`) with 19 Evidence categories, and **23 offline Evidence Query Engine** tools over a retained `EvidenceSnapshot`, plus a 40-tool dynamic catalogue with Rig-backed RAG (`search_tools`, `describe_tool`, `invoke_tool`, ADR 0060) for agentic tool selection, and typed L0–L3 acquisition intents with dual/deep budgets, loop guards and Level 3 operator approvals (`OperatorDecision`, ADR 0055/0056; bounded GET execution for approved L3, TUI approval modal in `src/tui/views/approvals.rs`, and live mid-run `OperatorCommand` channel in `loop_acquisition`).

No capability in this repository has been empirically validated against real applications yet. Empirical evaluation, three-way comparative benchmarking (`SquirrelScan 0.0.199`, `SiteOne Crawler`) and real-world corpus validation are now explicitly tracked under Phase IV (`netzzwergenwacht-cmm.5`, `netzzwergenwacht-cmm.6`, `netzzwergenwacht-cmm.1`), not yet executed.

## Completed under Operation Zwergenleitstand (Waves ZL-0 – ZL-8)

- **Architecture & ADRs (`0010`–`0015`)**: Ratatui + Crossterm local-first presentation architecture, bounded `DiagnosticEvent` transport (`capacity = 256`, non-blocking progress coalescing, observable event loss), unidirectional TEA/Elm state reducer (`src/tui/`), nine-view information architecture, epistemic integrity & ANSI/OSC/BiDi terminal sanitisation, and semantic themes (`StandardDark`, `HighContrast`, `Monochrome`, `--ascii`).
- **Live & Offline Investigation Workbench (`nzw tui`, `--tui`)**: Interactive launcher with runtime instrument detection (`Chromium`, `axe-core`, `Lighthouse`, LLM provider), live streaming of deterministic checks, agentic investigations, and autonomous patrols, offline `--report` and `--history` exploration, finding-to-evidence drill-down (`Enter`), network timeline & resource waterfall views, and JSON report export (`w`). Patrol runs share the CLI memory directory.

## Completed under Operation Aufrüstung I–III

- **Browser Sensory Foundation (Wave A)**: CDP network waterfall + initiator provenance, categorised runtime errors (`uncaught_exception`, `unhandled_rejection`, `csp_violation`, `console_error`), explicit truncation flags (`resources_truncated`, `rendered_images_truncated`), and `QueryBrowserEvidenceTool`.
- **Accessibility Tree & Performance Depth (Wave B)**: `Accessibility.getFullAXTree` summary (`a11y.ax.*`), `PerformanceObserver` navigation/LCP/CLS/Long-Task telemetry, and RFC-compliant `Cache-Control` directive parsing.
- **Surface Security & Privacy (Wave C / J)**: Native CSP directive parser, `__Host-`/`__Secure-` cookie prefix validation, `Max-Age` cap checks, URL query-parameter secret redaction (`redacted_url`), and fresh-session privacy storage/tracking observations (`sec.privacy.*`).
- **Statistical Intelligence & Resource Graph (Wave E/G)**: `analysis::stats` (`DistributionSummary`, Tukey IQR outliers), `CalculateDistributionTool`, `ResourceGraph` shared-dependency and concentration rules, and crawl-trap detection.
- **Layout Geometry, Media & Content Integrity (Wave D/F/H/I)**: Offscreen controls, oversized sticky headers, pixelated images, caption tracks, suspicious alt text, ambiguous links, i18n key leakage, placeholder contacts, HTTPS downgrade redirects, ETag validation, and `Zwergenprüfstand` clean-control verification.

## Operation Aufrüstung IV — implementation status

During Operation Aufrüstung IV, rule-count expansion was temporarily frozen at 235 rules while sensory depth, element-level evidence, and the **Evidence Query Engine** were completed and hardened under **Evidence Integrity** (ADRs `0016`–`0021`). The current rule catalogue count is listed at the top of this document.

### Status vocabulary

| Status | Meaning |
| --- | --- |
| Model implemented | Domain representation exists and is serialised |
| Producer implemented | The collector actually observes the data |
| Query implemented | An offline `EvidenceSnapshot` query exists |
| Agent integration implemented | `KommandantZwerg` can request the evidence and must cite it |
| TUI integration implemented | The operator can inspect the evidence in `Zwergenleitstand` |
| Regression tested | Automated contract coverage exists |
| Empirically validated | Practical validity established against real applications — **not attempted** |

### Observation families

| Capability | Model | Producer | Offline query | Agent tool | TUI | Regression coverage |
| --- | --- | --- | --- | --- | --- | --- |
| Browser runtime & network timeline | Yes | Yes | `query_browser_timeline_filtered`, `query_request_chains`, `query_failed_dependencies` | Yes | Yes | Live Chromium (`tests/browser_timeline.rs`) |
| Rendered DOM segmentation & fingerprints | Yes | Yes | `query_rendered_content`, `nzw diff` | Yes | Yes | Unit + offline suite |
| Source versus rendered comparison | Yes | Yes | `compare_source_and_rendered` | Yes | Yes | Offline suite |
| Interactive element inventory | Yes | Yes | `query_interactive_elements` | Yes | Yes | Live Chromium |
| Application state | Yes | Yes | `query_application_state` | Yes | Yes | Live Chromium |
| Interaction trace (restricted behavioural probe) | Yes | Yes | `query_interaction_trace` | Yes | Yes | Live Chromium |
| Visual geometry | Yes | Yes | `query_element_geometry` | Yes | Yes | Live Chromium |
| Accessibility node inventory | Yes | Yes | `query_accessibility_nodes` | Yes | Yes | Live Chromium |
| Cookie & browser storage | Yes | Yes | `query_storage_and_cookies` | Yes | Yes | Live Chromium |
| Third-party origins | Yes | Yes | `query_third_party_origins` | Yes | Yes | Live Chromium |
| Security posture & challenge evidence | Yes | Yes | `query_security_posture`, `query_security_challenge` | Yes | Yes | Live Chromium |
| Performance attribution (LCP/CLS/render-blocking) | Yes | Yes | `query_performance_attribution` | Yes | Yes | Live Chromium |
| Media & font inventory | Yes | Yes | `query_media_and_fonts` | Yes | Yes | Live Chromium |
| Indexability & structured data | Yes | Yes | `query_indexability_authority`, `query_structured_data` | Yes | Yes | Live Chromium |
| Responsive comparison | Yes | Yes | `query_responsive_comparison` | Yes | Yes | Live Chromium |
| Link graph & form endpoints | Yes | Yes | `query_link_graph` | Yes | Yes | Live Chromium |
| Visual artefacts (screenshot digest, retained-rect coverage) | Yes | Yes | `query_visual_artifacts` | Yes | Yes | Live Chromium |
| Service worker lifecycle | Yes | Yes | `query_service_worker_lifecycle` | Yes | Yes | Live Chromium |
| TLS & direct CAA records | Yes | Yes (CAA only when a resolver is configured) | `query_tls_and_caa` | Yes | Yes | Unit (outcome taxonomy) + CLI smoke |
| Patrol index catalogue | Yes | Yes | `query_catalog_targets`, `query_catalog_anomalies`, `query_catalog_stale_pages`, `query_catalog_runs` | No (offline/TUI only) | Yes | Offline suite |

### Measurement honesty rules applied to these observations

- Missing evidence is `None`, `CollectorOutcome::Skipped`/`Unavailable`/`Failed`, or `EvidenceQueryStatus::Unavailable`; it is never rendered as `0`, `false`, or an empty inventory. `Unavailable` marks missing/unsupported instrument capability, `Skipped` marks policy/budget opt-out, and `DomainVerdict::Pass` is withheld whenever a domain check is `Unavailable`.
- CLS is the largest observed session window; LCP timing comes only from a measured `largest-contentful-paint` entry, and a DOM-geometry candidate is labelled `dom_geometry_heuristic` without inheriting measured timing.
- Render-blocking attribution separates confirmed, potential, and unknown resources; it never sums every script and stylesheet.
- Interaction steps record bounded observation windows and state changes; they describe requests and errors observed during the window, never causal effects.
- Visual coverage is `above_fold_retained_element_coverage_milli`: a geometric estimate over retained element rectangles, not pixel coverage.

### Deferred capabilities

The following are **not implemented**. They remain candidates for a later operation and must not be described as available:

- Request initiator top stack frame, queueing/download phase split, WebSocket/SSE/frame lifecycle, SPA route transitions.
- CMP identity, multi-scenario consent matrix (`fresh`, `reject_all`, `accept_all`, `withdrawal`), vendor tracking classification.
- Main-thread trace breakdown, cold/warm cache comparison, repeated-run distributions. *(INP/Event Timing, Long Animation Frames and JS heap/DOM runtime analysers are implemented in `src/analysis/performance/runtime.rs`, reporting `Unavailable` whenever the browser snapshot lacks those observations.)*
- CSS rule/design-token inventory; bounded media binary inspection (EXIF, perceptual hashes, SVG complexity); PDF/document intelligence.
- Multi-engine browser compatibility; field performance telemetry (CrUX/RUM).
- Historical queries (`compare_observations`, `query_historical_evidence`, `find_similar_pages`, `find_similar_components`, `request_additional_measurement`).
- Full certificate chain, OCSP/CT verification, negotiated TLS version/cipher from the browser, per-agent `robots.txt` modelling.

## Next Horizons

1. **Empirical validation**: real application audits, three-way comparative benchmarking (`SquirrelScan 0.0.199`, `SiteOne Crawler`), scale benchmarks (`CAP-11`) and effectiveness studies — tracked under Phase IV (`netzzwergenwacht-cmm.5`, `netzzwergenwacht-cmm.6`, `netzzwergenwacht-cmm.1`), not yet executed.
2. **External Instrument Integrations (adapters implemented; optional host binaries)**: optional `testssl.sh` TLS protocol/cipher enumeration (`src/adapters/testssl.rs`) and Nu HTML Checker (`vnu`) conformance adapter (`src/adapters/vnu.rs`) are implemented behind `CollectorOutcome` and degrade honestly to `Unavailable` when the binaries are absent.
3. **Interaction safety depth**: network-restricted behavioural probes with explicit authorisation policies, plus multi-state consent observation.
4. **Historical evidence**: longitudinal comparison across observation families with explicit compatibility rules for differing coverage and fingerprint contracts.
5. **Agentic trust, verification and feedback (`Accepted`, core implemented)**: per-run nonce framing ([ADR 0052](adr/0052-nonce-framed-untrusted-model-input.md)), deterministic hypothesis evidence gating ([ADR 0053](adr/0053-deterministic-hypothesis-evidence-gate.md)), evidence-version-bound reports core ([ADR 0054](adr/0054-evidence-version-bound-reports.md)), probe lineage graph core and schema ([ADR 0057](adr/0057-probe-lineage-graph-over-immutable-snapshots.md)), exportable evidence bundle core and offline `nzw evidence verify` ([ADR 0059](adr/0059-exportable-evidence-manifest-and-offline-verifier.md)), shadow-mode operational lessons core ([ADR 0062](adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md)) and clean-room verification core ([ADR 0063](adr/0063-clean-room-verification-for-findings-and-probes.md)) are `Accepted` and implemented. See [agentic-loop-and-trust-boundaries.md](architecture/agentic-loop-and-trust-boundaries.md).

## Phase II: External Technical Quality Assurance

Phase II transitions NetzZwergenWacht from an evidence-rich diagnostic prototype into an independent, defensible black-box technical QA system. See [phase-2-external-technical-qa.md](product/phase-2-external-technical-qa.md) for the full specification.

- **P0 — Stabilisation and credibility**: Chromium CI launch stability, live browser test reliability, unified `EvidenceStore` persistence, rule verification, empirical validation baseline, unified multi-dimensional quality assessment (`compute_release_readiness` + `evaluate_policy`), and explicit coverage/`INSUFFICIENT EVIDENCE` semantics.
- **P1 — Genuine black-box QA**: Controlled interaction engine, functional assertions, user journey testing, Application Quality Profiles, persistent finding lifecycle, visual regression, cross-run evidence comparison, and extended runtime/accessibility analysis.
- **P2 — Diagnostic depth**: Repeated performance distributions, multi-state privacy/consent scenarios, advanced multilingual assessment, cross-browser assessment, systemic defect clustering, and dependency failure attribution.
- **P3 — Episodic assurance and evidence handoff** *(re-scoped under [ADR 0061](adr/0061-standalone-tool-with-external-orchestrator-support.md))*: Release-aware baselines, episodic local patrol comparisons, longitudinal quality trends over stored runs, and exportable evidence packages (ADR 0059). Platform-wide scheduled execution, synthetic monitoring cadence and regression alert pipelines belong to an external orchestrator (such as Ravner), not NZW core.

## Phase III: Dioxus Business Workbench

A business-facing interface over the same diagnostic authority as the CLI, Ratatui and MCP. Ratatui stays the engineer's workbench. Decisions: [ADR 0041](adr/0041-dioxus-business-workbench-and-single-diagnostic-authority.md), [ADR 0042](adr/0042-desktop-first-application-service-boundary.md), [ADR 0043](adr/0043-managed-diagnostic-runtime.md), [ADR 0044](adr/0044-workbench-visual-language.md) (Lato and Commit Mono, Lucide line icons, Guttenbergovitz light and dark, square corners). Tracked in Beads under the epic labelled `workbench`. Engine hardening (`wi8`, `9th`, `1mo`) runs in parallel and is not a prerequisite.

- **Milestone 0 — Foundations**: Dioxus 0.7 spike, shared run lifecycle with cooperative cancellation, presentation contract inventory, cross-interface equivalence harness, minimal workspace boundary.
- **Milestone 1 — Business demonstration (desktop)**: shell, product overview, audit configuration, live execution and cancellation, quality domains, findings explorer, evidence inspection, history selection. Real engine only; fixtures are labelled. Built on `develop`: these screens plus tools, waivers, a dashboard with a written summary and a trend over comparable runs, finding themes and export (ADR 0045 to 0048, Accepted). Acceptance record: `docs/product/workbench-m1-acceptance.md`.
- **Milestone 2 — Investigation Workbench**: agent investigation UI, evidence navigation, hypotheses, targeted follow-ups, regression comparison.
- **Milestone 3 — Managed desktop distribution**: instrument dependency audit, Runtime Manager, packaging, update documentation.
- **Milestone 4 — External orchestrator integration** *(re-scoped under [ADR 0061](adr/0061-standalone-tool-with-external-orchestrator-support.md); replaces the former multi-tenant "Web deployment" scope of a remote Axum service, authentication and central store)*: documented non-interactive CLI/JSON and local MCP invocation contract for episodic calls from Ravner or another orchestrator (defaulting `require_complete_coverage = true` with explicit `require_collectors` for the commissioned profile so non-interactive calls fail closed on coverage gaps, while ad-hoc interactive CLI keeps the `false` default), explicit importer mapping for verdict and recheck states (preserving `Insufficient evidence` and `unverified`), version-aware fingerprint comparability notes, and handoff of verified evidence bundles (ADR 0059). A hosted multi-tenant service with authentication and central store is not an NZW core goal.

## Phase IV: Competitive Leadership and Qualitative Edge (`Proposed`)

Tracked under Beads epic `netzzwergenwacht-cmm`. Full competitive scope is retained across **SquirrelScan** (`0.0.199`), **SiteOne Crawler** and **ARTEX** (`0.7.3`, clean-room architectural inspiration only — no `AGPL-3.0` code copied). See [competitive-landscape.md](product/competitive-landscape.md).

- **Dual-graph asset & exploration architecture (`Proposed`, [ADR 0065](adr/0065-dual-graph-asset-and-exploration-architecture.md))**: persistent cross-run `AssetGraph` coupled with live `LineageGraph` write-through (ADR 0057), bounded concurrent planner–worker orchestration over typed `AcquisitionIntent`s (ADRs 0055–0056), and redacted wire-pair `EvidenceRef`s.
- **Deterministic remediation handoff & finding lifecycle (`Proposed`, [ADR 0066](adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md), `netzzwergenwacht-cmm.3`)**: compact, batchable CLI/MCP handoff envelope with exact `nzw verify` selectors and evidence-gated lifecycle transitions.
- **Optional source-repository correlation (`Proposed`, [ADR 0067](adr/0067-optional-source-repository-correlation-adapter.md), `netzzwergenwacht-cmm.4`)**: opt-in, read-only, bounded post-analysis mapping of findings to candidate source files/routes/templates, keeping the core engine strictly black-box and runtime observations authoritative.
- **Empirical benchmarks & distribution (`Open` in Beads)**: three-way fixture benchmark refresh against `SquirrelScan 0.0.199` and `SiteOne Crawler` (`netzzwergenwacht-cmm.5`, retaining `netzzwergenwacht-b9p` in full scope), authorised real-world audit corpus (`netzzwergenwacht-cmm.6`), 100 / 1,000 / 10,000-page scale benchmark (`netzzwergenwacht-cmm.1`, `CAP-11`), and zero-friction full-instrument onboarding (`netzzwergenwacht-cmm.2`).

A working GUI is not production acceptance. Each milestone records its known limitations.
