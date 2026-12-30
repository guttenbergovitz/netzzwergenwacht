# 0035. Site-integrity indicators and user-agent comparison semantics

## Status

Accepted

## Context

Two site-integrity mechanisms exist or are planned without a recorded decision.
First, `UserAgentProfile` in `collection` can refetch a page as a desktop
browser, mobile browser, search crawler, or AI agent, but no ADR records when
those fetches happen or what a difference between them is allowed to mean.
Second, comparable tools flag injected pages, phishing kits, and cloaking;
indicator matching (challenge wrappers, suspicious inline injection, unexpected
off-origin form posts) is implementable deterministically, but a bare indicator
is easily oversold as a compromise verdict.

ADR 0016 (measurement honesty) and ADR 0017 (availability and completeness)
govern single measurements; cross-fetch comparisons and indicator semantics
need their own contract.

## Decision

- User-agent comparison is a bounded, same-origin re-fetch with a documented
  profile. Each profile fetch obeys the normal `ExecutionBudget` and produces
  its own evidence; a comparison is computed only between captures that both
  exist. A divergent response (status, redirect target, or content fingerprint)
  is reported as "responses differ across declared user agents" — evidence of
  cloaking-like behaviour, never proof of intent.
- Integrity checks are indicator matching with the same epistemic posture as
  the existing challenge evidence: each finding names the matched indicator and
  its confidence. No rule emits "compromised", "phishing", or "malicious" as a
  verdict; such claims require evidence this engine does not collect.
- Indicators that require interacting with a suspect endpoint (following an
  off-origin form post, executing obfuscated script) are out of scope for the
  deterministic core. Passive signals only.

## Consequences

Cloaking and injection checks stay defensible: every claim traces to an
observed indicator, and cross-UA fetches are budgeted evidence collection, not
special-casing. The trade-off is bounded recall — passive indicators miss
sophisticated injection — which the reports must state rather than paper over.

## Status history

- 2026-12-30 (`netzzwergenwacht-a7v.6.2`): wired `collection::probe_user_agent_profiles_outcome` into `orchestration::execute_check_observed` behind the explicit opt-in `--user-agent-comparison` flag on `nzw check` (default `false`, preserving passive low-cost audits with an explicit `Skipped` reason naming the opt-in). Uses four declared profiles (`DesktopBrowser`, `MobileBrowser`, `SearchCrawler`, `AiAgent`) under one shared `RunDeadline` slice, dividing remaining time across remaining profiles (`per_profile_budget`) rather than granting the full `audit_timeout` to each fetch. Incomplete captures report `CollectorOutcome::Partial` (or `Skipped` when none succeed), never zero divergence.
