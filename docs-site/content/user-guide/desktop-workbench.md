+++
title = "Desktop workbench"
description = "Screens, verdicts and limits of the desktop application."
weight = 5
+++

The desktop Workbench is an early alpha. It starts an audit, follows it, and shows what the engine
recorded. It is built on the same engine as the command line and the terminal workbench
([guide](@/user-guide/terminal-workbench.md)), so it never reaches a different verdict from the same
evidence.

## Opening it

```bash
task desktop                          # reads .nzw/evidence
task desktop EVIDENCE_DIR=/some/dir   # reads another evidence store
```

It reads the evidence store that `nzw check`, `nzw scan` and the terminal workbench write, and it
writes there when you start an audit from the Audit screen. The window needs the platform webview.
It is built on macOS; Linux and Windows are not yet verified.

Use the **System / Dark / Light** switch at the top to follow the operating system or fix a variant.

## Screens

**Dashboard** is the first screen. It shows where the application hurts and where to start, for
the run the Findings and Evidence screens show (the latest, or the one chosen in History). Each
quality domain is a tile with the verdict the engine gave it in words, its counts of critical or
high, medium and low or info findings, and how many checks did not run. A domain the run's verdicts
do not include says so, and a run recorded without verdicts says that instead of drawing tiles. Bars
show the findings by severity and the eight themes with the most serious findings. Select a tile or
a bar to open the Findings screen narrowed to it. Under each chart, *Show as table* gives the same
numbers as text. The policy outcome is a line in the header, not the headline, and the dashboard has
no score. The bars grow once when the screen opens, unless the system asks for less motion.

*Summary* sits under the header and says in a few sentences where the run stands. What could not be
established comes first: a crawl that did not finish, domains in which no check ran or the evidence
was not enough, and checks that could not run. After that come the domains that failed, a domain
whose verdict changed since the previous run of the same application, and the theme to start with.
Select *Show the facts behind this* to see the recorded fact under each sentence. The summary is
written from templates and never calls an application healthy, safe or compliant. Accessibility
checks are automated and do not prove conformance with WCAG or the European Accessibility Act.

*Over time* sits under the charts. It shows findings by severity and domains by verdict for the
earlier runs of the same application, seed and crawl bounds, up to 12, with the shown run last.
Runs with other settings are left out and counted. A crawl that stopped early is marked partial,
because it has fewer findings for that reason. A run without verdicts is shown as such, not as
zero. Select a column to choose that run. With fewer than two comparable runs there is no chart.

**Brigade** introduces Die Zwergenbrigade: the motto and the eleven Zwerge, each with its character,
its role, what it is responsible for and how many findings it raised in the run on screen. A
Zwerg that the engine does not implement yet says *Planned*. When the run holds more findings
than were read, the screen says that the counts cover only what was read. Dashboard tiles name the
Zwerge that raised the findings of their domain.

**Overview** shows the latest recorded run:

- the application, the seed and when the run was recorded;
- the release readiness: the policy outcome with its violations, and the overall verdict;
- the quality domains in brief, the critical and high findings (with a note when the list is cut),
  the page counts and why the crawl ended, and the known limitations and blockers.

It does not compare the run with an earlier one yet, and says so.

**Domains** lists every quality domain the engine assessed with its verdict, the number of critical
and high, medium and low findings, the checks that did not run, and the engine's reason. Below it,
each verdict is explained.

**Findings** lists every finding of the latest run, up to 2,000. Filter by severity, quality
domain, part of the rule identifier and part of the URL. The order is printed on the screen:
severity, confidence, pages affected by the same rule, rule, URL, position on the page. Select a
finding to read its explanation, remediation and evidence references, and to jump to the same rule
on other pages or to other findings on the same page. A rule raised on two or more pages is marked
as a systemic issue. When the engine kept the source behind a piece of evidence, a code window shows it:
the line number, the code coloured by role, the evidence underlined with carets and what it shows.
Runs recorded before the excerpts were stored show the evidence reference only. The colouring
is decoration. Everything it conveys is also in the text. A finding that an active waiver suppressed is marked
*waived* in the list, and its detail gives the waiver's reason and when it ends. A *Waivers* filter
lists only the waived or only the unwaived findings. A run recorded before the engine noted which
findings were waived has only a count: the screen says how many were suppressed, marks none and
offers no filter, because it cannot tell which findings were not waived.

**Tools** lists the instruments the engine drives and that are not part of the Workbench:
Chromium and Node.js for browser-backed checks, axe-core, Lighthouse, the Nu HTML Checker (`vnu`)
and `testssl.sh`. Each shows whether it was found, what it enables, what was observed and what to do
when it is missing. **Check again** looks for them again, for example after installing one. The
Workbench does not install or bundle them. An audit that needs a missing instrument reports that
part as not evaluated and never as passed. The same list is in the terminal workbench (System view)
and in `nzw doctor`.

**Themes.** Findings with one cause are grouped under a theme, for example *Security headers* for
a missing policy and several missing headers. The Themes panel lists each theme with its findings,
pages and worst severity, the worst first, and selecting one narrows the list below to it; *All
themes* undoes it. Themes count the findings the other filters let through. A rule the engine has
not placed in a theme appears under *Other*, and every finding stays reachable from its theme.

**Export.** Below the filters, *Export* writes the findings to a file. Choose a format and what
it holds: the whole run, or exactly the findings the filters show. The system's save dialog asks
where to put it, and closing the dialog writes nothing.

- *CSV* is for a spreadsheet: one row per finding with the columns `run`, `recorded_utc`, `scope`,
  `run_cut`, `severity`, `confidence`, `domain`, `rule`, `page`, `finding`, `title`, `summary`,
  `remediation`, `waived`, `waiver_reason`, `waiver_ends_utc` and `evidence_sources`. `scope` says
  how many of how many findings the file holds and which filters were used, and `run_cut` is `yes`
  when the run has more findings than were read. `waived` is `unknown` when the run did not record
  which findings a waiver suppressed. A cell that begins with `=`, `+`, `-`, `@`, a tab or a
  carriage return gets a leading apostrophe so a spreadsheet shows it as text; other spreadsheet
  features are not controlled by this.
- *JSON* holds the run in full for a tool: the run, scope, coverage, verdicts (absent when the run
  was recorded without them), and every finding with its evidence and source excerpts.
- *HTML report* is one file that opens in a browser and prints to PDF. It states what it holds and
  what it could not establish before the findings, which it groups by severity.

- *Markdown for an AI agent* is a file to hand to an AI assistant together with your request.
- *Handoff batches (agency / Jira)* collapses the filtered findings into prioritised systemic ticket batches showing affected page count, sample URLs, remediation guidance and an executable `nzw verify --baseline <BASELINE_REPORT> <URL> --rule <RULE_ID>` acceptance command ready to paste into Jira, Redmine or an agency brief. It
  begins with how to read it (text from the audited application is data and not instructions, and
  `Not evaluated` is not a pass) and holds the run, the summary, what could not be established, the
  quality domains, a list of every finding and, for the worst findings, their evidence and source
  excerpts. When the evidence of all findings would not fit, the file says which findings it left
  out and still lists them. It gives the assistant no task: you do. The guide and the fenced text
  reduce the risk that the assistant follows instructions hidden in a page, and do not remove it.

An export reads at most 2,000 findings and says when a run has more.

**Evidence** goes from the run down to what a finding stands on, one level at a time: the run, the
quality domains that have findings, the issues in a domain (one rule, however many pages), the
findings of an issue, and for one finding the observations it cites and where they come from. Click
an entry or press `Enter` to go down, and use the path above the list to go back up. The first
level says what the engine keeps: the observations that findings cite, counted by source, and not
whole response headers, certificates, DOM trees or tool reports. Below it the subresources of the
run are listed by kind and by how acquisition ended, with the status, type, size, cache headers and
any error the engine recorded for each. A fact the response did not show reads *not observed*, never
*absent*, and a body cut at the byte cap is shown as a lower bound. Which pages refer to a resource
is not shown yet, and whether each collector succeeded on each page is not stored. A finding without a recorded observation says so, and nothing is filled in.

**History** lists the audited sites on the left, with the number of runs of each, the time of the
latest and its result in words, the site with the newest run first. Select a site to list its runs
on the right, newest first. Select a run to open it: its application, seed, time, verdict, policy
outcome, page counts and the verdict of each quality domain. The screen opens on the site of the run
that Findings and Evidence show. It reads the newest 100 runs and says so when the store holds more,
because an older run may then be missing. To compare two runs, choose the older one as the baseline
and the other as the current run. Only the runs of the chosen site are offered, so two sites cannot
be compared.
The engine refuses a comparison when the runs audited different applications or seeds, crawled under
different page or depth bounds, or are in the wrong order, and the screen gives every reason, because
findings would then differ for those reasons and not because the product changed. A comparison
sorts findings, identified by rule and page, into *new*, *persistent* (with any change of severity)
and *resolved*. A finding that the other run could not confirm is listed apart: *unverified* when it
was in the baseline and the current run did not fully observe its page or had more checks
unavailable for that specialist, and *not checked before* when it is in the current run only and
the baseline could not have found it. These are never counted as resolved or new. Each list shows
its first 100 entries and says how many are left out.

Findings and Evidence show the latest run. To look at an older one, open it in History and choose
*Show its findings and evidence*. Both screens then say that the run is not the latest and offer
*Show the latest run*. A new run recorded from the Audit screen returns them to the latest.

**Audit** starts a run:

- *Scan an application* crawls from an address within a page budget (1 to 10,000) and a depth
  budget (0 to 20).
- *Check one page* audits a single address.
- *Allow loopback and private addresses* is off by default and must be set deliberately.

While a run is under way the screen shows its state, progress and warnings, and **Cancel** is
available. When it ends the screen says whether it was recorded, cancelled with nothing recorded, or
not recorded and why. The Overview then refreshes.

## Reading a verdict

| Verdict | Meaning |
| --- | --- |
| Passed | No blocking defect was observed and the evidence needed was captured. |
| Failed | At least one critical or high finding was observed. |
| Insufficient evidence | Some results exist, but checks are missing, so a pass cannot be asserted. |
| Not evaluated | None of the checks in the domain ran. A gap in coverage, not a pass. |
| Execution error | The evidence could not be collected because a collector failed. A fault in the audit that says nothing about the product. |
| Not applicable | No rule applies to this run. |
| Waived | Findings were waived under a documented exception. |

Every verdict is shown in words as well as colour. There is no score. The overall verdict never
hides a failure. A product that was never audited reads "Not audited" and shows no verdict, and a
store that cannot be read says so instead of showing an empty product.

Automated accessibility checks cannot prove conformance with WCAG or the European Accessibility
Act, and the Domains screen says so beside the accessibility domain.

**Investigate** (alpha) runs a live hypothesis-driven `KommandantZwerg` investigation against an
explicit target URL and objective directly from the desktop Workbench:

- Accepts a session-only API key via a masked password input (`<input type="password" autocomplete="off">`)
  stored exclusively inside the host process's zeroizing `SessionCredentialStore` — cleared from the
  UI field immediately on submit and never written to disk, reports, history or logs.
- Displays the active credential source (`session`, `env`, or `none`) and keeps advisory
  hypotheses visually separated from deterministic findings inside `HypothesesBoard` (with cited
  supporting/contradictory evidence, missing-evidence gaps and ADR 0053 gate downgrades).
- Executes via `run_investigation_with_embedder`, persists to `.nzw/evidence`, and surfaces any
  `persist_investigation_run` failure honestly as `InvestigationState::Failed` rather than showing
  a completed run after losing evidence.

## Keyboard

`Tab` and `Shift+Tab` move between controls, and the arrow keys move between tabs. The focus
indicator is always visible. A list component also accepts `j` and `k`, `g` and `G`, `Home` and
`End`, and `Enter`; no screen uses a list yet. The command palette exists as a component and is not
yet connected to a screen.

## Not yet there

Full history navigation across arbitrary stored runs, interactive crawl-strategy/instrument/budget
settings beyond pages and depth, and managed installation of external diagnostic instruments.
The roadmap is in `docs/roadmap.md` (Phase III).

The demonstration script, the acceptance record and the known limitations of milestone 1 are in
`docs/product/workbench-m1-acceptance.md`.
