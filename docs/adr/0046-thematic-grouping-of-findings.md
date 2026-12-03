# 0046. Thematic grouping of findings

## Status

Proposed

## Context

A scan of three small pages produced 61 findings and 15 entries under "Fix first". The Findings screen lists them flat and marks only a rule seen on several pages as systemic. The Evidence screen goes from a domain to a rule, which groups by one rule at a time. A reader who owns a product and cannot check each rule is shown many entries that have one cause, for example four missing security headers.

The engine already ranks work (`fix_first` in the quality assessment) and clusters one rule across pages (systemic issues). Rule identifiers carry a namespace (`sec.headers.csp`, `a11y.images.alt`). Neither the engine nor the interface groups different rules by theme.

## Decision

1. The mapping from a rule to a theme belongs to the engine, next to the rule catalogue, and is covered by the rule catalogue test. The interface only shows it, as it shows `domain_for_rule` (ADR 0041).
2. Every finding belongs to exactly one theme, and a rule without a theme is shown under an explicit "Other" theme, never hidden. The counts of the themes add up to the number of findings, and a test checks it.
3. A theme says how many findings, how many pages and which severities it holds, and opens to the rules and pages inside it. Grouping never removes a finding from the detail views.
4. A theme's severity is the highest of its findings. It is not an average and not a score (ADR 0041).
5. The order of themes comes from an explicit, printed policy, as the order of findings does.

6. There are 23 themes and `Other`. A theme is a finer cut than a quality domain and does not have to stay inside one: *Security headers*, *Transport and TLS*, *Cookies*, *Page and form security*, *Privacy and tracking*, *Availability and redirects*, *Broken links and crawl*, *Page weight and assets*, *Caching and delivery*, *Core Web Vitals and runtime*, *Text alternatives and media*, *Keyboard and interaction*, *Forms and labels*, *Structure and semantics*, *HTML structure*, *Search metadata*, *Indexing and crawling*, *Language and localisation*, *Content quality*, *Layout and responsiveness*, *Images and media rendering*, *Browser errors* and *Interaction behaviour*.
7. A rule is placed by the first two parts of its identifier (`family.group`), so a rule added to a known group needs nothing, and a new group fails the rule catalogue test until someone places it. A second test fails when a theme holds no declared rule.
8. The theme is derived from the rule when a run is read, so runs recorded earlier have themes too, and the store does not change.
9. The Findings screen lists the themes of the findings the other filters let through, each with its findings, pages and worst severity, and a theme narrows the list. The filter, and so an export of what the screen shows, carries the theme.

## Consequences

- The Findings, Evidence, dashboard and summary share one grouping, so they cannot tell different stories.
- A new rule needs a theme, and the catalogue test fails until it has one.
- The themes are a product decision that this repository has not validated against real readers. They are shown as the engine's grouping and not as a measure of importance.
- Placing by `family.group` means two rules of one group always share a theme, even where a reader would split them. A finer split needs a change to the mapping, not to the interface.
