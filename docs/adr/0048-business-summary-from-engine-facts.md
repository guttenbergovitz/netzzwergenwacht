# 0048. Business summary from engine facts

## Status

Proposed

## Context

The Overview gives a readiness verdict, domain verdicts and tables. A manager who does not read severities needs a short statement of where the product stands and what to do first. A model could write it, but ADR 0041 has the interfaces compute nothing the engine did not, and a model's wording cannot be tested against the facts.

## Decision

1. The summary is built by deterministic templates from facts the engine recorded: the policy outcome, the verdict of each domain, the grouped findings (ADR 0046), the coverage of the crawl and the comparison with an earlier run when one is comparable. No model writes it.
2. Every sentence maps to a fact and a test checks the mapping. The summary adds no claim, no adjective that rates the product and no advice the engine did not produce.
3. It states what it could not establish as plainly as what it found. Domains that were not evaluated, evidence that could not be collected and a crawl that did not cover everything are said before any good news, and a run without a verdict says it has none.
4. It never says a product is healthy, safe or compliant. Automated accessibility checks are not proof of conformance and the summary says so where it mentions accessibility (ADR 0044).
5. The same facts give the same text, in the same order, so two readers of one run read the same summary.
6. The wording is English and plain. A German version is a separate decision.

7. The summary is built by the engine (`LocalWorkbench::summary`) and an interface only shows it. Each line has a topic, a sentence and the recorded fact it states. The Dashboard shows the sentences as one paragraph at its top, and the facts behind a collapsed control.
8. The lines come in a fixed order: no verdict, what the crawl and the read did not cover, domains with no check run, a failed collection or too little evidence, checks that could not run, the domains that failed (or that none failed, said only when a domain passed), the accessibility note, changed verdicts, and the theme to start with. A test requires every gap to come before the first line that is not a gap.
9. A change is a domain whose verdict differs from the previous comparable run (the same rules as the trend, ADR 0047). It is reported only when both runs have verdicts and both crawls were complete, and says nothing about counts of findings. When a crawl was partial, the summary says that changes are not reported. Without a previous run it says nothing.
10. The theme to start with is the first theme in the Findings screen's order (worst severity, then number of findings, then name), counted without waived findings. It is left out when no unwaived finding exists. The summary is not a recommendation beyond that order.

## Consequences

- The summary is as limited as the facts. A run with few facts has a short summary, which is correct.
- Each new fact that a reader would want in the summary needs a template and a test.
- The wording has not been tested with real business readers. It is a demonstration (ADR 0041, decision 7).
