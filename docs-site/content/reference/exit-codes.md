+++
title = "Exit codes"
description = "What check and scan return."
weight = 2
+++

| Code | Meaning |
| --- | --- |
| `0` | The quality gate passed |
| `1` | The gate failed: findings broke the thresholds |
| `2` | The command could not do its job: bad input, refused target, failed collection, failed evidence write or a cancelled run |
| `3` | No threshold was broken, but the evidence was not enough to pass |

`nzw diff` returns `1` when the current report has findings the baseline lacks, whatever their severity, `0` when it has none, and `2` when the two cannot be compared: different targets, an audit that failed to collect the target, or a cancelled current audit.

`nzw probe` returns `1` for a violation, `3` when a probe allows no conclusion, `0` when every probe was refused as it should be, and `2` for a bad file, a missing credential or a refused target.

For `check` and `scan`, when several apply, `2` wins over `1`, and `1` over `3`.

Without `fail_on_severity`, `max_critical` or `max_high`, any unwaived finding of severity low or higher fails the gate. Informational findings never do.
