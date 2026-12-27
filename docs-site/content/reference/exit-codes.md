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

When several apply, `2` wins over `1`, and `1` over `3`.

Without `fail_on_severity`, `max_critical` or `max_high`, any unwaived finding of severity low or higher fails the gate. Informational findings never do.
