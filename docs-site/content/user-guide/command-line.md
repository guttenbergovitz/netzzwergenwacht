+++
title = "Command line"
description = "Audits, scans, batches, comparisons and output formats."
weight = 1
+++

| Command | Use |
| --- | --- |
| `nzw check URL` | One page |
| `nzw batch FILE` | A list of URLs, one per line, `#` starts a comment |
| `nzw scan URL` | An application, following same-origin links |
| `nzw diff OLD NEW` | Compare two saved reports |
| `nzw verify URL --baseline FILE` | Whether earlier findings are resolved |
| `nzw report FILE` | Render a saved report for another audience |

All options are in the [command reference](@/reference/commands.md).

## Output

The report goes to standard output. `-f` selects `text`, `json`, `markdown`, `html`, `sarif`, `junit`, `github`, `llm`, `sitemap` or `llms`.

```bash
nzw check https://example.org -f json > audit.json
nzw check https://example.org -f markdown --fail-on high > audit.md
nzw scan https://example.org -f html -o scan.html
```

## Compare with an earlier run

```bash
nzw check https://example.org -f json > baseline.json
# change the application
nzw check https://example.org -f json > current.json
nzw diff baseline.json current.json
```

A finding that the new run could not check is listed as unverified, not as resolved. `diff` exits with `1` on new findings and with `2` when the two reports cannot be compared, for example because their URLs differ.

## Leave rules or paths out of a scan

`nzw scan` reads `.nzwignore` from the current directory, or the file given by `--ignore-file`. A line is a rule identifier (a trailing `*` matches a prefix), or a URL pattern when it starts with `/`, `http://` or `https://`. `#` starts a comment.

```text
sec.headers.*
such.meta.description
/legacy/
```

`--rule-include` and `--rule-exclude` do the same from the command line. Rule identifiers are in the [rule reference](@/reference/rules.md).
