+++
title = "Access control probes"
description = "Test whether one account can read the data of another."
weight = 8
+++

`nzw probe` asks one question: can an account read a resource that belongs to another account? It is the only command that signs in and the only one that tries something the application should refuse. Audits, crawls, patrols and the MCP server never start a probe.

Run it only against an application you are authorised to test, with accounts and data made for testing. It sends only `GET` requests, but a badly built application can change data on a `GET`.

## The probe file

```toml
[scope]
origin = "https://staging.example.org"
path_prefixes = ["/api/invoices/"]

[identities.alice]
header = "Authorization"
value_env = "NZW_PROBE_ALICE"

[identities.bob]
header = "Authorization"
value_env = "NZW_PROBE_BOB"

# Optional: how this application says "refused" beyond 401, 403 and 404.
[refusal]
auth_path_prefixes = ["/login"]
body_markers = ["You do not have permission to view this page"]

[[probes]]
id = "invoice-read"
owner = "alice"
other = "bob"
resource = { path = "/api/invoices/1001", marker = "Alice Test Ltd" }
other_resource = { path = "/api/invoices/2001", marker = "Bob Test Ltd" }
missing_path = "/api/invoices/99999999"
```

- `scope` is the limit. A request to another origin or outside the path prefixes is refused before it is sent, and a redirect is never followed.
- `value_env` names an environment variable with the whole header value, for example `Bearer …`. Never write the value itself into the file. For safety, `value_env` must start with `NZW_PROBE_`, so a probe file cannot point at unrelated variables such as `AWS_SECRET_ACCESS_KEY` or `NZW_LLM_API_KEY`. Plain `http` origins are allowed only to loopback or private addresses and still need `--allow-private`.
- `marker` is a text that only this resource contains. It must not occur in a path.
- `missing_path` is an address of the same kind that does not exist.
- `refusal` (optional) tells the probe how the application signals refusal besides `401`, `403` and `404`. `auth_path_prefixes` names sign-in path prefixes on the same origin; a `302` redirecting there counts as a refusal, but the target is never requested. `body_markers` names exact strings that only a refusal page carries; each must not overlap any resource marker.

```bash
export NZW_PROBE_ALICE="Bearer …"
export NZW_PROBE_BOB="Bearer …"
nzw probe probes.toml
```

A local application, or one without TLS, also needs `--allow-private`.

## Results

| Result | Meaning | Exit code |
| --- | --- | --- |
| `VIOLATED` | Bob, or a visitor without an account, received Alice's resource twice | `1` |
| `ENFORCED` | Both attempts were refused and the controls held | `0` |
| `INCONCLUSIVE` | The answers support no conclusion, and the report says why | `3` |

A bad file, a missing credential or a refused target exits with `2`. When several apply, `1` wins over `3`.

Before each attempt the probe checks that Alice can read her resource, that Bob can read his own, and that the marker does not appear for a resource that does not exist. Without the second check an expired session of Bob would look like working access control.

An attempt counts as refused only when the whole body has no Alice marker and it is `401`, `403` or `404`, a same-origin redirect to a declared `auth_path_prefixes` target (read from `Location`, never followed), or a `200` containing a declared `body_markers` string. An undeclared redirect, a cross-origin redirect or a generic `200` without Alice's marker gives `INCONCLUSIVE`.

If the origin rate-limits the probe (`429` or limit headers) or an intermediary WAF/browser challenge interrupts a pass, the pass stops sending further requests and the probe ends as `INCONCLUSIVE` (reason `rate_limited` or `challenge_observed`, never `ENFORCED` or `VIOLATED`). Before probing further resources the run waits briefly for `Retry-After` within its time budget.

`ENFORCED` speaks about one resource and two accounts. It does not show that access control works elsewhere.

The report holds paths without their query, status codes, sizes, whether the marker and declared refusal marker were present, whether a redirect pointed to a declared auth path (`redirect_is_auth`) and any throttle/challenge flag. It never holds a body, a marker string, a `Location` URL or a credential.
