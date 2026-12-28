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

[[probes]]
id = "invoice-read"
owner = "alice"
other = "bob"
resource = { path = "/api/invoices/1001", marker = "Alice Test Ltd" }
other_resource = { path = "/api/invoices/2001", marker = "Bob Test Ltd" }
missing_path = "/api/invoices/99999999"
```

- `scope` is the limit. A request to another origin or outside the path prefixes is refused before it is sent, and a redirect is not followed.
- `value_env` names an environment variable with the whole header value, for example `Bearer …`. Never write the value itself into the file.
- `marker` is a text that only this resource contains. It must not occur in a path.
- `missing_path` is an address of the same kind that does not exist.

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
| `ENFORCED` | Both were refused with 401, 403 or 404 | `0` |
| `INCONCLUSIVE` | The answers support no conclusion, and the report says why | `3` |

A bad file, a missing credential or a refused target exits with `2`. When several apply, `1` wins over `3`.

Before each attempt the probe checks that Alice can read her resource, that Bob can read his own, and that the marker does not appear for a resource that does not exist. Without the second check an expired session of Bob would look like working access control.

An application that refuses with a redirect to a sign-in page, or with a page that has status 200, gives `INCONCLUSIVE`.

`ENFORCED` speaks about one resource and two accounts. It does not show that access control works elsewhere.

The report holds paths without their query, status codes, sizes and whether the marker was present. It never holds a body, a marker or a credential.
