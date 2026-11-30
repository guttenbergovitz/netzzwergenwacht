# Allocation profile of the deterministic analysis

Date: 2026-11-29. Answers audit finding F8: is cloning evidence (for example the HTTP body into
`AuditReport`) worth optimising?

## Method

`scripts/allocation-profile` is a standalone crate (it needs `unsafe` for a counting global
allocator, which the main crate forbids). It builds one synthetic page by repeating the body of
`fixtures/zwergenpruefstand/ecommerce-product.html` up to a target size, then measures
`analysis::run_all` with a counting allocator in a release build. Run:

```text
cargo run --release --manifest-path scripts/allocation-profile/Cargo.toml
```

Limits: one machine, one synthetic page shape, HTTP-only evidence (no browser, axe or Lighthouse
data), a single warm run per size. Allocation counts are deterministic; milliseconds are not. These
numbers support a decision. They are not a performance claim.

## Results

| Body | `run_all` | Allocations | Bytes allocated | Peak above start | Cloning `http` + `target` |
| --- | --- | --- | --- | --- | --- |
| 100 KiB | 9 to 11 ms | 18,461 | 8.4 MB | 2.1 MB | 0.10 MB (1.2 %) |
| 1 MiB | 93 to 104 ms | 149,805 | 72.1 MB | 16.4 MB | 1.05 MB (1.5 %) |
| 5 MiB | 499 to 506 ms | 743,128 | 472.4 MB | 124.3 MB | 5.24 MB (1.1 %) |

Cost is linear in body size: about 70 to 90 bytes allocated and about 100 ms per MiB of HTML.

Breakdown at 1 MiB:

| Step | Time | Allocations | Bytes |
| --- | --- | --- | --- |
| `DocumentObservations::from_html` | 48 to 53 ms | 96,839 | 25.0 MB |
| `security::analyse_with_document` | 38 to 41 ms | 34,649 | 21.9 MB |
| `content::analyse` | 1 ms | 17,582 | 1.0 MB |
| network, performance, semantics, accessibility, SEO, browser, visual | under 0.3 ms each | under 100 | under 25 KB each |

## Conclusions

1. **Cloning the HTTP body into the report is not a hotspot.** It is 1.1 to 1.5 percent of the
   bytes allocated. Wrapping `HttpEvidence` in `Arc` or `Bytes` would not be justified by these
   numbers. Decision: no-go.
2. **Parsing dominates**, and the second parser is avoidable. `security::analyse_with_document`
   allocates as much as the shared parse (21.9 MB against 25.0 MB) because
   `security/integrity.rs` calls `scraper::Html::parse_document` on the body again and also
   lowercases the whole body. The shared `DocumentObservations` already holds a parse of the same
   HTML. Reusing it, or extracting the few indicators it needs during the shared parse, would cut
   roughly 30 percent of allocations and about 40 percent of the time of a source-only audit.
   Decision: go, tracked as a separate bead.
3. `.clone()` counts in source (about 550) are not a useful proxy. The only clone examined here is
   small, and the large costs come from parsing and string copies of the whole body.

## After removing the second parse

`security/integrity.rs` now reads the shared `DocumentObservations` (a new
`hidden_or_zero_size_iframes` count and the existing `meta_refresh`) and scans the body for the
decode patterns in place, without lowercasing a copy. Same page, same method:

| Body | `run_all` | Allocations | Bytes allocated | Change in bytes |
| --- | --- | --- | --- | --- |
| 100 KiB | 7 ms | 16,069 | 5.8 MB | -31 % |
| 1 MiB | 76 ms | 125,616 | 50.3 MB | -30 % |
| 5 MiB | 360 ms | 622,354 | 312.5 MB | -34 % |

`security::analyse_with_document` at 1 MiB went from 21.9 MB (34,649 allocations) to 0.1 MB
(10,460). Times vary between runs and machines; the byte and allocation counts are the stable
figures. One behavioural difference: only the first `<meta http-equiv="refresh">` is judged, the
one a browser acts on, where the old code flagged any cross-origin refresh element.
