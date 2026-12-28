# 0052. Nonce-framed untrusted model input

## Status

Proposed

## Context

`KommandantZwerg` and specialist consultations pass text collected from audited applications (HTML excerpts, titles, headers, console messages and evidence query results) into a language model. The MCP surface and prompts (`src/mcp/agent.rs`, `src/mcp/resources.rs`) mark this text under an `untrusted` key and tell the model that it is data, not instructions. `README.md` states the limit of that convention directly: marking text as untrusted does not stop a model from following it.

A model message assembled by concatenating fixed delimiter strings (for example a fixed closing tag around a page excerpt) can be closed early by the target itself. A page that prints the expected closing tag followed by an imperative sentence places instructions outside the data block from the model's point of view. Labels alone do not prevent delimiter forgery, and they do not bound how much untrusted text is placed in a single message.

ADR 0016 (`Measurement` honesty) and ADR 0005 (strict separation of authority) already forbid untrusted content from changing scope, policy or deterministic findings; the remaining gap is the message framing itself.

## Decision

1. **Unpredictable per-run delimiters.** Every investigation or patrol run generates one cryptographically random boundary token (at least 128 bits, hex or base32, lowercase ASCII) before the first model call. Every model message envelope carrying collected or tool-returned application content is framed by tags derived from that token, for example `<evidence-{token}>` and `</evidence-{token}>`.
2. **Applied at the model-message boundary, not on the wire contract.** The wrapping is applied where messages are serialised into an LLM request inside `intelligence` and `investigation`. The MCP JSON contract (`untrusted` fields, resources and prompts defined by ADR 0036 and ADR 0050) keeps its existing shape so external clients are unaffected.
3. **Spoofed boundaries are neutralised and recorded.** Before wrapping, any occurrence of the run's boundary token or its tag fragments inside untrusted text is escaped (for example by zero-width separation or character reference encoding in text fields) and counted. The model sees the untrusted payload intact enough to reason about, but cannot emit a byte sequence equal to the closing tag. Reports or run diagnostics record `boundary_spoof_attempts` per run without copying the hostile payload.
4. **Bounded excerpts, explicit truncation.** Tool results entering a model turn are capped by a per-tool byte budget and an aggregate per-turn byte budget inside the existing LLM token budget. Truncated payloads carry an explicit `truncated: true` flag and the original byte length inside the data envelope; truncation is never silent.
5. **Framing is not proof against manipulation.** Prompts still instruct the model to treat framed content strictly as observations. This ADR prevents structural escape from the data block; it does not claim to eliminate social-engineering content that stays inside the block. Sensitive actions remain gated by code (target policy, `ExecutionBudget`, ADR 0053's evidence gate and ADR 0056's operator approvals).

## First slice

- Unit tests wrap page excerpts containing closing-tag guesses, fixed `untrusted` strings, control characters and multi-kilobyte bodies: no escaped payload contains the closing tag, and truncation sets `truncated: true` with the true byte count.
- Two runs with the same input produce different boundary tokens, and an existing serialised `EvidenceSnapshot` or MCP tool response is unchanged byte for byte.
- Mock-provider investigation test verifies every tool-result message passed to the provider carries the run's tags.

## Consequences

- Untrusted content can no longer terminate its data envelope with a fixed string guessed from documentation or prior outputs.
- Each provider request carries a small fixed overhead per envelope (the tag length), and token prefixes inside user messages do not benefit from cross-run prompt-cache reuse.
- Persisted snapshots and MCP responses do not store per-run tags, so offline replay (`--report`) is unaffected.
- Operators and developers must still read boundary counts honestly: zero spoof attempts proves only that no payload matched this run's token, not that no page contained prompt-injection text.
