---
name: nzw-rust-idioms
description: >-
  Idiomatic Rust checklist for NetzZwergenWacht: ownership over cloning, no
  needless heap allocation, Tokio hygiene, Cargo feature pruning. Use when
  writing, refactoring or reviewing any Rust code, or changing Cargo.toml.
---

# Idiomatic Rust in NetzZwergenWacht

Domain rules live in `AGENTS.md` and `docs/conventions.md`. This skill covers the Rust craft underneath them.

## 1. Ownership: never appease the borrow checker with `.clone()`

A compiler error about moves or lifetimes is a design signal. Fix the design before reaching for `.clone()`.

- Take `&str`, `&[T]`, `&Path` or `impl AsRef<..>` in parameters. Take owned values only when the callee stores them.
- Return borrowed data with a lifetime when the caller can use it. Return `Cow<'_, str>` when allocation is conditional.
- Resolve "cannot move out of borrow" by restructuring: split the struct so fields borrow independently, consume `self`, use `std::mem::take`/`replace`, or iterate with `into_iter()`.
- Share immutable data with `Arc<T>` or `Arc<str>` and clone the `Arc` with `Arc::clone(&x)`. `clone_on_ref_ptr` is denied.
- A `.clone()` is acceptable only at a real ownership boundary: handing data to a `'static` task, a channel, or a long-lived store. Say why in a short comment when it is not obvious.
- Do not clone just to end a borrow early. Shorten the borrow with a block or extract a function instead.

## 2. No needless runtime heap

- Prefer `&'static str`, `const` tables and enums over `String` for fixed vocabulary (rule ids, labels).
- Avoid `Vec`/`String` in a hot path when an iterator, a slice or `write!` into an existing buffer works. Chain iterators instead of collecting intermediates.
- Use `Vec::with_capacity`, `String::with_capacity` when the size is known. `collect` once, at the boundary.
- Use `map_or_else`/`unwrap_or_else` for fallbacks that allocate. Eager `unwrap_or("x".to_owned())` allocates on every call (`clippy::or_fun_call`).
- Avoid `Box<dyn Trait>` and `Vec<Box<T>>` unless dynamic dispatch is the point. Prefer closed enums and generics.
- Stream large bodies; respect `ExecutionBudget` payload caps instead of buffering.
- Claims about speed need a benchmark (`docs/adr/0019`). Do not assert performance without one.

## 3. Rust 2024 idioms

- Flatten nested `if let` and `match` with let-chains.
- Model failures with `thiserror` enums in library modules. `anyhow` is for `main.rs` only.
- Pass newtypes and enums, not `String` and `bool` flags.
- Keep `unwrap`, `expect`, `panic` out of production paths (denied by lint).
- Express lint exceptions as `#[expect(lint, reason = "...")]` naming the concrete invariant or bound; `clippy::allow_attributes` is denied. Remove an `expect` once the compiler reports it unfulfilled.

## 4. Tokio hygiene

- Move CPU-bound work (large HTML parse, hashing, compression) to `spawn_blocking`.
- Use `tokio::fs` and `tokio::time::sleep` in `async fn`. `std::thread::sleep` is a disallowed method.
- Drop `std::sync` guards before `.await`. Hold `tokio::sync` guards across `.await` only deliberately.
- Bound every fan-out (semaphore, buffered stream) and honour cancellation.

## 5. Cargo hygiene

- Add crates with `default-features = false` and list only the features used.
- Check transitive weight with `cargo tree -p <crate>` before adding proc-macro or `-sys` crates.
- After editing `Cargo.toml` or `Cargo.lock`, run `task deny` and `task machete`.

## 6. Completion gate

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo nextest run --all-targets --locked   # or: cargo test --all-targets --locked
```
