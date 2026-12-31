//! Contracts shared by every interface to the `NetzZwergenWacht` engine.
//!
//! This crate holds the small, serialisable types an interface needs in order to show a run:
//! its lifecycle and the verdict vocabulary. It has no engine, network or terminal dependency
//! and compiles for `wasm32`, so the same definitions serve the CLI, the terminal workbench and
//! the browser. A type moves here only when an interface that cannot link the engine needs it;
//! the engine re-exports it under its original path.

pub mod brigade;
pub mod export;
pub mod filter;
pub mod finding;
pub mod hypothesis;
pub mod run_lifecycle;
pub mod sites;
pub mod summary;
pub mod theme;
pub mod time;
pub mod trend;
pub mod verdict;
pub mod workbench;
