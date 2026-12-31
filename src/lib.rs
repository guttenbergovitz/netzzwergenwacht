//! `NetzZwergenWacht` core library.
//!
//! Separates validated domain contracts ([`domain`]), Die Zwergenbrigade
//! identity registry ([`brigade`]), configuration and policy gates ([`config`]),
//! bounded external evidence collection ([`collection`]), deterministic
//! analysers ([`analysis`]), and audit history persistence ([`persistence`]).
//!
//! # Visibility
//!
//! Every top-level module is public on purpose. The `nzw` binary and the integration tests in
//! `tests/` are separate crates that consume them, and narrowing any module to `pub(crate)`
//! fails to compile. Treat the crate as internal to this repository (`publish = false`): the
//! modules are not a stability promise. Within a module, prefer `pub(crate)` or `pub(super)` for
//! items that nothing outside it uses.

pub mod adapters;
pub mod analysis;
pub mod application;
pub mod auth;
pub mod benchmark;
pub mod brigade;
pub mod cancellation;
pub mod collection;
pub mod config;
pub mod credentials;
pub mod discovery;
pub mod doctor;
pub mod domain;
pub mod events;
pub mod evidence_bundle;
pub mod evidence_store;
pub mod intelligence;
pub mod investigation;
pub mod mcp;
pub mod orchestration;
pub mod patrol;
pub mod persistence;
pub mod probe;
pub mod remediation;
pub mod report_ci;
pub mod report_html;
pub mod report_llm;
pub mod report_sarif;
pub mod scan_report;
pub mod source_correlation;
pub mod tui;

/// The run lifecycle state machine, defined in `nzw-contracts` so every interface shares it.
pub use nzw_contracts::run_lifecycle;
