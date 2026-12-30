//! Command-line interface of the `nzw` binary.
//!
//! `args` defines the grammar, one module per command family implements it, `output` renders
//! results and `exit` maps outcomes to exit codes. `main` only parses and dispatches.

pub(crate) mod admin;
pub(crate) mod args;
pub(crate) mod auth;
pub(crate) mod batch;
pub(crate) mod check;
pub(crate) mod evidence;
pub(crate) mod exit;
pub(crate) mod investigate;
pub(crate) mod output;
pub(crate) mod patrol;
pub(crate) mod probe;
pub(crate) mod report;
pub(crate) mod scan;
pub(crate) mod tui;
