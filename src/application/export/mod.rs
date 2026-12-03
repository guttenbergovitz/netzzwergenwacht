//! Export of a recorded run: the findings, as a file an operator can pass on.
//!
//! Every file is built from the same views the screens show and computes nothing of its own
//! (ADR 0045). The service returns bytes and a suggested name; writing them is up to the host.

#![allow(dead_code)] // Wired to `LocalWorkbench::export` in the next commits.

mod csv;
mod header;
mod html;
mod json;
