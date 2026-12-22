//! Data-safety suite. Romux rewrites people's game files, so every operation that writes is
//! held to the same rules here, whatever its format:
//!
//! * inputs are never modified, replaced or deleted, not even with `--overwrite`;
//! * an existing output survives every refusal, failure and cancellation, byte for byte;
//! * a failed or cancelled operation leaves nothing behind;
//! * what is written is complete, verifiable, deterministic and (where promised) lossless;
//! * damaged input is refused or handled, never a panic and never silent corruption.
//!
//! `edges` runs all of that for **every** conversion the registry declares, and fails when a
//! new conversion is declared without being added.

#[path = "../integration/fixtures.rs"]
#[allow(dead_code)]
mod fixtures;

mod edges;
mod extraction;
mod inputs;
mod output;
mod repack;
mod support;
