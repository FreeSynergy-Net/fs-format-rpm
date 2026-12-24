//! The file side of the RPM package format.
//!
//! Pattern: Adapter (the crate `rpm` 0.30.2 behind one small object: a [`PackageSpec`] in, RPM bytes out; nothing else knows the
//! crate). The `Format` trait layer (a tree of the model in, these bytes out) is added when the kind of a package description exists.
//!
//! Never signs: a local build is for tests; signing belongs to the release step (`rpmsign`), a release is built from the tag only.
//! Same input gives the same bytes. Bytes in, bytes out: no file, process or clock, so the crate builds for `wasm32-unknown-unknown`. Moved out of `fs-blueprint` (`rpm_spec.rs`). Written with AI help (Claude Sonnet 5.5).

mod build;

pub use build::{file_name, write};
