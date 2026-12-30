//! The file side of the RPM package format: the writer ([`write`], [`file_name`]) and the HOSTILE-INPUT reader ([`read`]).
//!
//! Pattern: Adapter (the crate `rpm` 0.30.2 behind the writer: a `CheckedSpec` in, RPM bytes out; nothing else knows the crate) with
//! Guard for the reader (every bound is data, [`Limits`]; every name is judged before the caller sees it). The `Format` trait layer (a tree
//! of the model in, these bytes out) is added when the kind of a package description exists.
//!
//! The writer never signs. The feature `sign` (off by default) INSERTS a header signature ([`sign_package`]): the format package judges
//! the package and writes the signature header itself; the signer on the caller's side (the vault word `sign`) only signs the bounded
//! header region and never sees the package otherwise. Same input gives the same bytes. Bytes in, bytes out: no file, process or clock. Moved out of `fs-blueprint` (`rpm_spec.rs`). Written
//! with AI help (Claude Sonnet 5.5; the signature insertion: Claude Opus 5.5).
//!
//! # The reader
//! [`read`] takes the bytes of a package that nobody vouches for and returns a [`Reading`]: the header facts (name, epoch, version,
//! release, architecture, texts, the five relation lists, the file digests), the signature header as DATA (its tags, digests and sizes; no
//! signature or digest is verified here), the scripts the package carries (presence and interpreters only) and the files: the file list of
//! the HEADER (normalised name, kind, size, mode with setuid, setgid and sticky bits, owner, group, flags such as `%ghost` and `%config`,
//! capabilities, link target, digest), each checked against the payload, which only carries the bytes (a disagreement is refused). It is a PROPOSAL for the caller (the install kind of `fs-os-linux` decides); it holds no install decision, extracts
//! nothing, writes nothing to disk, starts no process, uses no network and no privilege.
//!
//! The foreign `rpm` crate is NOT used by the reader: it reads whole packages with no bound and has no entry point that takes a size
//! check first. The lead, the signature header and the header are parsed here after their sizes were judged against the file and the
//! bounds; the payload (cpio; gzip, xz or zstd) goes through the pure-Rust decoders `flate2`, `lzma-rust2` and `ruzstd` (no C library),
//! all behind the one bounded reader that counts the inflated bytes WHILE they are read and refuses past the bound or the ratio bound;
//! there is no read-all-then-cut. The cpio walk is this crate's own. Every refusal is one typed [`Refusal`]. The structural reason that
//! fetched input never reaches an unbounded path: only `decode.rs` names a decoder, and the cpio walk takes a bounded stream only (a test
//! reads the sources to prove it).
#![deny(missing_docs)]

#[cfg(feature = "write")]
mod build;
mod container;
mod cpio;
mod decode;
mod digest_algorithm;
mod facts;
mod file_join;
mod file_paths;
mod files_list;
mod header;
mod header_values;
mod limits;
mod names;
mod read;
mod reading;
mod refusal;
mod relations;
mod scripts;
#[cfg(feature = "sign")]
mod sign;
#[cfg(feature = "sign")]
mod sign_refusal;
#[cfg(feature = "sign")]
mod signature_form;
#[cfg(feature = "sign")]
mod signature_header;
#[cfg(feature = "sign")]
mod signature_packet;
mod tags;

#[cfg(feature = "write")]
pub use build::{file_name, write};
pub use digest_algorithm::DigestAlgorithm;
pub use facts::{Package, Signature};
pub use limits::{CANCELLED, Limits};
pub use read::read;
pub use reading::{Entry, EntryKind, FileFlags, Payload, Reading, Script, ScriptKind};
pub use refusal::{Bound, Refusal};
pub use relations::{Comparison, Relation};
#[cfg(feature = "sign")]
pub use sign::{HeaderSigner, SIGN_CEILING, SignAsk, SignedPackage, sign_package};
#[cfg(feature = "sign")]
pub use sign_refusal::SignPackageError;
#[cfg(feature = "sign")]
pub use signature_packet::MAX_SIGNATURE_PACKET;
