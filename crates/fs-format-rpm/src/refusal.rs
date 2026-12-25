//! Pattern: Value Object - why an `.rpm` was refused: one typed word, never an install order.

use std::fmt;

use crate::limits::CANCELLED;

/// The bound of [`crate::Limits`] that was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bound {
    /// `max_header_entries`.
    HeaderEntries,
    /// `max_header_bytes`.
    HeaderBytes,
    /// `max_entries`.
    Entries,
    /// `max_file_list`.
    FileList,
    /// `max_name_len`.
    NameLen,
    /// `max_unpacked`.
    Unpacked,
    /// `max_inflated`.
    Inflated,
    /// `max_ratio`.
    Ratio,
    /// `max_text`.
    Text,
    /// `max_relations`.
    Relations,
    /// `max_decoder_kib`.
    DecoderMemory,
}

/// Why an `.rpm` was refused.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// A bound of the limits was reached.
    TooLarge(Bound),
    /// The lead (the first 96 bytes) is not an RPM lead; the text says why.
    BadLead(&'static str),
    /// A header or the signature header is not well formed (magic, sizes past the end of the file, an index entry that points outside
    /// the data, a wrong type, a missing required tag); the text says which.
    BadHeader(&'static str),
    /// A payload format or compression the reader does not take (only cpio, and none of gzip, xz and zstd), named by the header.
    Unsupported(String),
    /// The payload is not well formed (cpio header, truncation, bad compressed stream); the text says which.
    BadPayload(String),
    /// An entry name is absolute or holds `..`. Link targets are NOT checked: the target of a symbolic link is listed with its
    /// `leaves_root` mark and stays the caller's to judge, and a cpio archive has no hard-link target at all (a hard link is a plain
    /// entry with its own name, so it cannot name anything outside the archive).
    LeavesDirectory,
    /// Compressed bytes are left in the payload after its first gzip member, xz stream or zstd frame ended (a second member, stream or
    /// frame, or plain bytes): the `rpm` tool reads concatenated streams, so the entries shown here would not be those that are installed.
    TrailingData,
    /// A name has a NUL, a control or format character, or is not UTF-8.
    BadName,
    /// A path is given twice, lies below a file, or is a file or link placed over a path that entries lie below.
    Duplicate,
    /// The file list of the header and the payload do not agree (a payload entry the header does not list, a listed file the payload
    /// lacks, or a kind, size or link target that differs); the text says which.
    Mismatch(&'static str),
    /// The read was withdrawn between two steps.
    Cancelled,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(bound) => write!(f, "rpm is larger than allowed ({bound:?})"),
            Self::BadLead(why) => write!(f, "rpm: bad lead: {why}"),
            Self::BadHeader(why) => write!(f, "rpm: bad header: {why}"),
            Self::Unsupported(what) => write!(f, "rpm: {what:?} is not supported"),
            Self::BadPayload(why) => write!(f, "rpm: bad payload: {why}"),
            Self::TrailingData => {
                f.write_str("rpm: compressed bytes are left after the end of the payload")
            }
            Self::LeavesDirectory => f.write_str("rpm entry leaves its directory"),
            Self::BadName => f.write_str("rpm entry name has a forbidden character"),
            Self::Duplicate => f.write_str("rpm names a path twice or below a file"),
            Self::Mismatch(why) => write!(f, "rpm: header and payload disagree: {why}"),
            Self::Cancelled => f.write_str(CANCELLED),
        }
    }
}

impl std::error::Error for Refusal {}
