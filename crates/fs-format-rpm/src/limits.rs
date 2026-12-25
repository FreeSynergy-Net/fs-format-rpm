//! Pattern: Value Object - the bounds of one `.rpm` and the word of a cancelled read.

/// The detail of the refusal when the read was withdrawn (the person cancelled).
pub const CANCELLED: &str = "cancelled by the person";

/// Pattern: Value Object - the bounds of one `.rpm`. Data, so the host can say its own; the code only holds a default and a ceiling no
/// host may pass ([`Limits::CEILING`]; a larger value is lowered to it, never raised).
///
/// The defaults come from a measurement of 26 real packages (23 from Fedora 45: 22 zstd and 1 xz, from `which` and
/// `fedora-release-common` to `glibc`, `python3-libs`, `gcc`, `kernel-devel`, `man-pages` and `glibc-all-langpacks`; and 3 built with the
/// `rpm` tool itself for the gzip, xz and zstd payloads, with a 224-byte file name). Measured maximum, then default and margin:
/// 80 index entries in a header, 10 in a signature header (1 024, 13x); header data 3.55 MB, signature data 3.51 MB (64 MiB, 19x);
/// 25 540 files (500 000, 19x); the longest name 120 bytes in Fedora, 224 in the built probe (4096, 18x); 262.6 MB unpacked, 267.3 MB
/// inflated (4 GiB, 16x); inflated per compressed byte 23.9 in Fedora and 30.4 in the built zstd probe (500, 16x); the longest free text 1 129 bytes (64 KiB, 58x); 154 entries in one relation list (8 192, 53x); the largest xz dictionary
/// and zstd window 8 MiB (128 MiB, 16x). The ceiling is in [`Limits::CEILING`]; the two header bounds are the ones the `rpm` tool itself
/// uses (65 535 index entries, 256 MiB). The same table is in the README.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most index entries of the header and of the signature header (each is judged alone).
    pub max_header_entries: u32,
    /// The most bytes of the data part of the header and of the signature header (each is judged alone).
    pub max_header_bytes: u32,
    /// The most files: entries of the payload and, together with `max_file_list`, names in the file list of the header.
    pub max_entries: usize,
    /// The most files the header file list may name (each of its arrays is judged alone; the list is also judged against `max_entries`).
    pub max_file_list: usize,
    /// The longest path or link target of one entry, in bytes.
    pub max_name_len: usize,
    /// The most unpacked bytes of all entries of the payload together (the sizes the entry headers say).
    pub max_unpacked: u64,
    /// The most bytes the payload may inflate to (entry headers, names, padding and content together), counted while it is read.
    pub max_inflated: u64,
    /// The most the inflated bytes may be, per byte of the compressed payload, once more than `ratio_from` bytes have come out.
    pub max_ratio: u64,
    /// Below this many inflated bytes the ratio bound does not apply (a tiny payload may shrink a lot and is harmless).
    pub ratio_from: u64,
    /// The longest free text of the header (summary, description, licence, address), in bytes.
    pub max_text: usize,
    /// The most entries of one relation list (requires, provides, ...).
    pub max_relations: usize,
    /// The memory a decoder may take for its window or dictionary, in KiB (xz dictionary, zstd window).
    pub max_decoder_kib: u32,
}

impl Limits {
    /// The ceiling: no host may allow more than this.
    pub const CEILING: Self = Self {
        max_header_entries: 65_535,
        max_header_bytes: 256 * 1024 * 1024,
        max_entries: 1_000_000,
        max_file_list: 1_000_000,
        max_name_len: 65_536,
        max_unpacked: 64 * GIB,
        max_inflated: 64 * GIB + 1_000_000 * (CPIO_HEAD + 65_536),
        max_ratio: 100_000,
        ratio_from: 64 * MIB,
        max_text: 4 * 1024 * 1024,
        max_relations: 100_000,
        max_decoder_kib: 1024 * 1024,
    };

    /// These limits with every field lowered to the ceiling when above it.
    #[must_use]
    pub fn clamped(self) -> Self {
        let c = Self::CEILING;
        Self {
            max_header_entries: self.max_header_entries.min(c.max_header_entries),
            max_header_bytes: self.max_header_bytes.min(c.max_header_bytes),
            max_entries: self.max_entries.min(c.max_entries),
            max_file_list: self.max_file_list.min(c.max_file_list),
            max_name_len: self.max_name_len.min(c.max_name_len),
            max_unpacked: self.max_unpacked.min(c.max_unpacked),
            max_inflated: self.max_inflated.min(c.max_inflated),
            max_ratio: self.max_ratio.min(c.max_ratio),
            ratio_from: self.ratio_from.min(c.ratio_from),
            max_text: self.max_text.min(c.max_text),
            max_relations: self.max_relations.min(c.max_relations),
            max_decoder_kib: self.max_decoder_kib.min(c.max_decoder_kib),
        }
    }
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// The bytes of a cpio entry header and its padding, besides the name and the content.
const CPIO_HEAD: u64 = 110 + 8;

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_entries: 1024,
            max_header_bytes: 64 * 1024 * 1024,
            max_entries: 500_000,
            max_file_list: 500_000,
            max_name_len: 4096,
            max_unpacked: 4 * GIB,
            // 4 GiB of content + the header, a full-length name and the padding of each of 500 000 entries
            max_inflated: 4 * GIB + 500_000 * (CPIO_HEAD + 4096),
            max_ratio: 500,
            ratio_from: MIB,
            max_text: 64 * 1024,
            max_relations: 8192,
            max_decoder_kib: 128 * 1024,
        }
    }
}
