//! Pattern: Guard - the header structure of an RPM (the signature header has the same shape): 16 bytes (magic, version, reserved, index
//! entry count, data size), then 16 bytes for each index entry, then the data. Every size is judged against the bytes at hand and against
//! the bounds BEFORE anything is allocated or parsed; the foreign `rpm` crate never sees these bytes.

use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};

/// The magic and version of a header: `8E AD E8`, version 1.
const MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
/// The bytes of the structure head and of one index entry.
const HEAD: usize = 16;
const INDEX: usize = 16;

/// One index entry: which tag, of which type, where in the data, how many values.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IndexEntry {
    pub(crate) tag: u32,
    pub(crate) kind: u32,
    pub(crate) offset: u32,
    pub(crate) count: u32,
}

/// A header read from bytes: the index and the data it points into (borrowed, never copied).
pub(crate) struct Header<'a> {
    pub(crate) index: Vec<IndexEntry>,
    pub(crate) data: &'a [u8],
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_be_bytes(word)
}

impl<'a> Header<'a> {
    /// Reads the header at the start of `bytes`; returns it with the number of bytes it takes. The order: the magic, then the two sizes
    /// against the length of `bytes`, then the two sizes against the bounds, and only then the index is read.
    pub(crate) fn parse(bytes: &'a [u8], limits: Limits) -> Result<(Self, usize), Refusal> {
        if bytes.len() < HEAD {
            return Err(Refusal::BadHeader("the header is cut off"));
        }
        if bytes[..4] != MAGIC {
            return Err(Refusal::BadHeader("the header magic is wrong"));
        }
        let (count, size) = (be32(bytes, 8), be32(bytes, 12));
        let total = HEAD as u64 + u64::from(count) * INDEX as u64 + u64::from(size);
        if total > bytes.len() as u64 {
            return Err(Refusal::BadHeader(
                "the sizes of the header reach past the end of the file",
            ));
        }
        if count > limits.max_header_entries {
            return Err(Refusal::TooLarge(Bound::HeaderEntries));
        }
        if size > limits.max_header_bytes {
            return Err(Refusal::TooLarge(Bound::HeaderBytes));
        }
        // both sizes are inside the bytes at hand now, so the casts cannot lose anything
        let data_at = HEAD + count as usize * INDEX;
        let mut index = Vec::with_capacity(count as usize);
        for n in 0..count as usize {
            let at = HEAD + n * INDEX;
            let entry = IndexEntry {
                tag: be32(bytes, at),
                kind: be32(bytes, at + 4),
                offset: be32(bytes, at + 8),
                count: be32(bytes, at + 12),
            };
            if entry.kind > 9 {
                return Err(Refusal::BadHeader("an index entry has an unknown type"));
            }
            if entry.offset > size {
                return Err(Refusal::BadHeader("an index entry points past the data"));
            }
            index.push(entry);
        }
        // a tag named twice has no single meaning (the rpm tool may pick the other one): refused; a sorted copy keeps this O(n log n)
        let mut tags: Vec<u32> = index.iter().map(|entry| entry.tag).collect();
        tags.sort_unstable();
        if tags.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Refusal::BadHeader("a tag is named twice in the header"));
        }
        let end = data_at + size as usize;
        Ok((
            Self {
                index,
                data: &bytes[data_at..end],
            },
            end,
        ))
    }
}
