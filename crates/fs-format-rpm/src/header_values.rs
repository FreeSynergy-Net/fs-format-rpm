//! Pattern: Guard - the values of a [`Header`], read by tag. Every value is checked against its type and against the data before it is
//! handed out; a tag that is not there is `None`, a tag of the wrong type or with a value outside the data is a refusal.

use crate::header::{Header, IndexEntry};
use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};

const STRING: u32 = 6;
const BINARY: u32 = 7;
const STRING_ARRAY: u32 = 8;
const I18N_STRING: u32 = 9;
const INT16: u32 = 3;
const INT32: u32 = 4;
const INT64: u32 = 5;

/// What a list of strings may hold: how many strings and how long each is, with the bound named for each case.
#[derive(Clone, Copy)]
pub(crate) struct Cap {
    pub(crate) count: usize,
    pub(crate) count_bound: Bound,
    pub(crate) len: usize,
    pub(crate) len_bound: Bound,
}

impl<'a> Header<'a> {
    /// The first index entry of a tag.
    fn find(&self, tag: u32) -> Option<IndexEntry> {
        self.index.iter().find(|entry| entry.tag == tag).copied()
    }

    /// The tags of the index, in the order of the file.
    pub(crate) fn tags(&self) -> Vec<u32> {
        self.index.iter().map(|entry| entry.tag).collect()
    }

    /// The bytes of a tag of fixed-size values: `count` values of `width` bytes, inside the data.
    fn fixed(&self, entry: IndexEntry, width: u64) -> Result<&'a [u8], Refusal> {
        let end = u64::from(entry.offset) + u64::from(entry.count) * width;
        if end > self.data.len() as u64 {
            return Err(Refusal::BadHeader("a value reaches past the data"));
        }
        let end = usize::try_from(end)
            .map_err(|_| Refusal::BadHeader("a value reaches past the data"))?;
        Ok(&self.data[entry.offset as usize..end])
    }

    /// The bytes of a binary tag.
    pub(crate) fn binary(&self, tag: u32) -> Result<Option<&'a [u8]>, Refusal> {
        let Some(entry) = self.find(tag) else {
            return Ok(None);
        };
        if entry.kind != BINARY {
            return Err(Refusal::BadHeader("a tag has the wrong type"));
        }
        self.fixed(entry, 1).map(Some)
    }

    /// The numbers of a 32-bit tag, at most `max` of them.
    pub(crate) fn numbers(&self, tag: u32, max: usize) -> Result<Option<Vec<u32>>, Refusal> {
        let Some(entry) = self.find(tag) else {
            return Ok(None);
        };
        if entry.kind != INT32 {
            return Err(Refusal::BadHeader("a tag has the wrong type"));
        }
        if entry.count as usize > max {
            return Err(Refusal::TooLarge(Bound::Entries));
        }
        let bytes = self.fixed(entry, 4)?;
        Ok(Some(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_be_bytes(*word))
                .collect(),
        ))
    }

    /// Whether the index has the tag at all (its value is not read).
    pub(crate) fn has(&self, tag: u32) -> bool {
        self.find(tag).is_some()
    }

    /// The numbers of a 16-bit tag (file modes), at most `max` of them.
    pub(crate) fn numbers16(&self, tag: u32, max: usize) -> Result<Option<Vec<u32>>, Refusal> {
        let Some(entry) = self.find(tag) else {
            return Ok(None);
        };
        if entry.kind != INT16 {
            return Err(Refusal::BadHeader("a tag has the wrong type"));
        }
        if entry.count as usize > max {
            return Err(Refusal::TooLarge(Bound::FileList));
        }
        let bytes = self.fixed(entry, 2)?;
        Ok(Some(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|word| u32::from(u16::from_be_bytes(*word)))
                .collect(),
        ))
    }

    /// The numbers of a 64-bit tag, at most `max` of them.
    pub(crate) fn numbers64(&self, tag: u32, max: usize) -> Result<Option<Vec<u64>>, Refusal> {
        let Some(entry) = self.find(tag) else {
            return Ok(None);
        };
        if entry.kind != INT64 {
            return Err(Refusal::BadHeader("a tag has the wrong type"));
        }
        if entry.count as usize > max {
            return Err(Refusal::TooLarge(Bound::Entries));
        }
        let bytes = self.fixed(entry, 8)?;
        Ok(Some(
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_be_bytes(*word))
                .collect(),
        ))
    }

    /// The strings of a string tag (a single string, a translated string or an array): within the `cap`, each ended by a NUL inside the
    /// data. A translated string gives its first text.
    pub(crate) fn strings(&self, tag: u32, cap: Cap) -> Result<Option<Vec<&'a [u8]>>, Refusal> {
        let Some(entry) = self.find(tag) else {
            return Ok(None);
        };
        let wanted = match entry.kind {
            STRING => 1,
            I18N_STRING => entry.count.min(1) as usize,
            STRING_ARRAY => entry.count as usize,
            _ => return Err(Refusal::BadHeader("a tag has the wrong type")),
        };
        if wanted > cap.count {
            return Err(Refusal::TooLarge(cap.count_bound));
        }
        if entry.kind == STRING && entry.count != 1 {
            return Err(Refusal::BadHeader("a string tag has not one string"));
        }
        let mut rest = &self.data[entry.offset as usize..];
        let mut out = Vec::with_capacity(wanted.min(rest.len()));
        for _ in 0..wanted {
            let look = &rest[..rest.len().min(cap.len.saturating_add(1))];
            let Some(end) = look.iter().position(|&byte| byte == 0) else {
                return Err(if rest.len() > cap.len {
                    Refusal::TooLarge(cap.len_bound)
                } else {
                    Refusal::BadHeader("a string has no end inside the data")
                });
            };
            out.push(&rest[..end]);
            rest = &rest[end + 1..];
        }
        Ok(Some(out))
    }

    /// One string of a tag, at most `limits.max_text` bytes: the text of an identity or description tag.
    pub(crate) fn string(&self, tag: u32, limits: Limits) -> Result<Option<&'a [u8]>, Refusal> {
        let cap = Cap {
            count: 1,
            count_bound: Bound::Text,
            len: limits.max_text,
            len_bound: Bound::Text,
        };
        Ok(self
            .strings(tag, cap)?
            .and_then(|list| list.first().copied()))
    }
}
