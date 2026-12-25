//! Pattern: Guard - the walk over the entries of the payload, a cpio archive of the "new ASCII" form (`070701`, and `070702` with a
//! checksum field), in memory and by the crate itself. Every size is judged before it is used: a name that is longer than the bound is
//! never read, a size is counted (never trusted to be small), the content of a file is read past and never kept. The walk takes a
//! [`Bounded`] stream only, so every byte it sees was counted by the decoder.

use std::io::Read;

use crate::decode::Bounded;
use crate::limits::Limits;
use crate::names;
use crate::reading::EntryKind;
use crate::refusal::{Bound, Refusal};

/// The bytes of the header of an entry: the magic and 13 fields of 8 hex digits.
const HEAD: usize = 110;
const TRAILER: &[u8] = b"TRAILER!!!";

/// One entry as the archive says it; the name is checked text but not yet normalised.
pub(crate) struct Raw {
    pub(crate) name: String,
    pub(crate) kind: EntryKind,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    /// The link count of the entry: a hard-linked file carries its content on the last of its names only.
    pub(crate) nlink: u64,
    pub(crate) link: Option<String>,
}

fn fill(stream: &mut Bounded<'_>, buf: &mut [u8]) -> Result<(), Refusal> {
    stream.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Refusal::BadPayload("the payload ends inside an entry".into())
        } else {
            Bounded::refusal(&e)
        }
    })
}

/// Reads past `count` bytes, through the bounded stream (so they are counted), keeping none of them.
fn skip(stream: &mut Bounded<'_>, mut count: u64) -> Result<(), Refusal> {
    let mut sink = [0u8; 8192];
    while count > 0 {
        let step = usize::try_from(count).map_or(sink.len(), |c| c.min(sink.len()));
        fill(stream, &mut sink[..step])?;
        count = count.saturating_sub(step as u64);
    }
    Ok(())
}

/// The number of bytes that bring `length` up to a multiple of 4.
fn pad(length: u64) -> u64 {
    4u64.saturating_sub(length % 4) % 4
}

fn field(head: &[u8], n: usize) -> Result<u64, Refusal> {
    let digits = &head[6 + 8 * n..14 + 8 * n];
    let text = std::str::from_utf8(digits).ok().filter(|text| {
        text.bytes().all(|byte| {
            byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte) || (b'a'..=b'f').contains(&byte)
        })
    });
    text.and_then(|text| u64::from_str_radix(text, 16).ok())
        .ok_or_else(|| Refusal::BadPayload("a cpio header field is not hex".into()))
}

/// The kind of a file mode (its type bits).
pub(crate) fn kind_of(mode: u32) -> EntryKind {
    match mode & 0o170_000 {
        0o100_000 => EntryKind::File,
        0o040_000 => EntryKind::Directory,
        0o120_000 => EntryKind::Symlink,
        _ => EntryKind::Special,
    }
}

/// Walks the stream until the trailer. `each` gets every real entry. `limits.max_entries` and `limits.max_unpacked` are the bounds of
/// this stream. A stream that ends before the trailer is refused.
pub(crate) fn walk(
    stream: &mut Bounded<'_>,
    limits: Limits,
    each: &mut dyn FnMut(Raw) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let (mut count, mut total) = (0usize, 0u64);
    loop {
        let mut head = [0u8; HEAD];
        fill(stream, &mut head[..6])?;
        match &head[..6] {
            b"070701" | b"070702" => {}
            b"07070X" => {
                return Err(Refusal::Unsupported(
                    "stripped cpio (the file names are in the header)".into(),
                ));
            }
            _ => return Err(Refusal::BadPayload("a cpio entry has a bad magic".into())),
        }
        fill(stream, &mut head[6..])?;
        let (mode, nlink) = (field(&head, 1)?, field(&head, 4)?);
        let (size, name_size) = (field(&head, 6)?, field(&head, 11)?);
        if name_size == 0 {
            return Err(Refusal::BadPayload("a cpio entry has no name".into()));
        }
        if name_size > limits.max_name_len as u64 + 1 {
            return Err(Refusal::TooLarge(Bound::NameLen));
        }
        let mut name = vec![0u8; usize::try_from(name_size).unwrap_or(0)];
        fill(stream, &mut name)?;
        skip(stream, pad(HEAD as u64 + name_size))?;
        if name.pop() != Some(0) {
            return Err(Refusal::BadPayload("a cpio name has no closing NUL".into()));
        }
        if name == TRAILER {
            return Ok(());
        }
        count += 1;
        if count > limits.max_entries {
            return Err(Refusal::TooLarge(Bound::Entries));
        }
        total = total.saturating_add(size);
        if total > limits.max_unpacked {
            return Err(Refusal::TooLarge(Bound::Unpacked));
        }
        let mode = u32::try_from(mode)
            .map_err(|_| Refusal::BadPayload("a cpio mode is wider than 32 bits".into()))?;
        let kind = kind_of(mode);
        let name = names::text(&name, limits)?.to_owned();
        let link = if kind == EntryKind::Symlink {
            Some(target(stream, size, limits)?)
        } else {
            skip(stream, size)?;
            None
        };
        skip(stream, pad(size))?;
        each(Raw {
            name,
            kind,
            size,
            mode,
            nlink,
            link,
        })?;
    }
}

/// The target of a symbolic link: the content of its entry, within the name bound.
fn target(stream: &mut Bounded<'_>, size: u64, limits: Limits) -> Result<String, Refusal> {
    if size == 0 {
        return Err(Refusal::BadPayload("a symbolic link has no target".into()));
    }
    if size > limits.max_name_len as u64 {
        return Err(Refusal::TooLarge(Bound::NameLen));
    }
    let mut bytes = vec![0u8; usize::try_from(size).unwrap_or(0)];
    fill(stream, &mut bytes)?;
    Ok(names::text(&bytes, limits)?.to_owned())
}
