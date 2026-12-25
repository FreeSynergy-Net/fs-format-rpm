//! Pattern: Value Object - the file list of the header: for each file its path (directory names, directory indexes and base names, or the
//! old full names), mode, size, owner, group, flags, capabilities, link target and digest. The `rpm` tool installs from THIS list and takes
//! only the bytes of the content from the payload, so this list is what the reading reports; `read.rs` joins the payload to it.

use std::collections::HashMap;

use crate::cpio::kind_of;
use crate::digest_algorithm::DigestAlgorithm;
use crate::facts::hex_text;
use crate::file_paths::paths;
use crate::header::Header;
use crate::header_values::Cap;
use crate::limits::Limits;
use crate::names;
use crate::reading::{Entry, EntryKind, FileFlags};
use crate::refusal::{Bound, Refusal};
use crate::tags;

/// The longest owner, group, capability or digest text of one file, in bytes.
const SHORT_TEXT: usize = 1024;

/// The files the header lists.
#[derive(Default)]
pub(crate) struct FileList {
    pub(crate) algorithm: Option<DigestAlgorithm>,
    /// One entry per file, in header order.
    pub(crate) entries: Vec<Entry>,
    /// The type bits of each file mode (the kind alone does not tell a device from a fifo).
    pub(crate) types: Vec<u32>,
    /// The place of each clean path in `entries`.
    pub(crate) index: HashMap<String, usize>,
}

/// The strings of an optional array of the file list: `None` when the tag is absent, a refusal when its length is not `count`.
fn array<'a>(
    header: &Header<'a>,
    tag: u32,
    cap: Cap,
    count: usize,
) -> Result<Option<Vec<&'a [u8]>>, Refusal> {
    let list = header.strings(tag, cap)?;
    if list.as_ref().is_some_and(|list| list.len() != count) {
        return Err(Refusal::BadHeader(
            "the arrays of the file list differ in length",
        ));
    }
    Ok(list)
}

/// A number array of the file list that must have `count` values.
fn numbers(list: Option<Vec<u32>>, count: usize) -> Result<Option<Vec<u32>>, Refusal> {
    if list.as_ref().is_some_and(|list| list.len() != count) {
        return Err(Refusal::BadHeader(
            "the arrays of the file list differ in length",
        ));
    }
    Ok(list)
}

/// The text of one optional value of the list: `None` for an empty string.
fn short(list: Option<&Vec<&[u8]>>, at: usize, limits: Limits) -> Result<Option<String>, Refusal> {
    list.and_then(|list| list.get(at))
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| names::text(bytes, limits).map(str::to_owned))
        .transpose()
}

/// The arrays of the file list besides the paths; each has one value per path (an optional array may be absent).
struct Columns<'a> {
    sizes: Vec<u64>,
    modes: Vec<u32>,
    flags: Option<Vec<u32>>,
    owners: Option<Vec<&'a [u8]>>,
    groups: Option<Vec<&'a [u8]>>,
    caps: Option<Vec<&'a [u8]>>,
    links: Option<Vec<&'a [u8]>>,
    sums: Option<Vec<&'a [u8]>>,
}

impl<'a> Columns<'a> {
    /// Reads the arrays; the sizes and the modes must be there, every array must have `count` values.
    fn read(header: &Header<'a>, count: usize, limits: Limits) -> Result<Self, Refusal> {
        let cap = |len, len_bound| Cap {
            count: limits.max_file_list,
            count_bound: Bound::FileList,
            len,
            len_bound,
        };
        let sizes: Vec<u64> =
            if let Some(wide) = header.numbers64(tags::LONG_FILE_SIZES, limits.max_file_list)? {
                wide
            } else {
                header
                    .numbers(tags::FILE_SIZES, limits.max_file_list)?
                    .map(|list| list.into_iter().map(u64::from).collect())
                    .ok_or(Refusal::BadHeader("the file list has no sizes"))?
            };
        let modes = header
            .numbers16(tags::FILE_MODES, limits.max_file_list)?
            .ok_or(Refusal::BadHeader("the file list has no modes"))?;
        if sizes.len() != count || modes.len() != count {
            return Err(Refusal::BadHeader(
                "the arrays of the file list differ in length",
            ));
        }
        let text = cap(SHORT_TEXT, Bound::Text);
        Ok(Self {
            sizes,
            modes,
            flags: numbers(
                header.numbers(tags::FILE_FLAGS, limits.max_file_list)?,
                count,
            )?,
            owners: array(header, tags::FILE_OWNERS, text, count)?,
            groups: array(header, tags::FILE_GROUPS, text, count)?,
            caps: array(header, tags::FILE_CAPABILITIES, text, count)?,
            links: array(
                header,
                tags::FILE_LINK_TARGETS,
                cap(limits.max_name_len, Bound::NameLen),
                count,
            )?,
            sums: array(header, tags::FILE_DIGESTS, cap(128, Bound::Text), count)?,
        })
    }

    /// The entry of file number `at`, which lies at `path`.
    fn entry(&self, at: usize, path: String, limits: Limits) -> Result<Entry, Refusal> {
        let kind = kind_of(self.modes[at]);
        let link_target = short(self.links.as_ref(), at, limits)?;
        if link_target.is_some() && kind != EntryKind::Symlink {
            return Err(Refusal::BadHeader(
                "a file that is no link has a link target",
            ));
        }
        let digest = self
            .sums
            .as_ref()
            .and_then(|sums| sums.get(at))
            .filter(|sum| !sum.is_empty())
            .map(|sum| hex_text(sum))
            .transpose()?;
        let leaves_root = link_target
            .as_deref()
            .is_some_and(|target| names::leaves_root(&path, target));
        Ok(Entry {
            name: path,
            kind,
            size: self.sizes[at],
            mode: self.modes[at] & 0o7777,
            owner: short(self.owners.as_ref(), at, limits)?,
            group: short(self.groups.as_ref(), at, limits)?,
            flags: FileFlags::from_bits(self.flags.as_ref().map_or(0, |flags| flags[at])),
            capabilities: short(self.caps.as_ref(), at, limits)?,
            link_target,
            leaves_root,
            digest: digest.filter(|_| kind == EntryKind::File),
        })
    }
}

impl FileList {
    /// Reads the file list of `header`; no list is an empty answer. The arrays must have the same length (the sizes and the modes must
    /// be there), each path is judged as a cpio name is, a path given twice is refused.
    pub(crate) fn from_header(header: &Header<'_>, limits: Limits) -> Result<Self, Refusal> {
        let paths = paths(header, limits)?;
        if paths.is_empty() {
            return Ok(Self::default());
        }
        let columns = Columns::read(header, paths.len(), limits)?;
        let mut list = Self::default();
        for (at, path) in paths.into_iter().enumerate() {
            let Some(path) = path else {
                // the root of the package: only a folder, and it has no entry in the reading (the archive's root is not listed either)
                if kind_of(columns.modes[at]) != EntryKind::Directory {
                    return Err(Refusal::BadHeader(
                        "the root of the header file list is not a folder",
                    ));
                }
                continue;
            };
            let entry = columns.entry(at, path.clone(), limits)?;
            if list.index.insert(path, list.entries.len()).is_some() {
                return Err(Refusal::Duplicate);
            }
            list.types.push(columns.modes[at] & 0o170_000);
            list.entries.push(entry);
        }
        if list.entries.iter().any(|entry| entry.digest.is_some()) {
            let number = header
                .numbers(tags::FILE_DIGEST_ALGORITHM, 1)?
                .and_then(|list| list.first().copied())
                .unwrap_or(1);
            list.algorithm = Some(DigestAlgorithm::from_number(number));
        }
        Ok(list)
    }
}
