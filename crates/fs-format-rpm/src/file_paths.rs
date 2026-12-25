//! Pattern: Guard - the paths of the header file list: built from the directory names, directory indexes and base names (or the old full
//! names), every part judged as a cpio name is, bounded in count and length.

use crate::header::Header;
use crate::header_values::Cap;
use crate::limits::Limits;
use crate::names;
use crate::refusal::{Bound, Refusal};
use crate::tags;

/// The clean paths of the header list, one per file (`None` is the root `/`, which a package may own as a folder); no list is an empty
/// answer. Every path is checked as a cpio name is.
pub(crate) fn paths(header: &Header<'_>, limits: Limits) -> Result<Vec<Option<String>>, Refusal> {
    let cap = Cap {
        count: limits.max_file_list,
        count_bound: Bound::FileList,
        len: limits.max_name_len,
        len_bound: Bound::NameLen,
    };
    let full: Vec<String> = if let Some(bases) = header.strings(tags::BASE_NAMES, cap)? {
        let dirs = header.strings(tags::DIR_NAMES, cap)?.unwrap_or_default();
        let indexes = header
            .numbers(tags::DIR_INDEXES, limits.max_file_list)?
            .unwrap_or_default();
        if indexes.len() != bases.len() {
            return Err(Refusal::BadHeader(
                "the arrays of the file list differ in length",
            ));
        }
        let mut out = Vec::with_capacity(bases.len());
        for (base, at) in bases.iter().zip(indexes) {
            let dir = dirs
                .get(at as usize)
                .ok_or(Refusal::BadHeader("a directory index is out of range"))?;
            let (dir, base) = (names::text(dir, limits)?, names::text(base, limits)?);
            if dir.len() + base.len() > limits.max_name_len {
                return Err(Refusal::TooLarge(Bound::NameLen));
            }
            out.push(format!("{dir}{base}"));
        }
        out
    } else if let Some(old) = header.strings(tags::OLD_FILE_NAMES, cap)? {
        old.iter()
            .map(|bytes| names::text(bytes, limits).map(str::to_owned))
            .collect::<Result<_, _>>()?
    } else {
        return Ok(Vec::new());
    };
    if full.len() > limits.max_entries {
        return Err(Refusal::TooLarge(Bound::Entries));
    }
    full.iter()
        .map(|path| {
            let relative = path.strip_prefix('/').ok_or(Refusal::BadHeader(
                "a path of the header file list is not absolute",
            ))?;
            names::clean(relative)
        })
        .collect()
}
