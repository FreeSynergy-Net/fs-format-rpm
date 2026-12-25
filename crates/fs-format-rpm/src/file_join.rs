//! Pattern: Guard - the join of the payload to the header file list. The header decides what a file is; the payload may only carry the
//! bytes of it. Every disagreement is a refusal: an entry the header does not list, a listed file the payload lacks (a `%ghost` file is the
//! one that may lack), another kind, size or link target. Also the place rules: nothing lies below a file, no file lies over a folder.

use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

use crate::cpio::Raw;
use crate::files_list::FileList;
use crate::reading::{Entry, EntryKind};
use crate::refusal::Refusal;

/// The paths placed so far, for the "below a file" rules. Only hashes of the parts are kept (a deep name would otherwise cost memory
/// for every part of it); a rare collision of the random 64-bit hash can only refuse a package, never let a bad one through.
pub(crate) struct Placed {
    hasher: RandomState,
    below: HashSet<u64>,
    parents: HashSet<u64>,
}

impl Placed {
    pub(crate) fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            below: HashSet::new(),
            parents: HashSet::new(),
        }
    }

    /// Places `name`; a file below a file, or a file or link over a path that has entries below it, is [`Refusal::Duplicate`].
    pub(crate) fn place(&mut self, name: &str, folder: bool) -> Result<(), Refusal> {
        let hash = |text: &str| self.hasher.hash_one(text);
        let under_file = name
            .match_indices('/')
            .any(|(at, _)| self.below.contains(&hash(&name[..at])));
        if under_file || (!folder && self.parents.contains(&hash(name))) {
            return Err(Refusal::Duplicate);
        }
        let parts: Vec<u64> = name
            .match_indices('/')
            .map(|(at, _)| hash(&name[..at]))
            .collect();
        self.parents.extend(parts);
        if !folder {
            self.below.insert(hash(name));
        }
        Ok(())
    }
}

/// The header file list and what was seen of it in the payload.
pub(crate) struct Join {
    files: FileList,
    seen: Vec<bool>,
    placed: Placed,
}

impl Join {
    pub(crate) fn new(files: FileList) -> Self {
        let seen = vec![false; files.entries.len()];
        Self {
            files,
            seen,
            placed: Placed::new(),
        }
    }

    /// Joins one entry of the payload (its clean `name`) to the header list.
    pub(crate) fn entry(&mut self, name: &str, raw: &Raw) -> Result<(), Refusal> {
        let at = *self.files.index.get(name).ok_or(Refusal::Mismatch(
            "a payload entry is not in the header file list",
        ))?;
        if std::mem::replace(&mut self.seen[at], true) {
            return Err(Refusal::Duplicate);
        }
        let header = &self.files.entries[at];
        self.placed.place(name, raw.kind == EntryKind::Directory)?;
        if header.flags.ghost() {
            return Err(Refusal::Mismatch("a ghost file is in the payload"));
        }
        // the type bits (they say the kind, and device or fifo for a special file) must be the header's
        if raw.mode & 0o170_000 != self.files.types[at] {
            return Err(Refusal::Mismatch("the kind differs"));
        }
        // a folder's size is not a content size; the content of a hard-linked file sits on the last of its names only
        let carried_later = raw.nlink > 1 && raw.size == 0;
        let sized = matches!(raw.kind, EntryKind::File | EntryKind::Symlink);
        if sized && raw.size != header.size && !(raw.kind == EntryKind::File && carried_later) {
            return Err(Refusal::Mismatch("the size differs"));
        }
        if raw.link != header.link_target {
            return Err(Refusal::Mismatch("the link target differs"));
        }
        Ok(())
    }

    /// The end of the payload: every listed file that is not a ghost must have been seen; the ghosts are placed (below a file is refused).
    /// Gives the entries.
    pub(crate) fn finish(mut self) -> Result<Vec<Entry>, Refusal> {
        for (entry, seen) in self.files.entries.iter().zip(&self.seen) {
            if *seen {
                continue;
            }
            if !entry.flags.ghost() {
                return Err(Refusal::Mismatch(
                    "a file of the header list is not in the payload",
                ));
            }
            // a ghost is placed as a folder whatever its mode says: real packages list a ghost folder with the mode of a file
            // (`filesystem`), and a ghost is never the thing that something else must not lie below; it still may not lie below a file
            self.placed.place(&entry.name, true)?;
        }
        Ok(self.files.entries)
    }
}
