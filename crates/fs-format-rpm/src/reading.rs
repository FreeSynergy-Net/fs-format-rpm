//! Pattern: Value Object - what an `.rpm` says about itself: a proposal for the caller to judge, never an install order.

use crate::digest_algorithm::DigestAlgorithm;
use crate::facts::{Package, Signature};
use crate::relations::Relation;

/// What kind of thing an entry is. Reported as the archive says it; nothing here is ever created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind {
    /// A regular file (a hard link of the archive is a file too: the archive lists each of its names).
    File,
    /// A folder.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A device, a fifo, a socket or any other entry type.
    Special,
}

/// The flags the header gives a file (`%config`, `%ghost`, ...), as the number of the header with a question for each flag. Facts for the
/// caller to judge; nothing here acts on them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileFlags {
    /// The number as the header says it.
    pub bits: u32,
}

impl FileFlags {
    /// The flags of the number in the header.
    pub(crate) fn from_bits(bits: u32) -> Self {
        Self { bits }
    }

    fn has(self, bit: u32) -> bool {
        self.bits & bit != 0
    }

    /// `%config`: a configuration file the installer keeps when the person changed it.
    #[must_use]
    pub fn config(self) -> bool {
        self.has(1)
    }

    /// `%doc`.
    #[must_use]
    pub fn doc(self) -> bool {
        self.has(1 << 1)
    }

    /// `%missingok`: the file may be absent.
    #[must_use]
    pub fn missing_ok(self) -> bool {
        self.has(1 << 3)
    }

    /// `%config(noreplace)`: a changed configuration file is kept and the new one is written beside it.
    #[must_use]
    pub fn no_replace(self) -> bool {
        self.has(1 << 4)
    }

    /// `%ghost`: the header lists the file but the payload does NOT carry it (it is made by a script or by the program later).
    #[must_use]
    pub fn ghost(self) -> bool {
        self.has(1 << 6)
    }

    /// `%license`.
    #[must_use]
    pub fn license(self) -> bool {
        self.has(1 << 7)
    }

    /// `%readme`.
    #[must_use]
    pub fn readme(self) -> bool {
        self.has(1 << 8)
    }

    /// `%artifact`.
    #[must_use]
    pub fn artifact(self) -> bool {
        self.has(1 << 12)
    }
}

/// One file of the package. Every fact is the one of the HEADER file list (the `rpm` tool installs mode, owner, group, link target,
/// flags and capabilities from there and takes only the bytes of the content from the payload); the payload was only checked against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The clean relative path (no `./`, no closing `/`).
    pub name: String,
    /// What the entry is.
    pub kind: EntryKind,
    /// The size the header says, in bytes (for a folder the size of the folder as the header gives it, not a content size).
    pub size: u64,
    /// The permission bits exactly as the header says them (setuid, setgid and sticky bits included; the type bits are in `kind`).
    pub mode: u32,
    /// The owner name the header says; `None` when it gives none.
    pub owner: Option<String>,
    /// The group name the header says; `None` when it gives none.
    pub group: Option<String>,
    /// The flags of the header (`%ghost`, `%config`, ...). A ghost file has no entry in the payload.
    pub flags: FileFlags,
    /// The file capabilities text of the header (`cap_setuid=ep`), as bounded text; `None` when there are none. Never applied here.
    pub capabilities: Option<String>,
    /// The target of a symbolic link as the header says it (checked text; it may be absolute or climb, it is the caller's to judge).
    pub link_target: Option<String>,
    /// For a symbolic link: the target is absolute, or climbs above the root of the package when resolved from the folder of the link.
    /// Real packages hold many of these (their root is the system root), so this is data and never a refusal.
    pub leaves_root: bool,
    /// The digest of the content in hex, as the header lists it for this path (the algorithm is [`Reading::digest_algorithm`]); `None`
    /// for a folder, a link or a path the header lists none for.
    pub digest: Option<String>,
}

/// Which script of the package a [`Script`] is. All of them run as root at install time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptKind {
    /// `%pre`.
    PreInstall,
    /// `%post`.
    PostInstall,
    /// `%preun`.
    PreUninstall,
    /// `%postun`.
    PostUninstall,
    /// `%pretrans`.
    PreTransaction,
    /// `%posttrans`.
    PostTransaction,
    /// `%verify`.
    Verify,
    /// A trigger on another package (`%triggerin`, `%triggerun`, `%triggerpostun`).
    Trigger,
    /// A trigger on files of other packages (`%filetriggerin`, ...).
    FileTrigger,
    /// A trigger on files of the whole transaction (`%transfiletriggerin`, ...).
    TransactionFileTrigger,
}

/// A script the package carries. Only its PRESENCE and its interpreters are data here: the text of a script is never read, never kept
/// and never run, and judging scripts is out of scope of this crate (it is the decision of the install kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// Which script.
    pub kind: ScriptKind,
    /// The interpreters the header names (`/bin/sh`, `<lua>`; a trigger may name several), as bounded text.
    pub interpreters: Vec<String>,
}

/// The words of the header about the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// The payload format (always `cpio` in a reading; any other is refused).
    pub format: String,
    /// The compression word of the header (`gzip`, `xz`, `zstd`, `identity`); `gzip` when the header has none.
    pub compression: String,
}

/// The reading of an `.rpm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The lead says the package is a source package.
    pub source: bool,
    /// The identity and the texts.
    pub package: Package,
    /// What the package requires (the `rpmlib(...)` features and file paths included, as the header lists them).
    pub requires: Vec<Relation>,
    /// What the package recommends.
    pub recommends: Vec<Relation>,
    /// What the package provides.
    pub provides: Vec<Relation>,
    /// What the package obsoletes.
    pub obsoletes: Vec<Relation>,
    /// What the package conflicts with.
    pub conflicts: Vec<Relation>,
    /// The payload words.
    pub payload: Payload,
    /// The signature header as data; no signature or digest was verified.
    pub signature: Signature,
    /// The algorithm of the file digests; `None` when the header lists no digest.
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// The scripts the package carries (presence and interpreters; empty for a package without scripts).
    pub scripts: Vec<Script>,
    /// The files of the HEADER file list in header order, each checked against the payload (the root of the archive is not listed).
    pub entries: Vec<Entry>,
}
