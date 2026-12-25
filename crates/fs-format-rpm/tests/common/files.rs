//! The file list of the header of a test package.

use super::{Tag, word};

/// The file list of the header of a package, derived from the entries of its payload (one file per entry), as arrays the test may change
/// before it builds the package.
pub struct Files {
    pub dirs: Vec<String>,
    pub bases: Vec<String>,
    pub indexes: Vec<u32>,
    pub modes: Vec<u32>,
    pub sizes: Vec<u32>,
    pub links: Vec<String>,
    pub flags: Vec<u32>,
    pub digests: Vec<String>,
    pub owners: Vec<String>,
    pub groups: Vec<String>,
    pub caps: Vec<String>,
    /// When set, the list is given by the old full names (tag 1027) and not by directory names, indexes and base names.
    pub old_names: Option<Vec<String>>,
}

impl Files {
    /// The header list of the payload `items` (the root entry has no place in it).
    pub fn of(items: &[(&str, u32, &[u8])]) -> Self {
        let mut files = Self {
            dirs: Vec::new(),
            bases: Vec::new(),
            indexes: Vec::new(),
            modes: Vec::new(),
            sizes: Vec::new(),
            links: Vec::new(),
            flags: Vec::new(),
            digests: Vec::new(),
            owners: Vec::new(),
            groups: Vec::new(),
            caps: Vec::new(),
            old_names: None,
        };
        for (name, mode, data) in items {
            let path = match name {
                n if n.starts_with("./") => n[1..].to_owned(),
                n if n.starts_with('/') => (*n).to_owned(),
                n => format!("/{n}"),
            };
            let path = path.trim_end_matches('/');
            if path.is_empty() || path == "/." {
                continue;
            }
            files.add(path, *mode, data);
        }
        files
    }

    fn add(&mut self, path: &str, mode: u32, data: &[u8]) {
        let (dir, base) = path.split_at(path.rfind('/').map_or(0, |at| at + 1));
        let at = self.dirs.iter().position(|d| d == dir).unwrap_or_else(|| {
            self.dirs.push(dir.to_owned());
            self.dirs.len() - 1
        });
        self.indexes.push(word(at));
        self.bases.push(base.to_owned());
        self.modes.push(mode);
        self.sizes.push(word(data.len()));
        let link = if mode & 0o170_000 == 0o120_000 {
            String::from_utf8_lossy(data).into_owned()
        } else {
            String::new()
        };
        self.links.push(link);
        self.flags.push(0);
        self.digests.push(String::new());
        self.owners.push("root".into());
        self.groups.push("root".into());
        self.caps.push(String::new());
    }

    /// The tags of the list.
    pub fn tags(&self) -> Vec<Tag<'_>> {
        if self.bases.is_empty() {
            return Vec::new();
        }
        let names = match &self.old_names {
            Some(old) => vec![Tag::Strings(1027, old)],
            None => vec![
                Tag::Strings(1117, &self.bases),
                Tag::Strings(1118, &self.dirs),
                Tag::Numbers(1116, &self.indexes),
            ],
        };
        let mut tags = names;
        tags.extend([
            Tag::Numbers16(1030, &self.modes),
            Tag::Numbers(1028, &self.sizes),
            Tag::Strings(1036, &self.links),
            Tag::Numbers(1037, &self.flags),
            Tag::Strings(1035, &self.digests),
            Tag::Strings(1039, &self.owners),
            Tag::Strings(1040, &self.groups),
            Tag::Strings(5010, &self.caps),
        ]);
        tags
    }
}
