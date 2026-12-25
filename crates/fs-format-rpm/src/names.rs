//! Pattern: Guard - what may be a name: clean relative paths, no hostile characters. The list of invisible format characters is the ONE
//! list of `fs-lib-package-spec`; the rules are those of the tar.gz reader (`fs-format-targz`: absolute and `..` refused, NUL, control and
//! format characters refused). Two names that differ only in case are NOT one place here: real packages hold such pairs (the netfilter
//! headers of `kernel-headers`), a `.rpm` is made for a case-sensitive system, and a Windows or macOS install judges that itself.

use fs_lib_package_spec::is_format_character;

use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};

/// A character that has no place in a name: every control character (NUL, a line break, an escape) and every invisible format character.
fn hostile(c: char) -> bool {
    c.is_control() || is_format_character(c)
}

/// The text of a name or link target: UTF-8, no hostile character, not longer than the bound.
pub(crate) fn text(bytes: &[u8], limits: Limits) -> Result<&str, Refusal> {
    if bytes.len() > limits.max_name_len {
        return Err(Refusal::TooLarge(Bound::NameLen));
    }
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.chars().any(hostile))
        .ok_or(Refusal::BadName)
}

/// The clean relative path of an entry: no leading `./` or `/`, no `.` parts, no closing `/`. `None` is the root of the archive (`./`).
/// An absolute path or a `..` part is refused.
pub(crate) fn clean(name: &str) -> Result<Option<String>, Refusal> {
    if name.starts_with('/') {
        return Err(Refusal::LeavesDirectory);
    }
    let mut parts = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(Refusal::LeavesDirectory),
            other => parts.push(other),
        }
    }
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

/// Whether a symbolic link at `from` (a clean path) with the text `target` leaves the root of the package: the target is absolute, or
/// climbs above the root when resolved from the folder of the link.
pub(crate) fn leaves_root(from: &str, target: &str) -> bool {
    if target.starts_with('/') {
        return true;
    }
    let mut depth = from.matches('/').count();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

#[cfg(test)]
#[path = "names_table_tests.rs"]
mod table_tests;
