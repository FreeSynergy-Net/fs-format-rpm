//! The helpers of the reader rows: `.rpm` files built byte by byte (lead, headers, cpio payload), every compression.
#![allow(dead_code, unused_imports)]

mod files;
mod header;
mod pack;

pub use files::Files;
use fs_format_rpm::{Limits, Reading, Refusal, read};
pub use header::{Tag, header, word};
pub use pack::{gzip, plain, xz, zstd};

/// A header with the counts the caller says, whatever the bytes are.
pub fn framed(count: u32, size: u32, index: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    out.extend(count.to_be_bytes());
    out.extend(size.to_be_bytes());
    out.extend(index);
    out.extend(data);
    out
}

/// The 96 bytes of a lead (binary package, header signature).
pub fn lead() -> Vec<u8> {
    let mut out = vec![0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1];
    out.resize(78, 0);
    out.extend(5u16.to_be_bytes());
    out.resize(96, 0);
    out
}

/// An entry of a cpio payload: name, mode, content.
pub fn newc(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    newc_linked(name, mode, (1, 1), data)
}

/// An entry with its inode number and link count (`ino`, `nlink`): the names of a hard link share the inode.
pub fn newc_linked(name: &str, mode: u32, (ino, nlink): (u32, u32), data: &[u8]) -> Vec<u8> {
    let mut out = b"070701".to_vec();
    let name_size = name.len() + 1;
    for value in [
        ino,
        mode,
        0,
        0,
        nlink,
        0,
        word(data.len()),
        0,
        0,
        0,
        0,
        word(name_size),
        0,
    ] {
        out.extend(format!("{value:08X}").bytes());
    }
    out.extend(name.as_bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

pub const FILE: u32 = 0o100_644;
pub const DIRECTORY: u32 = 0o040_755;
pub const SYMLINK: u32 = 0o120_777;

/// A cpio payload of (name, mode, content) entries and the trailer.
pub fn cpio(items: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = items
        .iter()
        .flat_map(|(name, mode, data)| newc(name, *mode, data))
        .collect();
    out.extend(newc("TRAILER!!!", 0, b""));
    out
}

/// An `.rpm` of a lead, a signature header of the given tags, the header tags and the payload bytes as they are.
pub fn rpm_with(signature: &[Tag], tags: &[Tag], payload: &[u8]) -> Vec<u8> {
    let mut out = lead();
    out.extend(header(signature));
    out.resize(out.len().next_multiple_of(8), 0);
    out.extend(header(tags));
    out.extend(payload);
    out
}

/// A package of the identity tags, the compression word and the compressed payload.
pub fn rpm(word: &str, payload: &[u8]) -> Vec<u8> {
    let mut tags: Vec<Tag> = vec![
        Tag::Text(1000, "fs-thing"),
        Tag::Text(1001, "1.0"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "noarch"),
    ];
    if !word.is_empty() {
        tags.push(Tag::Text(1125, word));
    }
    rpm_with(&[Tag::Numbers(1000, &[0])], &tags, payload)
}

/// A package of the identity tags, the file list of the header and the payload as it is.
pub fn rpm_listed(word: &str, files: &Files, payload: &[u8]) -> Vec<u8> {
    rpm_tagged(word, &[], files, payload)
}

/// The same with more tags of the header.
pub fn rpm_tagged(word: &str, more: &[Tag], files: &Files, payload: &[u8]) -> Vec<u8> {
    let mut tags: Vec<Tag> = vec![
        Tag::Text(1000, "fs-thing"),
        Tag::Text(1001, "1.0"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "noarch"),
    ];
    if !word.is_empty() {
        tags.push(Tag::Text(1125, word));
    }
    tags.extend(files.tags());
    tags.extend(more.iter().map(Tag::copy));
    rpm_with(&[Tag::Numbers(1000, &[0])], &tags, payload)
}

/// A package whose header lists the files of `items` and whose payload is the bytes as they are.
pub fn rpm_for(word: &str, items: &[(&str, u32, &[u8])], payload: &[u8]) -> Vec<u8> {
    rpm_listed(word, &Files::of(items), payload)
}

/// A package whose header lists the files of `items` and whose payload (compressed by `pack`) holds them.
pub fn rpm_items(word: &str, pack: fn(&[u8]) -> Vec<u8>, items: &[(&str, u32, &[u8])]) -> Vec<u8> {
    rpm_listed(word, &Files::of(items), &pack(&cpio(items)))
}

/// A gzip package of the given payload entries (the header lists the same files).
pub fn rpm_gz(items: &[(&str, u32, &[u8])]) -> Vec<u8> {
    rpm_items("gzip", gzip, items)
}

pub fn run(bytes: &[u8], limits: Limits) -> Result<Reading, Refusal> {
    read(bytes, limits, &|| false)
}

pub fn refused(bytes: &[u8], limits: Limits) -> Refusal {
    run(bytes, limits).expect_err("the package is refused")
}

/// The program file text of the program `name` (`fs-<name>`) at `version` (the one the spec check of a program package reads).
pub fn program_text(name: &str, version: &str) -> String {
    let program = name.strip_prefix("fs-").unwrap_or(name);
    format!(
        "format = \"fsp/1\"\nrole = \"program\"\n\n[program]\nname = \"{program}\"\nversion = \"{version}\"\ntitle = \"{program}-title\"\nicon = \"{program}-icon\"\n\n[[frontend]]\nname = \"{program}-list\"\ndescription = \"forms/{program}-list.toml\"\nstart = true\n"
    )
}

/// The program file of the package `name` at `version`, as the one plain file a program package must ship.
pub fn program_file(name: &str, version: &str) -> fs_lib_package_spec::SpecFile {
    let program = name.strip_prefix("fs-").unwrap_or(name);
    fs_lib_package_spec::SpecFile::file(
        &format!("/usr/share/freesynergy/programs/{program}/program.toml"),
        program_text(name, version).into_bytes(),
        0o644,
        false,
    )
    .unwrap()
}
