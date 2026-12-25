//! Pattern: Value Object - what the two headers say about the package: identity, texts, payload words and the signature tags as DATA.
//! Nothing here verifies a signature or a digest; whether to trust a package is the decision of the caller.

use std::fmt::Write;

use crate::header::Header;
use crate::header_values::Cap;
use crate::limits::Limits;
use crate::names;
use crate::refusal::{Bound, Refusal};
use crate::tags;

/// The identity and the texts of the package, as the header says them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// The package name.
    pub name: String,
    /// The epoch; `None` when the header has none.
    pub epoch: Option<u32>,
    /// The version.
    pub version: String,
    /// The release.
    pub release: String,
    /// The architecture (`noarch`, `x86_64`, ...).
    pub arch: String,
    /// The operating system word, when given.
    pub os: Option<String>,
    /// The one-line summary (its first translation), when given.
    pub summary: Option<String>,
    /// The long description (its first translation), when given.
    pub description: Option<String>,
    /// The licence text, when given.
    pub license: Option<String>,
    /// The home page, when given.
    pub url: Option<String>,
}

/// What the signature header says: the tags it holds, and the digests and sizes as data. No signature is checked here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Every tag number of the signature header, in the order of the file (an RSA, DSA or `OpenPGP` tag in the list means the package says it
    /// is signed; whether the signature is good is for the caller to judge).
    pub tags: Vec<u32>,
    /// The SHA-1 of the header, in hex, when given.
    pub header_sha1: Option<String>,
    /// The SHA-256 of the header, in hex, when given.
    pub header_sha256: Option<String>,
    /// The MD5 of the header and payload together, in hex, when given.
    pub md5: Option<String>,
    /// The size of the header and payload together, when given.
    pub size: Option<u64>,
    /// The size of the payload when unpacked, when given.
    pub payload_size: Option<u64>,
}

/// A name as checked text: UTF-8, not empty, no hostile character, within `max_name_len`.
pub(crate) fn identity(bytes: &[u8], limits: Limits) -> Result<String, Refusal> {
    let text = names::text(bytes, limits)?;
    if text.is_empty() {
        return Err(Refusal::BadHeader("a name is empty"));
    }
    Ok(text.to_owned())
}

/// A free text as the header has it; bytes that are not UTF-8 become the replacement character.
pub(crate) fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn free(header: &Header<'_>, tag: u32, limits: Limits) -> Result<Option<String>, Refusal> {
    Ok(header.string(tag, limits)?.map(text_of))
}

fn required(header: &Header<'_>, tag: u32, limits: Limits) -> Result<String, Refusal> {
    let bytes = header
        .string(tag, limits)?
        .ok_or(Refusal::BadHeader("a required tag is missing"))?;
    identity(bytes, limits)
}

/// The identity and the texts of the header.
pub(crate) fn package(header: &Header<'_>, limits: Limits) -> Result<Package, Refusal> {
    let epoch = header
        .numbers(tags::EPOCH, 1)?
        .and_then(|list| list.first().copied());
    Ok(Package {
        name: required(header, tags::NAME, limits)?,
        epoch,
        version: required(header, tags::VERSION, limits)?,
        release: required(header, tags::RELEASE, limits)?,
        arch: required(header, tags::ARCH, limits)?,
        os: free(header, tags::OS, limits)?,
        summary: free(header, tags::SUMMARY, limits)?,
        description: free(header, tags::DESCRIPTION, limits)?,
        license: free(header, tags::LICENSE, limits)?,
        url: free(header, tags::URL, limits)?,
    })
}

/// The hex text of a digest tag: ASCII hex digits only, as long as the longest digest (SHA-512).
pub(crate) fn hex_text(bytes: &[u8]) -> Result<String, Refusal> {
    if bytes.len() > 128 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(Refusal::BadHeader("a digest is not hex text"));
    }
    Ok(text_of(bytes).to_ascii_lowercase())
}

fn size_of(header: &Header<'_>, wide: u32, narrow: u32) -> Result<Option<u64>, Refusal> {
    if let Some(list) = header.numbers64(wide, 1)? {
        return Ok(list.first().copied());
    }
    Ok(header
        .numbers(narrow, 1)?
        .and_then(|list| list.first().map(|n| u64::from(*n))))
}

/// The signature facts of the signature header.
pub(crate) fn signature(header: &Header<'_>) -> Result<Signature, Refusal> {
    let hex = |tag| -> Result<Option<String>, Refusal> {
        let cap = Cap {
            count: 1,
            count_bound: Bound::Text,
            len: 128,
            len_bound: Bound::Text,
        };
        header
            .strings(tag, cap)?
            .and_then(|list| list.first().map(|bytes| hex_text(bytes)))
            .transpose()
    };
    let md5 = header.binary(tags::SIG_MD5)?.map(|bytes| {
        bytes.iter().take(64).fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
    });
    Ok(Signature {
        tags: header.tags(),
        header_sha1: hex(tags::SIG_SHA1)?,
        header_sha256: hex(tags::SIG_SHA256)?,
        md5,
        size: size_of(header, tags::SIG_LONG_SIZE, tags::SIG_SIZE)?,
        payload_size: size_of(header, tags::SIG_LONG_PAYLOAD_SIZE, tags::SIG_PAYLOAD_SIZE)?,
    })
}
