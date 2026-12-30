//! Pattern: Builder - the new signature header of a signed package, in the form the `rpm` tool reads (4.14 to 6.1, a v4 package): the
//! 16-byte head (magic `8E AD E8 01`, 4 reserved bytes, entry count, data size), the index sorted by tag, the data, padded to 8 bytes.
//!
//! # Guarantees
//! 1. The first index entry is the region tag `HEADERSIGNATURES` (62, binary, 16 bytes); its trailer is the last 16 bytes of the data
//!    and points back over the whole index (offset minus 16 times the entry count), so every entry is inside the signed region.
//! 2. The data lie in index order, each value aligned to its type (`INT32` to 4, `INT64` to 8), as the `rpm` tool checks.
//! 3. The entries written: `SHA1` and `SHA256` (lower-case hex of the header region), `SIZE` (header and payload together), the signature
//!    packet in `OPENPGP` (base64, one string) and in its legacy slot (binary), and the kept entries of the earlier header.
//! 4. Plain bytes: no clock, no file, no randomness.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use crate::signature_form::Value;
use crate::signature_packet::SignaturePacket;
use crate::tags;

/// The magic and version of a header.
const MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
/// The bytes of one index entry, and of the region trailer.
const INDEX: usize = 16;

/// Lower-case hex of bytes.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// The lower-case hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

impl Value {
    /// The type number, the count, the alignment and the stored bytes of the value.
    fn stored(&self) -> (u32, usize, usize, Vec<u8>) {
        match self {
            Self::Int32(n) => (4, 1, 4, n.to_be_bytes().to_vec()),
            Self::Int64(n) => (5, 1, 8, n.to_be_bytes().to_vec()),
            Self::Text(text) => (6, 1, 1, [text.as_bytes(), &[0]].concat()),
            Self::Texts(texts) => {
                let bytes = texts
                    .iter()
                    .flat_map(|text| text.bytes().chain([0]))
                    .collect();
                (8, texts.len(), 1, bytes)
            }
            Self::Binary(bytes) => (7, bytes.len(), 1, bytes.clone()),
        }
    }
}

/// One index entry: tag, type, offset, count, big-endian.
fn index_entry(tag: u32, kind: u32, offset: u32, count: u32) -> [u8; INDEX] {
    let mut entry = [0u8; INDEX];
    entry[..4].copy_from_slice(&tag.to_be_bytes());
    entry[4..8].copy_from_slice(&kind.to_be_bytes());
    entry[8..12].copy_from_slice(&offset.to_be_bytes());
    entry[12..].copy_from_slice(&count.to_be_bytes());
    entry
}

/// What the new signature header is made of.
pub(crate) struct NewSignature<'a> {
    /// The header region exactly as stored (what both digests and the signature cover).
    pub(crate) region: &'a [u8],
    /// The SHA-256 of `region` in lower-case hex (computed once by the caller, the same text it answers with).
    pub(crate) region_sha256: &'a str,
    /// The size of the header and the payload together.
    pub(crate) content_size: u32,
    pub(crate) packet: SignaturePacket<'a>,
    /// The entries taken over from the earlier signature header.
    pub(crate) kept: Vec<(u32, Value)>,
}

/// The bytes of the signature header, padded to a multiple of 8. `None` only when a size passes 32 bits.
pub(crate) fn build(new: NewSignature<'_>) -> Option<Vec<u8>> {
    let mut entries = new.kept;
    entries.push((tags::SIG_SHA1, Value::Text(hex(&Sha1::digest(new.region)))));
    entries.push((tags::SIG_SHA256, Value::Text(new.region_sha256.to_owned())));
    entries.push((tags::SIG_SIZE, Value::Int32(new.content_size)));
    entries.push((
        tags::SIG_OPENPGP,
        Value::Texts(vec![STANDARD.encode(new.packet.bytes)]),
    ));
    if let Some(legacy) = new.packet.legacy_tag {
        entries.push((legacy, Value::Binary(new.packet.bytes.to_vec())));
    }
    entries.sort_by_key(|(tag, _)| *tag);
    let count = entries.len() + 1;
    let mut index = Vec::with_capacity(count * INDEX);
    let mut data = Vec::new();
    for (tag, value) in &entries {
        let (kind, values, align, bytes) = value.stored();
        data.resize(data.len().next_multiple_of(align), 0);
        let offset = u32::try_from(data.len()).ok()?;
        index.extend(index_entry(*tag, kind, offset, u32::try_from(values).ok()?));
        data.extend(bytes);
    }
    let trailer_at = u32::try_from(data.len()).ok()?;
    let back = i32::try_from(count * INDEX).ok()?;
    data.extend(index_entry(
        tags::SIG_REGION,
        7,
        (-back).cast_unsigned(),
        16,
    ));
    let mut header = Vec::with_capacity(INDEX + count * INDEX + data.len() + 8);
    header.extend(MAGIC);
    header.extend([0u8; 4]);
    header.extend(u32::try_from(count).ok()?.to_be_bytes());
    header.extend(u32::try_from(data.len()).ok()?.to_be_bytes());
    header.extend(index_entry(tags::SIG_REGION, 7, trailer_at, 16));
    header.extend(index);
    header.extend(data);
    header.resize(header.len().next_multiple_of(8), 0);
    Some(header)
}
