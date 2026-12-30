//! Pattern: Guard - the earlier signature header judged before anything is signed: does it carry a signature, and which of its entries
//! does the new signature header take over. Every tag is named in exactly one of three lists; any other tag is refused.
//!
//! # Guarantees
//! 1. Signatures and digests (`RSA`, `DSA`, `OPENPGP`, `PGP`, `GPG`, `SHA1`, `SHA256`, `MD5`, `SIZE`, `LONGSIZE`) and the region tag are
//!    never carried over: the new header writes its own, so a re-signed package holds no earlier signature.
//! 2. Only three entries are carried over, by value and checked against their type: the unpacked payload size (`PAYLOADSIZE`,
//!    `LONGARCHIVESIZE`) and the reserved space (`RESERVEDSPACE`, written again as zeros of the same length).
//! 3. Any other tag (the rpm v6 form with `SHA3_256` and `RESERVED`, file and verity signatures, an unknown tag) is
//!    [`Form::Unsupported`]: nothing is dropped or carried over that this crate does not understand.

use crate::header::Header;
use crate::refusal::Refusal;
use crate::tags;

/// The tags that say the package is signed.
const SIGNED: [u32; 5] = [
    tags::SIG_DSA,
    tags::SIG_RSA,
    tags::SIG_OPENPGP,
    tags::SIG_PGP,
    tags::SIG_GPG,
];

/// The tags the new header writes itself (or leaves out): the region, the digests, the sizes and every signature.
const REWRITTEN: [u32; 11] = [
    tags::SIG_REGION,
    tags::SIG_SHA1,
    tags::SIG_LONG_SIZE,
    tags::SIG_SHA256,
    tags::SIG_SIZE,
    tags::SIG_MD5,
    tags::SIG_DSA,
    tags::SIG_RSA,
    tags::SIG_OPENPGP,
    tags::SIG_PGP,
    tags::SIG_GPG,
];

/// The tags whose value the new header takes over.
const KEPT: [u32; 3] = [
    tags::SIG_PAYLOAD_SIZE,
    tags::SIG_LONG_PAYLOAD_SIZE,
    tags::SIG_RESERVED_SPACE,
];

/// A value of the signature header, in one of the types the new header writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Int32(u32),
    Int64(u64),
    Text(String),
    Texts(Vec<String>),
    Binary(Vec<u8>),
}

/// What the earlier signature header says.
pub(crate) enum Form {
    /// A form this crate rewrites: whether it is signed, and the entries taken over.
    Known {
        signed: bool,
        kept: Vec<(u32, Value)>,
    },
    /// A tag outside the three lists.
    Unsupported,
}

/// The one value of a kept tag, checked against its type (a count other than one is refused).
fn kept_value(header: &Header<'_>, tag: u32) -> Result<Option<Value>, Refusal> {
    let one = |count: usize| {
        if count == 1 {
            Ok(())
        } else {
            Err(Refusal::BadHeader("a size tag holds more than one value"))
        }
    };
    if tag == tags::SIG_RESERVED_SPACE {
        return Ok(header
            .binary(tag)?
            .map(|space| Value::Binary(vec![0; space.len()])));
    }
    if tag == tags::SIG_LONG_PAYLOAD_SIZE {
        return header
            .numbers64(tag, usize::MAX)?
            .map(|list| one(list.len()).map(|()| Value::Int64(list[0])))
            .transpose();
    }
    header
        .numbers(tag, usize::MAX)?
        .map(|list| one(list.len()).map(|()| Value::Int32(list[0])))
        .transpose()
}

/// Judges the earlier signature header.
pub(crate) fn judge(header: &Header<'_>) -> Result<Form, Refusal> {
    let present = header.tags();
    let known = |tag: &u32| REWRITTEN.contains(tag) || KEPT.contains(tag);
    if !present.iter().all(known) {
        return Ok(Form::Unsupported);
    }
    let signed = present.iter().any(|tag| SIGNED.contains(tag));
    let mut kept = Vec::new();
    for tag in KEPT {
        if let Some(value) = kept_value(header, tag)? {
            kept.push((tag, value));
        }
    }
    Ok(Form::Known { signed, kept })
}
