//! Pattern: Guard - the signer's answer judged as ONE binary `OpenPGP` signature packet (RFC 9580 framing, section 4.2) before it goes
//! into a package; no cryptography here (whether the signature is good is the `rpm` tool's and the verifier's question).
//!
//! # Guarantees
//! 1. Exactly one packet: the packet length says the end, and the end is the end of the answer (no second packet, no trailing byte).
//! 2. Only the signature packet (tag 2), version 4 or 6, signature type 0x00 (binary document); partial lengths and the old indeterminate
//!    length are refused; at most [`MAX_SIGNATURE_PACKET`] bytes.
//! 3. The legacy slot follows the key algorithm as the `rpm` tool reads it: RSA in `RPMSIGTAG_RSA`, DSA, ECDSA and `EdDSA` in
//!    `RPMSIGTAG_DSA`, any other algorithm in no legacy slot.

use crate::tags;

/// The largest signature packet a package takes, in bytes (a security floor, not a measured default: an RSA-16384 signature is about
/// 2 KiB, a post-quantum one up to about 50 KiB).
pub const MAX_SIGNATURE_PACKET: usize = 64 * 1024;

/// The packet tag of a signature.
const SIGNATURE_TAG: u8 = 2;
/// The signature type over a binary document.
const BINARY_DOCUMENT: u8 = 0x00;

/// One signature packet as it goes into the signature header.
pub(crate) struct SignaturePacket<'a> {
    pub(crate) bytes: &'a [u8],
    /// The legacy tag of the signature header that carries the packet too (`None`: no legacy slot for this algorithm).
    pub(crate) legacy_tag: Option<u32>,
}

fn be(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0usize, |value, byte| (value << 8) | usize::from(*byte))
}

/// The packet tag, the length of the packet head and the length of the body; `None` for a framing this crate refuses.
fn framing(bytes: &[u8]) -> Option<(u8, usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    if first & 0x40 != 0 {
        let length = usize::from(*bytes.get(1)?);
        let (head, body) = match length {
            0..=191 => (2, length),
            192..=223 => (3, ((length - 192) << 8) + usize::from(*bytes.get(2)?) + 192),
            255 => (6, be(bytes.get(2..6)?)),
            _ => return None,
        };
        return Some((first & 0x3f, head, body));
    }
    let (head, body) = match first & 0x03 {
        0 => (2, be(bytes.get(1..2)?)),
        1 => (3, be(bytes.get(1..3)?)),
        2 => (5, be(bytes.get(1..5)?)),
        _ => return None,
    };
    Some(((first >> 2) & 0x0f, head, body))
}

/// The legacy slot of a public-key algorithm (RFC 9580, section 9.1).
fn legacy_tag(algorithm: u8) -> Option<u32> {
    match algorithm {
        1..=3 => Some(tags::SIG_RSA),
        17 | 19 | 22 | 27 | 28 => Some(tags::SIG_DSA),
        _ => None,
    }
}

impl<'a> SignaturePacket<'a> {
    /// The answer as one signature packet, or `None` when it is not exactly that.
    pub(crate) fn judge(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_SIGNATURE_PACKET {
            return None;
        }
        let (tag, head, body) = framing(bytes)?;
        if tag != SIGNATURE_TAG || head.checked_add(body)? != bytes.len() {
            return None;
        }
        let body = &bytes[head..];
        let (version, kind, algorithm) = (*body.first()?, *body.get(1)?, *body.get(2)?);
        if !matches!(version, 4 | 6) || kind != BINARY_DOCUMENT {
            return None;
        }
        Some(Self {
            bytes,
            legacy_tag: legacy_tag(algorithm),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature body head (version, type, algorithm, SHA-256), padded to `length` bytes.
    fn head(version: u8, kind: u8, algorithm: u8, length: usize) -> Vec<u8> {
        let mut bytes = vec![version, kind, algorithm, 8];
        bytes.resize(length, 0);
        bytes
    }

    /// A v4 binary signature body with `algorithm`, `length` bytes.
    fn body(algorithm: u8, length: usize) -> Vec<u8> {
        head(4, BINARY_DOCUMENT, algorithm, length)
    }

    #[test]
    fn every_length_form_gives_the_slot_of_its_algorithm() {
        let new_short = [vec![0xc2, 40], body(22, 40)].concat();
        let new_two = [vec![0xc2, 192, 8], body(1, 200)].concat();
        let new_five = [vec![0xc2, 255, 0, 0, 1, 0], body(19, 256)].concat();
        let old_one = [vec![0x88, 40], body(27, 40)].concat();
        let old_two = [vec![0x89, 0, 40], body(17, 40)].concat();
        let old_four = [vec![0x8a, 0, 0, 0, 40], body(28, 40)].concat();
        for (bytes, slot) in [
            (new_short, tags::SIG_DSA),
            (new_two, tags::SIG_RSA),
            (new_five, tags::SIG_DSA),
            (old_one, tags::SIG_DSA),
            (old_two, tags::SIG_DSA),
            (old_four, tags::SIG_DSA),
        ] {
            assert_eq!(
                SignaturePacket::judge(&bytes).unwrap().legacy_tag,
                Some(slot)
            );
        }
        let unknown = [vec![0xc2, 40], body(100, 40)].concat();
        assert_eq!(SignaturePacket::judge(&unknown).unwrap().legacy_tag, None);
    }

    #[test]
    fn anything_but_one_binary_signature_packet_is_refused() {
        let good = [vec![0xc2, 40], body(22, 40)].concat();
        let refused = [
            Vec::new(),
            vec![0x42, 40],
            [good.clone(), vec![0]].concat(),
            [good.clone(), good.clone()].concat(),
            good[..good.len() - 1].to_vec(),
            [vec![0xc6, 40], body(22, 40)].concat(),
            [vec![0xc2, 224], body(22, 40)].concat(),
            [vec![0x8b], body(22, 40)].concat(),
            [vec![0xc2, 40], head(3, BINARY_DOCUMENT, 22, 40)].concat(),
            [vec![0xc2, 40], head(5, BINARY_DOCUMENT, 22, 40)].concat(),
            [vec![0xc2, 40], head(4, 0x01, 22, 40)].concat(),
            [vec![0xc2, 255, 0, 1, 0, 0], body(22, 65_536)].concat(),
        ];
        for (n, bytes) in refused.iter().enumerate() {
            assert!(SignaturePacket::judge(bytes).is_none(), "case {n}");
        }
        assert!(SignaturePacket::judge(&good).is_some());
    }
}
