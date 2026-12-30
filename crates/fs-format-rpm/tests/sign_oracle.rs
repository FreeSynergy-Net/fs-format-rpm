//! Pattern: Arrange-Act-Assert - the hand-made signature header proven by the ORACLE, the `rpm` tool's own `rpmkeys` (private root,
//! `LC_ALL=C`): a signed package says `digests signatures OK` and `Header OpenPGP ... OK`, `Header SHA256 digest: OK`, `Payload SHA256
//! digest: OK`; another key, a changed payload byte and a changed header text are refused; a re-signed package verifies with the new
//! key only and holds one signature.
//!
//! Mutants these rows kill (each named so a mutation round can aim at it):
//! 1. the region digest taken from other bytes than the header region (the whole input, the payload): `Header SHA256 digest` fails and
//!    `signed_sha256` differs from the region the signer saw;
//! 2. the region trailer pointing elsewhere, an entry not aligned to its type, the index not sorted, the padding to 8 bytes missing:
//!    the oracle cannot read the signature header;
//! 3. `SIZE` counting only the header or the payload: `rpmkeys` refuses the size;
//! 4. resign not dropping the earlier signature (two `OPENPGP` strings, or the old legacy slot kept): the old key still verifies, or the
//!    count of signatures is two;
//! 5. skipping the oracle (a missing `rpmkeys` treated as a pass): the support asserts the tool is there.
// The rpm tool (`rpmkeys`) is the oracle and exists on Linux only: on every other system these rows are not built and
// `sign_oracle_skip.rs` names the skip (a missing `rpmkeys` on Linux still FAILS the row, never a silent pass).
#![cfg(target_os = "linux")]

mod signing;

use std::fmt::Write;

use fs_format_rpm::{Limits, SignAsk, read, sign_package};
use sha2::{Digest, Sha256};
use signing::{ASK, Oracle, SUMMARY, TestSigner, replaced, unsigned};

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, octet| {
            let _ = write!(text, "{octet:02x}");
            text
        })
}

/// The tags of the signature header of `bytes` (this crate's own reader).
fn signature_tags(bytes: &[u8]) -> Vec<u32> {
    read(bytes, Limits::default(), &|| false)
        .unwrap()
        .signature
        .tags
}

/// The count of the `OPENPGP` entry (278) of the signature header of `bytes` (read by hand: the head is at byte 96 after the lead).
fn openpgp_count(bytes: &[u8]) -> u32 {
    let word = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    let entries = word(96 + 8) as usize;
    (0..entries)
        .map(|n| 96 + 16 + n * 16)
        .find(|&at| word(at) == 278)
        .map_or(0, |at| word(at + 12))
}

#[test]
fn a_signed_package_passes_the_rpm_tool() {
    let signer = TestSigner::new("Signing Row <row@example.invalid>");
    let input = unsigned();
    let package = sign_package(&input, &signer, &ASK).unwrap();
    let oracle = Oracle::trusting("good", &[signer.public()]);
    oracle.accepts("signed", &package.bytes);
    let region = signer.region.borrow().clone();
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(package.signed_sha256, hex(&Sha256::digest(&region)));
    // the region is the header exactly as stored in the input and in the output
    let at = |haystack: &[u8]| haystack.windows(region.len()).position(|w| w == region);
    assert!(at(&input).is_some() && at(&package.bytes).is_some());
    assert!(
        package.bytes.ends_with(&input[at(&input).unwrap()..]),
        "header and payload are copied unchanged"
    );
    assert_eq!(
        package.bytes[..96],
        input[..96],
        "the lead is copied unchanged"
    );
    let reading = read(&package.bytes, Limits::default(), &|| false).unwrap();
    assert_eq!(
        reading.signature.header_sha256.as_deref(),
        Some(package.signed_sha256.as_str())
    );
    let content = input.len() - at(&input).unwrap();
    assert_eq!(reading.signature.size, Some(content as u64));
    assert_eq!(openpgp_count(&package.bytes), 1);
    assert_eq!(
        reading.signature.tags,
        vec![62, 267, 269, 273, 278, 1000, 1008],
        "region, DSA slot of EdDSA, SHA1, SHA256, OPENPGP, SIZE, the reserved space kept"
    );
    let (_, text) = oracle.check("unsigned", &input);
    assert!(
        !text.contains("signatures OK"),
        "the input stays unsigned: {text}"
    );
}

#[test]
fn another_key_a_changed_payload_and_a_changed_header_are_refused() {
    let signer = TestSigner::new("Signing Row <row@example.invalid>");
    let package = sign_package(&unsigned(), &signer, &ASK).unwrap().bytes;
    let other = TestSigner::new("Other Row <other@example.invalid>");
    let wrong_key = Oracle::trusting("wrong-key", &[other.public()]);
    let text = wrong_key.refuses("signed", &package);
    assert!(text.contains("NOKEY"), "{text}");
    let oracle = Oracle::trusting("tamper", &[signer.public()]);
    let mut payload = package.clone();
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    oracle.refuses("payload", &payload);
    let changed = SUMMARY.replace("small", "smalL");
    let header = replaced(&package, SUMMARY.as_bytes(), changed.as_bytes());
    oracle.refuses("header", &header);
    oracle.accepts("signed", &package);
}

#[test]
fn a_re_signed_package_holds_only_the_new_signature() {
    let first = TestSigner::new("First Row <first@example.invalid>");
    let once = sign_package(&unsigned(), &first, &ASK).unwrap();
    let second = TestSigner::new("Second Row <second@example.invalid>");
    let again = SignAsk {
        resign: true,
        ..ASK
    };
    let twice = sign_package(&once.bytes, &second, &again).unwrap();
    assert_eq!(
        twice.signed_sha256, once.signed_sha256,
        "the same header region"
    );
    Oracle::trusting("resign-new", &[second.public()]).accepts("twice", &twice.bytes);
    let old = Oracle::trusting("resign-old", &[first.public()]);
    old.accepts("once", &once.bytes);
    let text = old.refuses("twice", &twice.bytes);
    assert!(
        text.contains("NOKEY"),
        "the earlier signature is gone: {text}"
    );
    assert_eq!(signature_tags(&twice.bytes), signature_tags(&once.bytes));
    assert_eq!(
        openpgp_count(&twice.bytes),
        1,
        "one OPENPGP string, not two"
    );
}
