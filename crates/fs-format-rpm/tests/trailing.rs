//! Pattern: none (test). Compressed bytes left after the first gzip member, xz stream or zstd frame of the payload are refused (the
//! `rpm` tool reads them all); so is a non-zero byte after the cpio trailer, and a cpio without a trailer.

mod common;

use common::{FILE, cpio, gzip, newc, plain, refused, rpm_for, run, xz, zstd};
use fs_format_rpm::{Limits, Refusal};

type Pack = fn(&[u8]) -> Vec<u8>;

const PACKS: [(&str, Pack); 3] = [("gzip", gzip), ("xz", xz), ("zstd", zstd)];

const ITEMS: [(&str, u32, &[u8]); 1] = [("./usr/bin/x", FILE, b"abc")];

fn raw() -> Vec<u8> {
    cpio(&ITEMS)
}

/// A package whose header lists the one file of [`ITEMS`] and whose payload is `payload`.
fn rpm(word: &str, payload: &[u8]) -> Vec<u8> {
    rpm_for(word, &ITEMS, payload)
}

#[test]
fn a_normal_payload_of_every_compression_still_reads() {
    for (word, pack) in PACKS {
        let reading = run(&rpm(word, &pack(&raw())), Limits::default()).expect(word);
        assert_eq!(reading.entries.len(), 1, "{word}");
    }
}

#[test]
fn a_second_member_stream_or_frame_after_the_payload_is_refused() {
    let more = cpio(&[("./usr/bin/hidden", FILE, b"x")]);
    for (word, pack) in PACKS {
        let bytes = [pack(&raw()), pack(&more)].concat();
        assert_eq!(
            refused(&rpm(word, &bytes), Limits::default()),
            Refusal::TrailingData,
            "{word}"
        );
    }
}

#[test]
fn one_garbage_byte_after_the_payload_is_refused() {
    for (word, pack) in PACKS {
        for garbage in [0u8, 0x41] {
            let mut bytes = pack(&raw());
            bytes.push(garbage);
            assert_eq!(
                refused(&rpm(word, &bytes), Limits::default()),
                Refusal::TrailingData,
                "{word} {garbage}"
            );
        }
    }
}

#[test]
fn zero_padding_after_the_trailer_is_accepted_and_any_other_byte_is_refused() {
    let mut bytes = raw();
    bytes.extend([0u8; 600]);
    assert!(run(&rpm("identity", &bytes), Limits::default()).is_ok());
    for (word, pack) in [("identity", plain as Pack), ("gzip", gzip)] {
        let mut more = raw();
        more.extend([0u8; 3]);
        more.push(9);
        assert!(
            matches!(
                refused(&rpm(word, &pack(&more)), Limits::default()),
                Refusal::BadPayload(_)
            ),
            "{word}"
        );
    }
    let mut more = plain(&raw());
    more.push(1);
    assert!(matches!(
        refused(&rpm("identity", &more), Limits::default()),
        Refusal::BadPayload(_)
    ));
}

#[test]
fn a_cpio_that_ends_without_the_trailer_is_refused_in_every_compression() {
    let no_trailer = newc("./usr/bin/x", FILE, b"abc");
    for (word, pack) in [
        ("identity", plain as Pack),
        ("gzip", gzip),
        ("xz", xz),
        ("zstd", zstd),
    ] {
        assert!(
            matches!(
                refused(&rpm(word, &pack(&no_trailer)), Limits::default()),
                Refusal::BadPayload(_)
            ),
            "{word}"
        );
    }
}

#[test]
fn zero_bytes_in_place_of_the_trailer_are_not_a_trailer() {
    // the last entry, then only zeros: no `TRAILER!!!` entry, so the payload is cut, whatever follows
    let mut bytes = newc("./usr/bin/x", FILE, b"abc");
    bytes.extend([0u8; 600]);
    for (word, pack) in [("identity", plain as Pack), ("gzip", gzip)] {
        assert!(
            matches!(
                refused(&rpm(word, &pack(&bytes)), Limits::default()),
                Refusal::BadPayload(why) if why.contains("bad magic")
            ),
            "{word}"
        );
    }
}
