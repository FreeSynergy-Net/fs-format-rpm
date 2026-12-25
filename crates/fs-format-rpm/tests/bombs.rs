//! Pattern: none (test). Bombs per compression, the ratio bound, the ceiling of the limits, text and relation bounds, the stop callback.

mod common;

use std::cell::Cell;

use common::{FILE, gzip, plain, refused, rpm_gz, rpm_items, run, xz, zstd};
use fs_format_rpm::{Bound, Limits, Refusal, read};

/// A zeros bomb: one file of `size` zero bytes, packed by `pack`.
fn bomb(pack: fn(&[u8]) -> Vec<u8>, word: &str, size: usize) -> Vec<u8> {
    let content = vec![0u8; size];
    rpm_items(word, pack, &[("./z", FILE, &content)])
}

#[test]
fn a_zeros_bomb_is_refused_before_it_is_held_for_every_compression() {
    let limits = Limits {
        max_inflated: 256 * 1024,
        ..Limits::default()
    };
    for (pack, word) in [
        (gzip as fn(&[u8]) -> Vec<u8>, "gzip"),
        (xz, "xz"),
        (zstd, "zstd"),
    ] {
        let bytes = bomb(pack, word, 8 << 20);
        assert!(bytes.len() < 100_000, "{word} packs zeros small");
        assert_eq!(
            refused(&bytes, limits),
            Refusal::TooLarge(Bound::Inflated),
            "{word}"
        );
    }
}

#[test]
fn the_ratio_bound_stops_a_payload_that_inflates_far_more_than_it_weighs() {
    let limits = Limits {
        max_ratio: 50,
        ratio_from: 4096,
        ..Limits::default()
    };
    for (pack, word) in [
        (gzip as fn(&[u8]) -> Vec<u8>, "gzip"),
        (xz, "xz"),
        (zstd, "zstd"),
    ] {
        assert_eq!(
            refused(&bomb(pack, word, 4 << 20), limits),
            Refusal::TooLarge(Bound::Ratio),
            "{word}"
        );
    }
    // a small package is under `ratio_from` and is never judged by the ratio
    assert!(run(&bomb(gzip, "gzip", 2000), limits).is_ok());
}

#[test]
fn a_host_value_above_the_ceiling_is_lowered_to_it() {
    let high = Limits {
        max_header_entries: u32::MAX,
        max_header_bytes: u32::MAX,
        max_entries: usize::MAX,
        max_file_list: usize::MAX,
        max_name_len: usize::MAX,
        max_unpacked: u64::MAX,
        max_inflated: u64::MAX,
        max_ratio: u64::MAX,
        ratio_from: u64::MAX,
        max_text: usize::MAX,
        max_relations: usize::MAX,
        max_decoder_kib: u32::MAX,
    };
    assert_eq!(high.clamped(), Limits::CEILING);
    let low = Limits::default();
    assert_eq!(low.clamped(), low);
    // a count over the ceiling is refused although the host asked for more
    let mut bytes = common::lead();
    bytes.extend(common::framed(70_000, 0, &[], &[]));
    bytes.resize(bytes.len() + 70_000 * 16, 0);
    assert_eq!(
        read(&bytes, high, &|| false).unwrap_err(),
        Refusal::TooLarge(Bound::HeaderEntries)
    );
}

#[test]
fn the_text_and_relation_bounds_hold() {
    let long = "s".repeat(200);
    let tags = [
        common::Tag::Text(1000, "n"),
        common::Tag::Text(1001, "1"),
        common::Tag::Text(1002, "1"),
        common::Tag::Text(1022, "all"),
        common::Tag::Text(1004, &long),
    ];
    let bytes = common::rpm_with(&[common::Tag::Numbers(1000, &[0])], &tags, b"");
    let limits = Limits {
        max_text: 100,
        ..Limits::default()
    };
    assert_eq!(refused(&bytes, limits), Refusal::TooLarge(Bound::Text));
    let tags = [
        common::Tag::Text(1000, "n"),
        common::Tag::Text(1001, "1"),
        common::Tag::Text(1002, "1"),
        common::Tag::Text(1022, "all"),
        common::Tag::Texts(1049, &["a", "b", "c"]),
        common::Tag::Texts(1050, &["", "", ""]),
        common::Tag::Numbers(1048, &[0, 0, 0]),
    ];
    let bytes = common::rpm_with(&[common::Tag::Numbers(1000, &[0])], &tags, b"");
    let limits = Limits {
        max_relations: 2,
        ..Limits::default()
    };
    assert_eq!(refused(&bytes, limits), Refusal::TooLarge(Bound::Relations));
    assert_eq!(run(&bytes, Limits::default()).unwrap().requires.len(), 3);
}

#[test]
fn the_stop_callback_ends_the_read() {
    let bytes = rpm_gz(&[("./a", FILE, b"x")]);
    assert_eq!(
        read(&bytes, Limits::default(), &|| true).unwrap_err(),
        Refusal::Cancelled
    );
    // stopped after the first questions: the decoder asks on every read
    let asked = Cell::new(0);
    let later = || {
        asked.set(asked.get() + 1);
        asked.get() > 2
    };
    assert_eq!(
        read(&bytes, Limits::default(), &later).unwrap_err(),
        Refusal::Cancelled
    );
    assert!(read(&bytes, Limits::default(), &|| false).is_ok());
    let _ = plain(b"");
}
