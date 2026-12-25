//! Pattern: none (test). A second gzip member, xz stream or zstd frame whose compressed size is over 64 KiB (more than any read-ahead
//! buffer) after the first one of the payload is refused with `Refusal::TrailingData`: the decoders do not read ahead into it, so the
//! count of unused bytes sees all of it.

mod common;

use common::{FILE, cpio, gzip, refused, rpm_for, xz, zstd};
use fs_format_rpm::{Limits, Refusal};

type Pack = fn(&[u8]) -> Vec<u8>;

const BIG: usize = 96 * 1024;

/// Bytes that do not compress (a seeded xorshift generator), so the packed second stream is over 64 KiB.
fn noise() -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..BIG)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

fn large_tail_is_refused(word: &str, pack: Pack) {
    let tail = pack(&noise());
    assert!(tail.len() > 64 * 1024, "{word}: tail is {}", tail.len());
    let items: [(&str, u32, &[u8]); 1] = [("./usr/bin/x", FILE, b"abc")];
    let mut bytes = pack(&cpio(&items));
    bytes.extend(&tail);
    assert_eq!(
        refused(&rpm_for(word, &items, &bytes), Limits::default()),
        Refusal::TrailingData,
        "{word}"
    );
}

#[test]
fn a_large_second_gzip_member_is_refused() {
    large_tail_is_refused("gzip", gzip);
}

#[test]
fn a_large_second_xz_stream_is_refused() {
    large_tail_is_refused("xz", xz);
}

#[test]
fn a_large_second_zstd_frame_is_refused() {
    large_tail_is_refused("zstd", zstd);
}
