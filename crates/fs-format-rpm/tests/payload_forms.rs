//! Pattern: none (test). The payload forms: every compression reads, the words the reader does not take, a bad cpio.

mod common;

use common::{FILE, cpio, gzip, newc, plain, refused, rpm, rpm_for, run, xz, zstd};
use fs_format_rpm::{Limits, Refusal};

fn items() -> Vec<(&'static str, u32, &'static [u8])> {
    vec![
        ("./usr/bin/tool", FILE, &b"abc"[..]),
        ("./usr/share/doc", 0o040_755, b""),
    ]
}

#[test]
fn every_compression_reads() {
    let raw = cpio(&items());
    for (word, packed) in [
        ("gzip", gzip(&raw)),
        ("", gzip(&raw)),
        ("xz", xz(&raw)),
        ("zstd", zstd(&raw)),
        ("identity", plain(&raw)),
    ] {
        let reading = run(&rpm_for(word, &items(), &packed), Limits::default()).unwrap();
        let names: Vec<_> = reading.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["usr/bin/tool", "usr/share/doc"], "{word:?}");
        assert_eq!(reading.entries[0].size, 3);
        assert_eq!(reading.payload.format, "cpio");
        assert_eq!(
            reading.payload.compression,
            if word.is_empty() { "gzip" } else { word }
        );
    }
}

#[test]
fn a_compression_or_format_the_reader_does_not_take_is_refused_by_name() {
    let packed = gzip(&cpio(&items()));
    for word in ["bzip2", "lzma", "zstd:long", "gz"] {
        assert!(matches!(
            refused(&rpm(word, &packed), Limits::default()),
            Refusal::Unsupported(_)
        ));
    }
}

#[test]
fn a_stripped_cpio_and_a_bad_cpio_are_refused() {
    let mut stripped = b"07070X00000000".to_vec();
    stripped.extend([0, 0]);
    assert!(matches!(
        refused(&rpm("gzip", &gzip(&stripped)), Limits::default()),
        Refusal::Unsupported(_)
    ));
    let mut garbage = cpio(&items());
    garbage[3] = b'Z';
    let mut bad_hex = cpio(&items());
    bad_hex[6 + 8 + 2] = b'G';
    let mut no_nul = newc("./x", FILE, b"");
    no_nul[6 + 8 * 11..6 + 8 * 12].copy_from_slice(b"00000003");
    for raw in [garbage, bad_hex, no_nul] {
        assert!(matches!(
            refused(&rpm("gzip", &gzip(&raw)), Limits::default()),
            Refusal::BadPayload(_)
        ));
    }
}

#[test]
fn a_payload_without_the_trailer_or_cut_inside_an_entry_is_refused() {
    let raw = cpio(&items());
    for cut in [raw.len() - 1, raw.len() - 110, 60, 1, 0] {
        let result = run(
            &rpm_for("identity", &items(), &raw[..cut]),
            Limits::default(),
        );
        if cut == 0 {
            // no payload at all, and the header lists files that are not ghosts
            assert!(matches!(result, Err(Refusal::Mismatch(_))));
        } else {
            assert!(matches!(result, Err(Refusal::BadPayload(_))), "cut {cut}");
        }
    }
    let mut no_trailer = Vec::new();
    for (name, mode, data) in items() {
        no_trailer.extend(newc(name, mode, data));
    }
    assert!(matches!(
        refused(
            &rpm_for("identity", &items(), &no_trailer),
            Limits::default()
        ),
        Refusal::BadPayload(_)
    ));
}

#[test]
fn a_broken_compressed_stream_is_refused() {
    for word in ["gzip", "xz", "zstd"] {
        assert!(matches!(
            refused(&rpm(word, &[7u8; 100]), Limits::default()),
            Refusal::BadPayload(_)
        ));
    }
}

#[test]
fn a_payload_format_other_than_cpio_is_refused() {
    let tags = [
        common::Tag::Text(1000, "n"),
        common::Tag::Text(1001, "1"),
        common::Tag::Text(1002, "1"),
        common::Tag::Text(1022, "all"),
        common::Tag::Text(1124, "xar"),
    ];
    let bytes = common::rpm_with(&[common::Tag::Numbers(1000, &[0])], &tags, b"");
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::Unsupported(_)
    ));
}
