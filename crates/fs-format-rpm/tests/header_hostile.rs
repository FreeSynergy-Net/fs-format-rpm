//! Pattern: none (test). The lead and the two headers: truncation, magic, counts and sizes past the end of the file or over the bounds,
//! the padding of the signature header, a value that points outside the data.

mod common;

use common::{Tag, cpio, framed, gzip, header, lead, refused, rpm, rpm_gz, rpm_with, run};
use fs_format_rpm::{Bound, Limits, Refusal};

fn good() -> Vec<u8> {
    rpm_gz(&[("./a", common::FILE, b"x")])
}

#[test]
fn a_package_cut_inside_the_lead_is_refused_at_every_length() {
    let bytes = good();
    for length in [0, 1, 4, 50, 95] {
        assert!(matches!(
            refused(&bytes[..length], Limits::default()),
            Refusal::BadLead(_)
        ));
    }
}

#[test]
fn a_wrong_magic_or_lead_is_refused() {
    for (at, value) in [(0, 0x00), (3, 0xdc), (4, 9), (7, 7), (79, 0)] {
        let mut bytes = good();
        bytes[at] = value;
        assert!(
            matches!(refused(&bytes, Limits::default()), Refusal::BadLead(_)),
            "byte {at}"
        );
    }
    let mut bytes = good();
    bytes[96] = 0;
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn a_header_that_claims_four_billion_entries_is_refused_before_anything_is_read() {
    // the sizes alone say the file is far too short (68 GB of index), nothing is allocated for them
    for count in [u32::MAX, 1 << 24] {
        let mut bytes = lead();
        bytes.extend(framed(count, 0, &[], &[]));
        assert!(matches!(
            refused(&bytes, Limits::default()),
            Refusal::BadHeader(_)
        ));
    }
    // a file that is long enough for its count still meets the bound
    let mut bytes = lead();
    bytes.extend(framed(1000, 0, &vec![0u8; 16_000], &[]));
    let limits = Limits {
        max_header_entries: 100,
        ..Limits::default()
    };
    assert_eq!(
        refused(&bytes, limits),
        Refusal::TooLarge(Bound::HeaderEntries)
    );
}

#[test]
fn a_header_data_size_past_the_end_of_the_file_is_refused() {
    for size in [u32::MAX, 1 << 30, 100] {
        let mut bytes = lead();
        bytes.extend(framed(0, size, &[], &[0; 10]));
        assert!(matches!(
            refused(&bytes, Limits::default()),
            Refusal::BadHeader(_)
        ));
    }
}

#[test]
fn a_header_data_size_over_the_bound_is_refused() {
    let mut bytes = lead();
    bytes.extend(framed(0, 5000, &[], &[0; 5000]));
    let limits = Limits {
        max_header_bytes: 4096,
        ..Limits::default()
    };
    assert_eq!(
        refused(&bytes, limits),
        Refusal::TooLarge(Bound::HeaderBytes)
    );
}

#[test]
fn the_signature_header_is_padded_to_eight_bytes_and_a_cut_padding_is_refused() {
    // a signature header of one string tag of 3 bytes: 16 + 16 + 3 = 35, padded to 40
    let sig = [Tag::Text(1234, "ab")];
    let tags = [
        Tag::Text(1000, "n"),
        Tag::Text(1001, "1"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "all"),
    ];
    let bytes = rpm_with(&sig, &tags, &gzip(&cpio(&[])));
    assert!(run(&bytes, Limits::default()).is_ok());
    let mut cut = lead();
    cut.extend(header(&sig));
    assert_eq!(cut.len() % 8, 3);
    assert!(matches!(
        refused(&cut, Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn a_value_that_points_outside_the_data_or_has_the_wrong_type_is_refused() {
    // an index entry of type string with an offset past the data, and a number tag read as a string
    for entry in [
        [1000u32, 6, 99, 1],
        [1000, 4, 0, 1],
        [1000, 8, 0, 5],
        [1000, 6, 0, 2],
        [1000, 42, 0, 1],
    ] {
        let index: Vec<u8> = entry.iter().flat_map(|n| n.to_be_bytes()).collect();
        let mut bytes = lead();
        bytes.extend(framed(0, 0, &[], &[]));
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes.extend(framed(1, 4, &index, b"ab\0\0"));
        let refusal = refused(&bytes, Limits::default());
        assert!(
            matches!(
                refusal,
                Refusal::BadHeader(_) | Refusal::TooLarge(Bound::Text)
            ),
            "{entry:?}: {refusal}"
        );
    }
}

#[test]
fn a_package_without_its_name_is_refused_and_empty_text_is_not_a_name() {
    let tags = [
        Tag::Text(1001, "1"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "all"),
    ];
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader(_)
    ));
    let tags = [
        Tag::Text(1000, ""),
        Tag::Text(1001, "1"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "all"),
    ];
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn a_package_without_a_payload_is_a_package_without_files() {
    let reading = run(&rpm("gzip", b""), Limits::default()).unwrap();
    assert_eq!(reading.entries, []);
    assert_eq!(reading.package.name, "fs-thing");
}

#[test]
fn a_tag_of_an_unknown_type_is_refused_even_when_nobody_reads_the_tag() {
    // tag 9999 is read by nothing, so only the check of the index itself can refuse it; type 10 does not exist
    let index: Vec<u8> = [9999u32, 10, 0, 1]
        .iter()
        .flat_map(|n| n.to_be_bytes())
        .collect();
    let mut bytes = lead();
    bytes.extend(framed(0, 0, &[], &[]));
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    bytes.extend(framed(1, 4, &index, b"ab\0\0"));
    assert_eq!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader("an index entry has an unknown type")
    );
}
