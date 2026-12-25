//! Pattern: none (test). The bounds of the payload: entries, unpacked bytes, names, link targets.

mod common;

use common::{FILE, gzip, newc, refused, rpm, rpm_gz, run};
use fs_format_rpm::{Bound, Limits, Refusal};

#[test]
fn more_entries_than_the_bound_are_refused() {
    let limits = Limits {
        max_entries: 3,
        ..Limits::default()
    };
    let names: Vec<String> = (0..4).map(|n| format!("./f{n}")).collect();
    let items: Vec<_> = names.iter().map(|n| (n.as_str(), FILE, &b""[..])).collect();
    assert_eq!(
        refused(&rpm_gz(&items), limits),
        Refusal::TooLarge(Bound::Entries)
    );
    assert!(run(&rpm_gz(&items[..3]), limits).is_ok());
}

#[test]
fn the_unpacked_bytes_are_counted_from_the_sizes_in_the_headers() {
    let limits = Limits {
        max_unpacked: 1000,
        ..Limits::default()
    };
    let two = rpm_gz(&[("./a", FILE, &[0u8; 600]), ("./b", FILE, &[0u8; 600])]);
    assert_eq!(refused(&two, limits), Refusal::TooLarge(Bound::Unpacked));
}

#[test]
fn a_size_field_of_four_gigabytes_is_refused_without_reading_it() {
    let mut raw = newc("./big", FILE, b"");
    raw[6 + 8 * 6..6 + 8 * 7].copy_from_slice(b"FFFFFFFF");
    let bytes = rpm("gzip", &gzip(&raw));
    let limits = Limits {
        max_unpacked: 1 << 20,
        ..Limits::default()
    };
    assert_eq!(refused(&bytes, limits), Refusal::TooLarge(Bound::Unpacked));
    // under the default the size is allowed, and the payload then ends inside the entry
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadPayload(_)
    ));
}

#[test]
fn a_name_of_the_longest_length_passes_and_one_more_is_refused() {
    let limits = Limits {
        max_name_len: 200,
        ..Limits::default()
    };
    let ok = format!("./{}", "a".repeat(198));
    assert!(run(&rpm_gz(&[(ok.as_str(), FILE, b"")]), limits).is_ok());
    let bad = format!("./{}", "a".repeat(199));
    assert_eq!(
        refused(&rpm_gz(&[(bad.as_str(), FILE, b"")]), limits),
        Refusal::TooLarge(Bound::NameLen)
    );
    // a name field that claims a gigabyte is never read
    let mut raw = newc("./x", FILE, b"");
    raw[6 + 8 * 11..6 + 8 * 12].copy_from_slice(b"40000000");
    assert_eq!(
        refused(&rpm("gzip", &gzip(&raw)), limits),
        Refusal::TooLarge(Bound::NameLen)
    );
}

#[test]
fn a_link_target_over_the_name_bound_is_refused() {
    let limits = Limits {
        max_name_len: 50,
        ..Limits::default()
    };
    let target = "t".repeat(51);
    assert_eq!(
        refused(
            &rpm_gz(&[("./l", common::SYMLINK, target.as_bytes())]),
            limits
        ),
        Refusal::TooLarge(Bound::NameLen)
    );
}
