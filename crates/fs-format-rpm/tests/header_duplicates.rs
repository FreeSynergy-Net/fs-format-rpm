//! Pattern: none (test). A tag named twice in the signature header or in the main header is refused, so the reading can never differ from
//! what the rpm tool installs; different tags still read; the full count of entries is judged fast.

mod common;

use std::time::{Duration, Instant};

use common::{FILE, Files, Tag, refused, rpm_tagged, rpm_with, run};
use fs_format_rpm::{Limits, Refusal};

const TWICE: Refusal = Refusal::BadHeader("a tag is named twice in the header");

fn identity() -> Vec<Tag<'static>> {
    vec![
        Tag::Text(1000, "fs-thing"),
        Tag::Text(1001, "1.0"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "noarch"),
    ]
}

#[test]
fn a_second_file_modes_tag_is_refused_not_read_as_the_first() {
    let files = Files::of(&[("./a", FILE, b"x")]);
    let second = [0o104_755];
    let bytes = rpm_tagged("", &[Tag::Numbers16(1030, &second)], &files, b"");
    assert_eq!(refused(&bytes, Limits::default()), TWICE);
}

#[test]
fn a_second_name_is_refused() {
    let mut tags = identity();
    tags.push(Tag::Text(1000, "fs-other"));
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert_eq!(refused(&bytes, Limits::default()), TWICE);
}

#[test]
fn a_tag_twice_with_equal_values_is_still_refused() {
    let mut tags = identity();
    tags.push(Tag::Text(1000, "fs-thing"));
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert_eq!(refused(&bytes, Limits::default()), TWICE);
}

#[test]
fn a_tag_twice_in_the_signature_header_is_refused() {
    let signature = [Tag::Numbers(1000, &[0]), Tag::Numbers(1000, &[0])];
    let bytes = rpm_with(&signature, &identity(), b"");
    assert_eq!(refused(&bytes, Limits::default()), TWICE);
}

#[test]
fn a_package_of_different_tags_reads() {
    let mut tags = identity();
    tags.push(Tag::Text(1005, "a summary"));
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert!(run(&bytes, Limits::default()).is_ok());
}

#[test]
fn the_full_count_of_entries_is_judged_fast_and_a_duplicate_at_the_end_is_found() {
    let zero = [0u32];
    let mut tags = identity();
    tags.extend((0..65_531).map(|n| Tag::Numbers(20_000 + n, &zero)));
    assert_eq!(tags.len(), 65_535);
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    let started = Instant::now();
    assert!(run(&bytes, Limits::CEILING).is_ok());
    tags.pop();
    tags.push(Tag::Numbers(20_000, &zero));
    let bytes = rpm_with(&[Tag::Numbers(1000, &[0])], &tags, b"");
    assert_eq!(refused(&bytes, Limits::CEILING), TWICE);
    assert!(started.elapsed() < Duration::from_secs(5));
}
