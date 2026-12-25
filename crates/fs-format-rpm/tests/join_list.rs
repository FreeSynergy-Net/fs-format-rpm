//! Pattern: none (test). The header file list itself: arrays of unequal lengths, the count bound, paths given twice, ghosts below files,
//! digests and the order of the entries.

mod common;

use common::{DIRECTORY, FILE, Files, cpio, gzip, plain, refused, rpm_listed, run};
use fs_format_rpm::{Limits, Refusal};

const GHOST: u32 = 1 << 6;
type Items<'a> = [(&'a str, u32, &'a [u8])];

fn built(files: &Files, payload: &Items) -> Vec<u8> {
    rpm_listed("gzip", files, &gzip(&cpio(payload)))
}

#[test]
fn arrays_of_the_file_list_with_unequal_lengths_are_refused() {
    let items: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./b", FILE, b"y")];
    let cuts: [fn(&mut Files); 8] = [
        |f| {
            f.owners.pop();
        },
        |f| {
            f.groups.pop();
        },
        |f| {
            f.caps.pop();
        },
        |f| {
            f.links.pop();
        },
        |f| {
            f.flags.pop();
        },
        |f| {
            f.digests.pop();
        },
        |f| {
            f.modes.pop();
        },
        |f| {
            f.sizes.pop();
        },
    ];
    for (n, cut) in cuts.iter().enumerate() {
        let mut files = Files::of(&items);
        cut(&mut files);
        assert!(
            matches!(refused(&built(&files, &items), Limits::default()), Refusal::BadHeader(why) if why.contains("differ in length")),
            "array {n}"
        );
    }
    let mut files = Files::of(&items);
    files.indexes.pop();
    assert!(matches!(
        refused(&built(&files, &items), Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn more_names_in_the_header_list_than_the_bound_are_refused() {
    let names: Vec<String> = (0..4).map(|n| format!("./f{n}")).collect();
    let items: Vec<_> = names.iter().map(|n| (n.as_str(), FILE, &b""[..])).collect();
    let bytes = built(&Files::of(&items), &items);
    let limits = Limits {
        max_file_list: 3,
        ..Limits::default()
    };
    assert_eq!(
        refused(&bytes, limits),
        Refusal::TooLarge(fs_format_rpm::Bound::FileList)
    );
    assert!(
        run(
            &bytes,
            Limits {
                max_file_list: 4,
                ..limits
            }
        )
        .is_ok()
    );
}

#[test]
fn a_path_given_twice_in_the_header_is_refused() {
    let items: [(&str, u32, &[u8]); 2] = [("./a/b", FILE, b""), ("./a//b", FILE, b"")];
    assert_eq!(
        refused(&built(&Files::of(&items), &items), Limits::default()),
        Refusal::Duplicate
    );
    // names that differ in case are two paths
    let items: [(&str, u32, &[u8]); 2] = [("./a", FILE, b""), ("./A", FILE, b"")];
    assert!(run(&built(&Files::of(&items), &items), Limits::default()).is_ok());
}

#[test]
fn a_ghost_that_lies_below_a_file_is_refused_and_a_ghost_never_blocks_a_path() {
    let listed: [(&str, u32, &[u8]); 2] = [("./a", FILE, b""), ("./a/b", FILE, b"")];
    let mut files = Files::of(&listed);
    files.flags[1] = GHOST;
    assert_eq!(
        refused(&built(&files, &listed[..1]), Limits::default()),
        Refusal::Duplicate
    );
    // a ghost with the mode of a file, and a path below it in the payload: real packages do this (`filesystem` lists ghost folders so)
    let mut files = Files::of(&listed);
    files.flags[0] = GHOST;
    let reading = run(&built(&files, &listed[1..]), Limits::default()).unwrap();
    assert_eq!(reading.entries.len(), 2);
}

#[test]
fn the_digest_and_the_algorithm_come_from_the_header_and_only_for_files() {
    let items: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./d", DIRECTORY, b"")];
    let mut files = Files::of(&items);
    files.digests = vec!["AB12".into(), "ff".into()];
    let reading = run(&built(&files, &items), Limits::default()).unwrap();
    assert_eq!(reading.entries[0].digest.as_deref(), Some("ab12"));
    assert_eq!(reading.entries[1].digest, None);
    files.digests[0] = "not hex".into();
    assert!(matches!(
        refused(&built(&files, &items), Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn the_entries_come_in_the_order_of_the_header() {
    let items: [(&str, u32, &[u8]); 3] =
        [("./c", FILE, b""), ("./a", FILE, b""), ("./b", FILE, b"")];
    let files = Files::of(&items);
    let bytes = rpm_listed(
        "identity",
        &files,
        &plain(&cpio(&[items[2], items[0], items[1]])),
    );
    let reading = run(&bytes, Limits::default()).unwrap();
    let names: Vec<_> = reading.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["c", "a", "b"]);
}

#[test]
fn a_base_name_without_a_directory_index_is_refused_even_when_the_other_arrays_agree() {
    let items: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./b", FILE, b"y")];
    let mut files = Files::of(&items);
    files.indexes.pop();
    // every other array has one value too: only the count of the indexes against the base names tells
    files.sizes.pop();
    files.modes.pop();
    files.flags.pop();
    for list in [
        &mut files.links,
        &mut files.digests,
        &mut files.owners,
        &mut files.groups,
        &mut files.caps,
    ] {
        list.pop();
    }
    assert!(matches!(
        refused(&built(&files, &items[..1]), Limits::default()),
        Refusal::BadHeader(why) if why.contains("differ in length")
    ));
}

#[test]
fn the_header_list_is_judged_against_the_bound_of_entries_even_with_ghosts() {
    let items: [(&str, u32, &[u8]); 4] = [
        ("./a", FILE, b"x"),
        ("./b", FILE, b""),
        ("./c", FILE, b""),
        ("./d", FILE, b""),
    ];
    let mut files = Files::of(&items);
    files.flags = vec![0, GHOST, GHOST, GHOST];
    let limits = Limits {
        max_entries: 3,
        ..Limits::default()
    };
    // one file in the payload (inside the bound), four in the header list (over it)
    assert_eq!(
        refused(&built(&files, &items[..1]), limits),
        Refusal::TooLarge(fs_format_rpm::Bound::Entries)
    );
}
