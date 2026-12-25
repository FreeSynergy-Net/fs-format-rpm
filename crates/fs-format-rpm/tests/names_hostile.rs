//! Pattern: none (test). Hostile names: absolute, `..`, NUL, control and format characters, duplicates, links and special entries.

mod common;

use common::{DIRECTORY, FILE, SYMLINK, refused, rpm_gz, run};
use fs_format_rpm::{EntryKind, Limits, Refusal};

#[test]
fn absolute_and_dotdot_names_are_refused() {
    for name in ["/etc/passwd", "./usr/../../etc/x", "../x", "a/../../b", "/"] {
        assert_eq!(
            refused(&rpm_gz(&[(name, FILE, b"")]), Limits::default()),
            Refusal::LeavesDirectory,
            "{name}"
        );
    }
}

#[test]
fn nul_control_and_format_characters_in_a_name_are_refused() {
    for name in [
        "a\0b",
        "a\nb",
        "a\u{1b}[0m",
        "a\u{202e}b",
        "a\u{200b}b",
        "a\u{feff}b",
    ] {
        assert_eq!(
            refused(&rpm_gz(&[(name, FILE, b"")]), Limits::default()),
            Refusal::BadName,
            "{name:?}"
        );
    }
}

/// Pins today's behaviour: the cpio name field's own NUL terminator is removed first; a NUL before it is the END of the name proper and is
/// refused as bad text (the tar.gz reader would drop it and accept the name; a card in the CHECKLIST).
#[test]
fn a_nul_at_the_end_of_a_name_is_refused_after_the_cpio_terminator_is_removed() {
    for name in ["a/b\0", "./usr/bin/x\0\0"] {
        assert_eq!(
            refused(&rpm_gz(&[(name, FILE, b"")]), Limits::default()),
            Refusal::BadName,
            "{name:?}"
        );
    }
}

#[test]
fn duplicate_entries_and_a_path_below_a_file_are_refused() {
    for items in [
        vec![("./a", FILE, &b"1"[..]), ("./a", FILE, b"2")],
        vec![("./a", FILE, b"1"), ("a", FILE, b"2")],
        vec![("./a", FILE, b"1"), ("./a/b", FILE, b"2")],
        vec![("./d", DIRECTORY, b""), ("./d/", DIRECTORY, b"")],
    ] {
        assert_eq!(
            refused(&rpm_gz(&items), Limits::default()),
            Refusal::Duplicate
        );
    }
}

#[test]
fn paths_that_differ_only_in_case_are_two_paths() {
    let items = [("./a/X.h", FILE, &b""[..]), ("./a/x.h", FILE, b"")];
    assert_eq!(
        run(&rpm_gz(&items), Limits::default())
            .unwrap()
            .entries
            .len(),
        2
    );
}

#[test]
fn links_and_special_entries_are_listed_and_a_climbing_target_is_marked() {
    let items = [
        ("./usr", DIRECTORY, &b""[..]),
        ("./usr/bin", DIRECTORY, b""),
        ("./usr/bin/inside", SYMLINK, b"../lib/x"),
        ("./usr/bin/up", SYMLINK, b"../../../etc/shadow"),
        ("./usr/bin/absolute", SYMLINK, b"/etc/passwd"),
        ("./usr/bin/same", SYMLINK, b"./a/../b"),
        ("./dev/null", 0o020_666, b""),
        ("./run/pipe", 0o010_644, b""),
    ];
    let reading = run(&rpm_gz(&items), Limits::default()).unwrap();
    let find = |name: &str| reading.entries.iter().find(|e| e.name == name).unwrap();
    for (name, target, leaves) in [
        ("usr/bin/inside", "../lib/x", false),
        ("usr/bin/up", "../../../etc/shadow", true),
        ("usr/bin/absolute", "/etc/passwd", true),
        ("usr/bin/same", "./a/../b", false),
    ] {
        let entry = find(name);
        assert_eq!(entry.kind, EntryKind::Symlink);
        assert_eq!(entry.link_target.as_deref(), Some(target));
        assert_eq!(entry.leaves_root, leaves, "{name}");
    }
    assert_eq!(find("dev/null").kind, EntryKind::Special);
    assert_eq!(find("run/pipe").kind, EntryKind::Special);
    assert_eq!(find("usr/bin").kind, EntryKind::Directory);
}

#[test]
fn a_link_target_with_a_hostile_character_is_refused_and_an_empty_one_too() {
    assert_eq!(
        refused(&rpm_gz(&[("./l", SYMLINK, b"a\nb")]), Limits::default()),
        Refusal::BadName
    );
    assert!(matches!(
        refused(&rpm_gz(&[("./l", SYMLINK, b"")]), Limits::default()),
        Refusal::BadPayload(_)
    ));
}

#[test]
fn modes_are_given_as_the_archive_says_them() {
    let reading = run(
        &rpm_gz(&[("./su", 0o104_755, b"x"), ("./sticky", 0o041_777, b"")]),
        Limits::default(),
    )
    .unwrap();
    assert_eq!(reading.entries[0].mode, 0o4755);
    assert_eq!(reading.entries[1].mode, 0o1777);
}
