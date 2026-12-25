//! Pattern: none (test). Links in a cpio archive: a hard link is an entry with a link count over 1 whose data sits on the last name, so it
//! names nothing outside the archive and is a plain entry; a symbolic link target is the entry data and is NOT judged by the reader (it is
//! listed with the `leaves_root` mark). A file or link may not take the path of a folder part that earlier entries lie below, and an entry
//! may not lie below an earlier file or link.

mod common;

use common::{DIRECTORY, FILE, SYMLINK, gzip, newc_linked, refused, rpm, rpm_for, rpm_gz, run};
use fs_format_rpm::{EntryKind, Limits, Refusal};

#[test]
fn the_names_of_a_hard_link_are_plain_entries_and_the_data_sits_on_the_last() {
    let mut raw: Vec<u8> = Vec::new();
    raw.extend(newc_linked("./usr/bin/a", FILE, (7, 2), b""));
    raw.extend(newc_linked("./usr/bin/b", FILE, (7, 2), b"data"));
    raw.extend(newc_linked("TRAILER!!!", 0, (0, 1), b""));
    // the header lists the full size of every name; the cpio carries the content on the last name only
    let items: [(&str, u32, &[u8]); 2] = [
        ("./usr/bin/a", FILE, b"data"),
        ("./usr/bin/b", FILE, b"data"),
    ];
    let reading = run(&rpm_for("gzip", &items, &gzip(&raw)), Limits::default()).unwrap();
    let sizes: Vec<_> = reading
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size, e.link_target.is_none()))
        .collect();
    assert_eq!(
        sizes,
        [
            ("usr/bin/a", EntryKind::File, 4, true),
            ("usr/bin/b", EntryKind::File, 4, true)
        ]
    );
}

#[test]
fn a_hard_link_name_is_judged_like_any_name() {
    for name in ["/etc/shadow", "../x", "usr/../../x"] {
        let mut raw = newc_linked(name, FILE, (7, 2), b"x");
        raw.extend(newc_linked("TRAILER!!!", 0, (0, 1), b""));
        assert_eq!(
            refused(&rpm("gzip", &gzip(&raw)), Limits::default()),
            Refusal::LeavesDirectory,
            "{name}"
        );
    }
    // a hard link has no target text of its own: the same name twice is a duplicate
    let items = [("./b", FILE, &b""[..]), ("./b", FILE, b"x")];
    assert_eq!(
        refused(&rpm_gz(&items), Limits::default()),
        Refusal::Duplicate
    );
}

#[test]
fn the_target_of_a_symbolic_link_is_not_judged_by_the_reader() {
    let bytes = rpm_gz(&[
        ("./a", SYMLINK, b"/etc/shadow"),
        ("./b", SYMLINK, b"../../x"),
    ]);
    let reading = run(&bytes, Limits::default()).unwrap();
    assert_eq!(
        reading.entries[0].link_target.as_deref(),
        Some("/etc/shadow")
    );
    assert!(reading.entries[0].leaves_root && reading.entries[1].leaves_root);
}

#[test]
fn an_entry_below_an_earlier_file_or_symlink_is_refused() {
    for (mode, data) in [(FILE, &b""[..]), (SYMLINK, b"t")] {
        let bytes = rpm_gz(&[("./a", mode, data), ("./a/b", FILE, b"")]);
        assert_eq!(refused(&bytes, Limits::default()), Refusal::Duplicate);
    }
}

#[test]
fn a_file_or_symlink_over_an_earlier_path_with_entries_below_it_is_refused() {
    for (mode, data) in [(FILE, &b""[..]), (SYMLINK, b"t")] {
        let bytes = rpm_gz(&[("./a/b", FILE, b""), ("./a", mode, data)]);
        assert_eq!(refused(&bytes, Limits::default()), Refusal::Duplicate);
    }
    // a folder entry that comes after its children is fine
    let bytes = rpm_gz(&[("./a/b", FILE, b""), ("./a", DIRECTORY, b"")]);
    assert!(run(&bytes, Limits::default()).is_ok());
}
