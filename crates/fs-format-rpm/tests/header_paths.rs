//! Pattern: none (test). The paths of the header file list go through the same rules as the names of the payload: UTF-8, no control or
//! format character, within the name bound, relative to the root of the package after the one leading `/`, no `..` part. Nothing is
//! skipped silently.

mod common;

use common::{FILE, Files, cpio, gzip, refused, rpm_listed, run};
use fs_format_rpm::{Limits, Refusal};

const ITEMS: [(&str, u32, &[u8]); 1] = [("./usr/x", FILE, b"x")];

fn with(change: impl FnOnce(&mut Files)) -> Vec<u8> {
    let mut files = Files::of(&ITEMS);
    change(&mut files);
    rpm_listed("gzip", &files, &gzip(&cpio(&ITEMS)))
}

#[test]
fn a_dot_dot_part_is_refused_not_skipped() {
    for (dir, base) in [
        ("/usr/", ".."),
        ("/usr/../", "x"),
        ("/../", "x"),
        ("/usr", "/../x"),
    ] {
        let bytes = with(|f| {
            f.dirs = vec![dir.into()];
            f.bases = vec![base.into()];
        });
        assert_eq!(
            refused(&bytes, Limits::default()),
            Refusal::LeavesDirectory,
            "{dir}{base}"
        );
    }
}

#[test]
fn a_path_that_is_not_absolute_or_is_the_root_is_refused() {
    for (dir, base) in [
        ("usr/", "x"),
        ("", "x"),
        ("./", "x"),
        ("/", ""),
        ("/./", ""),
    ] {
        let bytes = with(|f| {
            f.dirs = vec![dir.into()];
            f.bases = vec![base.into()];
        });
        assert!(
            matches!(refused(&bytes, Limits::default()), Refusal::BadHeader(_)),
            "{dir:?}{base:?}"
        );
    }
}

#[test]
fn the_root_may_be_owned_as_a_folder_and_is_not_listed() {
    let items: [(&str, u32, &[u8]); 2] = [("./", 0o040_755, b""), ("./usr/x", FILE, b"x")];
    let mut files = Files::of(&items);
    // `Files::of` leaves the root out, as the archive does; the header of a real package (`filesystem`) lists it
    files.dirs.push("/".into());
    files.bases.push(String::new());
    files
        .indexes
        .push(u32::try_from(files.dirs.len() - 1).unwrap());
    for (list, value) in [(&mut files.sizes, 4096), (&mut files.flags, 0)] {
        list.push(value);
    }
    files.modes.push(0o040_755);
    for list in [
        &mut files.links,
        &mut files.digests,
        &mut files.owners,
        &mut files.groups,
        &mut files.caps,
    ] {
        list.push(String::new());
    }
    let bytes = rpm_listed("gzip", &files, &gzip(&cpio(&items)));
    let reading = run(&bytes, Limits::default()).unwrap();
    let names: Vec<_> = reading.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["usr/x"]);
    // the root as anything but a folder is refused
    files.modes[1] = FILE;
    let bytes = rpm_listed("gzip", &files, &gzip(&cpio(&items)));
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn a_path_that_starts_with_two_slashes_is_refused() {
    let bytes = with(|f| f.dirs = vec!["//usr/".into()]);
    assert_eq!(refused(&bytes, Limits::default()), Refusal::LeavesDirectory);
}

#[test]
fn control_and_format_characters_in_a_header_path_are_refused() {
    for bad in [
        "a\u{1}b",
        "a\nb",
        "a\u{7f}b",
        "a\u{200b}b",
        "a\u{202e}b",
        "a\u{feff}b",
    ] {
        let in_base = with(|f| f.bases = vec![bad.into()]);
        assert_eq!(
            refused(&in_base, Limits::default()),
            Refusal::BadName,
            "{bad:?}"
        );
        let in_dir = with(|f| f.dirs = vec![format!("/{bad}/")]);
        assert_eq!(
            refused(&in_dir, Limits::default()),
            Refusal::BadName,
            "{bad:?}"
        );
    }
}

#[test]
fn a_header_path_longer_than_the_bound_is_refused_alone_and_joined() {
    let limits = Limits {
        max_name_len: 16,
        ..Limits::default()
    };
    let long = with(|f| f.bases = vec!["b".repeat(40)]);
    assert!(matches!(
        refused(&long, limits),
        Refusal::TooLarge(fs_format_rpm::Bound::NameLen)
    ));
    // each part is inside the bound, the path is not
    let joined = with(|f| {
        f.dirs = vec![format!("/{}/", "d".repeat(10))];
        f.bases = vec!["b".repeat(10)];
    });
    assert!(matches!(
        refused(&joined, limits),
        Refusal::TooLarge(fs_format_rpm::Bound::NameLen)
    ));
}

#[test]
fn a_directory_index_out_of_range_is_refused() {
    let bytes = with(|f| f.indexes = vec![9]);
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Refusal::BadHeader(_)
    ));
}

#[test]
fn the_old_full_names_are_read_and_judged_the_same_way() {
    let build = |path: &str| with(|f| f.old_names = Some(vec![path.to_owned()]));
    let reading = run(&build("/usr/x"), Limits::default()).unwrap();
    assert_eq!(reading.entries[0].name, "usr/x");
    assert_eq!(
        refused(&build("/usr/../x"), Limits::default()),
        Refusal::LeavesDirectory
    );
    assert!(matches!(
        refused(&build("usr/x"), Limits::default()),
        Refusal::BadHeader(_)
    ));
    assert_eq!(
        refused(&build("/usr/\u{200b}x"), Limits::default()),
        Refusal::BadName
    );
}
