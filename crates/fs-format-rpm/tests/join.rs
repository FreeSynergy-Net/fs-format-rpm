//! Pattern: none (test). The join of the payload to the header file list: the header decides mode, owner, group, flags, capabilities and
//! link target; the payload may only carry the bytes. Every disagreement is refused; a `%ghost` file needs no payload entry.

mod common;

use common::{DIRECTORY, FILE, Files, SYMLINK, cpio, gzip, refused, rpm_for, rpm_listed, run};
use fs_format_rpm::{EntryKind, Limits, Refusal};

const GHOST: u32 = 1 << 6;
type Items<'a> = [(&'a str, u32, &'a [u8])];

fn built(files: &Files, payload: &Items) -> Vec<u8> {
    rpm_listed("gzip", files, &gzip(&cpio(payload)))
}

fn mismatch(bytes: &[u8]) -> &'static str {
    match refused(bytes, Limits::default()) {
        Refusal::Mismatch(why) => why,
        other => panic!("not a mismatch: {other:?}"),
    }
}

#[test]
fn the_header_facts_win_over_the_payload_for_a_setuid_file_with_a_capability() {
    let items: [(&str, u32, &[u8]); 1] = [("./usr/bin/su", 0o100_755, b"x")];
    let mut files = Files::of(&items);
    files.modes[0] = 0o104_755;
    files.caps[0] = "cap_setuid=ep".into();
    files.owners[0] = "daemon".into();
    files.groups[0] = "wheel".into();
    let reading = run(&built(&files, &items), Limits::default()).unwrap();
    let entry = &reading.entries[0];
    assert_eq!(entry.mode, 0o4755);
    assert_eq!(entry.capabilities.as_deref(), Some("cap_setuid=ep"));
    assert_eq!(
        (entry.owner.as_deref(), entry.group.as_deref()),
        (Some("daemon"), Some("wheel"))
    );
    assert_eq!(entry.kind, EntryKind::File);
}

#[test]
fn setgid_and_sticky_bits_of_the_header_are_reported() {
    let items: [(&str, u32, &[u8]); 2] = [("./a", 0o100_644, b""), ("./d", DIRECTORY, b"")];
    let mut files = Files::of(&items);
    files.modes = vec![0o102_755, 0o041_777];
    let reading = run(&built(&files, &items), Limits::default()).unwrap();
    assert_eq!(reading.entries[0].mode, 0o2755);
    assert_eq!(reading.entries[1].mode, 0o1777);
}

#[test]
fn a_ghost_file_is_listed_without_a_payload_entry_and_a_config_file_is_flagged() {
    let listed: [(&str, u32, &[u8]); 3] = [
        ("./etc/a.conf", FILE, b"x"),
        ("./var/log/a.log", FILE, b""),
        ("./usr/share/doc/a", FILE, b"y"),
    ];
    let mut files = Files::of(&listed);
    files.flags = vec![1 | (1 << 4), GHOST, 1 << 1];
    let payload = [listed[0], listed[2]];
    let reading = run(&built(&files, &payload), Limits::default()).unwrap();
    assert_eq!(reading.entries.len(), 3);
    let flags: Vec<_> = reading.entries.iter().map(|e| e.flags).collect();
    assert!(flags[0].config() && flags[0].no_replace() && !flags[0].ghost());
    assert!(flags[1].ghost() && !flags[1].config());
    assert!(flags[2].doc());
}

#[test]
fn a_payload_entry_that_the_header_does_not_list_is_refused() {
    let listed: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"x")];
    let both: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./hidden", FILE, b"x")];
    let bytes = built(&Files::of(&listed), &both);
    assert!(mismatch(&bytes).contains("not in the header"));
    // a package with no header list at all and a payload is the same case
    let bare = rpm_for("gzip", &[], &gzip(&cpio(&listed)));
    assert!(mismatch(&bare).contains("not in the header"));
}

#[test]
fn a_listed_file_that_is_not_a_ghost_and_not_in_the_payload_is_refused() {
    let both: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./b", FILE, b"x")];
    let bytes = built(&Files::of(&both), &both[..1]);
    assert!(mismatch(&bytes).contains("not in the payload"));
    let empty = rpm_listed("identity", &Files::of(&both), b"");
    assert!(mismatch(&empty).contains("not in the payload"));
}

#[test]
fn a_ghost_file_that_is_in_the_payload_is_refused() {
    let items: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"x")];
    let mut files = Files::of(&items);
    files.flags[0] = GHOST;
    assert!(mismatch(&built(&files, &items)).contains("ghost"));
}

#[test]
fn another_kind_in_the_payload_than_in_the_header_is_refused() {
    let items: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"x")];
    for header_mode in [DIRECTORY, SYMLINK, 0o010_644, 0o020_644] {
        let mut files = Files::of(&items);
        files.modes[0] = header_mode;
        if header_mode == SYMLINK {
            files.links[0] = "x".into();
        }
        assert!(
            mismatch(&built(&files, &items)).contains("kind"),
            "{header_mode:o}"
        );
    }
    // a fifo against a character device: the same kind, another type
    let device: [(&str, u32, &[u8]); 1] = [("./dev", 0o020_644, b"")];
    let mut files = Files::of(&device);
    files.modes[0] = 0o010_644;
    assert!(mismatch(&built(&files, &device)).contains("kind"));
}

#[test]
fn another_size_in_the_payload_than_in_the_header_is_refused() {
    let items: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"abc")];
    let mut files = Files::of(&items);
    files.sizes[0] = 5;
    assert!(mismatch(&built(&files, &items)).contains("size"));
    // a payload size 0 is no excuse for a file with one name
    files.sizes[0] = 3;
    let empty: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"")];
    assert!(mismatch(&built(&files, &empty)).contains("size"));
}

#[test]
fn a_folder_may_have_the_size_the_header_gives_it() {
    let items: [(&str, u32, &[u8]); 1] = [("./d", DIRECTORY, b"")];
    let mut files = Files::of(&items);
    files.sizes[0] = 4096;
    let reading = run(&built(&files, &items), Limits::default()).unwrap();
    assert_eq!(
        (reading.entries[0].kind, reading.entries[0].size),
        (EntryKind::Directory, 4096)
    );
}

#[test]
fn another_link_target_in_the_payload_than_in_the_header_is_refused() {
    let items: [(&str, u32, &[u8]); 1] = [("./l", SYMLINK, b"b")];
    let mut files = Files::of(&items);
    files.links[0] = "a".into();
    assert!(mismatch(&built(&files, &items)).contains("link target"));
    // a link target on a file that is no link is a bad header
    let plain_file: [(&str, u32, &[u8]); 1] = [("./f", FILE, b"b")];
    let mut files = Files::of(&plain_file);
    files.links[0] = "b".into();
    assert!(matches!(
        refused(&built(&files, &plain_file), Limits::default()),
        Refusal::BadHeader(_)
    ));
    // the header's link target is the one reported
    let items: [(&str, u32, &[u8]); 1] = [("./l", SYMLINK, b"../x")];
    let reading = run(&built(&Files::of(&items), &items), Limits::default()).unwrap();
    assert_eq!(reading.entries[0].link_target.as_deref(), Some("../x"));
    assert!(reading.entries[0].leaves_root);
}

#[test]
fn a_path_given_twice_in_the_payload_is_refused_even_when_the_header_lists_it_once() {
    let listed: [(&str, u32, &[u8]); 1] = [("./a", FILE, b"x")];
    let twice: [(&str, u32, &[u8]); 2] = [("./a", FILE, b"x"), ("./a", FILE, b"x")];
    assert_eq!(
        refused(&built(&Files::of(&listed), &twice), Limits::default()),
        Refusal::Duplicate
    );
}
