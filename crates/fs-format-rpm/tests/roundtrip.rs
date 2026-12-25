//! Pattern: none (test). The reader returns what the writer was given.
#![cfg(feature = "write")]

mod common;

use common::run;
use fs_format_rpm::{Comparison, DigestAlgorithm, EntryKind, Limits, write};
use fs_lib_package_spec::{Link, Obsolete, PackageKind, PackageSpec, Req, ReqKind, SpecFile};

fn spec() -> PackageSpec {
    PackageSpec {
        name: "fs-thing".into(),
        arch: "noarch".into(),
        version: "1.2.3".into(),
        release: "4".into(),
        license: "MIT OR Apache-2.0".into(),
        summary: "A thing".into(),
        description: "First line.\n\nSecond line.".into(),
        url: Some("https://example.org/thing".into()),
        files: vec![
            SpecFile::dir("/usr/share/freesynergy/programs/thing", 0o750).unwrap(),
            common::program_file("fs-thing", "1.2.3"),
            SpecFile::file(
                "/usr/share/freesynergy/programs/thing/a.txt",
                b"hello".to_vec(),
                0o644,
                false,
            )
            .unwrap(),
            SpecFile::file(
                "/etc/freesynergy/thing.conf",
                b"x=1\n".to_vec(),
                0o600,
                true,
            )
            .unwrap(),
        ],
        links: vec![Link::new("/usr/bin/fs-thing", "fs-starter").unwrap()],
        requires: vec![
            Req {
                name: "fs-starter".into(),
                at_least: Some("0.0.14".into()),
                kind: ReqKind::Requires,
            },
            Req {
                name: "fs-extra".into(),
                at_least: None,
                kind: ReqKind::Recommends,
            },
        ],
        provides: vec![("fs-form".into(), "2".into())],
        obsoletes: vec![Obsolete {
            name: "fs-old".into(),
            below: "1.0".into(),
            kind: None,
        }],
        conflicts: vec!["fs-other".into()],
        source_date: 1_700_000_000,
        kind: PackageKind::Program,
        capability_prefixes: Vec::new(),
        extra_binaries: Vec::new(),
    }
}

fn written() -> Vec<u8> {
    let mut bytes = Vec::new();
    write(&spec().checked().unwrap(), &mut bytes).unwrap();
    bytes
}

#[test]
fn the_reader_returns_the_facts_the_writer_was_given() {
    let reading = run(&written(), Limits::default()).unwrap();
    let p = &reading.package;
    assert_eq!(
        (
            p.name.as_str(),
            p.version.as_str(),
            p.release.as_str(),
            p.arch.as_str()
        ),
        ("fs-thing", "1.2.3", "4", "noarch")
    );
    assert_eq!(p.epoch, None);
    assert_eq!(p.summary.as_deref(), Some("A thing"));
    assert_eq!(
        p.description.as_deref(),
        Some("First line.\n\nSecond line.")
    );
    assert_eq!(p.license.as_deref(), Some("MIT OR Apache-2.0"));
    assert_eq!(p.url.as_deref(), Some("https://example.org/thing"));
    assert!(!reading.source);
    assert_eq!(reading.payload.compression, "gzip");
    let one = |list: &[fs_format_rpm::Relation], name: &str| {
        list.iter()
            .find(|r| r.name == name)
            .map(|r| (r.comparison, r.version.clone()))
    };
    assert_eq!(
        one(&reading.requires, "fs-starter"),
        Some((Comparison::GreaterOrEqual, Some("0.0.14".into())))
    );
    assert_eq!(
        one(&reading.recommends, "fs-extra"),
        Some((Comparison::Any, None))
    );
    assert_eq!(
        one(&reading.provides, "fs-form"),
        Some((Comparison::Equal, Some("2".into())))
    );
    assert_eq!(
        one(&reading.obsoletes, "fs-old"),
        Some((Comparison::Less, Some("1.0".into())))
    );
    assert_eq!(
        one(&reading.conflicts, "fs-other"),
        Some((Comparison::Any, None))
    );
}

#[test]
fn the_entries_are_what_the_spec_holds_with_their_digests() {
    let reading = run(&written(), Limits::default()).unwrap();
    let find = |name: &str| {
        reading
            .entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name} missing"))
    };
    let file = find("usr/share/freesynergy/programs/thing/a.txt");
    assert_eq!(
        (file.kind, file.size, file.mode),
        (EntryKind::File, 5, 0o644)
    );
    assert_eq!(reading.digest_algorithm, Some(DigestAlgorithm::Sha256));
    assert_eq!(
        file.digest.as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    let conf = find("etc/freesynergy/thing.conf");
    assert_eq!(conf.mode, 0o600);
    // the header facts: the owner and group the writer gave, and the `%config` flag of the description
    assert_eq!(
        (conf.owner.as_deref(), conf.group.as_deref()),
        (Some("root"), Some("root"))
    );
    assert!(conf.flags.config() && !conf.flags.ghost());
    assert!(!file.flags.config());
    assert_eq!(reading.scripts, []);
    let folder = find("usr/share/freesynergy/programs/thing");
    assert_eq!(
        (folder.kind, folder.mode, folder.digest.clone()),
        (EntryKind::Directory, 0o750, None)
    );
    let link = find("usr/bin/fs-thing");
    assert_eq!(
        (link.kind, link.link_target.as_deref(), link.leaves_root),
        (EntryKind::Symlink, Some("fs-starter"), false)
    );
    assert!(
        reading.entries.iter().all(|e| !e.name.starts_with("./")
            && !e.name.starts_with('/')
            && !e.name.ends_with('/'))
    );
}

#[test]
fn the_signature_header_is_given_as_data_and_the_package_is_unsigned() {
    let reading = run(&written(), Limits::default()).unwrap();
    let s = &reading.signature;
    // the writer does not sign: no RSA, DSA, PGP, GPG or OpenPGP tag; the digests and sizes are there
    for signing in [267, 268, 1002, 1005, 278] {
        assert!(!s.tags.contains(&signing), "{signing}");
    }
    assert!(s.header_sha256.as_deref().is_some_and(|h| h.len() == 64));
    assert!(s.size.is_some_and(|size| size > 0));
}

#[test]
fn the_same_input_is_read_to_the_same_reading() {
    let one = run(&written(), Limits::default()).unwrap();
    let two = run(&written(), Limits::default()).unwrap();
    assert_eq!(one, two);
}

#[test]
fn the_program_file_is_written_untouched_and_is_not_a_config_file() {
    let reading = run(&written(), Limits::default()).unwrap();
    let file = reading
        .entries
        .iter()
        .find(|e| e.name == "usr/share/freesynergy/programs/thing/program.toml")
        .expect("the program file is in the package");
    // the sha256 of `common::program_text("fs-thing", "1.2.3")`
    let digest = "44d0a96e477b0e33228c338cd8d3adce680812cac8d798c3a39f7b935fa18312";
    assert_eq!(common::program_text("fs-thing", "1.2.3").len(), 205);
    assert_eq!(file.digest.as_deref(), Some(digest));
    assert!(
        !file.flags.config(),
        "an edit must show in the package verification"
    );
}
