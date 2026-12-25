//! Pattern: none (test). The RPM written from a `PackageSpec` is read back with the reader of the `rpm` crate (no `rpm` tool needed):
//! name, version, files, links, relations and the same bytes for the same input.
#![cfg(feature = "write")]

mod common;

use std::path::Path;

use fs_format_rpm::{file_name, write};
use fs_lib_package_spec::{
    CheckedSpec, Link, Obsolete, PackageSpec, Req, ReqKind, SpecFile, SpecRefusal,
};

fn raw() -> PackageSpec {
    PackageSpec {
        name: "fs-demo".into(),
        arch: "noarch".into(),
        version: "1.2.3".into(),
        release: "1".into(),
        license: "MIT OR Apache-2.0".into(),
        summary: "A demo".into(),
        description: "A demo package".into(),
        url: Some("https://example.org/".into()),
        files: vec![
            SpecFile::dir("/usr/share/freesynergy/programs/demo", 0o755).unwrap(),
            common::program_file("fs-demo", "1.2.3"),
            SpecFile::file(
                "/usr/share/freesynergy/programs/demo/a.txt",
                b"hello".to_vec(),
                0o644,
                false,
            )
            .unwrap(),
            SpecFile::file(
                "/etc/freesynergy/fs-demo.conf",
                b"x=1\n".to_vec(),
                0o644,
                true,
            )
            .unwrap(),
        ],
        links: vec![Link::new("/usr/bin/fs-demo", "fs-starter").unwrap()],
        requires: vec![
            Req {
                name: "fs-base".into(),
                at_least: Some("0.2.0".into()),
                kind: ReqKind::Requires,
            },
            Req {
                name: "fs-extra".into(),
                at_least: None,
                kind: ReqKind::Recommends,
            },
        ],
        provides: vec![("fs-demo-source".into(), "2".into())],
        obsoletes: vec![Obsolete {
            name: "fs-old".into(),
            below: "1.0.0".into(),
            kind: None,
        }],
        conflicts: vec!["fs-other".into()],
        source_date: 1_700_000_000,
        kind: fs_lib_package_spec::PackageKind::Program,
        capability_prefixes: Vec::new(),
        extra_binaries: Vec::new(),
    }
}

/// The package written to a file of a test folder and opened with the reader of the `rpm` crate.
fn written(spec: &CheckedSpec, dir: &tempfile::TempDir) -> std::path::PathBuf {
    let mut bytes = Vec::new();
    write(spec, &mut bytes).unwrap();
    let path = dir.path().join(file_name(spec));
    std::fs::write(&path, bytes).unwrap();
    path
}

fn spec() -> CheckedSpec {
    raw().checked().unwrap()
}

fn dir(tag: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(tag).tempdir().unwrap()
}

fn names(deps: Vec<rpm::Dependency>) -> Vec<String> {
    deps.into_iter().map(|d| d.name).collect()
}

#[test]
fn the_file_is_named_by_name_version_release_and_arch() {
    assert_eq!(file_name(&spec()), "fs-demo-1.2.3-1.noarch.rpm");
}

#[test]
fn the_written_package_reads_back_with_its_metadata() {
    let out = dir("rpm-meta");
    let path = written(&spec(), &out);
    assert_eq!(path.file_name().unwrap(), "fs-demo-1.2.3-1.noarch.rpm");
    let pkg = rpm::Package::open(&path).unwrap();
    let meta = &pkg.metadata;
    assert_eq!(meta.get_name().unwrap(), "fs-demo");
    assert_eq!(meta.get_version().unwrap(), "1.2.3");
    assert_eq!(meta.get_release().unwrap(), "1");
    assert_eq!(meta.get_arch().unwrap(), "noarch");
    assert_eq!(meta.get_url().unwrap(), "https://example.org/");
    assert!(names(meta.get_requires().unwrap()).contains(&"fs-base".to_owned()));
    assert!(names(meta.get_recommends().unwrap()).contains(&"fs-extra".to_owned()));
    assert_eq!(names(meta.get_obsoletes().unwrap()), ["fs-old"]);
    assert_eq!(names(meta.get_conflicts().unwrap()), ["fs-other"]);
    assert!(names(meta.get_provides().unwrap()).contains(&"fs-demo-source".to_owned()));
}

#[test]
fn files_folders_links_and_config_are_in_the_package() {
    let out = dir("rpm-files");
    let path = written(&spec(), &out);
    let pkg = rpm::Package::open(&path).unwrap();
    let entries = pkg.metadata.get_file_entries().unwrap();
    let find = |p: &str| entries.iter().find(|e| e.path() == Path::new(p));
    assert!(find("/usr/share/freesynergy/programs/demo/a.txt").is_some());
    assert!(find("/usr/share/freesynergy/programs/demo").is_some());
    let link = find("/usr/bin/fs-demo").unwrap();
    assert_eq!(link.linkto(), Some("fs-starter"));
    let conf = find("/etc/freesynergy/fs-demo.conf").unwrap();
    assert!(conf.flags().contains(rpm::FileFlags::CONFIG));
    assert!(conf.flags().contains(rpm::FileFlags::NOREPLACE));
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let one = dir("rpm-same-1");
    let two = dir("rpm-same-2");
    let a = std::fs::read(written(&spec(), &one)).unwrap();
    let b = std::fs::read(written(&spec(), &two)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn the_same_description_in_another_order_gives_the_same_bytes() {
    let mut shuffled = raw();
    shuffled.files.reverse();
    shuffled.requires.reverse();
    let mut a = Vec::new();
    let mut b = Vec::new();
    write(&spec(), &mut a).unwrap();
    write(&shuffled.checked().unwrap(), &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_description_that_fails_its_own_check_cannot_reach_the_writer() {
    let mut bad = raw();
    bad.links = vec![Link::new("/usr/bin/fs-evil", "sh").unwrap()];
    // the writer takes a `CheckedSpec`, and only a checked description becomes one
    assert_eq!(
        bad.checked().unwrap_err(),
        SpecRefusal::LinkLeavesThePackage
    );
}
