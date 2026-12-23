//! The file side of the RPM package format.
//!
//! Pattern: Adapter (the crate `rpm` 0.30.2 behind one small object: a [`PackageSpec`] in, RPM bytes out; nothing else knows the
//! crate). The `Format` trait layer (a tree of the model in, these bytes out) is added when the kind of a package description exists.
//!
//! Never signs: a local build is for tests; signing belongs to the release step (`rpmsign`), a release is built from the tag only.
//! Same input gives the same bytes. Bytes in, bytes out: no file, process or clock, so the crate builds for `wasm32-unknown-unknown`. Moved out of `fs-blueprint` (`rpm_spec.rs`). Written with AI help (Claude Sonnet 5.5).

use fs_lib_package_spec::{PackageSpec, ReqKind};
use rpm::{BuildConfig, Dependency, FileOptions, PackageBuilder};

/// The file name `<name>-<version>-<release>.<arch>.rpm`.
#[must_use]
pub fn file_name(spec: &PackageSpec) -> String {
    format!(
        "{}-{}-{}.{}.rpm",
        spec.name, spec.version, spec.release, spec.arch
    )
}

/// Builds the package and writes its bytes to `out`. The same spec gives the same bytes: entries are written in the order of their
/// place, and every time stamp is `source_date`. Owner and group of every file are root (the spec has no field for another).
///
/// # Errors
/// A text when the spec is refused (`PackageSpec::check`) or the crate refuses a value or `out` fails.
pub fn write(spec: &PackageSpec, out: &mut dyn std::io::Write) -> Result<(), String> {
    spec.check().map_err(|x| format!("rpm: {x}"))?;
    let e = |x: rpm::Error| format!("rpm: {x}");
    let mut config = BuildConfig::v4().compression(rpm::CompressionType::Gzip);
    config = config.source_date(spec.source_date);
    let mut b = PackageBuilder::new(
        &spec.name,
        &spec.version,
        &spec.license,
        &spec.arch,
        &spec.summary,
    );
    b.using_config(config)
        .release(&spec.release)
        .description(&spec.description);
    // rpmlint E no-changelogname-tag and no-buildhost-tag: both tags must exist. The host is a fixed word (reproducible, no real host name
    // leaks); the date of the entry follows `source_date`.
    let when = spec.source_date;
    b.build_host("fs-format-rpm");
    b.add_changelog_entry(
        "FreeSynergy",
        format!("- {} {}, made by fs-format-rpm", spec.name, spec.version),
        when,
    );
    if let Some(u) = &spec.url {
        b.url(u);
    }
    let mut files: Vec<_> = spec.files.iter().collect();
    files.sort_by(|a, b| a.dest().cmp(b.dest()));
    for f in files {
        match f.bytes() {
            None => b
                .with_dir_entry(FileOptions::dir(f.dest()).permissions(f.mode()))
                .map_err(e)?,
            Some(bytes) => {
                let o = FileOptions::new(f.dest()).permissions(f.mode());
                let o = if f.config() {
                    o.config().noreplace()
                } else {
                    o
                };
                b.with_file_contents(bytes.to_vec(), o).map_err(e)?
            }
        };
    }
    let mut links: Vec<_> = spec.links.iter().collect();
    links.sort_by(|a, b| a.dest().cmp(b.dest()));
    for l in links {
        b.with_symlink(FileOptions::symlink(l.dest(), l.target()))
            .map_err(e)?;
    }
    let mut requires: Vec<_> = spec.requires.iter().collect();
    requires.sort_by(|a, b| a.name.cmp(&b.name));
    for r in requires {
        let dep = match &r.at_least {
            Some(v) => Dependency::greater_eq(&r.name, v),
            None => Dependency::any(&r.name),
        };
        match r.kind {
            ReqKind::Requires => b.requires(dep),
            ReqKind::Recommends => b.recommends(dep),
        };
    }
    for (name, version) in &spec.provides {
        b.provides(Dependency::eq(name, version));
    }
    for o in &spec.obsoletes {
        b.obsoletes(Dependency::less(&o.name, &o.below));
    }
    for name in &spec.conflicts {
        b.conflicts(Dependency::any(name));
    }
    let pkg = b.build().map_err(e)?;
    let mut bytes = Vec::new();
    pkg.write(&mut bytes).map_err(e)?;
    out.write_all(&bytes).map_err(|x| format!("rpm: {x}"))
}
