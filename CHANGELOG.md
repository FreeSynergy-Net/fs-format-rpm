# Changelog

Version = tag.

## 0.0.1

- Working version, only lightly tested, may change. Written with AI help (Claude Sonnet 5.5).
- First slice (AI-written, Claude Sonnet 5.5; Added): `write(&PackageSpec, &mut dyn Write)` and `file_name`, moved from `fs-blueprint` (`rpm_spec.rs`). Bytes only: no file, no clock (the date is `PackageSpec::source_date`). Tests read the package back with the `rpm` crate: metadata, files, folders, link, config flags, relations, same input = same bytes, other order = same bytes, a refused description writes nothing.
- (24.12.) Tests follow the install roots of `fs-lib-package-spec` (config below `/etc/freesynergy/`).
- (24.12.) Tests follow the narrowed install roots of `fs-lib-package-spec` (own data below `/usr/share/freesynergy`, command links `fs-*`).
- (24.12.) Split into modules and test files (a file of at most 300 lines, `lib.rs` only modules and re-exports: the rule `rust-rules` of the gates); moves only, no change of behaviour, the same rows.
- (24.12.) `write` and `file_name` take a `CheckedSpec` (made only by `PackageSpec::checked()`), so the writer can no longer be handed an unchecked description and no longer calls `check()` itself; the row that a refused description reaches no writer is now on `checked()`. Written with AI help (Claude Sonnet 5.5).
- (24.12.) The dependency on `fs-lib-package-spec` is the registry version 0.0.1 (no path, no patch); the lock holds it with its checksum. Written with AI help (Claude Sonnet 5.5).
