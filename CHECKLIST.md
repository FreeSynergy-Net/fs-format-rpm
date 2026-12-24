# fs-format-rpm checklist

What is left to complete this repo (English; public, no internal notes).

- [ ] first landing: the branch is reviewed and landed
- [ ] 24.12. The `Format` trait layer: `write` takes the package description as a tree of the model (kind key and shape from the format object), `read` gives a Reading; `source_date` as an input
- [ ] 24.12. `Format::read` on an RPM is HOSTILE input (cpio payload): limits as data (size, entry count, name length, decompression ratio), nothing written to disk, the result a proposal only, and a fuzz row
- [ ] 24.12. A row that the crate builds for `wasm32-unknown-unknown` (the CI gate row), including the `rpm` crate with its features
- [ ] 24.12. The security entry by NAME in the security list
- [ ] 24.12. Ruling of the format-object owner: kind key `package-description`, declared as DATA (a sheet next to `fs-lib-package-spec`), family `package` in the format graph claims Write; `write_with(tree, out, WriteInput { source_date })` is an additive default method of `Format` (until it exists in the interfaces repo, the plain core `write` stays); the Node to `PackageSpec` step runs the constructors that refuse setuid or writable modes and bad places, and an invalid tree is a `FormatProblem`
- [ ] 24.12. The kind lists `conflicts` as (name, below); the description holds a plain name list: align one of them
- [ ] 24.12. Land head: the dependency on `fs-lib-package-spec` is a PATH today; a land head names the registry version only, after the spec is indexed
- [ ] 24.12. WASM: `rpm` 0.30.2 does not build for `wasm32-unknown-unknown`: the fallback `symlink` in its extraction code (`src/rpm/content.rs`, line 174, cfg `not(any(unix, windows))`) takes `&Path` where the other variants take `impl AsRef<Path>` (type error at the call, line 311); the builder needs the `payload` feature that compiles it. Foreign code, no fork and no rebuilt writer: an upstream issue from the maintainer's own profile (copy block delivered by the strategy session); this crate stays on the counted exception list until the next `rpm` release, then the pin moves.
- [ ] 24.12. Upstream tracking: https://github.com/rpm-rs/rpm-rs/issues/394 (opened by the maintainer from the own profile; state OPEN on 24.12.2026). The exact failure: `rpm` 0.30.2 `cargo check --target wasm32-unknown-unknown` ends with E0308 in `src/rpm/content.rs`: the fallback `symlink` (cfg `not(any(unix, windows))`, line 174) takes `&Path`, the call at line 311 passes a `&str`. Wait for the next `rpm` release that fixes it, then move the pin (exact version), run the wasm check again and DROP the counted wasm exception of this crate. Re-read the issue and the release list at each upstream-follow tick. No workaround code, no fork, no own writer.
