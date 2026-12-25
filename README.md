# fs-format-rpm

The file side of the RPM package format of FreeSynergy: a package description (`fs-lib-package-spec`) in, the bytes of an `.rpm` out, and a HOSTILE-INPUT reader of an `.rpm` (bytes in, a reading out). Bytes in and out only: no file, process or clock (the time stamp is an input); it is meant to build for `wasm32-unknown-unknown` (the writer waits for a fix of the foreign crate, see the checklist). No signing (signing belongs to the release step), no network, no install (the system side, `dnf` and `rpm`, is a kind of the package system, not here).

**State: first slice (local), writer and reader.** The writer moved out of the `fs-blueprint` crate of the release tool. The same description gives the same bytes (entries are written in the order of their place, every time stamp is the given date). Owner and group of every file are root. The `rpm` crate is foreign code, wrapped and never forked, the exact version pinned; the reader does not use it (see below).

Written with the help of an AI assistant (Claude).

Dual licensed `MIT OR Apache-2.0`.

## The reader

`read(bytes, limits, stop)` takes the bytes of a package nobody vouches for and returns a `Reading`: the header facts (name, epoch, version, release, architecture, summary, description, licence, address, the lists `requires`, `recommends`, `provides`, `obsoletes` and `conflicts` with name, comparison, version and the flags as the header says them, the file digests and their algorithm), the signature header as DATA (its tag numbers, the header SHA-1 and SHA-256, the MD5, the sizes; nothing is verified: whether a package is signed and whether the signature is good is the caller's decision) and the entries of the payload (normalised name, kind, size, mode as the archive says it, link target, digest) WITHOUT extracting any contents. It is a proposal for the caller to judge, never an install order: nothing is written to disk, no process, no network, no privilege, no install decision.

- Order of work: (1) the lead (magic, version, type, signature kind); (2) each header: the magic, then its two sizes against the length of the file, then against the bounds, and only then the index is read; every index entry is checked against its type and against the data; (3) the payload through ONE bounded decoder; (4) the cpio entries.
- The foreign `rpm` crate is NOT used by the reader. It reads a whole package with no bound and has no entry point that checks sizes first, and its cpio reader allocates a name buffer of the length the entry claims before it checks that length. The two headers are parsed here (about 200 lines), after their sizes were judged. The crate stays in the writer, wrapped and pinned.
- Compressions: gzip (`flate2`, pure Rust), xz (`lzma-rust2`, pure Rust, a memory bound on the dictionary), zstd (`ruzstd`, pure Rust, a window bound) and `identity` (none). No C library. All go through ONE bounded reader (`decode.rs`) that counts the inflated bytes while they are read and refuses past the bound or the ratio bound; there is no read-all-then-cut. Only that file names a decoder, and the cpio walk accepts only that reader (a test checks the sources). bzip2, lzma and the stripped cpio form (`07070X`, the file names are in the header) are refused by name as unsupported.
- Names: absolute and `..` refused, no NUL, control or format character (the one list of `fs-lib-package-spec`), no longer than `max_name_len`; the same entry twice, a path below a file, or a file or link over a path that has entries below it (in either order) is refused. Paths that differ only in case are NOT one path here: real packages hold such pairs.
- After the cpio trailer only zero padding may follow, and no compressed byte may be left after the first gzip member, xz stream or zstd frame (the `rpm` tool reads concatenated streams): `Refusal::TrailingData`. A cpio without the trailer is refused.
- Links and device nodes are listed and never made. A cpio hard link has no target (an entry with a link count over 1 whose data sits on the last name): each name is a plain entry. A symbolic link's target is data; `leaves_root` says that it is absolute or climbs above the root of the package. Real packages hold many such links (their root is the system root), so it is a mark and not a refusal.
- THE HEADER FILE LIST IS THE TRUTH, the payload only carries bytes: the `rpm` tool installs mode, owner, group, file kind, link target, flags (`%ghost`, `%config`, ...) and file capabilities from the header (tags `BASENAMES`+`DIRNAMES`+`DIRINDEXES` or `OLDFILENAMES`, `FILEMODES`, `FILESIZES` or `LONGFILESIZES`, `FILEUSERNAME`, `FILEGROUPNAME`, `FILELINKTOS`, `FILEFLAGS`, `FILECAPS`, `FILEDIGESTS`) and takes only the content from the cpio. So the reading reports the HEADER facts, in header order: a header `04755` root file with `cap_setuid` is reported as `04755` with that capability whatever the cpio entry says. The join (`file_join.rs`) refuses: a payload entry the header does not list; a listed file that is not `%ghost` and not in the payload; a `%ghost` file that IS in the payload; another kind or type (file, folder, link, device, fifo), size or link target in the payload than in the header; arrays of the list with different lengths; a path given twice; a path below a file (a `%ghost` is placed as a folder whatever its mode says, because real packages such as `filesystem` list ghost folders with the mode of a file). The root `/` may be listed, as a folder only, and is not an entry. Two sizes are not compared: a folder (the header gives the size of the folder) and a hard-linked name whose cpio entry has size 0 and a link count over 1 (the content sits on the last name). Permission bits are NOT compared (the header wins, they are reported from there). Every path of the list goes through the same rules as a cpio name (`names::text`, then the clean rules): it must be absolute inside the header, `..`, control and format characters and over-long names are refused (never skipped). The list is bounded by `max_file_list` (and `max_entries`); nothing beyond the bounds is allocated.
- `%ghost` files are listed with `flags.ghost()` and need no payload entry. `%config` (`flags.config()`, `flags.no_replace()`) is a fact: whether the installer keeps a changed file is the decision of the install kind. The mask `flags.bits` is the number as the header says it.
- SCRIPTS: scriptlets (`%pre`, `%post`, `%preun`, `%postun`, `%pretrans`, `%posttrans`, `%verify`), triggers, file triggers and transaction file triggers run as root, so `Reading::scripts` says which are present and their interpreters (`/bin/sh`, `<lua>`) as bounded text. The text of a script is never read, kept or run, and judging scripts is OUT OF SCOPE of this format crate (it is the decision of the install kind).
- The cpio walk is the crate's own: a name longer than the bound is never read, a size is counted from its header, the content is read past through the bounded stream and never kept.
- Every refusal is one typed `Refusal`; `stop` is asked between the steps and on every read.

### Measured limits

All floors are data (`Limits`) with a code ceiling (`Limits::CEILING`; a host value above it is lowered to it, never raised). The defaults come from 26 real packages: 23 from Fedora 45 (22 zstd, 1 xz; from `which` and `fedora-release-common` to `glibc`, `python3-libs`, `gcc`, `kernel-devel`, `man-pages`, `glibc-all-langpacks` and `filesystem`) and 3 built with the `rpm` tool itself for gzip, xz and zstd (Fedora uses no gzip payload today), with a 224-byte file name:

| Floor | Measured maximum | Default | Margin |
|---|---|---|---|
| `max_header_entries` | 80 (header), 10 (signature) | 1 024 | 13x (ceiling 65 535, the `rpm` tool's own) |
| `max_header_bytes` | 3.55 MB (header), 3.51 MB (signature) | 64 MiB | 19x (ceiling 256 MiB, the `rpm` tool's own) |
| `max_entries` | 25 540 (`kernel-devel`) | 500 000 | 19x |
| `max_file_list` | 25 540 (`kernel-devel`) | 500 000 | 19x (ceiling 1 000 000) |
| `max_name_len` | 120 B (Fedora), 224 B (built probe) | 4096 | 18x |
| `max_unpacked` / `max_inflated` | 262.6 MB / 267.3 MB | 4 GiB | 16x |
| `max_ratio` (from 1 MiB) | 23.9 (`filesystem`), 30.4 (built zstd probe) | 500 | 16x |
| `max_text` | 1 129 B | 64 KiB | 58x |
| `max_relations` | 154 | 8 192 | 53x |
| `max_decoder_kib` | 8 MiB (xz dictionary, zstd window) | 128 MiB | 16x |

The payload of all 26 uses the `070701` cpio form. The measurement script and the evidence are kept outside this repository; a test reads real packages from the folder named by `FS_RPM_REAL_DIR` (ignored by default; the other tests use packages made by the writer and files built byte by byte).

## Features and WASM

The writer needs the foreign `rpm` crate behind the feature `write` (on by default, so the writer API is as before for every consumer). The reader alone is `default-features = false`: it holds no foreign `rpm` code and `cargo check --target wasm32-unknown-unknown --no-default-features` passes (see CHANGELOG).
