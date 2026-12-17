# Dependency and supply-chain review

Date: 2026-12-17. Scope: every crate in `Cargo.lock` that ends up in the
`hashwarden` binary or runs during its build, the C/C++ code bundled by
`-sys` crates, and the GitHub Actions used by CI.

## Result

No known vulnerability in any dependency. One accepted warning (chrono is
unmaintained, see below). Six changes were made to reduce what we pull in and
what it can do.

## What was checked

| Check | Tool / source | Result |
|---|---|---|
| Known vulnerabilities (RustSec) | `cargo deny check advisories`, fresh database | none |
| Unmaintained crates | same, `unmaintained = "all"` | chrono (accepted, see below) |
| Yanked versions | crates.io API, `yanked = "deny"` | none |
| Licences | `cargo deny check licenses` | all permissive (MIT, Apache-2.0, BSD, Zlib, Unicode, ...) |
| Sources | `cargo deny check sources` | crates.io only, no git dependencies |
| Who publishes each crate | crates.io owners API, 176 crates | all from known maintainers or organisations (RustCrypto, Apache Arrow, rust-lang, serde/dtolnay, clap, BurntSushi, DuckDB, rusqlite); no newly created unknown publishers |
| Code that runs at build time | `cargo metadata` | 29 build scripts, 7 proc macros, all from the maintainers above |
| Network access during the build | read `libduckdb-sys` build script | only in the optional `download-lib` feature, now switched off |
| Bundled C/C++ | sources inside the crates | SQLite 3.55.0, DuckDB 2.0.1 LTS, zstd 1.6.0: newer than every published CVE fix we found |
| Our own `unsafe` | grep | only in `hashwarden-os` (OS calls: privilege split, Windows tokens, file handles), each block with a SAFETY note; all other crates `#![forbid(unsafe_code)]` |

### Bundled native code

- SQLite 3.55.0 (libsqlite3-sys 0.41): the 2026 CVEs (FTS5, session extension, WAL) are fixed in 3.53.2 / 3.54.0. Hashwarden does not use FTS5 or sessions anyway.
- DuckDB 2.0.1 LTS (libduckdb-sys 1.20001): current LTS patch release with security fixes. Only the Parquet extension is linked in, statically.
- zstd 1.6.0 (zstd-sys 2.2.0): contains the fix for CVE-2026-124851 (1.5.1 to 1.5.7 affected).

## Changes made

1. **DuckDB without default features.** `duckdb` pulled in `libduckdb-sys/default`, which includes `download-lib` (an HTTP client: ureq, rustls, ring, webpki-roots) plus vcpkg/pkg-config probing. With `bundled` none of that is used, so it is switched off: 198 -> 177 crates, no TLS stack, no download code in the build.
2. **DuckDB locked down at run time.** Every DuckDB connection disables extension autoload/autoinstall, community extensions and persistent secrets, allows file access only below `data_dir/parquet` and `data_dir/tmp`, caps memory and threads, then sets `lock_configuration`. A query (also via `hashwarden sql`) cannot read or write outside the store or switch any of this back on. DuckDB's own security model treats SQL as code; this keeps an accidental or pasted query inside the store.
3. **`#![forbid(unsafe_code)]`** in core, store, report and the binary.
4. **cargo-deny stricter:** unmaintained crates reported, `*` version requirements denied, licences that are no longer used removed from the allow list (ISC, CDLA-Permissive-2.0 came only with the download code).
5. **GitHub Actions pinned to commit SHAs** (a moved tag can no longer change CI), workflow token read-only (`permissions: contents: read`), checkout without persisted credentials.
6. **Dependabot** for Cargo and GitHub Actions (weekly), so fixes arrive as reviewable changes.

## Accepted

- **chrono (RUSTSEC-2026-0543, unmaintained, no vulnerability).** Comes in through arrow-array / arrow-arith (Parquet backend). It cannot be removed without dropping arrow. Hashwarden does not parse dates with it. Listed in `deny.toml` with the reason; revisit when arrow moves to jiff or time.
- **ascon-hash / ascon-core** are published by one person (Sebastian Ramacher, also a RustCrypto contributor), ca. 0.5M downloads. Used only for the `ascon-hash256` algorithm. Kept; versions are locked by `Cargo.lock` checksums and updates should be read before merging.
- **Duplicate versions** (hashbrown, foldhash, hashlink, syn, windows-sys, windows-link): different major versions required by arrow, rusqlite and DuckDB. No security impact, only binary size.
- **Big dependency surface of the Parquet backend** (arrow, parquet, DuckDB: ca. 60 of the 177 crates and a large C++ code base). If a build without it is wanted later, the backend can be put behind a Cargo feature.

## Recommendations (not done yet)

- Build release binaries with `cargo auditable`, so the shipped `.exe` carries its dependency list and can be scanned later (`cargo audit bin`).
- Sign the Windows installer and binaries when the installer exists.
- Re-run this review before each release: `cargo deny check` plus the owner and build-script lists above.
