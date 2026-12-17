# Status

Mirror of the newest entry in the 2ndBrain note "Hashwarden Progress Log". Update both together.

## Step D (2026-12-17): restricted Windows worker, 3M-file test, dependency review

- Windows worker runs with a restricted token (CreateRestrictedToken + CreateProcessAsUserW): Administrators, "local admin account" and Backup Operators deny-only, all privileges removed except SeChangeNotify, medium integrity, user as owner and default DACL user + SYSTEM. Only the channel pipes and std handles are inherited (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). Fallback with a warning if the restricted start fails.
- The reader prepares the data_dir for the worker (Windows: inheritable full control for the user; Linux root: lchown to the worker user), only for new, empty or Hashwarden directories, never near a root.
- `config check` in the worker shows its uid/caps (Linux) or group and integrity state (Windows).
- 3M-file test on both backends (see README table): flat memory, all 4,006 changes found exactly, dupes identical on both backends.
- Parquet dupes reworked: DuckDB only finds duplicate sizes, candidates are spilled to a temporary SQLite store and sorted on disk. Sorting wide rows in DuckDB failed at 256 MB with 6M rows.
- DuckDB locked down (no extensions, allowed_directories, lock_configuration), DuckDB default features off (no download code, 198 -> 177 crates), `forbid(unsafe_code)` outside hashwarden-os, CI actions pinned to SHAs, read-only token, Dependabot. Details: docs/SECURITY-REVIEW.md.

## Step B (2026-12-16): Parquet + DuckDB backend

- `backend = "parquet"` (+ `query_memory_mb`, default 512). `data_dir/parquet/catalog.json` + `run-NNNNNN/files.parquet` (ZSTD, row groups max 16k rows / 64 MB, sort-key order) + `skips.jsonl`. Runs are immutable once finished; unfinished runs are `.part` files and get removed.
- Duplicate candidates: one DuckDB query (memory limit, spills to data_dir/tmp), sorted result written to a temp Parquet file and streamed. Extension autoload/autoinstall disabled, parquet extension linked statically.
- `hashwarden sql "..."`: views files, hashes, runs.
- Same e2e lifecycle and dupes tests run on both backends.
- Bundled DuckDB adds ca. 15 min of C++ compile on 2 cores (cached in CI afterwards).

## Step C (2026-12-16): privilege split

- `hashwarden_os::broker`: length-prefixed JSON frames, ops stat / list / open / status / priority, out-of-order answers routed by request id, small server thread pool.
- Unix: socketpair, descriptors passed with `SCM_RIGHTS`; root start -> worker as user `hashwarden` (setuid/setgid, supplementary groups dropped), cap start -> ambient caps cleared + `no_new_privs`.
- Windows: two anonymous pipes, inheritable child ends, files handed over with `DuplicateHandle`; worker removes all token privileges except SeChangeNotify.
- CLI: all file access goes through `FsAccess` (Direct or BrokerClient); `--no-split`, `HASHWARDEN_SPLIT=0|force`, `HASHWARDEN_WORKER_USER`.
- Tested: in-process broker tests (concurrency, walker equality, broken channel), binary e2e with forced split; manual root -> `hashwarden` user test (database owned by the worker user, root-only 0700 folder still read through the broker).
- Open: Windows worker still has the elevated group membership (only privileges removed); a restricted token via CreateRestrictedToken + CreateProcessAsUser is a follow-up.

## Step A (2026-12-15): constant-memory design

- Sort key (path components joined by 0x00) everywhere; runs stored in sort-key order; compare = merge join of two sorted streams; added/removed spilled to a temp SQLite file and paired with indexed window queries; reports streamed.
- Dupes stream one (size, digest) bucket at a time.
- 300k files: init 21 MB peak, full check 49 MB, quick check with 1014 changes 62 MB, dupes 61 MB / 3 s. Memory does not grow with the file count except for SQLite page cache.

## Milestone 1 (2026-12-15): first working version

Done:
- Workspace: `hashwarden-core`, `hashwarden-os`, `hashwarden-store`, `hashwarden-report`, `hashwarden` (CLI).
- 47 algorithms, known-answer tests, read-once hashing (sequential + fan-out per algorithm), property tests.
- TOML config, rule engine, ignore / metadata-only, skip ledger (roots / full / off), data_dir auto-excluded.
- Walker (no symlink following, sorted, one_filesystem), metadata (Unix + Windows file id via handle).
- Access-time protection: Linux O_NOATIME (fallback on EPERM), Windows SetFileTime(-1).
- Priority modes: Windows background mode / below normal; Linux nice + ioprio; read limit `max_read_mb_s`.
- Windows SeBackupPrivilege enabled on start (best effort), files opened with backup semantics.
- SQLite store (runs, files, hashes, skips, baseline, prune, unfinished-run cleanup).
- Compare (content, metadata per check, new, removed, moved, unstable, unverifiable), growing logs.
- Duplicate report (size + strongest common hash, safe flag, hard links, keeper suggestion).
- CLI: config check | explain | dryrun, init, check [--quick], accept, compare, dupes, runs, skips, export, prune, algos, bench.
- Tests: unit + property + end-to-end CLI tests; CI on Windows, Linux, macOS with coverage gate.

Verified:
- CI green on Windows and Linux (macOS job waits for a runner). Line coverage (cargo-llvm-cov): Linux 96.94 %, Windows 96.50 %; gate 90 % on both.
- Real run on Linux /usr/lib (2.4 GB, 12,424 files, crc32 + sha256 + blake3): init 15.4 s cold cache, full check 1.8 s warm, quick check 0.3 s.
- Release-mode single-core throughput (cloud VM, MB/s): crc32c 11033, xxh3 7696, blake3 5629, sha256 1130, k12 1002, sha512 573, sha3_256 383, sm3 342, whirlpool 185, streebog512 162, kupyna512 123, belt_hash 94, gost94 25, fsb512 10. GOST94 and FSB are very slow: avoid them in big lists.

Known gaps / next:
1. Real run on Art's Windows machine (elevated), feedback.
2. Windows MSI installer and Task Scheduler example.
3. Two-process privilege split (privileged reader, unprivileged main).
4. Parquet + DuckDB backend (plan section 6); streaming compare for 50M files (today compare loads runs into memory).
5. Resumable runs (checkpoints), per-device reader pools, HDD ordering.
6. Linux systemd unit + capabilities, macOS Full Disk Access check.
