# Status

Mirror of the newest entry in the 2ndBrain note "Hashwarden Progress Log". Update both together.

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

Known gaps / next:
1. Verify on Windows (CI results, then a real run on Art's machine).
2. Coverage numbers from CI; raise Windows gate to 90 %.
3. Two-process privilege split (privileged reader, unprivileged main).
4. Parquet + DuckDB backend (plan section 6); streaming compare for 50M files (today compare loads runs into memory).
5. Resumable runs (checkpoints), per-device reader pools, HDD ordering.
6. Windows MSI installer, Task Scheduler example.
7. Linux systemd unit + capabilities, macOS Full Disk Access check.
