# Changelog

## Unreleased

- Workspace with core, OS layer, SQLite store, reports and CLI.
- 47 algorithms with known-answer tests; read-once hashing (sequential and fan-out).
- TOML config, rule engine (most specific path wins), ignore / metadata-only, skip ledger.
- `config check | explain | dryrun`, `init`, `check [--quick]`, `accept`, `compare`, `dupes`, `runs`, `skips`, `export`, `prune`, `algos`, `bench`.
- Priority modes (Windows background mode, Linux nice + ioprio), SeBackupPrivilege, access-time protection.
