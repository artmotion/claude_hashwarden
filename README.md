# Hashwarden

File integrity monitor (in the spirit of Tripwire and AIDE) and duplicate finder, written in Rust.

- **Reads every file once** and feeds all configured hash algorithms from that single read; big files fan out to one core per algorithm.
- **47 algorithms** from many standards bodies, not only NIST: SHA-2, SHA-3, BLAKE2/3, KangarooTwelve, Ascon, Skein, Whirlpool, RIPEMD, Groestl, Shabal, FSB, JH, Tiger, GOST R 34.11-94, Streebog (Russia), Kupyna (Ukraine), BelT (Belarus), SM3 (China), plus CRC32/CRC32C/CRC64/Adler-32/xxHash for fast change detection. Run `hashwarden algos`.
- **Per-path algorithm lists**: the most specific rule wins; `ignore` paths/globs are never visited but recorded in a **skip ledger**, so a wrong rule is visible in every report.
- **Quick check**: unchanged files (size, times, file id) keep their hashes; changed files are re-read.
- **Duplicate report** from stored runs (size + strongest common hash), hard links recognised.
- **Gentle by default**: `priority = "background"` uses Windows background mode / Linux `nice 19` + idle I/O, and fewer threads than cores.
- **Does not change access times** where the OS allows it (Windows `SetFileTime` trick, Linux `O_NOATIME`).

Status: early development, Windows first. See [docs/STATUS.md](docs/STATUS.md).

## Quick start

```text
hashwarden --config examples/windows.toml config check     # validate, show effective rules
hashwarden --config examples/windows.toml config dryrun    # walk only, counts and skips
hashwarden --config examples/windows.toml init             # first scan = baseline
hashwarden --config examples/windows.toml check            # full check, exit 1 if changes
hashwarden --config examples/windows.toml check --quick    # quick check
hashwarden --config examples/windows.toml accept           # newest run becomes baseline
hashwarden --config examples/windows.toml dupes --min-size 1M
```

The config path can also come from `HASHWARDEN_CONFIG`. Default locations: `%ProgramData%\hashwarden\hashwarden.toml` (Windows), `/etc/hashwarden/hashwarden.toml` (Linux/macOS). Runs are stored in `data_dir` (default `%ProgramData%\hashwarden`, `/var/lib/hashwarden`), which is excluded from scanning automatically.

Run elevated (Administrator) on Windows so `SeBackupPrivilege` lets Hashwarden read every file; it never opens files for writing.

## Configuration

```toml
data_dir = 'C:\ProgramData\hashwarden'
priority = "background"     # background | low | normal
threads = 0                 # 0 = automatic
chunk_size_kib = 1024
max_read_mb_s = 0           # 0 = unlimited
skip_ledger = "roots"       # roots | full | off
keep_runs = 10              # runs kept besides the baseline, 0 = all

[lists]
basic   = ["crc32", "sha256"]
strong  = ["sha512_256", "blake3", "sm3"]
extreme = ["sha3_512", "blake3", "streebog512", "kupyna512", "k12", "whirlpool"]

[[rule]]
path = 'C:\'
list = "basic"

[[rule]]
path = 'D:\projects'
list = "extreme"
checks = ["content", "size", "mtime"]   # default: all attributes

[ignore]
paths = ['C:\Windows\Temp', 'C:\$Recycle.Bin']
globs = ["*.tmp"]

[metadata_only]   # recorded, never hashed, no alarm on size/time (growing logs)
globs = ["*.log"]
```

## Storage backends

| `backend =` | Layout | Use for |
|---|---|---|
| `"sqlite"` (default) | one `hashwarden.db` | up to a few million files |
| `"parquet"` | one immutable, ZSTD-compressed Parquet file per run plus `catalog.json`; DuckDB for the duplicate search and `hashwarden sql` | tens of millions of files |

Both backends keep memory flat: runs are written and read as sorted streams, a compare is a merge join of two streams, added and removed files are paired as moves in a temporary on-disk table, and the duplicate search only holds one group of equal files at a time. With `parquet`, DuckDB sorts and groups out of core within `query_memory_mb` (default 512) and spills to `data_dir/tmp`.

```sh
hashwarden sql "SELECT size, count(*) AS n FROM files WHERE run_id = 3 GROUP BY ALL ORDER BY n DESC LIMIT 10"
```

Views: `files` (all finished runs, column `run_id`), `hashes` (one row per file and algorithm, hex value), `runs`.

## Privilege split

Started with read privileges, Hashwarden runs as two processes:

- a small **privileged reader** that only lists directories, reads metadata and opens files read-only (never following symlinks);
- an **unprivileged worker** (the same executable, started again) that parses the config, hashes, writes the database and renders reports. Opened files are passed to it as descriptors (Unix, `SCM_RIGHTS`) or duplicated handles (Windows), so file content never travels through the channel.

| Started as | Worker runs as |
|---|---|
| Linux root | system user `hashwarden` (override with `HASHWARDEN_WORKER_USER`); give that user the `data_dir`. Without that user: one process plus a warning. |
| Linux with `CAP_DAC_READ_SEARCH` | same user, all capabilities cleared, `no_new_privs` |
| Windows, elevated / `SeBackupPrivilege` | same account, every token privilege removed except change-notify |
| anything else | no split needed, one process |

`--no-split` or `HASHWARDEN_SPLIT=0` turns it off. `config check` shows whether the split is active.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `check`, `compare` | no changes | changes found | error |
| `config check` | ok | warnings | errors |

## Development

```text
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo llvm-cov --workspace --all-targets --summary-only    # coverage, CI gate 90 %
```

Workspace: `hashwarden-core` (algorithms, read-once hashing, config, rules), `hashwarden-os` (walk, metadata, OS calls), `hashwarden-store` (SQLite backend), `hashwarden-report` (compare, duplicates, rendering), `hashwarden` (CLI).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
