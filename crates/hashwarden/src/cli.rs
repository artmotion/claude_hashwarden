//! Command line interface.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use hashwarden_core::algo::{ALGORITHMS, Kind};
use hashwarden_core::config::{Check, Config, Priority};
use hashwarden_core::model::{FileKind, FileRecord, RunMode};
use hashwarden_core::rules::{Decision, RuleSet};
use hashwarden_core::validate;
use hashwarden_os::fs::{Direct, FsAccess};

static FS: std::sync::OnceLock<Box<dyn FsAccess>> = std::sync::OnceLock::new();
static SPLIT_NOTE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Use this file-system access for the rest of the process (the worker side
/// of the privilege split installs its broker client here). First call wins.
pub fn set_fs(fs: Box<dyn FsAccess>) {
    let _ = FS.set(fs);
}

/// Remember why no privilege split happened, to show it where privileges are reported.
pub fn set_split_note(note: String) {
    if !note.is_empty() {
        let _ = SPLIT_NOTE.set(note);
    }
}

fn fs() -> &'static dyn FsAccess {
    FS.get().map(|b| b.as_ref()).unwrap_or(&Direct)
}

static WORKER_LINES: std::sync::OnceLock<Vec<(bool, String)>> = std::sync::OnceLock::new();

/// In the worker: what this process may still do (shown by `config check`).
pub fn set_worker_lines(lines: Vec<(bool, String)>) {
    let _ = WORKER_LINES.set(lines);
}

fn privilege_lines() -> Vec<(bool, String)> {
    let mut lines = fs().privileges();
    if let Some(w) = WORKER_LINES.get() {
        lines.extend(w.iter().cloned());
    }
    if let Some(note) = SPLIT_NOTE.get() {
        lines.push((false, note.clone()));
    }
    lines
}

/// The data_dir the given command line would use, if its config can be read.
/// Used by the privileged reader to prepare that directory for the worker.
pub fn data_dir_for(args: &[std::ffi::OsString]) -> Option<PathBuf> {
    let cli = Cli::try_parse_from(args).ok()?;
    let text = std::fs::read_to_string(config_path(&cli)).ok()?;
    Some(Config::from_toml(&text).ok()?.data_dir())
}
use hashwarden_core::config::Backend;
use hashwarden_os::walk::{WalkEvent, WalkOptions, walk};
use hashwarden_report::compare::compare_streams;
use hashwarden_report::dupes::find_duplicates_stream;
use hashwarden_report::render::{self, CompareWriter, DupWriter, Format};
use hashwarden_store::{ParquetStore, RecordIter, SqliteStore, Store};

use crate::scan::{ScanRequest, ScanStats, scan};

/// Hashwarden: file integrity monitor and duplicate finder.
#[derive(Debug, Parser)]
#[command(name = "hashwarden", version, about, long_about = None)]
pub struct Cli {
    /// Config file (default: $HASHWARDEN_CONFIG or the OS default location).
    #[arg(short, long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Run everything in one process even when privileged (no privileged reader process).
    #[arg(long, global = true)]
    pub no_split: bool,
    /// Command.
    #[command(subcommand)]
    pub command: Command,
}

/// Sub-commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Validate, explain or dry-run the configuration.
    Config {
        /// What to do with the config.
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Create the first run and make it the baseline.
    Init {
        /// Override the configured priority (background, low, normal).
        #[arg(long)]
        priority: Option<Priority>,
        /// Replace an existing baseline.
        #[arg(long)]
        force: bool,
    },
    /// Scan again and report changes against the baseline.
    Check {
        /// Skip re-reading files whose size, times and file id are unchanged.
        #[arg(long)]
        quick: bool,
        /// Compare against this run instead of the baseline.
        #[arg(long, value_name = "RUN")]
        against: Option<i64>,
        /// Output format: text, md or json.
        #[arg(long, default_value = "text")]
        format: Format,
        /// Write the report to a file instead of stdout.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Override the configured priority.
        #[arg(long)]
        priority: Option<Priority>,
    },
    /// Make a run (default: the newest finished one) the new baseline.
    Accept {
        /// Run id.
        run: Option<i64>,
    },
    /// Compare two stored runs.
    Compare {
        /// Old run id.
        old: i64,
        /// New run id.
        new: i64,
        /// Output format: text, md or json.
        #[arg(long, default_value = "text")]
        format: Format,
    },
    /// Report duplicate files of one or more runs (default: newest run).
    Dupes {
        /// Run ids.
        runs: Vec<i64>,
        /// Ignore files smaller than this (for example 1M, 512K).
        #[arg(long, default_value = "1")]
        min_size: String,
        /// Output format: text, md or json.
        #[arg(long, default_value = "text")]
        format: Format,
    },
    /// List stored runs.
    Runs,
    /// Show the skip ledger of a run (default: newest).
    Skips {
        /// Run id.
        run: Option<i64>,
    },
    /// Export a run as checksum lines or data.
    Export {
        /// Run id (default: newest).
        run: Option<i64>,
        /// sha256sum, b3sum, md5sum, jsonl or csv.
        #[arg(long, default_value = "sha256sum")]
        format: String,
    },
    /// Delete old runs (keeps the baseline and `keep_runs` newest) and unfinished runs.
    Prune,
    /// List supported algorithms.
    Algos,
    /// Measure hashing speed per algorithm on this machine (in memory, no disk).
    Bench {
        /// Megabytes to hash per algorithm.
        #[arg(long, default_value_t = 64)]
        size_mb: usize,
        /// Only these algorithms (comma separated).
        #[arg(long)]
        algos: Option<String>,
    },
    /// Ad-hoc SQL over all finished runs (backend = "parquet"; DuckDB dialect).
    /// Views: files, hashes, runs.
    Sql {
        /// The query, e.g. "SELECT size, count(*) FROM files GROUP BY ALL ORDER BY 2 DESC LIMIT 10".
        query: String,
    },
}

/// `config` sub-commands.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Check the config for errors and common mistakes (exit 0 ok, 1 warnings, 2 errors).
    Check,
    /// Show which rule, list and checks apply to the given paths.
    Explain {
        /// Paths to explain.
        paths: Vec<PathBuf>,
    },
    /// Walk the configured paths without reading files: counts, sizes, skip ledger.
    Dryrun,
}

/// Default config location for this OS.
pub fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        hashwarden_core::config::default_data_dir().join("hashwarden.toml")
    } else {
        PathBuf::from("/etc/hashwarden/hashwarden.toml")
    }
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .or_else(|| std::env::var_os("HASHWARDEN_CONFIG").map(PathBuf::from))
        .unwrap_or_else(default_config_path)
}

/// Parse sizes like `1M`, `512K`, `2G`, `100`.
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1024),
        Some('M') => (&s[..s.len() - 1], 1024 * 1024),
        Some('G') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    let n: u64 = num
        .trim()
        .parse()
        .with_context(|| format!("invalid size '{s}'"))?;
    Ok(n * mult)
}

struct Ctx {
    cfg: Config,
    rules: RuleSet,
    config_hash: String,
}

fn load(path: &Path) -> Result<Ctx> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read config {}", path.display()))?;
    let cfg = Config::from_toml(&text)?;
    let rules = RuleSet::compile(&cfg)
        .map_err(|errs| anyhow::anyhow!("config errors:\n  {}", errs.join("\n  ")))?;
    let config_hash = hex::encode(
        hashwarden_core::algo::hash_bytes("blake3", text.as_bytes()).expect("blake3 exists"),
    );
    Ok(Ctx {
        cfg,
        rules,
        config_hash,
    })
}

fn data_dir(cfg: &Config) -> Result<PathBuf> {
    let dir = cfg.data_dir();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("cannot create data_dir {}", dir.display()))?;
    Ok(dir)
}

fn open_store(cfg: &Config) -> Result<Box<dyn Store>> {
    let dir = data_dir(cfg)?;
    Ok(match cfg.backend {
        Backend::Sqlite => Box::new(SqliteStore::open(&dir.join("hashwarden.db"))?),
        Backend::Parquet => Box::new(ParquetStore::open(&dir, cfg.query_memory_mb)?),
    })
}

/// Folder for temporary spill files (compare).
fn spill_dir(cfg: &Config) -> PathBuf {
    cfg.data_dir().join("tmp")
}

fn newest_finished(store: &dyn Store) -> Result<i64> {
    store
        .list_runs()?
        .iter()
        .rev()
        .find(|r| r.finished_ns.is_some())
        .map(|r| r.id)
        .context("no finished run yet; run `hashwarden init` first")
}

fn checks_lookup(rules: &RuleSet) -> impl Fn(&str) -> Vec<Check> + '_ {
    move |rule: &str| {
        rules
            .rules()
            .iter()
            .find(|r| r.path.display().to_string() == rule)
            .map(|r| r.checks.clone())
            .unwrap_or_else(|| Check::ALL.to_vec())
    }
}

/// Stream-compare two stored runs into a report writer. Returns the number of changes.
fn write_compare(
    ctx: &Ctx,
    store: &dyn Store,
    old: i64,
    new: i64,
    format: Format,
    w: &mut dyn Write,
) -> Result<u64> {
    let mode = store.run(new)?.mode;
    let skipped = store.skips(new)?;
    let mut a = store.files_sorted(old)?;
    let mut b = store.files_sorted(new)?;
    let mut writer = CompareWriter::start(w, format, old, new, mode.as_str())?;
    let stats = compare_streams(
        &mut a,
        &mut b,
        &checks_lookup(&ctx.rules),
        &spill_dir(&ctx.cfg),
        &mut writer,
    )?;
    writer.finish(&stats, &skipped)?;
    Ok(stats.total())
}

fn run_scan(
    ctx: &Ctx,
    store: &mut dyn Store,
    mode: RunMode,
    reference: Option<i64>,
    priority: Option<Priority>,
    err: &mut dyn Write,
) -> Result<ScanStats> {
    let priority = priority.unwrap_or(ctx.cfg.priority);
    match hashwarden_os::apply_priority(priority) {
        Ok(text) => writeln!(err, "priority: {priority} ({text})")?,
        Err(e) => writeln!(err, "priority: could not set {priority}: {e}")?,
    }
    if let Some(text) = fs().apply_priority(priority) {
        writeln!(err, "priority: {text}")?;
    }
    for (ok, line) in privilege_lines() {
        if !ok {
            writeln!(err, "warning: {line}")?;
        }
    }
    let removed = store.delete_unfinished()?;
    if !removed.is_empty() {
        writeln!(err, "removed unfinished runs {removed:?}")?;
    }
    let host = hashwarden_os::hostname();
    let threads = ctx.cfg.effective_threads(hashwarden_os::cpu_count());
    let reference: Option<RecordIter> = reference.map(|id| store.files_sorted(id)).transpose()?;
    let fs: &dyn FsAccess = fs();
    let req = ScanRequest {
        config: &ctx.cfg,
        rules: &ctx.rules,
        fs,
        config_hash: &ctx.config_hash,
        mode,
        reference,
        host: &host,
        threads,
    };
    let stats = scan(req, store, &mut |s| {
        let _ = writeln!(
            err,
            "  ... {} entries, {} hashed, {} carried, {} MB read",
            s.entries,
            s.hashed,
            s.carried,
            s.bytes / 1_000_000
        );
    })?;
    writeln!(
        err,
        "run {}: {} entries, {} hashed, {} carried, {} bytes read, {} skip lines, {} unreadable, {} unstable",
        stats.run_id,
        stats.entries,
        stats.hashed,
        stats.carried,
        stats.bytes,
        stats.skip_lines,
        stats.errors,
        stats.unstable
    )?;
    if stats.atime_may_change > 0 {
        writeln!(
            err,
            "note: access time may have changed on {} files (no rights to preserve it)",
            stats.atime_may_change
        )?;
    }
    if ctx.cfg.keep_runs > 0 {
        let pruned = store.prune(ctx.cfg.keep_runs)?;
        if !pruned.is_empty() {
            writeln!(err, "pruned runs {pruned:?}")?;
        }
    }
    Ok(stats)
}

fn cmd_config(path: &Path, action: &ConfigAction, out: &mut dyn Write) -> Result<i32> {
    match action {
        ConfigAction::Check => {
            let report = validate::check_file(path);
            for d in &report.diagnostics {
                writeln!(out, "{}: {}", d.level, d.message)?;
            }
            let mut code = report.exit_code();
            if code < 2 {
                let ctx = load(path)?;
                write!(out, "{}", validate::rule_table(&ctx.rules))?;
                for (ok, line) in privilege_lines() {
                    writeln!(out, "{}: {line}", if ok { "info" } else { "warning" })?;
                    if !ok {
                        code = code.max(1);
                    }
                }
            }
            let verdict = match code {
                0 => "config OK",
                1 => "config usable, with warnings",
                _ => "config has errors",
            };
            writeln!(out, "{verdict}")?;
            Ok(code)
        }
        ConfigAction::Explain { paths } => {
            let ctx = load(path)?;
            for p in paths {
                match ctx.rules.classify(p) {
                    Decision::Skip { reason, by } => writeln!(
                        out,
                        "{}: skipped ({}) by '{}'",
                        p.display(),
                        reason.as_str(),
                        by
                    )?,
                    Decision::MetadataOnly { rule, by } => {
                        let r = ctx.rules.rule(rule);
                        writeln!(
                            out,
                            "{}: metadata only (by '{}'), rule {}",
                            p.display(),
                            by,
                            r.path.display()
                        )?
                    }
                    Decision::Hash { rule } => {
                        let r = ctx.rules.rule(rule);
                        let ids: Vec<_> = r.algos.iter().map(|a| a.id).collect();
                        let checks: Vec<_> = r
                            .checks
                            .iter()
                            .map(|c| format!("{c:?}").to_lowercase())
                            .collect();
                        writeln!(
                            out,
                            "{}: rule {} -> list '{}' [{}], checks [{}]",
                            p.display(),
                            r.path.display(),
                            r.list,
                            ids.join(", "),
                            checks.join(", ")
                        )?
                    }
                }
            }
            Ok(0)
        }
        ConfigAction::Dryrun => {
            let ctx = load(path)?;
            let mut per_rule: std::collections::BTreeMap<String, (u64, u64, u64)> =
                Default::default();
            let mut skip_lines = 0u64;
            let mut shown = Vec::new();
            let opts = WalkOptions {
                one_filesystem: ctx.cfg.one_filesystem,
                ledger: ctx.cfg.skip_ledger,
            };
            walk(fs(), &ctx.rules, opts, &mut |e| {
                match e {
                    WalkEvent::Entry { meta, decision, .. } => {
                        let (rule, hashed) = match decision {
                            Decision::Hash { rule } => (rule, true),
                            Decision::MetadataOnly { rule, .. } => (rule, false),
                            Decision::Skip { .. } => return true,
                        };
                        let e = per_rule
                            .entry(ctx.rules.rule(rule).path.display().to_string())
                            .or_default();
                        if meta.kind == Some(FileKind::File) && hashed {
                            e.0 += 1;
                            e.1 += meta.size;
                        } else {
                            e.2 += 1;
                        }
                    }
                    WalkEvent::Skip(s) => {
                        skip_lines += 1;
                        if shown.len() < 50 {
                            shown.push(s);
                        }
                    }
                }
                true
            });
            writeln!(out, "Dry run (nothing was read):")?;
            for (rule, (files, bytes, other)) in &per_rule {
                writeln!(
                    out,
                    "  {rule}: {files} files to hash, {bytes} bytes, {other} other entries"
                )?;
            }
            writeln!(out, "Skipped: {skip_lines} ledger lines")?;
            for s in &shown {
                let count = if s.count > 1 {
                    format!(" ({})", s.count)
                } else {
                    String::new()
                };
                writeln!(out, "  {} {}{}", s.reason.as_str(), s.path, count)?;
            }
            if skip_lines > shown.len() as u64 {
                writeln!(out, "  ... {} more", skip_lines - shown.len() as u64)?;
            }
            Ok(0)
        }
    }
}

fn export(
    files: &mut dyn Iterator<Item = hashwarden_store::Result<FileRecord>>,
    format: &str,
    out: &mut dyn Write,
) -> Result<()> {
    let algo = match format {
        "sha256sum" => Some("sha256"),
        "b3sum" => Some("blake3"),
        "md5sum" => Some("md5"),
        "jsonl" | "csv" => None,
        other => bail!("unknown export format '{other}' (sha256sum, b3sum, md5sum, jsonl, csv)"),
    };
    if format == "csv" {
        writeln!(out, "path,kind,size,mtime_ns,status,hashes")?;
    }
    for f in files {
        let f = f?;
        match algo {
            Some(a) => {
                if let Some(h) = f.hashes.get(a) {
                    writeln!(out, "{}  {}", hex::encode(h), f.path)?;
                }
            }
            None => {
                let hashes: std::collections::BTreeMap<_, _> = f
                    .hashes
                    .iter()
                    .map(|(k, v)| (k.clone(), hex::encode(v)))
                    .collect();
                if format == "jsonl" {
                    let v = serde_json::json!({
                        "path": f.path, "kind": f.meta.kind.map(|k| k.as_str()), "size": f.meta.size,
                        "mtime_ns": f.meta.mtime_ns, "status": f.status.as_str(), "hashes": hashes,
                    });
                    writeln!(out, "{v}")?;
                } else {
                    let hs: Vec<_> = hashes.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let path = f.path.replace('"', "\"\"");
                    writeln!(
                        out,
                        "\"{path}\",{},{},{},{},{}",
                        f.meta.kind.map(|k| k.as_str()).unwrap_or(""),
                        f.meta.size,
                        f.meta.mtime_ns.map(|v| v.to_string()).unwrap_or_default(),
                        f.status.as_str(),
                        hs.join(";")
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn bench(size_mb: usize, algos: Option<&str>, out: &mut dyn Write) -> Result<()> {
    let data: Vec<u8> = (0..size_mb.max(1) * 1024 * 1024)
        .map(|i| (i * 131 + 17) as u8)
        .collect();
    let wanted: Option<Vec<String>> = algos.map(|s| {
        s.split(',')
            .map(hashwarden_core::algo::normalize_id)
            .collect()
    });
    writeln!(out, "{:<14} {:>10}", "algorithm", "MB/s")?;
    for a in ALGORITHMS {
        if wanted
            .as_ref()
            .is_some_and(|w| !w.iter().any(|x| x == a.id))
        {
            continue;
        }
        let t = std::time::Instant::now();
        let mut h = a.hasher();
        for chunk in data.chunks(1024 * 1024) {
            h.update(chunk);
        }
        let _ = h.finalize();
        let secs = t.elapsed().as_secs_f64().max(1e-9);
        writeln!(out, "{:<14} {:>10.0}", a.id, data.len() as f64 / 1e6 / secs)?;
    }
    Ok(())
}

fn run_or_newest(store: &dyn Store, run: Option<i64>) -> Result<i64> {
    match run {
        Some(r) => Ok(r),
        None => newest_finished(store),
    }
}

/// Execute a parsed command line. Returns the process exit code.
pub fn run(cli: Cli, out: &mut dyn Write, err: &mut dyn Write) -> Result<i32> {
    let path = config_path(&cli);
    match &cli.command {
        Command::Config { action } => cmd_config(&path, action, out),
        Command::Algos => {
            writeln!(
                out,
                "{:<14} {:>5}  {:<7} {:<8} {:<14} standard",
                "id", "bits", "status", "kind", "origin"
            )?;
            for a in ALGORITHMS {
                let kind = if a.kind == Kind::Checksum {
                    "checksum"
                } else {
                    "crypto"
                };
                writeln!(
                    out,
                    "{:<14} {:>5}  {:<7} {:<8} {:<14} {}",
                    a.id, a.bits, a.status, kind, a.origin, a.standard
                )?;
            }
            Ok(0)
        }
        Command::Bench { size_mb, algos } => bench(*size_mb, algos.as_deref(), out).map(|()| 0),
        Command::Sql { query } => {
            let ctx = load(&path)?;
            if ctx.cfg.backend != Backend::Parquet {
                anyhow::bail!("the sql command needs backend = \"parquet\" in the config");
            }
            let store = ParquetStore::open(&data_dir(&ctx.cfg)?, ctx.cfg.query_memory_mb)?;
            writeln!(out, "{}", store.sql(query)?)?;
            Ok(0)
        }
        Command::Init { priority, force } => {
            let ctx = load(&path)?;
            let mut store = open_store(&ctx.cfg)?;
            if let Some(b) = store.baseline()?
                && !force
            {
                bail!(
                    "baseline run {} already exists; use `check`, or `init --force` to replace it",
                    b.id
                );
            }
            let stats = run_scan(&ctx, store.as_mut(), RunMode::Full, None, *priority, err)?;
            store.set_baseline(stats.run_id)?;
            writeln!(out, "baseline created: run {}", stats.run_id)?;
            Ok(0)
        }
        Command::Check {
            quick,
            against,
            format,
            output,
            priority,
        } => {
            let ctx = load(&path)?;
            let mut store = open_store(&ctx.cfg)?;
            let reference_id = match against {
                Some(id) => store.run(*id)?.id,
                None => {
                    store
                        .baseline()?
                        .context("no baseline; run `hashwarden init` first")?
                        .id
                }
            };
            let mode = if *quick {
                RunMode::Quick
            } else {
                RunMode::Full
            };
            let stats = run_scan(
                &ctx,
                store.as_mut(),
                mode,
                quick.then_some(reference_id),
                *priority,
                err,
            )?;
            let changes = match output {
                Some(p) => {
                    let f = std::fs::File::create(p)
                        .with_context(|| format!("cannot write {}", p.display()))?;
                    let mut w = std::io::BufWriter::new(f);
                    write_compare(
                        &ctx,
                        store.as_ref(),
                        reference_id,
                        stats.run_id,
                        *format,
                        &mut w,
                    )?
                }
                None => write_compare(
                    &ctx,
                    store.as_ref(),
                    reference_id,
                    stats.run_id,
                    *format,
                    out,
                )?,
            };
            Ok(if changes == 0 { 0 } else { 1 })
        }
        Command::Accept { run } => {
            let ctx = load(&path)?;
            let mut store = open_store(&ctx.cfg)?;
            let id = run_or_newest(store.as_ref(), *run)?;
            store.set_baseline(id)?;
            writeln!(out, "run {id} is now the baseline")?;
            Ok(0)
        }
        Command::Compare { old, new, format } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let changes = write_compare(&ctx, store.as_ref(), *old, *new, *format, out)?;
            Ok(if changes == 0 { 0 } else { 1 })
        }
        Command::Dupes {
            runs,
            min_size,
            format,
        } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let ids = if runs.is_empty() {
                vec![newest_finished(store.as_ref())?]
            } else {
                runs.clone()
            };
            let min = parse_size(min_size)?;
            let mut candidates = store
                .dupe_candidates(&ids, min)?
                .map(|c| c.map(|c| (c.algo, c.record)));
            let mut writer = DupWriter::start(out, *format)?;
            let stats = find_duplicates_stream(&mut candidates, &mut writer)?;
            writer.finish(&stats)?;
            Ok(0)
        }
        Command::Runs => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            out.write_all(render::runs_table(&store.list_runs()?).as_bytes())?;
            Ok(0)
        }
        Command::Skips { run } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let id = run_or_newest(store.as_ref(), *run)?;
            for s in store.skips(id)? {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    s.reason.as_str(),
                    s.count,
                    s.path,
                    s.detail
                )?;
            }
            Ok(0)
        }
        Command::Export { run, format } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let id = run_or_newest(store.as_ref(), *run)?;
            export(&mut store.files_sorted(id)?, format, out)?;
            Ok(0)
        }
        Command::Prune => {
            let ctx = load(&path)?;
            let mut store = open_store(&ctx.cfg)?;
            let mut gone = store.delete_unfinished()?;
            gone.extend(store.prune(ctx.cfg.keep_runs.max(1))?);
            writeln!(out, "deleted runs {gone:?}")?;
            Ok(0)
        }
    }
}

/// Entry point used by `main`: parse args, run, map errors to exit code 2.
pub fn main_with_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) if e.use_stderr() => {
            let _ = write!(err, "{e}");
            return 2;
        }
        Err(e) => {
            // --help and --version are not errors and go to stdout.
            let _ = write!(out, "{e}");
            return 0;
        }
    };
    match run(cli, out, err) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "error: {e:#}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1").unwrap(), 1);
        assert_eq!(parse_size("2k").unwrap(), 2048);
        assert_eq!(parse_size("1M").unwrap(), 1 << 20);
        assert_eq!(parse_size(" 3G ").unwrap(), 3 << 30);
        assert!(parse_size("x").is_err());
    }

    #[test]
    fn default_paths() {
        assert!(default_config_path().ends_with("hashwarden.toml"));
    }
}
