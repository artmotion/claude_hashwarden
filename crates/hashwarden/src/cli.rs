//! Command line interface.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use hashwarden_core::algo::{ALGORITHMS, Kind};
use hashwarden_core::config::{Check, Config, Priority};
use hashwarden_core::model::{FileKind, FileRecord, RunMode};
use hashwarden_core::rules::{Decision, RuleSet};
use hashwarden_core::validate;
use hashwarden_os::walk::{WalkEvent, WalkOptions, walk};
use hashwarden_report::compare::compare;
use hashwarden_report::dupes::find_duplicates;
use hashwarden_report::render::{self, CompareReport, Format};
use hashwarden_store::{SqliteStore, Store};

use crate::scan::{ScanRequest, ScanStats, scan};

/// Hashwarden: file integrity monitor and duplicate finder.
#[derive(Debug, Parser)]
#[command(name = "hashwarden", version, about, long_about = None)]
pub struct Cli {
    /// Config file (default: $HASHWARDEN_CONFIG or the OS default location).
    #[arg(short, long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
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

fn open_store(cfg: &Config) -> Result<SqliteStore> {
    let dir = cfg.data_dir();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("cannot create data_dir {}", dir.display()))?;
    Ok(SqliteStore::open(&dir.join("hashwarden.db"))?)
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

fn run_scan(
    ctx: &Ctx,
    store: &mut SqliteStore,
    mode: RunMode,
    reference: Option<&HashMap<String, FileRecord>>,
    priority: Option<Priority>,
    err: &mut dyn Write,
) -> Result<ScanStats> {
    let priority = priority.unwrap_or(ctx.cfg.priority);
    match hashwarden_os::apply_priority(priority) {
        Ok(text) => writeln!(err, "priority: {priority} ({text})")?,
        Err(e) => writeln!(err, "priority: could not set {priority}: {e}")?,
    }
    for (ok, line) in hashwarden_os::privilege_status() {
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
    let req = ScanRequest {
        config: &ctx.cfg,
        rules: &ctx.rules,
        config_hash: &ctx.config_hash,
        mode,
        reference,
        host: &host,
        threads,
    };
    let stats = scan(&req, store, &mut |s| {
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
                for (ok, line) in hashwarden_os::privilege_status() {
                    writeln!(out, "{}: {line}", if ok { "info" } else { "warning" })?;
                    if !ok {
                        code = code.max(1);
                    }
                }
            }
            writeln!(
                out,
                "{}",
                match code {
                    0 => "config OK",
                    1 => "config usable, with warnings",
                    _ => "config has errors",
                }
            )?;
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
            let mut skips = Vec::new();
            let opts = WalkOptions {
                one_filesystem: ctx.cfg.one_filesystem,
                ledger: ctx.cfg.skip_ledger,
            };
            walk(&ctx.rules, opts, &mut |e| match e {
                WalkEvent::Entry { meta, decision, .. } => {
                    let (rule, hashed) = match decision {
                        Decision::Hash { rule } => (rule, true),
                        Decision::MetadataOnly { rule, .. } => (rule, false),
                        Decision::Skip { .. } => return,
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
                WalkEvent::Skip(s) => skips.push(s),
            });
            writeln!(out, "Dry run (nothing was read):")?;
            for (rule, (files, bytes, other)) in &per_rule {
                writeln!(
                    out,
                    "  {rule}: {files} files to hash, {bytes} bytes, {other} other entries"
                )?;
            }
            writeln!(out, "Skipped: {} ledger lines", skips.len())?;
            for s in skips.iter().take(50) {
                let count = if s.count > 1 {
                    format!(" ({})", s.count)
                } else {
                    String::new()
                };
                writeln!(out, "  {} {}{}", s.reason.as_str(), s.path, count)?;
            }
            if skips.len() > 50 {
                writeln!(out, "  ... {} more", skips.len() - 50)?;
            }
            Ok(0)
        }
    }
}

fn write_output(text: &str, output: Option<&Path>, out: &mut dyn Write) -> Result<()> {
    match output {
        Some(p) => {
            std::fs::write(p, text).with_context(|| format!("cannot write {}", p.display()))?
        }
        None => out.write_all(text.as_bytes())?,
    }
    Ok(())
}

fn export(files: &[FileRecord], format: &str, out: &mut dyn Write) -> Result<()> {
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
            let stats = run_scan(&ctx, &mut store, RunMode::Full, None, *priority, err)?;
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
                Some(id) => *id,
                None => {
                    store
                        .baseline()?
                        .context("no baseline; run `hashwarden init` first")?
                        .id
                }
            };
            let old = store.files(reference_id)?;
            let mode = if *quick {
                RunMode::Quick
            } else {
                RunMode::Full
            };
            let reference: Option<HashMap<String, FileRecord>> =
                quick.then(|| old.iter().map(|f| (f.path.clone(), f.clone())).collect());
            let stats = run_scan(&ctx, &mut store, mode, reference.as_ref(), *priority, err)?;
            let new = store.files(stats.run_id)?;
            let changes = compare(&old, &new, &checks_lookup(&ctx.rules));
            let skipped = store.skips(stats.run_id)?;
            let report = CompareReport {
                old_run: reference_id,
                new_run: stats.run_id,
                mode: mode.as_str(),
                changes: &changes,
                skipped: &skipped,
            };
            write_output(
                &render::compare_report(&report, *format),
                output.as_deref(),
                out,
            )?;
            Ok(if changes.is_empty() { 0 } else { 1 })
        }
        Command::Accept { run } => {
            let ctx = load(&path)?;
            let mut store = open_store(&ctx.cfg)?;
            let id = match run {
                Some(r) => *r,
                None => newest_finished(&store)?,
            };
            store.set_baseline(id)?;
            writeln!(out, "run {id} is now the baseline")?;
            Ok(0)
        }
        Command::Compare { old, new, format } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let a = store.files(*old)?;
            let b = store.files(*new)?;
            let changes = compare(&a, &b, &checks_lookup(&ctx.rules));
            let skipped = store.skips(*new)?;
            let mode = store.run(*new)?.mode;
            let report = CompareReport {
                old_run: *old,
                new_run: *new,
                mode: mode.as_str(),
                changes: &changes,
                skipped: &skipped,
            };
            out.write_all(render::compare_report(&report, *format).as_bytes())?;
            Ok(if changes.is_empty() { 0 } else { 1 })
        }
        Command::Dupes {
            runs,
            min_size,
            format,
        } => {
            let ctx = load(&path)?;
            let store = open_store(&ctx.cfg)?;
            let ids = if runs.is_empty() {
                vec![newest_finished(&store)?]
            } else {
                runs.clone()
            };
            let mut all = Vec::new();
            for id in ids {
                all.extend(store.files(id)?);
            }
            let report = find_duplicates(&all, parse_size(min_size)?);
            out.write_all(render::dup_report(&report, *format).as_bytes())?;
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
            let id = match run {
                Some(r) => *r,
                None => newest_finished(&store)?,
            };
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
            let id = match run {
                Some(r) => *r,
                None => newest_finished(&store)?,
            };
            export(&store.files(id)?, format, out)?;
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
