//! The scan pipeline: walker -> dispatcher -> hashing workers -> single writer.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded};
use hashwarden_core::algo::AlgoInfo;
use hashwarden_core::config::Config;
use hashwarden_core::model::{EntryStatus, FileKind, FileMeta, FileRecord, RunMode, SkipRecord};
use hashwarden_core::multi::{DEFAULT_FANOUT_THRESHOLD, hash_auto};
use hashwarden_core::rules::{Decision, RuleSet, SkipReason};
use hashwarden_os::walk::{WalkEvent, WalkOptions, walk};
use hashwarden_os::{AtimeMode, open_for_hash};
use hashwarden_store::Store;

/// Counters of a finished scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Run id.
    pub run_id: i64,
    /// Entries recorded.
    pub entries: u64,
    /// Files hashed (read).
    pub hashed: u64,
    /// Files carried over by quick check.
    pub carried: u64,
    /// Bytes read.
    pub bytes: u64,
    /// Skip ledger lines.
    pub skip_lines: u64,
    /// Files that could not be read.
    pub errors: u64,
    /// Files whose access time may have changed.
    pub atime_may_change: u64,
    /// Files that changed while being read.
    pub unstable: u64,
}

/// What a scan should do.
pub struct ScanRequest<'a> {
    /// Parsed config.
    pub config: &'a Config,
    /// Compiled rules.
    pub rules: &'a RuleSet,
    /// Hash of the config text (stored with the run).
    pub config_hash: &'a str,
    /// Full or quick.
    pub mode: RunMode,
    /// Reference records for quick check, keyed by path.
    pub reference: Option<&'a HashMap<String, FileRecord>>,
    /// Host name stored with the run.
    pub host: &'a str,
    /// Number of hashing threads.
    pub threads: usize,
}

struct Job {
    path: PathBuf,
    meta: FileMeta,
    rule: String,
    algos: Vec<&'static AlgoInfo>,
}

enum Outcome {
    Record(Box<FileRecord>, Option<AtimeMode>, u64),
    Skip(SkipRecord, bool),
}

/// Shared read-rate limiter (bytes per second across all workers).
struct Limiter {
    bytes_per_s: u64,
    start: Instant,
    total: AtomicU64,
}

impl Limiter {
    fn account(&self, n: u64) {
        if self.bytes_per_s == 0 {
            return;
        }
        let total = self.total.fetch_add(n, Ordering::Relaxed) + n;
        let due = Duration::from_secs_f64(total as f64 / self.bytes_per_s as f64);
        let elapsed = self.start.elapsed();
        if due > elapsed {
            thread::sleep(due - elapsed);
        }
    }
}

struct Throttled<'a, R> {
    inner: R,
    limiter: &'a Limiter,
}

impl<R: Read> Read for Throttled<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.limiter.account(n as u64);
        Ok(n)
    }
}

fn now_ns() -> i64 {
    hashwarden_os::meta::to_ns(std::time::SystemTime::now())
}

fn record(path: &Path, meta: FileMeta, rule: String, status: EntryStatus) -> FileRecord {
    FileRecord {
        path: path.display().to_string(),
        path_raw: hashwarden_os::meta::raw_path(path),
        meta,
        rule,
        status,
        hashes: Default::default(),
    }
}

fn skip_for_error(path: &Path, e: &io::Error) -> SkipRecord {
    let reason = if hashwarden_os::is_locked(e) {
        SkipReason::Locked
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        SkipReason::PermissionDenied
    } else {
        SkipReason::Unreadable
    };
    SkipRecord {
        path: path.display().to_string(),
        reason,
        detail: e.to_string(),
        count: 1,
    }
}

fn same_version(a: &FileMeta, b: &FileMeta) -> bool {
    a.size == b.size && a.mtime_ns == b.mtime_ns && a.ctime_ns == b.ctime_ns
}

/// Hash one file; re-read once if it changed while reading.
fn hash_job(job: Job, chunk: usize, limiter: &Limiter) -> Outcome {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (file, atime) = match open_for_hash(&job.path) {
            Ok(x) => x,
            Err(e) => return Outcome::Skip(skip_for_error(&job.path, &e), true),
        };
        let reader = Throttled {
            inner: file,
            limiter,
        };
        let digests = match hash_auto(
            reader,
            job.meta.size,
            &job.algos,
            chunk,
            DEFAULT_FANOUT_THRESHOLD,
        ) {
            Ok(d) => d,
            Err(e) => return Outcome::Skip(skip_for_error(&job.path, &e), true),
        };
        let after = std::fs::symlink_metadata(&job.path)
            .map(|m| hashwarden_os::meta::collect(&job.path, &m))
            .ok();
        let stable = after.as_ref().is_some_and(|a| same_version(&job.meta, a))
            && digests.bytes == job.meta.size;
        if !stable && attempt < 2 {
            if let Some(a) = after {
                return hash_job(Job { meta: a, ..job }, chunk, limiter);
            }
            continue;
        }
        let mut meta = job.meta.clone();
        if let Some(a) = &after {
            // Keep the access time seen before reading; take everything else from now.
            let atime = meta.atime_ns;
            meta = a.clone();
            meta.atime_ns = atime;
        }
        let status = if stable {
            EntryStatus::Hashed
        } else {
            EntryStatus::Unstable
        };
        let mut rec = record(&job.path, meta, job.rule.clone(), status);
        rec.hashes = digests
            .values
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        return Outcome::Record(Box::new(rec), Some(atime), digests.bytes);
    }
}

/// Quick check: reuse the reference hashes when nothing indicates a change.
fn carry(job: &Job, reference: &HashMap<String, FileRecord>) -> Option<FileRecord> {
    let key = job.path.display().to_string();
    let old = reference.get(&key)?;
    let m = &old.meta;
    let unchanged = m.kind == Some(FileKind::File)
        && same_version(m, &job.meta)
        && m.file_id == job.meta.file_id
        && matches!(old.status, EntryStatus::Hashed | EntryStatus::Carried);
    if !unchanged || !job.algos.iter().all(|a| old.hashes.contains_key(a.id)) {
        return None;
    }
    let mut rec = record(
        &job.path,
        job.meta.clone(),
        job.rule.clone(),
        EntryStatus::Carried,
    );
    rec.hashes = job
        .algos
        .iter()
        .map(|a| (a.id.to_string(), old.hashes[a.id].clone()))
        .collect();
    Some(rec)
}

fn dispatch(
    req: &ScanRequest<'_>,
    walk_rx: Receiver<WalkEvent>,
    jobs: Sender<Job>,
    out: Sender<Outcome>,
) {
    for ev in walk_rx {
        match ev {
            WalkEvent::Skip(s) => {
                let is_error = matches!(
                    s.reason,
                    SkipReason::PermissionDenied | SkipReason::Locked | SkipReason::Unreadable
                );
                let _ = out.send(Outcome::Skip(s, is_error));
            }
            WalkEvent::Entry {
                path,
                meta,
                decision,
            } => {
                let (rule_idx, hash) = match decision {
                    Decision::Hash { rule } => (rule, true),
                    Decision::MetadataOnly { rule, .. } => (rule, false),
                    Decision::Skip { .. } => continue,
                };
                let rule = req.rules.rule(rule_idx);
                let rule_name = rule.path.display().to_string();
                if meta.kind == Some(FileKind::File) && hash {
                    let job = Job {
                        path,
                        meta,
                        rule: rule_name,
                        algos: rule.algos.clone(),
                    };
                    if let Some(reference) = req.reference
                        && let Some(rec) = carry(&job, reference)
                    {
                        let _ = out.send(Outcome::Record(Box::new(rec), None, 0));
                        continue;
                    }
                    let _ = jobs.send(job);
                } else {
                    let rec = record(&path, meta, rule_name, EntryStatus::MetadataOnly);
                    let _ = out.send(Outcome::Record(Box::new(rec), None, 0));
                }
            }
        }
    }
}

/// Run a full or quick scan and store it as a new run.
pub fn scan(
    req: &ScanRequest<'_>,
    store: &mut dyn Store,
    progress: &mut dyn FnMut(&ScanStats),
) -> anyhow::Result<ScanStats> {
    let run_id = store.begin_run(req.host, req.config_hash, req.mode, now_ns())?;
    let mut stats = ScanStats {
        run_id,
        ..ScanStats::default()
    };
    let chunk = req.config.chunk_size();
    let limiter = Limiter {
        bytes_per_s: req.config.max_read_mb_s * 1_000_000,
        start: Instant::now(),
        total: AtomicU64::new(0),
    };
    let opts = WalkOptions {
        one_filesystem: req.config.one_filesystem,
        ledger: req.config.skip_ledger,
    };
    let threads = req.threads.max(1);
    let limiter = Arc::new(limiter);

    let result: anyhow::Result<()> = thread::scope(|s| {
        let (walk_tx, walk_rx) = bounded::<WalkEvent>(4096);
        let (job_tx, job_rx) = bounded::<Job>(threads * 4);
        let (out_tx, out_rx) = bounded::<Outcome>(4096);
        let rules = req.rules;
        s.spawn(move || {
            walk(rules, opts, &mut |e| {
                let _ = walk_tx.send(e);
            })
        });
        for _ in 0..threads {
            let rx = job_rx.clone();
            let tx = out_tx.clone();
            let limiter = Arc::clone(&limiter);
            s.spawn(move || {
                for job in rx {
                    if tx.send(hash_job(job, chunk, &limiter)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(job_rx);
        {
            let out_tx = out_tx.clone();
            s.spawn(move || dispatch(req, walk_rx, job_tx, out_tx));
        }
        drop(out_tx);

        let mut files = Vec::with_capacity(1000);
        let mut skips = Vec::new();
        let mut last = Instant::now();
        for o in out_rx {
            match o {
                Outcome::Record(rec, atime, bytes) => {
                    stats.entries += 1;
                    match rec.status {
                        EntryStatus::Carried => stats.carried += 1,
                        EntryStatus::Unstable => {
                            stats.unstable += 1;
                            stats.hashed += 1;
                        }
                        EntryStatus::Hashed => stats.hashed += 1,
                        EntryStatus::MetadataOnly => {}
                    }
                    stats.bytes += bytes;
                    if atime == Some(AtimeMode::MayChange) {
                        stats.atime_may_change += 1;
                    }
                    files.push(*rec);
                }
                Outcome::Skip(sk, is_error) => {
                    stats.skip_lines += 1;
                    if is_error {
                        stats.errors += 1;
                    }
                    skips.push(sk);
                }
            }
            if files.len() >= 1000 || skips.len() >= 1000 {
                store.append_batch(run_id, &files, &skips)?;
                files.clear();
                skips.clear();
            }
            if last.elapsed() >= Duration::from_secs(2) {
                progress(&stats);
                last = Instant::now();
            }
        }
        store.append_batch(run_id, &files, &skips)?;
        Ok(())
    });
    result?;
    store.finish_run(run_id, now_ns())?;
    progress(&stats);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashwarden_store::SqliteStore;

    fn setup(extra: &str) -> (tempfile::TempDir, Config, RuleSet) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("scan");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("sub/b.bin"), vec![7u8; 300_000]).unwrap();
        std::fs::write(root.join("x.log"), b"log").unwrap();
        std::fs::write(root.join("y.tmp"), b"tmp").unwrap();
        let text = format!(
            "data_dir = '{}'\nchunk_size_kib = 4\n{extra}\n[lists]\ns = [\"sha256\", \"blake3\", \"crc32\"]\n[[rule]]\npath = '{}'\nlist = \"s\"\n[ignore]\nglobs = [\"*.tmp\"]\n[metadata_only]\nglobs = [\"*.log\"]\n",
            dir.path().join("data").display(),
            root.display()
        );
        let cfg = Config::from_toml(&text).unwrap();
        let rules = RuleSet::compile(&cfg).unwrap();
        (dir, cfg, rules)
    }

    fn request<'a>(
        cfg: &'a Config,
        rules: &'a RuleSet,
        mode: RunMode,
        reference: Option<&'a HashMap<String, FileRecord>>,
    ) -> ScanRequest<'a> {
        ScanRequest {
            config: cfg,
            rules,
            config_hash: "h",
            mode,
            reference,
            host: "test",
            threads: 2,
        }
    }

    #[test]
    fn full_scan_records_everything() {
        let (_d, cfg, rules) = setup("max_read_mb_s = 1000");
        let mut store = SqliteStore::in_memory().unwrap();
        let mut calls = 0;
        let st = scan(
            &request(&cfg, &rules, RunMode::Full, None),
            &mut store,
            &mut |_| calls += 1,
        )
        .unwrap();
        assert!(calls >= 1);
        assert_eq!(st.hashed, 2);
        assert_eq!(st.bytes, 300_005);
        assert_eq!(st.entries, 5, "root, sub, a.txt, b.bin, x.log");
        assert_eq!(st.skip_lines, 1);
        assert_eq!(st.errors, 0);
        let files = store.files(st.run_id).unwrap();
        let a = files.iter().find(|f| f.path.ends_with("a.txt")).unwrap();
        assert_eq!(
            a.hashes["sha256"],
            hashwarden_core::algo::hash_bytes("sha256", b"alpha").unwrap()
        );
        assert_eq!(a.hashes.len(), 3);
        let log = files.iter().find(|f| f.path.ends_with("x.log")).unwrap();
        assert_eq!(log.status, EntryStatus::MetadataOnly);
        assert!(log.hashes.is_empty());
        assert!(store.run(st.run_id).unwrap().finished_ns.is_some());
    }

    #[test]
    fn quick_scan_carries_unchanged_files() {
        let (d, cfg, rules) = setup("");
        let mut store = SqliteStore::in_memory().unwrap();
        let first = scan(
            &request(&cfg, &rules, RunMode::Full, None),
            &mut store,
            &mut |_| {},
        )
        .unwrap();
        let reference: HashMap<_, _> = store
            .files(first.run_id)
            .unwrap()
            .into_iter()
            .map(|f| (f.path.clone(), f))
            .collect();
        // Change one file (size differs, so the quick check must re-read it).
        std::fs::write(d.path().join("scan/a.txt"), b"alpha2").unwrap();
        let st = scan(
            &request(&cfg, &rules, RunMode::Quick, Some(&reference)),
            &mut store,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(st.carried, 1);
        assert_eq!(st.hashed, 1);
        let files = store.files(st.run_id).unwrap();
        let b = files.iter().find(|f| f.path.ends_with("b.bin")).unwrap();
        assert_eq!(b.status, EntryStatus::Carried);
        assert_eq!(b.hashes, reference[&b.path].hashes);
        assert_eq!(store.run(st.run_id).unwrap().mode, RunMode::Quick);
    }

    #[test]
    fn carry_requires_matching_algorithms_and_identity() {
        let (_d, cfg, rules) = setup("");
        let mut store = SqliteStore::in_memory().unwrap();
        let first = scan(
            &request(&cfg, &rules, RunMode::Full, None),
            &mut store,
            &mut |_| {},
        )
        .unwrap();
        let rec = store
            .files(first.run_id)
            .unwrap()
            .into_iter()
            .find(|f| f.path.ends_with("a.txt"))
            .unwrap();
        let reference: HashMap<_, _> = [(rec.path.clone(), rec.clone())].into_iter().collect();
        let algos = rules.rule(0).algos.clone();
        let job = Job {
            path: PathBuf::from(&rec.path),
            meta: rec.meta.clone(),
            rule: rec.rule.clone(),
            algos: algos.clone(),
        };
        assert!(carry(&job, &reference).is_some());
        let mut more = algos.clone();
        more.push(hashwarden_core::algo::lookup("md5").unwrap());
        let job2 = Job { algos: more, ..job };
        assert!(carry(&job2, &reference).is_none());
        let mut meta = rec.meta.clone();
        meta.file_id = Some(1);
        let job3 = Job {
            path: PathBuf::from(&rec.path),
            meta,
            rule: rec.rule.clone(),
            algos,
        };
        assert!(carry(&job3, &reference).is_none());
    }

    #[test]
    fn unreadable_file_becomes_skip() {
        let limiter = Limiter {
            bytes_per_s: 0,
            start: Instant::now(),
            total: AtomicU64::new(0),
        };
        let job = Job {
            path: PathBuf::from("/definitely/missing/file"),
            meta: FileMeta {
                size: 1,
                ..FileMeta::default()
            },
            rule: "/".into(),
            algos: vec![hashwarden_core::algo::lookup("sha256").unwrap()],
        };
        match hash_job(job, 4096, &limiter) {
            Outcome::Skip(s, true) => assert_eq!(s.reason, SkipReason::Unreadable),
            _ => panic!("expected skip"),
        }
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            skip_for_error(Path::new("/x"), &e).reason,
            SkipReason::PermissionDenied
        );
    }

    #[test]
    fn changed_size_is_retried_then_marked_unstable() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let limiter = Limiter {
            bytes_per_s: 0,
            start: Instant::now(),
            total: AtomicU64::new(0),
        };
        let algos = vec![hashwarden_core::algo::lookup("sha256").unwrap()];
        // Walker saw a different size: first attempt is unstable, retry uses fresh metadata.
        let job = Job {
            path: p.clone(),
            meta: FileMeta {
                size: 99,
                ..FileMeta::default()
            },
            rule: "/".into(),
            algos,
        };
        match hash_job(job, 4096, &limiter) {
            Outcome::Record(r, _, n) => {
                assert_eq!(r.status, EntryStatus::Hashed);
                assert_eq!(n, 3);
            }
            _ => panic!("expected record"),
        }
    }

    #[test]
    fn limiter_sleeps_when_ahead() {
        let l = Limiter {
            bytes_per_s: 1_000_000,
            start: Instant::now(),
            total: AtomicU64::new(0),
        };
        let t = Instant::now();
        l.account(50_000);
        assert!(t.elapsed() >= Duration::from_millis(40));
    }
}
