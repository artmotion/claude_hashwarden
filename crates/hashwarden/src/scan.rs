//! The scan pipeline:
//!
//! ```text
//! walker (pre-order, sort key order) -> dispatcher -> hashing workers -> writer
//!                                         |   ^ reference run stream (quick check, merge join)
//!                                         +-> metadata-only records directly to the writer
//! ```
//!
//! The dispatcher numbers every record. Workers finish out of order; the
//! writer puts records back into sequence before storing them, so every run
//! is stored in sort key order. A bounded window of permits limits how many
//! records can be in flight, so memory stays flat for any number of files.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded};
use hashwarden_core::algo::AlgoInfo;
use hashwarden_core::config::Config;
use hashwarden_core::model::{EntryStatus, FileKind, FileMeta, FileRecord, RunMode, SkipRecord};
use hashwarden_core::multi::{DEFAULT_FANOUT_THRESHOLD, hash_auto};
use hashwarden_core::rules::{Decision, RuleSet, SkipReason};
use hashwarden_core::sortkey::sort_key;
use hashwarden_os::AtimeMode;
use hashwarden_os::fs::FsAccess;
use hashwarden_os::walk::{WalkEvent, WalkOptions, walk};
use hashwarden_store::{RecordIter, Store};

/// Maximum number of records between the dispatcher and the writer.
const WINDOW: usize = 20_000;
/// Records per store batch.
const BATCH: usize = 2_000;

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
    /// File system access (direct or through the privileged reader).
    pub fs: &'a dyn FsAccess,
    /// Hash of the config text (stored with the run).
    pub config_hash: &'a str,
    /// Full or quick.
    pub mode: RunMode,
    /// Reference run for quick check, streamed in sort key order.
    pub reference: Option<RecordIter>,
    /// Host name stored with the run.
    pub host: &'a str,
    /// Number of hashing threads.
    pub threads: usize,
}

struct Job {
    seq: u64,
    path: PathBuf,
    skey: Vec<u8>,
    meta: FileMeta,
    rule: String,
    algos: Vec<&'static AlgoInfo>,
}

enum Outcome {
    /// A record in sequence.
    Record {
        seq: u64,
        rec: Box<FileRecord>,
        atime: Option<AtimeMode>,
        bytes: u64,
    },
    /// A numbered job that produced no record (read error).
    Failed { seq: u64, skip: SkipRecord },
    /// A skip line from the walker (not numbered).
    Skip(SkipRecord, bool),
    /// The scan cannot continue.
    Fatal(String),
}

/// Shared read-rate limiter (bytes per second across all workers).
struct Limiter {
    bytes_per_s: u64,
    start: Instant,
    total: AtomicU64,
}

impl Limiter {
    fn new(bytes_per_s: u64) -> Self {
        Limiter {
            bytes_per_s,
            start: Instant::now(),
            total: AtomicU64::new(0),
        }
    }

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

fn record(
    path: &Path,
    skey: Vec<u8>,
    meta: FileMeta,
    rule: String,
    status: EntryStatus,
) -> FileRecord {
    FileRecord {
        path: path.display().to_string(),
        path_raw: hashwarden_os::meta::raw_path(path),
        skey,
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

/// Hash one file; re-read once if it changed while reading. Stability is
/// checked on the open handle, so no second path lookup is needed.
fn hash_job(fs: &dyn FsAccess, mut job: Job, chunk: usize, limiter: &Limiter) -> Outcome {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (file, atime) = match fs.open(&job.path) {
            Ok(x) => x,
            Err(e) => {
                return Outcome::Failed {
                    seq: job.seq,
                    skip: skip_for_error(&job.path, &e),
                };
            }
        };
        let before = hashwarden_os::meta::collect_open(&file).ok();
        let reader = Throttled {
            inner: &file,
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
            Err(e) => {
                return Outcome::Failed {
                    seq: job.seq,
                    skip: skip_for_error(&job.path, &e),
                };
            }
        };
        let after = hashwarden_os::meta::collect_open(&file).ok();
        let stable = match (&before, &after) {
            (Some(a), Some(b)) => {
                same_version(&job.meta, a) && same_version(a, b) && digests.bytes == b.size
            }
            _ => false,
        };
        // Keep the access time seen before reading; everything else from the handle.
        let fresh = after.map(|b| FileMeta {
            atime_ns: job.meta.atime_ns,
            link_target: None,
            ..b
        });
        if !stable && attempt == 1 {
            if let Some(m) = fresh {
                job.meta = m;
            }
            continue;
        }
        let meta = fresh.unwrap_or_else(|| job.meta.clone());
        let status = if stable {
            EntryStatus::Hashed
        } else {
            EntryStatus::Unstable
        };
        let mut rec = record(
            &job.path,
            std::mem::take(&mut job.skey),
            meta,
            job.rule.clone(),
            status,
        );
        rec.hashes = digests
            .values
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        return Outcome::Record {
            seq: job.seq,
            rec: Box::new(rec),
            atime: Some(atime),
            bytes: digests.bytes,
        };
    }
}

/// Quick check: reuse the reference hashes when nothing indicates a change.
fn carry(job: &Job, old: &FileRecord) -> Option<FileRecord> {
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
        job.skey.clone(),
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

/// Reference run, advanced in lock-step with the walker (both in sort key order).
struct Reference {
    it: RecordIter,
    head: Option<FileRecord>,
}

impl Reference {
    fn new(mut it: RecordIter) -> Result<Self, String> {
        let head = it.next().transpose().map_err(|e| e.to_string())?;
        Ok(Reference { it, head })
    }

    /// The reference record with exactly this key, if any.
    fn seek(&mut self, skey: &[u8]) -> Result<Option<&FileRecord>, String> {
        while self.head.as_ref().is_some_and(|h| h.skey.as_slice() < skey) {
            self.head = self.it.next().transpose().map_err(|e| e.to_string())?;
        }
        Ok(self.head.as_ref().filter(|h| h.skey == skey))
    }
}

struct Dispatch<'a> {
    rules: &'a RuleSet,
    reference: Option<RecordIter>,
    walk_rx: Receiver<WalkEvent>,
    jobs: Sender<Job>,
    out: Sender<Outcome>,
    permits: Sender<()>,
}

fn dispatch(d: Dispatch<'_>) {
    let mut reference = match d.reference.map(Reference::new).transpose() {
        Ok(r) => r,
        Err(e) => {
            let _ = d
                .out
                .send(Outcome::Fatal(format!("reading reference run: {e}")));
            return;
        }
    };
    let mut seq = 0u64;
    for ev in d.walk_rx {
        let (path, meta, decision) = match ev {
            WalkEvent::Skip(s) => {
                let is_error = matches!(
                    s.reason,
                    SkipReason::PermissionDenied | SkipReason::Locked | SkipReason::Unreadable
                );
                let _ = d.out.send(Outcome::Skip(s, is_error));
                continue;
            }
            WalkEvent::Entry {
                path,
                meta,
                decision,
            } => (path, meta, decision),
        };
        let (rule_idx, hash) = match decision {
            Decision::Hash { rule } => (rule, true),
            Decision::MetadataOnly { rule, .. } => (rule, false),
            Decision::Skip { .. } => continue,
        };
        // Bound the number of records in flight.
        if d.permits.send(()).is_err() {
            return;
        }
        let rule = d.rules.rule(rule_idx);
        let rule_name = rule.path.display().to_string();
        let skey = sort_key(&path);
        let this = seq;
        seq += 1;
        if meta.kind == Some(FileKind::File) && hash {
            let job = Job {
                seq: this,
                path,
                skey,
                meta,
                rule: rule_name,
                algos: rule.algos.clone(),
            };
            if let Some(r) = reference.as_mut() {
                match r.seek(&job.skey) {
                    Ok(Some(old)) => {
                        if let Some(rec) = carry(&job, old) {
                            let _ = d.out.send(Outcome::Record {
                                seq: this,
                                rec: Box::new(rec),
                                atime: None,
                                bytes: 0,
                            });
                            continue;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = d
                            .out
                            .send(Outcome::Fatal(format!("reading reference run: {e}")));
                        return;
                    }
                }
            }
            if d.jobs.send(job).is_err() {
                return;
            }
        } else {
            let rec = record(&path, skey, meta, rule_name, EntryStatus::MetadataOnly);
            let _ = d.out.send(Outcome::Record {
                seq: this,
                rec: Box::new(rec),
                atime: None,
                bytes: 0,
            });
        }
    }
}

/// Run a full or quick scan and store it as a new run.
pub fn scan(
    req: ScanRequest<'_>,
    store: &mut dyn Store,
    progress: &mut dyn FnMut(&ScanStats),
) -> anyhow::Result<ScanStats> {
    let run_id = store.begin_run(req.host, req.config_hash, req.mode, now_ns())?;
    let mut stats = ScanStats {
        run_id,
        ..ScanStats::default()
    };
    let chunk = req.config.chunk_size();
    let limiter = Limiter::new(req.config.max_read_mb_s * 1_000_000);
    let opts = WalkOptions {
        one_filesystem: req.config.one_filesystem,
        ledger: req.config.skip_ledger,
    };
    let threads = req.threads.max(1);
    let (fs, rules) = (req.fs, req.rules);
    let reference = req.reference;

    let result: anyhow::Result<()> = thread::scope(|s| {
        let (walk_tx, walk_rx) = bounded::<WalkEvent>(4096);
        let (job_tx, job_rx) = bounded::<Job>(threads * 4);
        let (out_tx, out_rx) = bounded::<Outcome>(4096);
        let (permit_tx, permit_rx) = bounded::<()>(WINDOW);
        s.spawn(move || walk(fs, rules, opts, &mut |e| walk_tx.send(e).is_ok()));
        for _ in 0..threads {
            let rx = job_rx.clone();
            let tx = out_tx.clone();
            let limiter = &limiter;
            s.spawn(move || {
                for job in rx {
                    if tx.send(hash_job(fs, job, chunk, limiter)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(job_rx);
        let d = Dispatch {
            rules,
            reference,
            walk_rx,
            jobs: job_tx,
            out: out_tx.clone(),
            permits: permit_tx,
        };
        s.spawn(move || dispatch(d));
        drop(out_tx);

        // Writer: restore sequence order, store in batches.
        let mut pending: BTreeMap<u64, Option<Box<FileRecord>>> = BTreeMap::new();
        let mut next_seq = 0u64;
        let mut files: Vec<FileRecord> = Vec::with_capacity(BATCH);
        let mut skips: Vec<SkipRecord> = Vec::new();
        let mut last = Instant::now();
        let mut fatal = None;
        for o in out_rx.iter() {
            match o {
                Outcome::Record {
                    seq,
                    rec,
                    atime,
                    bytes,
                } => {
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
                    pending.insert(seq, Some(rec));
                }
                Outcome::Failed { seq, skip } => {
                    stats.skip_lines += 1;
                    stats.errors += 1;
                    skips.push(skip);
                    pending.insert(seq, None);
                }
                Outcome::Skip(sk, is_error) => {
                    stats.skip_lines += 1;
                    if is_error {
                        stats.errors += 1;
                    }
                    skips.push(sk);
                }
                Outcome::Fatal(e) => {
                    fatal = Some(e);
                    break;
                }
            }
            while let Some(entry) = pending.remove(&next_seq) {
                next_seq += 1;
                let _ = permit_rx.recv();
                if let Some(rec) = entry {
                    stats.entries += 1;
                    files.push(*rec);
                }
            }
            if files.len() >= BATCH || skips.len() >= BATCH {
                store.append_batch(run_id, &files, &skips)?;
                files.clear();
                skips.clear();
            }
            if last.elapsed() >= Duration::from_secs(2) {
                progress(&stats);
                last = Instant::now();
            }
        }
        if let Some(e) = fatal {
            // Unblock the other threads so the scope can end, then report.
            drop(permit_rx);
            drop(out_rx);
            anyhow::bail!(e);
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
    use hashwarden_os::fs::Direct;
    use hashwarden_store::SqliteStore;

    fn setup(extra: &str) -> (tempfile::TempDir, Config, RuleSet) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("scan");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("sub/b.bin"), vec![7u8; 300_000]).unwrap();
        std::fs::write(root.join("x.log"), b"log").unwrap();
        std::fs::write(root.join("y.tmp"), b"tmp").unwrap();
        for i in 0..50 {
            std::fs::write(root.join(format!("sub/many{i:02}")), format!("{i}")).unwrap();
        }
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
        reference: Option<RecordIter>,
    ) -> ScanRequest<'a> {
        ScanRequest {
            config: cfg,
            rules,
            fs: &Direct,
            config_hash: "h",
            mode,
            reference,
            host: "test",
            threads: 3,
        }
    }

    #[test]
    fn full_scan_records_everything_in_sort_order() {
        let (_d, cfg, rules) = setup("max_read_mb_s = 1000");
        let mut store = SqliteStore::in_memory().unwrap();
        let mut calls = 0;
        let st = scan(
            request(&cfg, &rules, RunMode::Full, None),
            &mut store,
            &mut |_| calls += 1,
        )
        .unwrap();
        assert!(calls >= 1);
        assert_eq!(st.hashed, 52);
        assert_eq!(
            st.entries, 55,
            "root, sub, a.txt, b.bin, x.log, 50 small files"
        );
        assert_eq!(st.skip_lines, 1);
        assert_eq!(st.errors, 0);
        let files = store.files(st.run_id).unwrap();
        assert!(files.windows(2).all(|w| w[0].skey < w[1].skey));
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
            request(&cfg, &rules, RunMode::Full, None),
            &mut store,
            &mut |_| {},
        )
        .unwrap();
        // Change one file (size differs, so the quick check must re-read it).
        std::fs::write(d.path().join("scan/a.txt"), b"alpha2").unwrap();
        let reference = store.files_sorted(first.run_id).unwrap();
        let st = scan(
            request(&cfg, &rules, RunMode::Quick, Some(reference)),
            &mut store,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(st.carried, 51);
        assert_eq!(st.hashed, 1);
        let old = store.files(first.run_id).unwrap();
        let files = store.files(st.run_id).unwrap();
        let b = files.iter().find(|f| f.path.ends_with("b.bin")).unwrap();
        assert_eq!(b.status, EntryStatus::Carried);
        assert_eq!(
            b.hashes,
            old.iter().find(|f| f.path == b.path).unwrap().hashes
        );
        assert_eq!(store.run(st.run_id).unwrap().mode, RunMode::Quick);
    }

    #[test]
    fn carry_requires_matching_algorithms_and_identity() {
        let (_d, cfg, rules) = setup("");
        let mut store = SqliteStore::in_memory().unwrap();
        let first = scan(
            request(&cfg, &rules, RunMode::Full, None),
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
        let algos = rules.rule(0).algos.clone();
        let job = |meta: FileMeta, algos: Vec<&'static AlgoInfo>| Job {
            seq: 0,
            path: PathBuf::from(&rec.path),
            skey: rec.skey.clone(),
            meta,
            rule: rec.rule.clone(),
            algos,
        };
        assert!(carry(&job(rec.meta.clone(), algos.clone()), &rec).is_some());
        let mut more = algos.clone();
        more.push(hashwarden_core::algo::lookup("md5").unwrap());
        assert!(carry(&job(rec.meta.clone(), more), &rec).is_none());
        let mut meta = rec.meta.clone();
        meta.file_id = Some(1);
        assert!(carry(&job(meta, algos), &rec).is_none());
    }

    fn empty_record() -> FileRecord {
        FileRecord {
            path: String::new(),
            path_raw: vec![],
            skey: vec![],
            meta: FileMeta::default(),
            rule: String::new(),
            status: EntryStatus::Hashed,
            hashes: Default::default(),
        }
    }

    #[test]
    fn reference_errors_are_fatal() {
        let (_d, cfg, rules) = setup("");
        let mut store = SqliteStore::in_memory().unwrap();
        let bad: RecordIter =
            Box::new(vec![Err(hashwarden_store::StoreError::Other("broken".into()))].into_iter());
        let err = scan(
            request(&cfg, &rules, RunMode::Quick, Some(bad)),
            &mut store,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("broken"));
        // A reference that fails later, while seeking.
        let later: RecordIter = Box::new(
            vec![
                Ok(empty_record()),
                Err(hashwarden_store::StoreError::Other("later".into())),
            ]
            .into_iter(),
        );
        let err = scan(
            request(&cfg, &rules, RunMode::Quick, Some(later)),
            &mut store,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("later"));
    }

    #[test]
    fn unreadable_file_becomes_failed_outcome() {
        let limiter = Limiter::new(0);
        let job = Job {
            seq: 7,
            path: PathBuf::from("/definitely/missing/file"),
            skey: vec![],
            meta: FileMeta {
                size: 1,
                ..FileMeta::default()
            },
            rule: "/".into(),
            algos: vec![hashwarden_core::algo::lookup("sha256").unwrap()],
        };
        match hash_job(&Direct, job, 4096, &limiter) {
            Outcome::Failed { seq: 7, skip } => assert_eq!(skip.reason, SkipReason::Unreadable),
            _ => panic!("expected failure"),
        }
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            skip_for_error(Path::new("/x"), &e).reason,
            SkipReason::PermissionDenied
        );
    }

    #[test]
    fn changed_metadata_is_retried_with_fresh_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let limiter = Limiter::new(0);
        let algos = vec![hashwarden_core::algo::lookup("sha256").unwrap()];
        // Walker saw a different size: first attempt is unstable, the retry uses fresh metadata.
        let job = Job {
            seq: 0,
            path: p,
            skey: vec![],
            meta: FileMeta {
                size: 99,
                ..FileMeta::default()
            },
            rule: "/".into(),
            algos,
        };
        match hash_job(&Direct, job, 4096, &limiter) {
            Outcome::Record { rec, bytes, .. } => {
                assert_eq!(rec.status, EntryStatus::Hashed);
                assert_eq!(bytes, 3);
            }
            _ => panic!("expected record"),
        }
    }

    #[test]
    fn limiter_sleeps_when_ahead() {
        let l = Limiter::new(1_000_000);
        let t = Instant::now();
        l.account(50_000);
        assert!(t.elapsed() >= Duration::from_millis(40));
    }
}
