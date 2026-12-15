//! Compare two runs with constant memory.
//!
//! Both runs are read as streams sorted by sort key and merged like the
//! merge step of merge sort. Entries present in both runs are compared on the
//! spot. Entries present on only one side are candidates for "moved"; they
//! are spilled to a temporary SQLite file on disk, and after the merge the
//! moves are paired there with window functions (SQLite sorts on disk). So
//! memory stays flat for 50M or 100M entries; disk use is proportional to
//! the number of added + removed entries only.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use hashwarden_core::config::Check;
use hashwarden_core::model::{EntryStatus, FileKind, FileRecord};
use rusqlite::{Connection, params};
use serde::Serialize;

use crate::strength;

/// Kind of change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ChangeKind {
    /// Content hash differs.
    ContentChanged,
    /// One or more watched attributes differ.
    MetadataChanged,
    /// Present only in the new run.
    New,
    /// Present only in the old run.
    Removed,
    /// Same file found under another path.
    Moved {
        /// Old path.
        from: String,
    },
    /// File changed while it was being read.
    Unstable,
    /// Both runs hashed the file but with no algorithm in common.
    Unverifiable,
}

impl ChangeKind {
    /// Stable name used in summaries.
    pub fn name(&self) -> &'static str {
        match self {
            ChangeKind::ContentChanged => "content_changed",
            ChangeKind::MetadataChanged => "metadata_changed",
            ChangeKind::New => "new",
            ChangeKind::Removed => "removed",
            ChangeKind::Moved { .. } => "moved",
            ChangeKind::Unstable => "unstable",
            ChangeKind::Unverifiable => "unverifiable",
        }
    }
}

/// One reported change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Path in the new run (old run for `Removed`).
    pub path: String,
    /// What happened.
    #[serde(flatten)]
    pub kind: ChangeKind,
    /// Human readable details, for example `size 10 -> 12`.
    pub details: Vec<String>,
}

/// Receives changes as they are found.
pub trait ChangeSink {
    /// One change.
    fn change(&mut self, c: &Change) -> io::Result<()>;
}

impl ChangeSink for Vec<Change> {
    fn change(&mut self, c: &Change) -> io::Result<()> {
        self.push(c.clone());
        Ok(())
    }
}

/// Counts per change kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CompareStats {
    /// Count per kind name.
    pub counts: BTreeMap<&'static str, u64>,
    /// Entries compared on both sides.
    pub matched: u64,
}

impl CompareStats {
    /// Total number of changes.
    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }
}

/// Compare error.
#[derive(Debug, thiserror::Error)]
pub enum CompareError {
    /// Reading a run failed.
    #[error("reading run: {0}")]
    Source(String),
    /// Writing the report failed.
    #[error("writing report: {0}")]
    Io(#[from] io::Error),
    /// Spill database failed.
    #[error("spill database: {0}")]
    Spill(#[from] rusqlite::Error),
    /// Input not sorted by sort key.
    #[error("input of {0} run is not sorted by sort key")]
    Unsorted(&'static str),
}

fn fmt_opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref()
        .map(|x| x.to_string())
        .unwrap_or_else(|| "-".into())
}

fn diff_field<T: PartialEq + std::fmt::Display>(
    name: &str,
    a: &Option<T>,
    b: &Option<T>,
    out: &mut Vec<String>,
) {
    if a != b {
        out.push(format!("{name} {} -> {}", fmt_opt(a), fmt_opt(b)));
    }
}

/// True for entries whose content and size are expected to change (growing logs).
fn is_growing(r: &FileRecord) -> bool {
    r.status == EntryStatus::MetadataOnly && r.meta.kind == Some(FileKind::File)
}

/// Compare content hashes; `None` if there is no common algorithm.
fn content_differs(a: &FileRecord, b: &FileRecord) -> Option<Vec<String>> {
    let common: Vec<_> = a
        .hashes
        .keys()
        .filter(|k| b.hashes.contains_key(*k))
        .collect();
    if common.is_empty() {
        return None;
    }
    Some(
        common
            .into_iter()
            .filter(|k| a.hashes[*k] != b.hashes[*k])
            .map(|k| format!("{k} differs"))
            .collect(),
    )
}

/// Compare one entry present in both runs.
pub fn compare_entry(old: &FileRecord, new: &FileRecord, checks: &[Check]) -> Option<Change> {
    let growing = is_growing(new) || is_growing(old);
    let mut meta = Vec::new();
    let (a, b) = (&old.meta, &new.meta);
    for c in checks {
        match c {
            Check::Content => {}
            Check::Size if !growing && b.kind != Some(FileKind::Dir) => {
                if a.size != b.size {
                    meta.push(format!("size {} -> {}", a.size, b.size));
                }
            }
            Check::Mtime if !growing => diff_field("mtime", &a.mtime_ns, &b.mtime_ns, &mut meta),
            Check::Ctime if !growing => diff_field("ctime", &a.ctime_ns, &b.ctime_ns, &mut meta),
            Check::Owner => {
                diff_field("uid", &a.uid, &b.uid, &mut meta);
                diff_field("gid", &a.gid, &b.gid, &mut meta);
            }
            Check::Mode => {
                diff_field(
                    "mode",
                    &a.mode.map(|m| format!("{m:o}")),
                    &b.mode.map(|m| format!("{m:o}")),
                    &mut meta,
                );
                diff_field(
                    "attributes",
                    &a.attributes.map(|m| format!("{m:#x}")),
                    &b.attributes.map(|m| format!("{m:#x}")),
                    &mut meta,
                );
            }
            Check::Type => {
                diff_field(
                    "type",
                    &a.kind.map(|k| k.as_str()),
                    &b.kind.map(|k| k.as_str()),
                    &mut meta,
                );
                diff_field("link", &a.link_target, &b.link_target, &mut meta);
            }
            Check::Inode => diff_field("file_id", &a.file_id, &b.file_id, &mut meta),
            _ => {}
        }
    }
    if new.status == EntryStatus::Unstable {
        return Some(Change {
            path: new.path.clone(),
            kind: ChangeKind::Unstable,
            details: meta,
        });
    }
    if checks.contains(&Check::Content)
        && !growing
        && !old.hashes.is_empty()
        && !new.hashes.is_empty()
    {
        match content_differs(old, new) {
            None => {
                let mut details = vec!["no common hash algorithm (rule list changed?)".to_string()];
                details.extend(meta);
                return Some(Change {
                    path: new.path.clone(),
                    kind: ChangeKind::Unverifiable,
                    details,
                });
            }
            Some(diffs) if !diffs.is_empty() => {
                let mut details = diffs;
                details.extend(meta);
                return Some(Change {
                    path: new.path.clone(),
                    kind: ChangeKind::ContentChanged,
                    details,
                });
            }
            Some(_) => {}
        }
    }
    (!meta.is_empty()).then(|| Change {
        path: new.path.clone(),
        kind: ChangeKind::MetadataChanged,
        details: meta,
    })
}

/// Content signature for move matching: strongest algorithm and its digest.
fn signature(r: &FileRecord) -> Option<String> {
    r.hashes
        .iter()
        .max_by_key(|(k, _)| (strength(k), *k))
        .map(|(k, v)| format!("{k}:{}", hex::encode(v)))
}

/// Added/removed candidates on disk.
struct MoveSpill {
    conn: Connection,
    _file: tempfile::NamedTempFile,
    pending: u64,
}

impl MoveSpill {
    fn new(dir: &Path) -> Result<Self, CompareError> {
        std::fs::create_dir_all(dir)?;
        let file = tempfile::Builder::new()
            .prefix("hashwarden-compare-")
            .suffix(".db")
            .tempfile_in(dir)?;
        let conn = Connection::open(file.path())?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = FILE; PRAGMA cache_size = -16000;
             CREATE TABLE cand(side INTEGER NOT NULL, skey BLOB NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL,
                 device INTEGER, file_id INTEGER, is_file INTEGER NOT NULL, sig TEXT, matched INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (side, skey)) WITHOUT ROWID;
             CREATE TABLE moves(new_skey BLOB NOT NULL, new_path TEXT NOT NULL, old_skey BLOB NOT NULL, old_path TEXT NOT NULL);
             BEGIN;",
        )?;
        Ok(MoveSpill {
            conn,
            _file: file,
            pending: 0,
        })
    }

    fn add(&mut self, side: i64, r: &FileRecord) -> Result<(), CompareError> {
        self.conn
            .prepare_cached(
                "INSERT OR REPLACE INTO cand(side, skey, path, size, device, file_id, is_file, sig) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                side,
                r.skey,
                r.path,
                r.meta.size as i64,
                r.meta.device.map(|v| v as i64),
                r.meta.file_id.map(|v| v as i64),
                (r.meta.kind == Some(FileKind::File)) as i64,
                signature(r),
            ])?;
        self.pending += 1;
        if self.pending >= 50_000 {
            self.conn.execute_batch("COMMIT; BEGIN;")?;
            self.pending = 0;
        }
        Ok(())
    }

    /// Pair moves, then emit moved, new and removed entries (each in sort key order).
    fn finish(
        self,
        stats: &mut CompareStats,
        sink: &mut dyn ChangeSink,
    ) -> Result<(), CompareError> {
        // Rank candidates per key on each side, index one side, then join on
        // (key, rank): pairs copies one-to-one, all on disk.
        let pair = |key: &str, extra: &str| {
            format!(
                "DROP TABLE IF EXISTS ra; DROP TABLE IF EXISTS rr;
                 CREATE TABLE ra AS SELECT skey, path, {key}, ROW_NUMBER() OVER (PARTITION BY {key} ORDER BY skey) rn
                   FROM cand WHERE side = 1 AND matched = 0 AND is_file = 1 {extra};
                 CREATE TABLE rr AS SELECT skey, path, {key}, ROW_NUMBER() OVER (PARTITION BY {key} ORDER BY skey) rn
                   FROM cand WHERE side = 0 AND matched = 0 AND is_file = 1 {extra};
                 CREATE INDEX rr_key ON rr({key}, rn);
                 INSERT INTO moves SELECT ra.skey, ra.path, rr.skey, rr.path FROM ra JOIN rr USING ({key}, rn);
                 UPDATE cand SET matched = 1 WHERE side = 1 AND skey IN (SELECT new_skey FROM moves);
                 UPDATE cand SET matched = 1 WHERE side = 0 AND skey IN (SELECT old_skey FROM moves);"
            )
        };
        self.conn.execute_batch("COMMIT;")?;
        // 1. Same file identity (device + file id) and same size.
        self.conn.execute_batch(&pair(
            "device, file_id, size",
            "AND file_id IS NOT NULL AND device IS NOT NULL",
        ))?;
        // 2. Same size and same strongest digest (non-empty files only).
        self.conn
            .execute_batch(&pair("size, sig", "AND sig IS NOT NULL AND size > 0"))?;

        let mut emit =
            |kind_of: &dyn Fn(String) -> ChangeKind, sql: &str| -> Result<(), CompareError> {
                let mut st = self.conn.prepare(sql)?;
                let mut rows = st.query([])?;
                while let Some(row) = rows.next()? {
                    let path: String = row.get(0)?;
                    let other: String = row.get(1)?;
                    let c = Change {
                        path,
                        kind: kind_of(other),
                        details: vec![],
                    };
                    *stats.counts.entry(c.kind.name()).or_default() += 1;
                    sink.change(&c)?;
                }
                Ok(())
            };
        emit(
            &|from| ChangeKind::Moved { from },
            "SELECT new_path, old_path FROM moves ORDER BY new_skey",
        )?;
        emit(
            &|_| ChangeKind::New,
            "SELECT path, '' FROM cand WHERE side = 1 AND matched = 0 ORDER BY skey",
        )?;
        emit(
            &|_| ChangeKind::Removed,
            "SELECT path, '' FROM cand WHERE side = 0 AND matched = 0 ORDER BY skey",
        )?;
        Ok(())
    }
}

/// A record stream as consumed by [`compare_streams`].
pub type RecordStream<'a, E> = &'a mut dyn Iterator<Item = Result<FileRecord, E>>;

fn next_rec<E: std::fmt::Display>(
    it: RecordStream<'_, E>,
    prev: Option<&FileRecord>,
    side: &'static str,
) -> Result<Option<FileRecord>, CompareError> {
    match it.next() {
        None => Ok(None),
        Some(Err(e)) => Err(CompareError::Source(e.to_string())),
        Some(Ok(r)) => {
            if prev.is_some_and(|p| p.skey >= r.skey) {
                return Err(CompareError::Unsorted(side));
            }
            Ok(Some(r))
        }
    }
}

/// Compare two runs given as streams sorted by sort key. Changes go to `sink`
/// as they are found; `spill_dir` holds a temporary file for move matching.
/// `checks_for` maps a rule path to its watched attributes.
pub fn compare_streams<E: std::fmt::Display>(
    old: RecordStream<'_, E>,
    new: RecordStream<'_, E>,
    checks_for: &dyn Fn(&str) -> Vec<Check>,
    spill_dir: &Path,
    sink: &mut dyn ChangeSink,
) -> Result<CompareStats, CompareError> {
    let mut stats = CompareStats::default();
    let mut spill = MoveSpill::new(spill_dir)?;
    let mut checks_cache: BTreeMap<String, Vec<Check>> = BTreeMap::new();
    let mut o = next_rec(old, None, "old")?;
    let mut n = next_rec(new, None, "new")?;
    loop {
        match (o.take(), n.take()) {
            (None, None) => break,
            (Some(a), None) => {
                spill.add(0, &a)?;
                o = next_rec(old, Some(&a), "old")?;
            }
            (None, Some(b)) => {
                spill.add(1, &b)?;
                n = next_rec(new, Some(&b), "new")?;
            }
            (Some(a), Some(b)) => match a.skey.cmp(&b.skey) {
                std::cmp::Ordering::Less => {
                    spill.add(0, &a)?;
                    o = next_rec(old, Some(&a), "old")?;
                    n = Some(b);
                }
                std::cmp::Ordering::Greater => {
                    spill.add(1, &b)?;
                    n = next_rec(new, Some(&b), "new")?;
                    o = Some(a);
                }
                std::cmp::Ordering::Equal => {
                    stats.matched += 1;
                    let checks = checks_cache
                        .entry(b.rule.clone())
                        .or_insert_with(|| checks_for(&b.rule));
                    if let Some(c) = compare_entry(&a, &b, checks) {
                        *stats.counts.entry(c.kind.name()).or_default() += 1;
                        sink.change(&c)?;
                    }
                    o = next_rec(old, Some(&a), "old")?;
                    n = next_rec(new, Some(&b), "new")?;
                }
            },
        }
    }
    spill.finish(&mut stats, sink)?;
    Ok(stats)
}

/// Convenience for small, in-memory runs: sorts, compares, returns changes
/// ordered by path.
pub fn compare(
    old: &[FileRecord],
    new: &[FileRecord],
    checks_for: &dyn Fn(&str) -> Vec<Check>,
) -> Vec<Change> {
    let mut a = old.to_vec();
    let mut b = new.to_vec();
    a.sort_by(|x, y| x.skey.cmp(&y.skey));
    b.sort_by(|x, y| x.skey.cmp(&y.skey));
    let mut out: Vec<Change> = Vec::new();
    let mut ia = a.into_iter().map(Ok::<_, String>);
    let mut ib = b.into_iter().map(Ok::<_, String>);
    compare_streams(
        &mut ia,
        &mut ib,
        checks_for,
        &std::env::temp_dir(),
        &mut out,
    )
    .expect("in-memory compare");
    out.sort_by(|x, y| x.path.cmp(&y.path).then(x.kind.cmp(&y.kind)));
    out
}

/// Count changes per kind name (for summaries).
pub fn summary(changes: &[Change]) -> BTreeMap<&'static str, u64> {
    let mut m = BTreeMap::new();
    for c in changes {
        *m.entry(c.kind.name()).or_default() += 1;
    }
    m
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hashwarden_core::model::FileMeta;
    use hashwarden_core::sortkey::sort_key;

    pub(crate) fn file(path: &str, size: u64, h: &[(&str, &[u8])]) -> FileRecord {
        FileRecord {
            path: path.into(),
            path_raw: vec![],
            skey: sort_key(Path::new(path)),
            meta: FileMeta {
                kind: Some(FileKind::File),
                size,
                mtime_ns: Some(1),
                ctime_ns: Some(1),
                mode: Some(0o644),
                uid: Some(1000),
                gid: Some(1000),
                file_id: Some(size + 100),
                device: Some(1),
                ..FileMeta::default()
            },
            rule: "/".into(),
            status: EntryStatus::Hashed,
            hashes: h.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect(),
        }
    }

    fn all(_: &str) -> Vec<Check> {
        Check::ALL.to_vec()
    }

    #[test]
    fn identical_runs_have_no_changes() {
        let a = vec![
            file("/a", 1, &[("sha256", b"x")]),
            file("/b", 2, &[("sha256", b"y")]),
        ];
        assert!(compare(&a, &a, &all).is_empty());
    }

    #[test]
    fn detects_every_kind() {
        let old = vec![
            file("/content", 1, &[("sha256", b"x")]),
            file("/meta", 2, &[("sha256", b"y")]),
            file("/gone", 3, &[("sha256", b"z")]),
            file("/moved-old", 4, &[("sha256", b"m")]),
            file("/algo", 5, &[("md5", b"q")]),
            file("/shaky", 6, &[("sha256", b"s")]),
        ];
        let mut content = file("/content", 1, &[("sha256", b"X")]);
        content.meta.mtime_ns = Some(2);
        let mut meta = file("/meta", 2, &[("sha256", b"y")]);
        meta.meta.mode = Some(0o600);
        meta.meta.uid = Some(0);
        let mut moved = file("/moved-new", 4, &[("sha256", b"m")]);
        moved.meta.file_id = Some(999);
        let mut shaky = file("/shaky", 6, &[("sha256", b"s")]);
        shaky.status = EntryStatus::Unstable;
        let new = vec![
            content,
            meta,
            moved,
            file("/algo", 5, &[("sha256", b"q")]),
            file("/fresh", 7, &[]),
            shaky,
        ];
        let ch = compare(&old, &new, &all);
        let kinds: BTreeMap<_, _> = ch
            .iter()
            .map(|c| (c.path.as_str(), c.kind.clone()))
            .collect();
        assert_eq!(kinds["/content"], ChangeKind::ContentChanged);
        assert_eq!(kinds["/meta"], ChangeKind::MetadataChanged);
        assert_eq!(kinds["/gone"], ChangeKind::Removed);
        assert_eq!(
            kinds["/moved-new"],
            ChangeKind::Moved {
                from: "/moved-old".into()
            }
        );
        assert_eq!(kinds["/algo"], ChangeKind::Unverifiable);
        assert_eq!(kinds["/fresh"], ChangeKind::New);
        assert_eq!(kinds["/shaky"], ChangeKind::Unstable);
        let c = ch.iter().find(|c| c.path == "/content").unwrap();
        assert_eq!(c.details, vec!["sha256 differs", "mtime 1 -> 2"]);
        let m = ch.iter().find(|c| c.path == "/meta").unwrap();
        assert_eq!(m.details, vec!["uid 1000 -> 0", "mode 644 -> 600"]);
        let s = summary(&ch);
        assert_eq!(s["moved"], 1);
        assert_eq!(s.values().sum::<u64>(), 7);
    }

    #[test]
    fn checks_limit_what_alarms() {
        let old = vec![file("/a", 1, &[("sha256", b"x")])];
        let mut n = file("/a", 1, &[("sha256", b"x")]);
        n.meta.mtime_ns = Some(9);
        n.meta.link_target = Some("t".into());
        n.meta.file_id = Some(5);
        n.meta.attributes = Some(0x20);
        assert!(
            compare(&old, std::slice::from_ref(&n), &|_| vec![
                Check::Content,
                Check::Size
            ])
            .is_empty()
        );
        let ch = compare(&old, &[n], &all);
        assert_eq!(
            ch[0].details,
            vec![
                "mtime 1 -> 9",
                "attributes - -> 0x20",
                "link - -> t",
                "file_id 101 -> 5"
            ]
        );
    }

    #[test]
    fn growing_logs_only_alarm_on_owner_mode() {
        let mut o = file("/app.log", 10, &[]);
        o.status = EntryStatus::MetadataOnly;
        let mut n = o.clone();
        n.meta.size = 99;
        n.meta.mtime_ns = Some(50);
        n.meta.ctime_ns = Some(50);
        assert!(compare(std::slice::from_ref(&o), std::slice::from_ref(&n), &all).is_empty());
        n.meta.gid = Some(0);
        assert_eq!(
            compare(&[o], &[n], &all)[0].kind,
            ChangeKind::MetadataChanged
        );
    }

    #[test]
    fn directories_ignore_size_and_moves_need_files() {
        let mut d = file("/d", 0, &[]);
        d.meta.kind = Some(FileKind::Dir);
        d.status = EntryStatus::MetadataOnly;
        let mut d2 = d.clone();
        d2.meta.size = 4096;
        assert!(compare(std::slice::from_ref(&d), &[d2], &all).is_empty());
        let mut moved_dir = d.clone();
        moved_dir.path = "/e".into();
        moved_dir.skey = sort_key(Path::new("/e"));
        let ch = compare(&[d], &[moved_dir], &all);
        assert_eq!(ch.len(), 2);
    }

    #[test]
    fn move_by_identical_hashes_and_one_to_one_pairing() {
        let o = file("/x", 3, &[("sha256", b"k")]);
        let mut n = file("/y", 3, &[("sha256", b"k")]);
        n.meta.device = Some(2);
        let ch = compare(&[o], &[n], &all);
        assert_eq!(ch[0].kind, ChangeKind::Moved { from: "/x".into() });

        // Two removed copies, three added copies with the same content:
        // two moves, one new. Inode reuse with a different size is not a move.
        let mut olds = vec![
            file("/o1", 8, &[("sha256", b"c")]),
            file("/o2", 8, &[("sha256", b"c")]),
        ];
        for (i, r) in olds.iter_mut().enumerate() {
            r.meta.file_id = Some(10 + i as u64);
        }
        let mut news = vec![
            file("/n1", 8, &[("sha256", b"c")]),
            file("/n2", 8, &[("sha256", b"c")]),
            file("/n3", 8, &[("sha256", b"c")]),
        ];
        for (i, r) in news.iter_mut().enumerate() {
            r.meta.file_id = Some(20 + i as u64);
        }
        let mut reused = file("/r-new", 9, &[("sha256", b"other")]);
        reused.meta.file_id = Some(777);
        let mut reused_old = file("/r-old", 5, &[("sha256", b"gone")]);
        reused_old.meta.file_id = Some(777);
        olds.push(reused_old);
        news.push(reused);
        let s = summary(&compare(&olds, &news, &all));
        assert_eq!(s["moved"], 2);
        assert_eq!(s["new"], 2);
        assert_eq!(s["removed"], 1);
    }

    struct CountSink(u64);
    impl ChangeSink for CountSink {
        fn change(&mut self, _: &Change) -> io::Result<()> {
            self.0 += 1;
            Ok(())
        }
    }

    #[test]
    fn many_added_and_removed_entries_stream_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let olds: Vec<_> = (0..30_000u64)
            .map(|i| {
                file(
                    &format!("/old/{i:06}"),
                    10 + i,
                    &[("sha256", &i.to_le_bytes())],
                )
            })
            .collect();
        let news: Vec<_> = (0..30_000u64)
            .map(|i| {
                file(
                    &format!("/new/{i:06}"),
                    10 + i,
                    &[("sha256", &i.to_le_bytes())],
                )
            })
            .collect();
        let mut a = olds.into_iter().map(Ok::<_, String>);
        let mut b = news.into_iter().map(Ok::<_, String>);
        let mut count = CountSink(0);
        let stats = compare_streams(&mut a, &mut b, &all, dir.path(), &mut count).unwrap();
        assert_eq!(stats.counts["moved"], 30_000);
        assert_eq!(count.0, 30_000);
        assert_eq!(stats.total(), 30_000);
        // The spill file is removed afterwards.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn errors_and_unsorted_input() {
        let dir = tempfile::tempdir().unwrap();
        let mut bad = vec![Err::<FileRecord, String>("boom".into())].into_iter();
        let mut empty = std::iter::empty::<Result<FileRecord, String>>();
        let mut sink: Vec<Change> = Vec::new();
        let e = compare_streams(&mut bad, &mut empty, &all, dir.path(), &mut sink).unwrap_err();
        assert!(e.to_string().contains("boom"));
        let mut unsorted = vec![Ok(file("/b", 1, &[])), Ok(file("/a", 1, &[]))].into_iter();
        let mut empty = std::iter::empty::<Result<FileRecord, String>>();
        let e =
            compare_streams(&mut empty, &mut unsorted, &all, dir.path(), &mut sink).unwrap_err();
        assert!(matches!(e, CompareError::Unsorted("new")));
        assert_eq!(ChangeKind::Unverifiable.name(), "unverifiable");
    }
}
