//! SQLite backend: one database file `hashwarden.db` in the data directory.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use hashwarden_core::model::{
    EntryStatus, FileKind, FileMeta, FileRecord, RunInfo, RunMode, SkipRecord,
};
use hashwarden_core::rules::SkipReason;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::{DupeCandidate, DupeIter, RecordIter, Result, Store, StoreError};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    host TEXT NOT NULL,
    started_ns INTEGER NOT NULL,
    finished_ns INTEGER,
    config_hash TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    mode TEXT NOT NULL,
    baseline INTEGER NOT NULL DEFAULT 0,
    files INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    skey BLOB NOT NULL,
    path TEXT NOT NULL,
    path_raw BLOB NOT NULL,
    kind TEXT,
    size INTEGER NOT NULL,
    mtime_ns INTEGER, atime_ns INTEGER, ctime_ns INTEGER, btime_ns INTEGER,
    mode INTEGER, attributes INTEGER, uid INTEGER, gid INTEGER,
    file_id INTEGER, device INTEGER, nlink INTEGER,
    link_target TEXT,
    rule TEXT NOT NULL,
    status TEXT NOT NULL,
    UNIQUE (run_id, skey)
);
CREATE INDEX IF NOT EXISTS files_run_size ON files(run_id, size);
CREATE TABLE IF NOT EXISTS hashes (
    file_row INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    algo TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (file_row, algo)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS skips (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL,
    count INTEGER NOT NULL
);
"#;

const RUN_COLS: &str =
    "id, host, started_ns, finished_ns, config_hash, tool_version, mode, baseline, files, bytes";

static MEMORY_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

fn open_conn(source: &str) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

/// SQLite implementation of [`Store`].
pub struct SqliteStore {
    conn: Connection,
    /// Path or shared-memory URI, so readers can open their own connection.
    source: String,
}

impl SqliteStore {
    /// Open (and create if needed) a database file.
    pub fn open(path: &Path) -> Result<Self> {
        let source = path.to_string_lossy().into_owned();
        Self::init(open_conn(&source)?, source)
    }

    /// In-memory database (tests). Readers share it through a named shared cache.
    pub fn in_memory() -> Result<Self> {
        let n = MEMORY_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let source = format!(
            "file:hw-mem-{}-{n}?mode=memory&cache=shared",
            std::process::id()
        );
        Self::init(open_conn(&source)?, source)
    }

    fn init(conn: Connection, source: String) -> Result<Self> {
        if !source.starts_with("file:") {
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        }
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = FILE;",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('format_version', ?1)",
            params![hashwarden_core::FORMAT_VERSION.to_string()],
        )?;
        let v: String = conn.query_row(
            "SELECT value FROM meta WHERE key = 'format_version'",
            [],
            |r| r.get(0),
        )?;
        if v != hashwarden_core::FORMAT_VERSION.to_string() {
            return Err(StoreError::Corrupt(format!(
                "database format version {v}, this build reads {}",
                hashwarden_core::FORMAT_VERSION
            )));
        }
        Ok(SqliteStore { conn, source })
    }

    /// A separate connection for a streaming reader.
    fn reader(&self) -> Result<Connection> {
        let c = open_conn(&self.source)?;
        c.execute_batch("PRAGMA temp_store = FILE; PRAGMA cache_size = -16000;")?;
        Ok(c)
    }

    fn run_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(RunInfo, String)> {
        let mode: String = r.get(6)?;
        Ok((
            RunInfo {
                id: r.get(0)?,
                host: r.get(1)?,
                started_ns: r.get(2)?,
                finished_ns: r.get(3)?,
                config_hash: r.get(4)?,
                tool_version: r.get(5)?,
                mode: RunMode::Full,
                baseline: r.get::<_, i64>(7)? != 0,
                files: r.get::<_, i64>(8)? as u64,
                bytes: r.get::<_, i64>(9)? as u64,
            },
            mode,
        ))
    }

    fn fix_mode((mut info, mode): (RunInfo, String)) -> Result<RunInfo> {
        info.mode = RunMode::parse(&mode)
            .ok_or_else(|| StoreError::Corrupt(format!("run mode '{mode}'")))?;
        Ok(info)
    }

    fn delete_runs(&mut self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for id in ids {
            tx.execute("DELETE FROM runs WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Run a raw statement (tests use it to simulate corrupt data).
    #[doc(hidden)]
    pub fn execute_raw(&self, sql: &str) -> Result<()> {
        self.conn.execute_batch(sql)?;
        Ok(())
    }
}

impl Store for SqliteStore {
    fn begin_run(
        &mut self,
        host: &str,
        config_hash: &str,
        mode: RunMode,
        started_ns: i64,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO runs(host, started_ns, config_hash, tool_version, mode) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![host, started_ns, config_hash, env!("CARGO_PKG_VERSION"), mode.as_str()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn append_batch(&mut self, run: i64, files: &[FileRecord], skips: &[SkipRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO files(run_id, skey, path, path_raw, kind, size, mtime_ns, atime_ns, ctime_ns, \
                 btime_ns, mode, attributes, uid, gid, file_id, device, nlink, link_target, rule, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
            )?;
            let mut hash =
                tx.prepare_cached("INSERT INTO hashes(file_row, algo, value) VALUES (?1, ?2, ?3)")?;
            for f in files {
                let m = &f.meta;
                ins.execute(params![
                    run,
                    f.skey,
                    f.path,
                    f.path_raw,
                    m.kind.map(|k| k.as_str()),
                    m.size as i64,
                    m.mtime_ns,
                    m.atime_ns,
                    m.ctime_ns,
                    m.btime_ns,
                    m.mode,
                    m.attributes,
                    m.uid,
                    m.gid,
                    m.file_id.map(|v| v as i64),
                    m.device.map(|v| v as i64),
                    m.nlink.map(|v| v as i64),
                    m.link_target,
                    f.rule,
                    f.status.as_str(),
                ])?;
                let row = tx.last_insert_rowid();
                for (algo, value) in &f.hashes {
                    hash.execute(params![row, algo, value])?;
                }
            }
            let mut sk =
                tx.prepare_cached("INSERT INTO skips(run_id, path, reason, detail, count) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            for s in skips {
                sk.execute(params![
                    run,
                    s.path,
                    s.reason.as_str(),
                    s.detail,
                    s.count as i64
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn finish_run(&mut self, run: i64, finished_ns: i64) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE runs SET finished_ns = ?2, \
               files = (SELECT COUNT(*) FROM files WHERE run_id = ?1), \
               bytes = (SELECT COALESCE(SUM(size), 0) FROM files WHERE run_id = ?1 AND status = 'hashed') \
             WHERE id = ?1",
            params![run, finished_ns],
        )?;
        if n == 0 {
            return Err(StoreError::NoSuchRun(run));
        }
        Ok(())
    }

    fn list_runs(&self) -> Result<Vec<RunInfo>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {RUN_COLS} FROM runs ORDER BY id"))?;
        let rows = st.query_map([], Self::run_from_row)?;
        rows.map(|r| Self::fix_mode(r?)).collect()
    }

    fn run(&self, run: i64) -> Result<RunInfo> {
        let row = self
            .conn
            .query_row(
                &format!("SELECT {RUN_COLS} FROM runs WHERE id = ?1"),
                [run],
                Self::run_from_row,
            )
            .optional()?
            .ok_or(StoreError::NoSuchRun(run))?;
        Self::fix_mode(row)
    }

    fn baseline(&self) -> Result<Option<RunInfo>> {
        let row = self
            .conn
            .query_row(
                &format!("SELECT {RUN_COLS} FROM runs WHERE baseline = 1"),
                [],
                Self::run_from_row,
            )
            .optional()?;
        row.map(Self::fix_mode).transpose()
    }

    fn set_baseline(&mut self, run: i64) -> Result<()> {
        let info = self.run(run)?;
        if info.finished_ns.is_none() {
            return Err(StoreError::Corrupt(format!(
                "run {run} did not finish and cannot become the baseline"
            )));
        }
        let tx = self.conn.transaction()?;
        tx.execute("UPDATE runs SET baseline = 0 WHERE baseline = 1", [])?;
        tx.execute("UPDATE runs SET baseline = 1 WHERE id = ?1", [run])?;
        tx.commit()?;
        Ok(())
    }

    fn files_sorted(&self, run: i64) -> Result<RecordIter> {
        self.run(run)?;
        let sql = format!(
            "SELECT {FILE_COLS}, NULL, NULL, h.algo, h.value FROM files f LEFT JOIN hashes h ON h.file_row = f.id \
             WHERE f.run_id = {run} ORDER BY f.skey, f.id"
        );
        let rx = spawn_query(self.reader()?, sql);
        Ok(Box::new(rx.into_iter().map(|r| r.map(|c| c.record))))
    }

    fn dupe_candidates(&self, runs: &[i64], min_size: u64) -> Result<DupeIter> {
        for r in runs {
            self.run(*r)?;
        }
        let conn = self.reader()?;
        let ids = runs
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let filter =
            format!("run_id IN ({ids}) AND kind = 'file' AND status IN ('hashed', 'carried')");
        let min = min_size.max(1).min(i64::MAX as u64) as i64;
        // Sizes that occur at least twice, and per size the algorithms every file has.
        conn.execute_batch(&format!(
            "CREATE TEMP TABLE dsizes(size INTEGER PRIMARY KEY, n INTEGER NOT NULL);
             INSERT INTO dsizes SELECT size, COUNT(*) FROM files WHERE {filter} AND size >= {min}
               GROUP BY size HAVING COUNT(*) > 1;
             CREATE TEMP TABLE dbest(size INTEGER PRIMARY KEY, algo TEXT NOT NULL);"
        ))?;
        {
            let mut st = conn.prepare(&format!(
                "SELECT f.size, h.algo FROM files f JOIN dsizes d ON d.size = f.size JOIN hashes h ON h.file_row = f.id \
                 WHERE f.{} GROUP BY f.size, h.algo HAVING COUNT(*) = MAX(d.n) ORDER BY f.size",
                filter.replace(" AND ", " AND f.")
            ))?;
            let mut ins = conn.prepare("INSERT INTO dbest(size, algo) VALUES (?1, ?2)")?;
            let mut rows = st.query([])?;
            let mut current: Option<(i64, String)> = None;
            while let Some(row) = rows.next()? {
                let (size, algo): (i64, String) = (row.get(0)?, row.get(1)?);
                match &current {
                    Some((s, best)) if *s == size => {
                        if hashwarden_core::algo::strength(&algo)
                            > hashwarden_core::algo::strength(best)
                        {
                            current = Some((size, algo));
                        }
                    }
                    _ => {
                        if let Some((s, best)) = current.take() {
                            ins.execute(params![s, best])?;
                        }
                        current = Some((size, algo));
                    }
                }
            }
            if let Some((s, best)) = current {
                ins.execute(params![s, best])?;
            }
        }
        let sql = format!(
            "SELECT {FILE_COLS}, b.algo, g.value, h.algo, h.value FROM files f \
             JOIN temp.dbest b ON b.size = f.size \
             JOIN hashes g ON g.file_row = f.id AND g.algo = b.algo \
             LEFT JOIN hashes h ON h.file_row = f.id \
             WHERE f.{} ORDER BY f.size DESC, g.value, f.skey, f.run_id, f.id",
            filter.replace(" AND ", " AND f.")
        );
        let rx = spawn_query(conn, sql);
        Ok(Box::new(rx.into_iter()))
    }

    fn skips(&self, run: i64) -> Result<Vec<SkipRecord>> {
        let mut st = self.conn.prepare(
            "SELECT path, reason, detail, count FROM skips WHERE run_id = ?1 ORDER BY rowid",
        )?;
        let rows = st.query_map([run], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (path, reason, detail, count) = row?;
            let reason = SkipReason::parse(&reason)
                .ok_or_else(|| StoreError::Corrupt(format!("skip reason '{reason}'")))?;
            Ok(SkipRecord {
                path,
                reason,
                detail,
                count: count as u64,
            })
        })
        .collect()
    }

    fn prune(&mut self, keep: usize) -> Result<Vec<i64>> {
        let runs = self.list_runs()?;
        let finished: Vec<_> = runs
            .iter()
            .filter(|r| r.finished_ns.is_some() && !r.baseline)
            .collect();
        let excess = finished.len().saturating_sub(keep);
        let victims: Vec<i64> = finished.iter().take(excess).map(|r| r.id).collect();
        self.delete_runs(&victims)?;
        Ok(victims)
    }

    fn delete_unfinished(&mut self) -> Result<Vec<i64>> {
        let victims: Vec<i64> = self
            .list_runs()?
            .iter()
            .filter(|r| r.finished_ns.is_none())
            .map(|r| r.id)
            .collect();
        self.delete_runs(&victims)?;
        Ok(victims)
    }
}

const FILE_COLS: &str = "f.id, f.path, f.path_raw, f.kind, f.size, f.mtime_ns, f.atime_ns, f.ctime_ns, f.btime_ns, \
    f.mode, f.attributes, f.uid, f.gid, f.file_id, f.device, f.nlink, f.link_target, f.rule, f.status, f.skey, f.run_id";

/// Rows buffered between the reader thread and the consumer.
const STREAM_BUFFER: usize = 1024;

fn read_record(r: &rusqlite::Row<'_>) -> Result<FileRecord> {
    let kind: Option<String> = r.get(3)?;
    let status: String = r.get(18)?;
    Ok(FileRecord {
        path: r.get(1)?,
        path_raw: r.get(2)?,
        skey: r.get(19)?,
        meta: FileMeta {
            kind: match kind {
                Some(k) => Some(
                    FileKind::parse(&k)
                        .ok_or_else(|| StoreError::Corrupt(format!("kind '{k}'")))?,
                ),
                None => None,
            },
            size: r.get::<_, i64>(4)? as u64,
            mtime_ns: r.get(5)?,
            atime_ns: r.get(6)?,
            ctime_ns: r.get(7)?,
            btime_ns: r.get(8)?,
            mode: r.get(9)?,
            attributes: r.get(10)?,
            uid: r.get(11)?,
            gid: r.get(12)?,
            file_id: r.get::<_, Option<i64>>(13)?.map(|v| v as u64),
            device: r.get::<_, Option<i64>>(14)?.map(|v| v as u64),
            nlink: r.get::<_, Option<i64>>(15)?.map(|v| v as u64),
            link_target: r.get(16)?,
        },
        rule: r.get(17)?,
        status: EntryStatus::parse(&status)
            .ok_or_else(|| StoreError::Corrupt(format!("status '{status}'")))?,
        hashes: BTreeMap::new(),
    })
}

/// Run one query on its own thread and stream the grouped records through a
/// bounded channel. The query is executed once (SQLite sorts on disk when
/// needed); memory is limited to the channel buffer. Columns: `FILE_COLS`,
/// grouping algorithm, grouping digest, hash algorithm, hash value. Rows of
/// one file must be adjacent (guaranteed by ordering on a unique key).
fn spawn_query(
    conn: Connection,
    sql: String,
) -> crossbeam_channel::Receiver<Result<DupeCandidate>> {
    let (tx, rx) = crossbeam_channel::bounded(STREAM_BUFFER);
    std::thread::spawn(move || {
        let run = || -> Result<()> {
            let mut st = conn.prepare(&sql)?;
            let mut rows = st.query([])?;
            let mut current: Option<(i64, DupeCandidate)> = None;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                if current.as_ref().is_none_or(|(cid, _)| *cid != id) {
                    if let Some((_, done)) = current.take()
                        && tx.send(Ok(done)).is_err()
                    {
                        return Ok(()); // consumer went away
                    }
                    let algo: Option<String> = row.get(21)?;
                    current = Some((
                        id,
                        DupeCandidate {
                            algo: algo.unwrap_or_default(),
                            record: read_record(row)?,
                        },
                    ));
                }
                let algo: Option<String> = row.get(23)?;
                if let (Some(algo), Some((_, c))) = (algo, current.as_mut()) {
                    c.record.hashes.insert(algo, row.get(24)?);
                }
            }
            if let Some((_, done)) = current {
                let _ = tx.send(Ok(done));
            }
            Ok(())
        };
        if let Err(e) = run() {
            let _ = tx.send(Err(e));
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashwarden_core::sortkey::sort_key;

    fn rec(path: &str, size: u64, hash: &[u8]) -> FileRecord {
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), hash.to_vec());
        FileRecord {
            path: path.into(),
            path_raw: path.as_bytes().to_vec(),
            skey: sort_key(Path::new(path)),
            meta: FileMeta {
                kind: Some(FileKind::File),
                size,
                mtime_ns: Some(5),
                mode: Some(0o644),
                file_id: Some(42),
                device: Some(7),
                nlink: Some(1),
                link_target: None,
                ..FileMeta::default()
            },
            rule: "/".into(),
            status: EntryStatus::Hashed,
            hashes,
        }
    }

    #[test]
    fn round_trip_run() {
        let mut s = SqliteStore::in_memory().unwrap();
        let id = s.begin_run("host", "cfg", RunMode::Full, 1).unwrap();
        let mut dir = rec("/a", 0, b"");
        dir.meta.kind = Some(FileKind::Dir);
        dir.status = EntryStatus::MetadataOnly;
        dir.hashes.clear();
        let skip = SkipRecord {
            path: "/tmp".into(),
            reason: SkipReason::IgnorePath,
            detail: "/tmp".into(),
            count: 1,
        };
        s.append_batch(
            id,
            &[rec("/a/x", 3, b"h1"), dir.clone()],
            std::slice::from_ref(&skip),
        )
        .unwrap();
        s.finish_run(id, 9).unwrap();

        let run = s.run(id).unwrap();
        assert_eq!(run.files, 2);
        assert_eq!(run.bytes, 3);
        assert_eq!(run.finished_ns, Some(9));
        assert_eq!(run.mode, RunMode::Full);
        assert_eq!(run.tool_version, env!("CARGO_PKG_VERSION"));

        assert_eq!(s.files(id).unwrap(), vec![dir, rec("/a/x", 3, b"h1")]);
        assert_eq!(s.skips(id).unwrap(), vec![skip]);
    }

    #[test]
    fn streams_many_pages_in_sort_key_order() {
        let mut s = SqliteStore::in_memory().unwrap();
        let id = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut recs: Vec<_> = (0..4017)
            .map(|i| rec(&format!("/d{}/f{i}", i % 7), 10, b"x"))
            .collect();
        // Insert in a scrambled order; reading must still be sorted.
        recs.reverse();
        s.append_batch(id, &recs, &[]).unwrap();
        let out: Vec<_> = s.files_sorted(id).unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(out.len(), recs.len());
        // Dropping a stream early stops its reader thread without errors.
        let mut partial = s.files_sorted(id).unwrap();
        assert!(partial.next().is_some());
        drop(partial);
        assert!(out.windows(2).all(|w| w[0].skey < w[1].skey));
        assert!(out.iter().all(|r| r.hashes.len() == 1));
    }

    #[test]
    fn dupe_candidates_across_runs() {
        let mut s = SqliteStore::in_memory().unwrap();
        let a = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let b = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut recs = Vec::new();
        for i in 0..2005 {
            recs.push(rec(&format!("/same/{i}"), 100, b"x"));
        }
        recs.push(rec("/unique", 7, b"u"));
        recs.push(rec("/small", 1, b"s"));
        let mut empty = rec("/empty", 0, b"e");
        empty.meta.size = 0;
        recs.push(empty.clone());
        s.append_batch(a, &recs, &[]).unwrap();
        s.append_batch(
            b,
            &[
                rec("/small2", 1, b"s"),
                rec("/big", 500, b"b"),
                rec("/big2", 500, b"b"),
                empty,
            ],
            &[],
        )
        .unwrap();
        let out: Vec<_> = s
            .dupe_candidates(&[a, b], 1)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let sizes: Vec<u64> = out.iter().map(|c| c.record.meta.size).collect();
        assert_eq!(sizes.iter().filter(|&&z| z == 500).count(), 2);
        assert_eq!(sizes.iter().filter(|&&z| z == 100).count(), 2005);
        assert_eq!(sizes.iter().filter(|&&z| z == 1).count(), 2);
        assert!(!sizes.contains(&7) && !sizes.contains(&0));
        assert!(sizes.windows(2).all(|w| w[0] >= w[1]));
        assert!(
            out.iter()
                .all(|c| c.algo == "sha256" && c.record.hashes.len() == 1)
        );
        let big_only: Vec<_> = s
            .dupe_candidates(&[a, b], 200)
            .unwrap()
            .map(|r| r.unwrap().record.path)
            .collect();
        assert_eq!(big_only, vec!["/big", "/big2"]);
        assert!(s.dupe_candidates(&[999], 1).is_err());

        // The strongest algorithm common to a size group is chosen; equal digests are adjacent.
        let c = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut x = rec("/x", 42, b"B");
        x.hashes.insert("md5".into(), b"m1".to_vec());
        let mut y = rec("/y", 42, b"A");
        y.hashes.insert("md5".into(), b"m2".to_vec());
        let mut z = rec("/z", 42, b"B");
        z.hashes.insert("crc32".into(), b"c".to_vec());
        s.append_batch(c, &[x, y, z], &[]).unwrap();
        let got: Vec<_> = s
            .dupe_candidates(&[c], 1)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(got.iter().all(|g| g.algo == "sha256"));
        let order: Vec<_> = got.iter().map(|g| g.record.path.as_str()).collect();
        assert_eq!(order, vec!["/y", "/x", "/z"]);
    }

    #[test]
    fn baseline_and_pruning() {
        let mut s = SqliteStore::in_memory().unwrap();
        let mut ids = Vec::new();
        for i in 0..4 {
            let id = s.begin_run("h", "c", RunMode::Quick, i).unwrap();
            s.finish_run(id, i + 1).unwrap();
            ids.push(id);
        }
        let unfinished = s.begin_run("h", "c", RunMode::Full, 10).unwrap();
        assert!(s.baseline().unwrap().is_none());
        assert!(s.set_baseline(unfinished).is_err());
        s.set_baseline(ids[0]).unwrap();
        s.set_baseline(ids[1]).unwrap();
        assert_eq!(s.baseline().unwrap().unwrap().id, ids[1]);
        assert_eq!(
            s.list_runs().unwrap().iter().filter(|r| r.baseline).count(),
            1
        );

        let deleted = s.prune(1).unwrap();
        assert_eq!(deleted, vec![ids[0], ids[2]]);
        assert_eq!(s.delete_unfinished().unwrap(), vec![unfinished]);
        let left: Vec<_> = s.list_runs().unwrap().iter().map(|r| r.id).collect();
        assert_eq!(left, vec![ids[1], ids[3]]);
        assert_eq!(s.run(ids[3]).unwrap().mode, RunMode::Quick);
    }

    #[test]
    fn missing_runs_and_corruption() {
        let mut s = SqliteStore::in_memory().unwrap();
        assert!(matches!(s.run(99), Err(StoreError::NoSuchRun(99))));
        assert!(s.files(99).is_err());
        assert!(s.finish_run(99, 1).is_err());
        let id = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        s.append_batch(id, &[rec("/x", 1, b"h")], &[]).unwrap();
        s.execute_raw("UPDATE files SET status = 'weird'").unwrap();
        assert!(matches!(s.files(id), Err(StoreError::Corrupt(_))));
        s.execute_raw("UPDATE files SET status = 'hashed', kind = 'blob'")
            .unwrap();
        assert!(s.files(id).is_err());
        s.execute_raw("UPDATE files SET kind = NULL").unwrap();
        assert_eq!(s.files(id).unwrap()[0].meta.kind, None);
        s.execute_raw("INSERT INTO skips VALUES (1, '/p', 'bogus', '', 1)")
            .unwrap();
        assert!(s.skips(id).is_err());
        s.execute_raw("UPDATE runs SET mode = 'odd'").unwrap();
        assert!(s.run(id).is_err());
        assert!(s.list_runs().is_err());
        let e = StoreError::Corrupt("x".into());
        assert_eq!(e.to_string(), "corrupt data: x");
    }

    #[test]
    fn file_database_and_version_check() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("hw.db");
        {
            let mut s = SqliteStore::open(&p).unwrap();
            let id = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
            s.append_batch(id, &[rec("/x", 1, b"h")], &[]).unwrap();
            // A reader on a file database sees committed data.
            assert_eq!(s.files(id).unwrap().len(), 1);
        }
        let s = SqliteStore::open(&p).unwrap();
        assert_eq!(s.list_runs().unwrap().len(), 1);
        s.execute_raw("UPDATE meta SET value = '999' WHERE key = 'format_version'")
            .unwrap();
        drop(s);
        assert!(matches!(SqliteStore::open(&p), Err(StoreError::Corrupt(_))));
    }
}
