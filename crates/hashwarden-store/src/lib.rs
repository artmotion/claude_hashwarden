//! Storage backends for Hashwarden runs.
//!
//! v1 ships the SQLite backend (one file `hashwarden.db` in the data
//! directory). The Parquet + DuckDB backend from the plan implements the same
//! [`Store`] trait later.

#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::Path;

use hashwarden_core::model::{
    EntryStatus, FileKind, FileMeta, FileRecord, RunInfo, RunMode, SkipRecord,
};
use hashwarden_core::rules::SkipReason;
use rusqlite::{Connection, OptionalExtension, params};

/// Storage error.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Stored data has an unexpected shape.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// Run does not exist.
    #[error("run {0} not found")]
    NoSuchRun(i64),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Backend-independent storage interface.
pub trait Store {
    /// Start a new run and return its id.
    fn begin_run(
        &mut self,
        host: &str,
        config_hash: &str,
        mode: RunMode,
        started_ns: i64,
    ) -> Result<i64>;
    /// Append records and skip lines to a run.
    fn append_batch(&mut self, run: i64, files: &[FileRecord], skips: &[SkipRecord]) -> Result<()>;
    /// Mark a run as finished and store totals.
    fn finish_run(&mut self, run: i64, finished_ns: i64) -> Result<()>;
    /// All runs, oldest first.
    fn list_runs(&self) -> Result<Vec<RunInfo>>;
    /// One run.
    fn run(&self, run: i64) -> Result<RunInfo>;
    /// Current baseline run, if any.
    fn baseline(&self) -> Result<Option<RunInfo>>;
    /// Make `run` the baseline.
    fn set_baseline(&mut self, run: i64) -> Result<()>;
    /// All file records of a run, sorted by path.
    fn files(&self, run: i64) -> Result<Vec<FileRecord>>;
    /// Skip ledger of a run.
    fn skips(&self, run: i64) -> Result<Vec<SkipRecord>>;
    /// Delete finished runs except the baseline and the newest `keep`. Returns deleted ids.
    fn prune(&mut self, keep: usize) -> Result<Vec<i64>>;
    /// Delete runs that never finished (crashed or killed). Returns deleted ids.
    fn delete_unfinished(&mut self) -> Result<Vec<i64>>;
}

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
    UNIQUE (run_id, path)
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

/// SQLite implementation of [`Store`].
pub struct SqliteStore {
    conn: Connection,
}

fn u64_to_i64(v: u64) -> i64 {
    v as i64
}

fn opt_u(v: Option<u64>) -> Option<i64> {
    v.map(u64_to_i64)
}

impl SqliteStore {
    /// Open (and create if needed) a database file.
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// In-memory database (tests).
    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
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
        Ok(SqliteStore { conn })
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

    const RUN_COLS: &'static str = "id, host, started_ns, finished_ns, config_hash, tool_version, mode, baseline, files, bytes";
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
                "INSERT OR REPLACE INTO files(run_id, path, path_raw, kind, size, mtime_ns, atime_ns, ctime_ns, btime_ns, \
                 mode, attributes, uid, gid, file_id, device, nlink, link_target, rule, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            )?;
            let mut hash =
                tx.prepare_cached("INSERT INTO hashes(file_row, algo, value) VALUES (?1, ?2, ?3)")?;
            for f in files {
                let m = &f.meta;
                ins.execute(params![
                    run,
                    f.path,
                    f.path_raw,
                    m.kind.map(|k| k.as_str()),
                    u64_to_i64(m.size),
                    m.mtime_ns,
                    m.atime_ns,
                    m.ctime_ns,
                    m.btime_ns,
                    m.mode,
                    m.attributes,
                    m.uid,
                    m.gid,
                    opt_u(m.file_id),
                    opt_u(m.device),
                    opt_u(m.nlink),
                    m.link_target,
                    f.rule,
                    f.status.as_str(),
                ])?;
                let row = tx.last_insert_rowid();
                for (algo, value) in &f.hashes {
                    hash.execute(params![row, algo, value])?;
                }
            }
            let mut sk = tx.prepare_cached("INSERT INTO skips(run_id, path, reason, detail, count) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            for s in skips {
                sk.execute(params![
                    run,
                    s.path,
                    s.reason.as_str(),
                    s.detail,
                    u64_to_i64(s.count)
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
            .prepare(&format!("SELECT {} FROM runs ORDER BY id", Self::RUN_COLS))?;
        let rows = st.query_map([], Self::run_from_row)?;
        rows.map(|r| Self::fix_mode(r?)).collect()
    }

    fn run(&self, run: i64) -> Result<RunInfo> {
        let row = self
            .conn
            .query_row(
                &format!("SELECT {} FROM runs WHERE id = ?1", Self::RUN_COLS),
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
                &format!("SELECT {} FROM runs WHERE baseline = 1", Self::RUN_COLS),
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

    fn files(&self, run: i64) -> Result<Vec<FileRecord>> {
        self.run(run)?;
        let mut hashes: BTreeMap<i64, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT h.file_row, h.algo, h.value FROM hashes h JOIN files f ON f.id = h.file_row WHERE f.run_id = ?1",
            )?;
            let rows = st.query_map([run], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (id, algo, value) = row?;
                hashes.entry(id).or_default().insert(algo, value);
            }
        }
        let mut st = self.conn.prepare(
            "SELECT id, path, path_raw, kind, size, mtime_ns, atime_ns, ctime_ns, btime_ns, mode, attributes, uid, gid, \
             file_id, device, nlink, link_target, rule, status FROM files WHERE run_id = ?1 ORDER BY path",
        )?;
        let rows = st.query_map([run], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<String>>(3)?,
                FileMeta {
                    kind: None,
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
                r.get::<_, String>(17)?,
                r.get::<_, String>(18)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, path, path_raw, kind, mut meta, rule, status) = row?;
            meta.kind = match kind {
                Some(k) => Some(
                    FileKind::parse(&k)
                        .ok_or_else(|| StoreError::Corrupt(format!("kind '{k}'")))?,
                ),
                None => None,
            };
            let status = EntryStatus::parse(&status)
                .ok_or_else(|| StoreError::Corrupt(format!("status '{status}'")))?;
            out.push(FileRecord {
                path,
                path_raw,
                meta,
                rule,
                status,
                hashes: hashes.remove(&id).unwrap_or_default(),
            });
        }
        Ok(out)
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

impl SqliteStore {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(path: &str, size: u64, hash: &[u8]) -> FileRecord {
        let mut hashes = BTreeMap::new();
        hashes.insert("sha256".to_string(), hash.to_vec());
        FileRecord {
            path: path.into(),
            path_raw: path.as_bytes().to_vec(),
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

        let files = s.files(id).unwrap();
        assert_eq!(files, vec![dir, rec("/a/x", 3, b"h1")]);
        assert_eq!(s.skips(id).unwrap(), vec![skip]);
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
            s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        }
        let s = SqliteStore::open(&p).unwrap();
        assert_eq!(s.list_runs().unwrap().len(), 1);
        s.execute_raw("UPDATE meta SET value = '999' WHERE key = 'format_version'")
            .unwrap();
        drop(s);
        assert!(matches!(SqliteStore::open(&p), Err(StoreError::Corrupt(_))));
    }
}
