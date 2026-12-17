//! Parquet + DuckDB backend for very large installations.
//!
//! Layout below `<data_dir>/parquet/`:
//!
//! * `catalog.json`: run list and baseline, replaced atomically.
//! * `run-<id>/files.parquet`: all records of one run in sort key order,
//!   written sequentially while the run is in progress (`files.parquet.part`)
//!   and renamed when the run finishes. Never changed afterwards.
//! * `run-<id>/skips.jsonl`: skip ledger.
//!
//! Memory stays flat: the writer holds one row group (16k rows), readers
//! stream record batches of 4k rows. The duplicate search is a DuckDB query
//! with a memory limit that spills to `<data_dir>/tmp`; its sorted result is
//! written to a temporary Parquet file and streamed from there.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::builder::{
    BinaryBuilder, Int64Builder, ListBuilder, StringBuilder, UInt32Builder, UInt64Builder,
};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int64Type, UInt32Type, UInt64Type};
use arrow_array::{Array, ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use hashwarden_core::model::{
    EntryStatus, FileKind, FileMeta, FileRecord, RunInfo, RunMode, SkipRecord,
};
use hashwarden_core::rules::SkipReason;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};

use crate::{DupeCandidate, DupeIter, RecordIter, Result, Store, StoreError};

/// Rows per Parquet row group (bounds writer memory).
const ROW_GROUP: usize = 16 * 1024;
/// Rows per batch when reading.
const READ_BATCH: usize = 4 * 1024;

impl From<parquet::errors::ParquetError> for StoreError {
    fn from(e: parquet::errors::ParquetError) -> Self {
        StoreError::Other(format!("parquet: {e}"))
    }
}

impl From<arrow_schema::ArrowError> for StoreError {
    fn from(e: arrow_schema::ArrowError) -> Self {
        StoreError::Other(format!("arrow: {e}"))
    }
}

impl From<duckdb::Error> for StoreError {
    fn from(e: duckdb::Error) -> Self {
        StoreError::Other(format!("duckdb: {e}"))
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Corrupt(format!("json: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatRun {
    id: i64,
    host: String,
    started_ns: i64,
    finished_ns: Option<i64>,
    config_hash: String,
    tool_version: String,
    mode: String,
    files: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Catalog {
    format_version: u32,
    next_id: i64,
    baseline: Option<i64>,
    runs: Vec<CatRun>,
}

#[derive(Serialize, Deserialize)]
struct SkipLine {
    path: String,
    reason: String,
    detail: String,
    count: u64,
}

struct RunWriter {
    files: ArrowWriter<File>,
    skips: BufWriter<File>,
    count: u64,
    bytes: u64,
}

/// Parquet + DuckDB store.
pub struct ParquetStore {
    root: PathBuf,
    tmp: PathBuf,
    catalog: Catalog,
    writers: HashMap<i64, RunWriter>,
    memory_mb: u64,
}

fn schema() -> SchemaRef {
    let list = |t: DataType| DataType::List(Arc::new(Field::new("item", t, true)));
    Arc::new(Schema::new(vec![
        Field::new("run_id", DataType::Int64, false),
        Field::new("skey", DataType::Binary, false),
        Field::new("path", DataType::Utf8, false),
        Field::new("path_raw", DataType::Binary, false),
        Field::new("kind", DataType::Utf8, true),
        Field::new("size", DataType::UInt64, false),
        Field::new("mtime_ns", DataType::Int64, true),
        Field::new("atime_ns", DataType::Int64, true),
        Field::new("ctime_ns", DataType::Int64, true),
        Field::new("btime_ns", DataType::Int64, true),
        Field::new("mode", DataType::UInt32, true),
        Field::new("attributes", DataType::UInt32, true),
        Field::new("uid", DataType::UInt32, true),
        Field::new("gid", DataType::UInt32, true),
        Field::new("file_id", DataType::UInt64, true),
        Field::new("device", DataType::UInt64, true),
        Field::new("nlink", DataType::UInt64, true),
        Field::new("link_target", DataType::Utf8, true),
        Field::new("rule", DataType::Utf8, false),
        Field::new("status", DataType::Utf8, false),
        Field::new("hash_algos", list(DataType::Utf8), false),
        Field::new("hash_values", list(DataType::Binary), false),
    ]))
}

fn to_batch(run: i64, files: &[FileRecord]) -> Result<RecordBatch> {
    let n = files.len();
    let mut run_id = Int64Builder::with_capacity(n);
    let mut skey = BinaryBuilder::new();
    let mut path = StringBuilder::new();
    let mut path_raw = BinaryBuilder::new();
    let mut kind = StringBuilder::new();
    let mut size = UInt64Builder::with_capacity(n);
    let mut times: [Int64Builder; 4] = std::array::from_fn(|_| Int64Builder::with_capacity(n));
    let mut u32s: [UInt32Builder; 4] = std::array::from_fn(|_| UInt32Builder::with_capacity(n));
    let mut u64s: [UInt64Builder; 3] = std::array::from_fn(|_| UInt64Builder::with_capacity(n));
    let mut link = StringBuilder::new();
    let mut rule = StringBuilder::new();
    let mut status = StringBuilder::new();
    let mut algos = ListBuilder::new(StringBuilder::new());
    let mut values = ListBuilder::new(BinaryBuilder::new());
    for f in files {
        let m = &f.meta;
        run_id.append_value(run);
        skey.append_value(&f.skey);
        path.append_value(&f.path);
        path_raw.append_value(&f.path_raw);
        kind.append_option(m.kind.map(|k| k.as_str()));
        size.append_value(m.size);
        for (b, v) in times
            .iter_mut()
            .zip([m.mtime_ns, m.atime_ns, m.ctime_ns, m.btime_ns])
        {
            b.append_option(v);
        }
        for (b, v) in u32s.iter_mut().zip([m.mode, m.attributes, m.uid, m.gid]) {
            b.append_option(v);
        }
        for (b, v) in u64s.iter_mut().zip([m.file_id, m.device, m.nlink]) {
            b.append_option(v);
        }
        link.append_option(m.link_target.as_deref());
        rule.append_value(&f.rule);
        status.append_value(f.status.as_str());
        for (a, v) in &f.hashes {
            algos.values().append_value(a);
            values.values().append_value(v);
        }
        algos.append(true);
        values.append(true);
    }
    let [mt, at, ct, bt] = times;
    let [mode, attr, uid, gid] = u32s;
    let [fid, dev, nlink] = u64s;
    let mut cols: Vec<ArrayRef> = vec![
        Arc::new(run_id.finish()),
        Arc::new(skey.finish()),
        Arc::new(path.finish()),
        Arc::new(path_raw.finish()),
        Arc::new(kind.finish()),
        Arc::new(size.finish()),
    ];
    for mut b in [mt, at, ct, bt] {
        cols.push(Arc::new(b.finish()));
    }
    for mut b in [mode, attr, uid, gid] {
        cols.push(Arc::new(b.finish()));
    }
    for mut b in [fid, dev, nlink] {
        cols.push(Arc::new(b.finish()));
    }
    cols.push(Arc::new(link.finish()));
    cols.push(Arc::new(rule.finish()));
    cols.push(Arc::new(status.finish()));
    cols.push(Arc::new(algos.finish()));
    cols.push(Arc::new(values.finish()));
    Ok(RecordBatch::try_new(schema(), cols)?)
}

/// Columns of one batch, normalised to the types this module writes
/// (DuckDB may write strings or lists with other physical types).
struct Cols {
    cols: Vec<ArrayRef>,
}

impl Cols {
    fn new(batch: &RecordBatch) -> Result<Self> {
        let want = schema();
        let mut cols = Vec::with_capacity(want.fields().len());
        for f in want.fields() {
            let c = batch
                .column_by_name(f.name())
                .ok_or_else(|| StoreError::Corrupt(format!("column {} missing", f.name())))?;
            cols.push(norm(c, f.data_type())?);
        }
        Ok(Cols { cols })
    }

    fn str(&self, c: usize, i: usize) -> Option<String> {
        let a = self.cols[c].as_string::<i32>();
        a.is_valid(i).then(|| a.value(i).to_string())
    }
    fn bin(&self, c: usize, i: usize) -> Vec<u8> {
        self.cols[c].as_binary::<i32>().value(i).to_vec()
    }
    fn i64(&self, c: usize, i: usize) -> Option<i64> {
        let a = self.cols[c].as_primitive::<Int64Type>();
        a.is_valid(i).then(|| a.value(i))
    }
    fn u32(&self, c: usize, i: usize) -> Option<u32> {
        let a = self.cols[c].as_primitive::<UInt32Type>();
        a.is_valid(i).then(|| a.value(i))
    }
    fn u64(&self, c: usize, i: usize) -> Option<u64> {
        let a = self.cols[c].as_primitive::<UInt64Type>();
        a.is_valid(i).then(|| a.value(i))
    }

    fn record(&self, i: usize) -> Result<FileRecord> {
        let kind = match self.str(4, i) {
            Some(k) => Some(
                FileKind::parse(&k).ok_or_else(|| StoreError::Corrupt(format!("kind '{k}'")))?,
            ),
            None => None,
        };
        let status = self.str(19, i).unwrap_or_default();
        let status = EntryStatus::parse(&status)
            .ok_or_else(|| StoreError::Corrupt(format!("status '{status}'")))?;
        let algos = self.cols[20].as_list::<i32>().value(i);
        let values = self.cols[21].as_list::<i32>().value(i);
        let (algos, values) = (algos.as_string::<i32>(), values.as_binary::<i32>());
        if algos.len() != values.len() {
            return Err(StoreError::Corrupt("hash lists differ in length".into()));
        }
        let hashes: BTreeMap<String, Vec<u8>> = (0..algos.len())
            .map(|j| (algos.value(j).to_string(), values.value(j).to_vec()))
            .collect();
        Ok(FileRecord {
            path: self.str(2, i).unwrap_or_default(),
            path_raw: self.bin(3, i),
            skey: self.bin(1, i),
            meta: FileMeta {
                kind,
                size: self.u64(5, i).unwrap_or(0),
                mtime_ns: self.i64(6, i),
                atime_ns: self.i64(7, i),
                ctime_ns: self.i64(8, i),
                btime_ns: self.i64(9, i),
                mode: self.u32(10, i),
                attributes: self.u32(11, i),
                uid: self.u32(12, i),
                gid: self.u32(13, i),
                file_id: self.u64(14, i),
                device: self.u64(15, i),
                nlink: self.u64(16, i),
                link_target: self.str(17, i),
            },
            rule: self.str(18, i).unwrap_or_default(),
            status,
            hashes,
        })
    }
}

fn norm(c: &ArrayRef, t: &DataType) -> Result<ArrayRef> {
    let same = match (c.data_type(), t) {
        (DataType::List(a), DataType::List(b)) => a.data_type() == b.data_type(),
        (a, b) => a == b,
    };
    if same {
        Ok(c.clone())
    } else {
        Ok(arrow_cast::cast(c, t)?)
    }
}

type Batches = Box<dyn Iterator<Item = Result<RecordBatch>> + Send>;

/// Turns a stream of record batches (a Parquet file, or a DuckDB result
/// streamed from a worker thread) into rows, one batch in memory at a time.
struct RowStream<T> {
    batches: Batches,
    current: Option<(Cols, usize, usize)>,
    make: fn(&Cols, usize) -> Result<T>,
    failed: bool,
}

impl<T> RowStream<T> {
    fn new(batches: Batches, make: fn(&Cols, usize) -> Result<T>) -> Self {
        RowStream {
            batches,
            current: None,
            make,
            failed: false,
        }
    }

    fn open(path: &Path, make: fn(&Cols, usize) -> Result<T>) -> Result<Self> {
        let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)?
            .with_batch_size(READ_BATCH)
            .build()?;
        Ok(Self::new(
            Box::new(reader.map(|b| b.map_err(StoreError::from))),
            make,
        ))
    }
}

impl<T> Iterator for RowStream<T> {
    type Item = Result<T>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            if let Some((cols, i, n)) = &mut self.current
                && *i < *n
            {
                let row = (self.make)(cols, *i);
                *i += 1;
                if row.is_err() {
                    self.failed = true;
                }
                return Some(row);
            }
            match self.batches.next()? {
                Ok(batch) => match Cols::new(&batch) {
                    Ok(cols) => self.current = Some((cols, 0, batch.num_rows())),
                    Err(e) => {
                        self.failed = true;
                        return Some(Err(e));
                    }
                },
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Keeps the temporary spill directory alive while its rows are read.
struct Spilled {
    inner: DupeIter,
    _dir: tempfile::TempDir,
}

impl Iterator for Spilled {
    type Item = Result<DupeCandidate>;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

/// Above this many distinct duplicate sizes the size filter is skipped (it
/// would cost more memory than it saves); every file is spilled instead.
const MAX_SIZE_FILTER: usize = 2_000_000;

fn sql_str(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "''"))
}

impl ParquetStore {
    /// Open or create the store below `data_dir`.
    pub fn open(data_dir: &Path, query_memory_mb: u64) -> Result<Self> {
        let root = data_dir.join("parquet");
        let tmp = data_dir.join("tmp");
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(&tmp)?;
        let cat = root.join("catalog.json");
        let catalog = if cat.exists() {
            let c: Catalog = serde_json::from_reader(BufReader::new(File::open(&cat)?))?;
            if c.format_version != hashwarden_core::FORMAT_VERSION {
                return Err(StoreError::Corrupt(format!(
                    "store format {} but this version needs {}; use a new data_dir",
                    c.format_version,
                    hashwarden_core::FORMAT_VERSION
                )));
            }
            c
        } else {
            Catalog {
                format_version: hashwarden_core::FORMAT_VERSION,
                next_id: 1,
                baseline: None,
                runs: Vec::new(),
            }
        };
        let s = ParquetStore {
            root,
            tmp,
            catalog,
            writers: HashMap::new(),
            memory_mb: if query_memory_mb == 0 {
                512
            } else {
                query_memory_mb
            },
        };
        s.save()?;
        Ok(s)
    }

    fn save(&self) -> Result<()> {
        let tmp = self.root.join("catalog.json.tmp");
        {
            let mut w = BufWriter::new(File::create(&tmp)?);
            serde_json::to_writer_pretty(&mut w, &self.catalog)?;
            w.flush()?;
            w.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp, self.root.join("catalog.json"))?;
        Ok(())
    }

    fn run_dir(&self, run: i64) -> PathBuf {
        self.root.join(format!("run-{run:06}"))
    }

    fn entry(&self, run: i64) -> Result<&CatRun> {
        self.catalog
            .runs
            .iter()
            .find(|r| r.id == run)
            .ok_or(StoreError::NoSuchRun(run))
    }

    fn info(&self, r: &CatRun) -> Result<RunInfo> {
        Ok(RunInfo {
            id: r.id,
            host: r.host.clone(),
            started_ns: r.started_ns,
            finished_ns: r.finished_ns,
            config_hash: r.config_hash.clone(),
            tool_version: r.tool_version.clone(),
            mode: RunMode::parse(&r.mode)
                .ok_or_else(|| StoreError::Corrupt(format!("run mode '{}'", r.mode)))?,
            baseline: self.catalog.baseline == Some(r.id),
            files: r.files,
            bytes: r.bytes,
        })
    }

    /// Parquet file of a finished run.
    fn files_path(&self, run: i64) -> Result<PathBuf> {
        let e = self.entry(run)?;
        if e.finished_ns.is_none() {
            return Err(StoreError::Other(format!("run {run} has not finished")));
        }
        Ok(self.run_dir(run).join("files.parquet"))
    }

    /// A DuckDB connection locked down to this store: no extension loading,
    /// file access only below `parquet/` and `tmp/`, memory limit, and the
    /// configuration frozen so queries cannot undo any of it.
    fn duckdb(&self) -> Result<duckdb::Connection> {
        let conn = duckdb::Connection::open_in_memory()?;
        let spill = self.tmp.join("duckdb");
        std::fs::create_dir_all(&spill)?;
        conn.execute_batch(&format!(
            "SET autoinstall_known_extensions = false;
             SET autoload_known_extensions = false;
             SET allow_community_extensions = false;
             SET allow_persistent_secrets = false;
             SET enable_progress_bar = false;
             SET memory_limit = '{mem}MB';
             SET threads = {threads};
             SET preserve_insertion_order = false;
             SET temp_directory = {spill};
             SET allowed_directories = [{root}, {tmp}];
             SET enable_external_access = false;
             SET lock_configuration = true;",
            mem = self.memory_mb,
            // More threads need more sort buffers; four is plenty here.
            threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 4)),
            spill = sql_str(&spill),
            root = sql_str(&self.root),
            tmp = sql_str(&self.tmp),
        ))?;
        Ok(conn)
    }

    fn delete_runs(&mut self, victims: &[i64]) -> Result<()> {
        if victims.is_empty() {
            return Ok(());
        }
        for v in victims {
            self.writers.remove(v);
        }
        self.catalog.runs.retain(|r| !victims.contains(&r.id));
        if self.catalog.baseline.is_some_and(|b| victims.contains(&b)) {
            self.catalog.baseline = None;
        }
        self.save()?;
        for v in victims {
            let dir = self.run_dir(*v);
            if dir.exists() {
                std::fs::remove_dir_all(dir)?;
            }
        }
        Ok(())
    }

    /// File sizes that occur more than once among regular, hashed files, or
    /// `None` when there are too many of them to be worth filtering by.
    fn duplicate_sizes(
        &self,
        paths: &[PathBuf],
        min: u64,
    ) -> Result<Option<std::collections::HashSet<u64>>> {
        let conn = self.duckdb()?;
        let list: Vec<String> = paths.iter().map(|p| sql_str(p)).collect();
        let mut st = conn.prepare(&format!(
            "SELECT size FROM read_parquet([{}])
             WHERE kind = 'file' AND status IN ('hashed', 'carried') AND size >= {min}
             GROUP BY size HAVING count(*) > 1",
            list.join(", ")
        ))?;
        let mut rows = st.query([])?;
        let mut out = std::collections::HashSet::new();
        while let Some(row) = rows.next()? {
            if out.len() >= MAX_SIZE_FILTER {
                return Ok(None);
            }
            out.insert(row.get::<_, u64>(0)?);
        }
        Ok(Some(out))
    }

    /// Run an ad-hoc SQL query and return it as a text table. Views:
    /// `files` (all finished runs, column `run_id`), `hashes` (one row per
    /// file and algorithm, `value` as hex) and `runs`.
    pub fn sql(&self, query: &str) -> Result<String> {
        let conn = self.duckdb()?;
        let finished: Vec<PathBuf> = self
            .catalog
            .runs
            .iter()
            .filter(|r| r.finished_ns.is_some())
            .map(|r| self.run_dir(r.id).join("files.parquet"))
            .collect();
        let source = if finished.is_empty() {
            // Same columns, no rows.
            let empty = self.tmp.join("empty.parquet");
            let w = ArrowWriter::try_new(File::create(&empty)?, schema(), None)?;
            w.close()?;
            format!("read_parquet({})", sql_str(&empty))
        } else {
            let list: Vec<String> = finished.iter().map(|p| sql_str(p)).collect();
            format!("read_parquet([{}])", list.join(", "))
        };
        conn.execute_batch(&format!(
            "CREATE VIEW files AS SELECT * FROM {source};
             CREATE VIEW hashes AS SELECT run_id, path, size, a.algo, lower(hex(a.value)) AS value
               FROM files, unnest(list_zip(hash_algos, hash_values)) AS t(z),
               LATERAL (SELECT z[1] AS algo, z[2] AS value) a;
             CREATE TABLE runs(id BIGINT, host VARCHAR, started_ns BIGINT, finished_ns BIGINT,
               mode VARCHAR, baseline BOOLEAN, files UBIGINT, bytes UBIGINT);"
        ))?;
        {
            let mut ins = conn.prepare("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)")?;
            for r in &self.catalog.runs {
                ins.execute(duckdb::params![
                    r.id,
                    r.host,
                    r.started_ns,
                    r.finished_ns,
                    r.mode,
                    self.catalog.baseline == Some(r.id),
                    r.files,
                    r.bytes
                ])?;
            }
        }
        let mut st = conn.prepare(query)?;
        let batches: Vec<RecordBatch> = st.query_arrow([])?.collect();
        Ok(arrow_cast::pretty::pretty_format_batches(&batches)?.to_string())
    }
}

impl Store for ParquetStore {
    fn begin_run(
        &mut self,
        host: &str,
        config_hash: &str,
        mode: RunMode,
        started_ns: i64,
    ) -> Result<i64> {
        let id = self.catalog.next_id;
        let dir = self.run_dir(id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        std::fs::create_dir_all(&dir)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::try_new(3)?))
            .set_max_row_group_row_count(Some(ROW_GROUP))
            .set_max_row_group_bytes(Some(64 << 20))
            .build();
        let files = ArrowWriter::try_new(
            File::create(dir.join("files.parquet.part"))?,
            schema(),
            Some(props),
        )?;
        let skips = BufWriter::new(File::create(dir.join("skips.jsonl"))?);
        self.writers.insert(
            id,
            RunWriter {
                files,
                skips,
                count: 0,
                bytes: 0,
            },
        );
        self.catalog.next_id += 1;
        self.catalog.runs.push(CatRun {
            id,
            host: host.into(),
            started_ns,
            finished_ns: None,
            config_hash: config_hash.into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            mode: mode.as_str().into(),
            files: 0,
            bytes: 0,
        });
        self.save()?;
        Ok(id)
    }

    fn append_batch(&mut self, run: i64, files: &[FileRecord], skips: &[SkipRecord]) -> Result<()> {
        let w = self.writers.get_mut(&run).ok_or_else(|| {
            StoreError::Other(format!("run {run} is not being written by this process"))
        })?;
        if !files.is_empty() {
            w.files.write(&to_batch(run, files)?)?;
            w.count += files.len() as u64;
            w.bytes += files
                .iter()
                .filter(|f| f.status == EntryStatus::Hashed)
                .map(|f| f.meta.size)
                .sum::<u64>();
        }
        for s in skips {
            serde_json::to_writer(
                &mut w.skips,
                &SkipLine {
                    path: s.path.clone(),
                    reason: s.reason.as_str().into(),
                    detail: s.detail.clone(),
                    count: s.count,
                },
            )?;
            w.skips.write_all(b"\n")?;
        }
        Ok(())
    }

    fn finish_run(&mut self, run: i64, finished_ns: i64) -> Result<()> {
        self.entry(run)?;
        let w = self.writers.remove(&run).ok_or_else(|| {
            StoreError::Other(format!("run {run} is not being written by this process"))
        })?;
        let RunWriter {
            files,
            mut skips,
            count,
            bytes,
        } = w;
        // Flush through the handles we wrote with (Windows refuses to flush a read-only handle).
        let file = files.into_inner()?;
        file.sync_all()?;
        drop(file);
        skips.flush()?;
        skips.get_ref().sync_all()?;
        drop(skips);
        let dir = self.run_dir(run);
        std::fs::rename(dir.join("files.parquet.part"), dir.join("files.parquet"))?;
        let e = self
            .catalog
            .runs
            .iter_mut()
            .find(|r| r.id == run)
            .ok_or(StoreError::NoSuchRun(run))?;
        e.finished_ns = Some(finished_ns);
        e.files = count;
        e.bytes = bytes;
        self.save()
    }

    fn list_runs(&self) -> Result<Vec<RunInfo>> {
        self.catalog.runs.iter().map(|r| self.info(r)).collect()
    }

    fn run(&self, run: i64) -> Result<RunInfo> {
        self.info(self.entry(run)?)
    }

    fn baseline(&self) -> Result<Option<RunInfo>> {
        self.catalog.baseline.map(|b| self.run(b)).transpose()
    }

    fn set_baseline(&mut self, run: i64) -> Result<()> {
        if self.entry(run)?.finished_ns.is_none() {
            return Err(StoreError::Corrupt(format!(
                "run {run} did not finish and cannot become the baseline"
            )));
        }
        self.catalog.baseline = Some(run);
        self.save()
    }

    fn files_sorted(&self, run: i64) -> Result<RecordIter> {
        let path = self.files_path(run)?;
        Ok(Box::new(RowStream::open(&path, Cols::record)?))
    }

    /// Duplicate candidates with flat memory at any scale:
    ///
    /// 1. DuckDB finds the file sizes that occur more than once (a narrow
    ///    GROUP BY over two columns, cheap even for 100M rows).
    /// 2. The candidate rows are streamed out of the run files and spilled
    ///    into a temporary SQLite store below `tmp/`.
    /// 3. That store's own duplicate query (sorted on disk) streams them back.
    ///
    /// Sorting the wide rows inside DuckDB was faster but needed memory that
    /// grew with the row count (it failed at 256 MB with 6M rows).
    fn dupe_candidates(&self, runs: &[i64], min_size: u64) -> Result<DupeIter> {
        let mut paths = Vec::new();
        for r in runs {
            paths.push(self.files_path(*r)?);
        }
        if paths.is_empty() {
            return Ok(Box::new(std::iter::empty()));
        }
        let min = min_size.max(1);
        let sizes = self.duplicate_sizes(&paths, min)?;
        let spill_dir = tempfile::Builder::new()
            .prefix("dupes-")
            .tempdir_in(&self.tmp)?;
        let mut spill = crate::SqliteStore::open(&spill_dir.path().join("spill.db"))?;
        let mut ids = Vec::new();
        let mut buf = Vec::with_capacity(2000);
        for path in &paths {
            let id = spill.begin_run("spill", "", RunMode::Full, 0)?;
            for rec in RowStream::open(path, Cols::record)? {
                let rec = rec?;
                let wanted = rec.meta.kind == Some(FileKind::File)
                    && matches!(rec.status, EntryStatus::Hashed | EntryStatus::Carried)
                    && rec.meta.size >= min
                    && sizes.as_ref().is_none_or(|s| s.contains(&rec.meta.size));
                if wanted {
                    buf.push(rec);
                    if buf.len() == 2000 {
                        spill.append_batch(id, &buf, &[])?;
                        buf.clear();
                    }
                }
            }
            spill.append_batch(id, &buf, &[])?;
            buf.clear();
            spill.finish_run(id, 1)?;
            ids.push(id);
        }
        let inner = spill.dupe_candidates(&ids, min)?;
        drop(spill);
        Ok(Box::new(Spilled {
            inner,
            _dir: spill_dir,
        }))
    }

    fn skips(&self, run: i64) -> Result<Vec<SkipRecord>> {
        self.entry(run)?;
        let path = self.run_dir(run).join("skips.jsonl");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for line in BufReader::new(File::open(path)?).lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            let s: SkipLine = serde_json::from_str(&line)?;
            out.push(SkipRecord {
                reason: SkipReason::parse(&s.reason)
                    .ok_or_else(|| StoreError::Corrupt(format!("skip reason '{}'", s.reason)))?,
                path: s.path,
                detail: s.detail,
                count: s.count,
            });
        }
        Ok(out)
    }

    fn prune(&mut self, keep: usize) -> Result<Vec<i64>> {
        let baseline = self.catalog.baseline;
        let finished: Vec<i64> = self
            .catalog
            .runs
            .iter()
            .filter(|r| r.finished_ns.is_some() && Some(r.id) != baseline)
            .map(|r| r.id)
            .collect();
        let excess = finished.len().saturating_sub(keep);
        let victims: Vec<i64> = finished.into_iter().take(excess).collect();
        self.delete_runs(&victims)?;
        Ok(victims)
    }

    fn delete_unfinished(&mut self) -> Result<Vec<i64>> {
        let victims: Vec<i64> = self
            .catalog
            .runs
            .iter()
            .filter(|r| r.finished_ns.is_none())
            .map(|r| r.id)
            .collect();
        self.delete_runs(&victims)?;
        Ok(victims)
    }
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

    fn store() -> (tempfile::TempDir, ParquetStore) {
        let dir = tempfile::tempdir().unwrap();
        let s = ParquetStore::open(dir.path(), 0).unwrap();
        (dir, s)
    }

    #[test]
    fn round_trip_and_reopen() {
        let (dir, mut s) = store();
        let id = s.begin_run("host", "cfg", RunMode::Full, 1).unwrap();
        let mut a = rec("/a", 3, b"aaa");
        a.meta.link_target = Some("t".into());
        a.meta.kind = None;
        a.hashes.insert("blake3".into(), vec![1, 2]);
        let mut d = rec("/a/b", 0, b"");
        d.meta.kind = Some(FileKind::Dir);
        d.status = EntryStatus::MetadataOnly;
        d.hashes.clear();
        let skip = SkipRecord {
            path: "/proc".into(),
            reason: SkipReason::IgnorePath,
            detail: "/proc".into(),
            count: 1,
        };
        s.append_batch(id, &[a.clone(), d.clone()], std::slice::from_ref(&skip))
            .unwrap();
        assert!(
            s.files_sorted(id).is_err(),
            "unfinished run is not readable"
        );
        s.finish_run(id, 2).unwrap();
        assert_eq!(s.files(id).unwrap(), vec![a.clone(), d.clone()]);
        assert_eq!(s.skips(id).unwrap(), vec![skip]);
        let info = s.run(id).unwrap();
        assert_eq!((info.files, info.bytes, info.finished_ns), (2, 3, Some(2)));
        assert!(s.append_batch(id, &[], &[]).is_err());
        assert!(s.finish_run(id, 3).is_err());
        drop(s);
        let s = ParquetStore::open(dir.path(), 64).unwrap();
        assert_eq!(s.files(id).unwrap(), vec![a, d]);
        assert_eq!(s.list_runs().unwrap().len(), 1);
        assert!(matches!(s.run(99), Err(StoreError::NoSuchRun(99))));
        assert!(s.skips(99).is_err());
    }

    #[test]
    fn streams_many_batches_in_order() {
        let (_d, mut s) = store();
        let id = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut recs: Vec<FileRecord> = (0..50_000)
            .map(|i| rec(&format!("/d/{i:06}"), i, b"x"))
            .collect();
        recs.sort_by(|a, b| a.skey.cmp(&b.skey));
        for chunk in recs.chunks(2000) {
            s.append_batch(id, chunk, &[]).unwrap();
        }
        s.finish_run(id, 1).unwrap();
        let mut n = 0;
        let mut last: Vec<u8> = Vec::new();
        for r in s.files_sorted(id).unwrap() {
            let r = r.unwrap();
            assert!(r.skey > last);
            last = r.skey;
            n += 1;
        }
        assert_eq!(n, 50_000);
    }

    #[test]
    fn dupe_candidates_with_duckdb() {
        let (_d, mut s) = store();
        let a = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let b = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut recs = Vec::new();
        for i in 0..2005 {
            recs.push(rec(&format!("/same/{i:05}"), 100, b"x"));
        }
        recs.push(rec("/unique", 7, b"u"));
        recs.push(rec("/small", 1, b"s"));
        let mut empty = rec("/empty", 0, b"e");
        empty.meta.size = 0;
        recs.push(empty.clone());
        let mut dir = rec("/dirx", 100, b"x");
        dir.meta.kind = Some(FileKind::Dir);
        recs.push(dir);
        recs.sort_by(|x, y| x.skey.cmp(&y.skey));
        s.append_batch(a, &recs, &[]).unwrap();
        s.append_batch(
            b,
            &[
                rec("/big", 500, b"b"),
                rec("/big2", 500, b"b"),
                rec("/small2", 1, b"s"),
                empty,
            ],
            &[],
        )
        .unwrap();
        assert!(s.dupe_candidates(&[a], 1).is_err(), "unfinished");
        s.finish_run(a, 1).unwrap();
        s.finish_run(b, 1).unwrap();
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
        assert_eq!(s.dupe_candidates(&[], 1).unwrap().count(), 0);

        let c = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut x = rec("/x", 42, b"B");
        x.hashes.insert("md5".into(), b"m1".to_vec());
        let mut y = rec("/y", 42, b"A");
        y.hashes.insert("md5".into(), b"m2".to_vec());
        let mut z = rec("/z", 42, b"B");
        z.hashes.insert("crc32".into(), b"c".to_vec());
        s.append_batch(c, &[x, y, z], &[]).unwrap();
        s.finish_run(c, 1).unwrap();
        let got: Vec<_> = s
            .dupe_candidates(&[c], 1)
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(got.iter().all(|g| g.algo == "sha256"));
        let order: Vec<_> = got.iter().map(|g| g.record.path.as_str()).collect();
        assert_eq!(order, vec!["/y", "/x", "/z"]);
        // Temp result files are removed once the streams are dropped.
        let left = std::fs::read_dir(&s.tmp)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("dupes-")
            })
            .count();
        assert_eq!(left, 0);
    }

    #[test]
    fn baseline_pruning_and_unfinished() {
        let (_d, mut s) = store();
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
        assert_eq!(s.baseline().unwrap().unwrap().id, ids[0]);
        assert_eq!(s.prune(1).unwrap(), vec![ids[1], ids[2]]);
        assert_eq!(s.delete_unfinished().unwrap(), vec![unfinished]);
        let left: Vec<i64> = s.list_runs().unwrap().iter().map(|r| r.id).collect();
        assert_eq!(left, vec![ids[0], ids[3]]);
        assert!(!s.run_dir(ids[1]).exists());
        // Ids are never reused.
        assert!(s.begin_run("h", "c", RunMode::Full, 0).unwrap() > unfinished);
    }

    #[test]
    fn sql_views_and_errors() {
        let (dir, mut s) = store();
        assert!(
            s.sql("SELECT count(*) AS n FROM files")
                .unwrap()
                .contains("| 0")
        );
        let id = s.begin_run("h", "c", RunMode::Full, 0).unwrap();
        let mut a = rec("/a", 5, &[0xab, 0xcd]);
        a.hashes.insert("md5".into(), vec![1]);
        s.append_batch(id, &[a], &[]).unwrap();
        s.finish_run(id, 1).unwrap();
        let t = s
            .sql("SELECT algo, value FROM hashes ORDER BY algo")
            .unwrap();
        assert!(t.contains("abcd") && t.contains("md5"), "{t}");
        assert!(s.sql("SELECT id, files FROM runs").unwrap().contains("| 1"));
        assert!(s.sql("SELECT nonsense FROM nowhere").is_err());
        // Locked down: no files outside the store, no settings changes, no extensions.
        let outside = dir.path().join("outside.csv");
        std::fs::write(&outside, "a\n1\n").unwrap();
        let q = format!("SELECT * FROM read_csv({})", sql_str(&outside));
        assert!(s.sql(&q).is_err(), "read outside the store must fail");
        assert!(s.sql("SET enable_external_access = true").is_err());
        assert!(s.sql("INSTALL httpfs").is_err());

        // Corrupt and future catalogs are refused.
        drop(s);
        let cat = dir.path().join("parquet/catalog.json");
        let text = std::fs::read_to_string(&cat).unwrap();
        std::fs::write(
            &cat,
            text.replace("\"format_version\": 2", "\"format_version\": 99"),
        )
        .unwrap();
        assert!(ParquetStore::open(dir.path(), 0).is_err());
        std::fs::write(&cat, "{").unwrap();
        assert!(ParquetStore::open(dir.path(), 0).is_err());
    }
}
