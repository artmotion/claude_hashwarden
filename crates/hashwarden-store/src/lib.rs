//! Storage backends for Hashwarden runs.
//!
//! * [`SqliteStore`]: one SQLite file, good for small and medium setups.
//! * Parquet + DuckDB: one immutable Parquet file per run, queried with
//!   DuckDB (see the `parquet` module).
//!
//! Every backend stores records in sort key order and hands them out as
//! streams ([`RecordIter`]), so compare, quick check and duplicate search
//! never need a whole run in memory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use hashwarden_core::model::{FileRecord, RunInfo, RunMode, SkipRecord};

mod parquet;
mod sqlite;

pub use parquet::ParquetStore;
pub use sqlite::SqliteStore;

/// Storage error.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// File system error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Stored data has an unexpected shape.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// Run does not exist.
    #[error("run {0} not found")]
    NoSuchRun(i64),
    /// Any other backend error.
    #[error("{0}")]
    Other(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Streaming iterator over stored file records.
pub type RecordIter = Box<dyn Iterator<Item = Result<FileRecord>> + Send>;

/// One duplicate candidate: the record and the algorithm its size group is
/// compared with (the strongest algorithm every file of that size has).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DupeCandidate {
    /// Grouping algorithm id.
    pub algo: String,
    /// The file.
    pub record: FileRecord,
}

/// Streaming iterator over duplicate candidates.
pub type DupeIter = Box<dyn Iterator<Item = Result<DupeCandidate>> + Send>;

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
    /// Append records (in sort key order) and skip lines to a run.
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
    /// Stream all file records of a run in sort key order (constant memory).
    fn files_sorted(&self, run: i64) -> Result<RecordIter>;
    /// Stream files that may have duplicates: regular, hashed or carried, size at
    /// least `min_size` (and above 0), size shared by two or more files across
    /// `runs`, and an algorithm common to all files of that size. Ordered by
    /// size descending, then digest of the grouping algorithm, then sort key,
    /// so files with equal content arrive next to each other.
    fn dupe_candidates(&self, runs: &[i64], min_size: u64) -> Result<DupeIter>;
    /// Skip ledger of a run.
    fn skips(&self, run: i64) -> Result<Vec<SkipRecord>>;
    /// Delete finished runs except the baseline and the newest `keep`. Returns deleted ids.
    fn prune(&mut self, keep: usize) -> Result<Vec<i64>>;
    /// Delete runs that never finished (crashed or killed). Returns deleted ids.
    fn delete_unfinished(&mut self) -> Result<Vec<i64>>;

    /// All file records of a run in sort key order (convenience for small runs and tests).
    fn files(&self, run: i64) -> Result<Vec<FileRecord>> {
        self.files_sorted(run)?.collect()
    }
}
