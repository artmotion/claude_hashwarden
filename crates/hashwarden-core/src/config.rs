//! Configuration file (TOML).
//!
//! ```toml
//! data_dir = 'C:\ProgramData\hashwarden'
//! priority = "background"
//!
//! [lists]
//! basic = ["crc32", "md5"]
//!
//! [[rule]]
//! path = 'C:\'
//! list = "basic"
//!
//! [ignore]
//! paths = ['C:\Windows\Temp']
//! globs = ["*.tmp"]
//!
//! [metadata_only]
//! globs = ["*.log"]
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Storage backend for runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// One SQLite database file (`hashwarden.db`). Good up to a few million files.
    #[default]
    Sqlite,
    /// One immutable Parquet file per run, duplicate search and ad-hoc SQL via DuckDB.
    /// Meant for tens of millions of files.
    Parquet,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Backend::Sqlite => "sqlite",
            Backend::Parquet => "parquet",
        })
    }
}

/// CPU and I/O priority of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// Lowest CPU, I/O and memory priority; fewer threads.
    #[default]
    Background,
    /// Below normal priority.
    Low,
    /// Normal priority, all cores.
    Normal,
}

impl std::str::FromStr for Priority {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "background" => Ok(Priority::Background),
            "low" => Ok(Priority::Low),
            "normal" => Ok(Priority::Normal),
            other => Err(format!(
                "unknown priority '{other}' (use background, low or normal)"
            )),
        }
    }
}

impl std::fmt::Display for Priority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Priority::Background => "background",
            Priority::Low => "low",
            Priority::Normal => "normal",
        })
    }
}

/// How much of the skip ledger is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SkipLedger {
    /// Pruned directories and per-directory counts of glob skips.
    #[default]
    Roots,
    /// Every skipped path.
    Full,
    /// Nothing.
    Off,
}

/// Attributes that can raise a change alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Check {
    /// File content (hashes).
    Content,
    /// File size.
    Size,
    /// Last write time.
    Mtime,
    /// Status change time (Unix) / attribute change.
    Ctime,
    /// Owner and group.
    Owner,
    /// Permission bits / Windows attributes.
    Mode,
    /// File type and symlink target.
    Type,
    /// File id (inode / NTFS file id).
    Inode,
}

impl Check {
    /// All checks, the default for a rule.
    pub const ALL: [Check; 8] = [
        Check::Content,
        Check::Size,
        Check::Mtime,
        Check::Ctime,
        Check::Owner,
        Check::Mode,
        Check::Type,
        Check::Inode,
    ];
}

/// One path rule.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Path the rule applies to (and everything below it).
    pub path: PathBuf,
    /// Name of the algorithm list in `[lists]`.
    pub list: String,
    /// Attributes that raise alarms; default: all.
    #[serde(default)]
    pub checks: Option<Vec<Check>>,
}

/// Ignore rules: never visited, only recorded in the skip ledger.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PathGlobs {
    /// Path prefixes.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    /// Glob patterns matched against the full path (with `/` separators).
    #[serde(default)]
    pub globs: Vec<String>,
}

/// The whole configuration file.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where runs are stored. Default: OS specific, see [`default_data_dir`].
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    /// Storage backend (`sqlite` or `parquet`).
    #[serde(default)]
    pub backend: Backend,
    /// Memory limit for DuckDB queries in MB (parquet backend), 0 = 512.
    #[serde(default)]
    pub query_memory_mb: u64,
    /// CPU / I/O priority.
    #[serde(default)]
    pub priority: Priority,
    /// Hashing threads, 0 = automatic (depends on priority).
    #[serde(default)]
    pub threads: usize,
    /// Read chunk size in KiB.
    #[serde(default = "default_chunk_kib")]
    pub chunk_size_kib: usize,
    /// Optional read limit in MB/s, 0 = unlimited.
    #[serde(default)]
    pub max_read_mb_s: u64,
    /// Skip ledger detail.
    #[serde(default)]
    pub skip_ledger: SkipLedger,
    /// Do not cross into other file systems / volumes.
    #[serde(default)]
    pub one_filesystem: bool,
    /// Number of runs to keep besides the baseline, 0 = keep all.
    #[serde(default)]
    pub keep_runs: usize,
    /// Named algorithm lists.
    #[serde(default)]
    pub lists: BTreeMap<String, Vec<String>>,
    /// Path rules.
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
    /// Ignored paths and globs.
    #[serde(default)]
    pub ignore: PathGlobs,
    /// Paths and globs recorded with metadata only (no content hash).
    #[serde(default)]
    pub metadata_only: PathGlobs,
}

fn default_chunk_kib() -> usize {
    1024
}

/// Error while loading a config file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// File could not be read.
    #[error("cannot read config {path}: {source}")]
    Io {
        /// Config path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// TOML syntax or schema error.
    #[error("invalid config: {0}")]
    Parse(String),
}

impl Config {
    /// Parse a config from TOML text.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Load and parse a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Effective data directory.
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir.clone().unwrap_or_else(default_data_dir)
    }

    /// Read chunk size in bytes (at least 4 KiB).
    pub fn chunk_size(&self) -> usize {
        self.chunk_size_kib.max(4) * 1024
    }

    /// Number of hashing threads for the given number of CPUs.
    pub fn effective_threads(&self, cpus: usize) -> usize {
        if self.threads > 0 {
            return self.threads;
        }
        let cpus = cpus.max(1);
        match self.priority {
            Priority::Normal => cpus,
            Priority::Low => (cpus - cpus / 4).max(1),
            Priority::Background => cpus.saturating_sub(2).max(1),
        }
    }
}

/// OS specific default data directory.
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
        PathBuf::from(base).join("hashwarden")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/hashwarden")
    } else {
        PathBuf::from("/var/lib/hashwarden")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
        data_dir = "/tmp/hw"
        priority = "low"
        threads = 3
        skip_ledger = "full"

        [lists]
        basic = ["crc32", "md5"]

        [[rule]]
        path = "/"
        list = "basic"

        [[rule]]
        path = "/home"
        list = "basic"
        checks = ["content", "size"]

        [ignore]
        paths = ["/proc"]
        globs = ["*.tmp"]

        [metadata_only]
        globs = ["*.log"]
    "#;

    #[test]
    fn parses_full_sample() {
        let c = Config::from_toml(SAMPLE).unwrap();
        assert_eq!(c.data_dir(), PathBuf::from("/tmp/hw"));
        assert_eq!(c.priority, Priority::Low);
        assert_eq!(c.skip_ledger, SkipLedger::Full);
        assert_eq!(c.rules.len(), 2);
        assert_eq!(
            c.rules[1].checks.as_deref(),
            Some(&[Check::Content, Check::Size][..])
        );
        assert_eq!(c.ignore.paths, vec![PathBuf::from("/proc")]);
        assert_eq!(c.metadata_only.globs, vec!["*.log".to_string()]);
        assert_eq!(c.effective_threads(16), 3);
        assert_eq!(c.chunk_size(), 1024 * 1024);
    }

    #[test]
    fn defaults() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.priority, Priority::Background);
        assert_eq!(c.skip_ledger, SkipLedger::Roots);
        assert_eq!(c.data_dir(), default_data_dir());
        assert!(c.data_dir().ends_with("hashwarden"));
        assert_eq!(c.effective_threads(8), 6);
        assert_eq!(c.effective_threads(1), 1);
    }

    #[test]
    fn thread_counts_by_priority() {
        let mut c = Config::from_toml("").unwrap();
        c.priority = Priority::Normal;
        assert_eq!(c.effective_threads(8), 8);
        c.priority = Priority::Low;
        assert_eq!(c.effective_threads(8), 6);
        assert_eq!(c.effective_threads(0), 1);
        c.chunk_size_kib = 1;
        assert_eq!(c.chunk_size(), 4096);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(matches!(
            Config::from_toml("colour = 1"),
            Err(ConfigError::Parse(_))
        ));
        assert!(Config::from_toml("priority = \"turbo\"").is_err());
        assert!(Config::from_toml("[[rule]]\npath = \"/\"").is_err());
    }

    #[test]
    fn load_reports_io_error() {
        let err = Config::load(Path::new("/definitely/not/here.toml")).unwrap_err();
        assert!(err.to_string().contains("cannot read config"));
    }

    #[test]
    fn load_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(&p, SAMPLE).unwrap();
        assert_eq!(Config::load(&p).unwrap().rules.len(), 2);
    }

    #[test]
    fn priority_parse_and_display() {
        for p in ["background", "low", "normal"] {
            let parsed: Priority = p.parse().unwrap();
            assert_eq!(parsed.to_string(), p);
        }
        assert!("NORMAL".parse::<Priority>().is_ok());
        assert!(
            "fast"
                .parse::<Priority>()
                .unwrap_err()
                .contains("unknown priority")
        );
        assert_eq!(Check::ALL.len(), 8);
    }
}
