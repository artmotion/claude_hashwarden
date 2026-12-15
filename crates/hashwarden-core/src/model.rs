//! Data model shared by scanner, store and reports.

use std::collections::BTreeMap;

/// Type of a file system entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link / reparse point (never followed).
    Symlink,
    /// Socket, FIFO, device node.
    Other,
}

impl FileKind {
    /// Stable text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::File => "file",
            FileKind::Dir => "dir",
            FileKind::Symlink => "symlink",
            FileKind::Other => "other",
        }
    }

    /// Parse the text form.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "file" => FileKind::File,
            "dir" => FileKind::Dir,
            "symlink" => FileKind::Symlink,
            "other" => FileKind::Other,
            _ => return None,
        })
    }
}

/// Metadata of one entry. Times are nanoseconds since the Unix epoch (UTC).
/// Fields an OS does not provide are `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct FileMeta {
    /// Entry type.
    pub kind: Option<FileKind>,
    /// Size in bytes.
    pub size: u64,
    /// Last write time.
    pub mtime_ns: Option<i64>,
    /// Last access time (as found before reading).
    pub atime_ns: Option<i64>,
    /// Status change time (Unix only).
    pub ctime_ns: Option<i64>,
    /// Creation / birth time.
    pub btime_ns: Option<i64>,
    /// Unix permission bits.
    pub mode: Option<u32>,
    /// Windows file attributes.
    pub attributes: Option<u32>,
    /// Owner user id (Unix).
    pub uid: Option<u32>,
    /// Owner group id (Unix).
    pub gid: Option<u32>,
    /// Inode / NTFS file id.
    pub file_id: Option<u64>,
    /// Device id / volume serial number.
    pub device: Option<u64>,
    /// Hard link count.
    pub nlink: Option<u64>,
    /// Symlink target.
    pub link_target: Option<String>,
}

/// State of a recorded entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryStatus {
    /// Hashed successfully.
    Hashed,
    /// Recorded with metadata only (by rule, directory, symlink).
    MetadataOnly,
    /// Hashes carried over from the reference run (quick check).
    Carried,
    /// File changed while being read, even after a retry.
    Unstable,
}

impl EntryStatus {
    /// Stable text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryStatus::Hashed => "hashed",
            EntryStatus::MetadataOnly => "metadata_only",
            EntryStatus::Carried => "carried",
            EntryStatus::Unstable => "unstable",
        }
    }

    /// Parse the text form.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "hashed" => EntryStatus::Hashed,
            "metadata_only" => EntryStatus::MetadataOnly,
            "carried" => EntryStatus::Carried,
            "unstable" => EntryStatus::Unstable,
            _ => return None,
        })
    }
}

/// One recorded file system entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// Display path.
    pub path: String,
    /// Raw path bytes (Unix bytes / UTF-16LE on Windows).
    pub path_raw: Vec<u8>,
    /// Sort key, see [`crate::sortkey`]. Runs are stored and read in this order.
    pub skey: Vec<u8>,
    /// Metadata.
    pub meta: FileMeta,
    /// Path of the governing rule.
    pub rule: String,
    /// Status.
    pub status: EntryStatus,
    /// Digests by algorithm id.
    pub hashes: BTreeMap<String, Vec<u8>>,
}

/// One skip ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SkipRecord {
    /// Skipped path (a pruned directory, a file, or the directory of counted glob skips).
    pub path: String,
    /// Reason.
    pub reason: crate::rules::SkipReason,
    /// Matching rule text or error message.
    pub detail: String,
    /// Number of entries this line stands for.
    pub count: u64,
}

/// Mode of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Every file read and hashed.
    Full,
    /// Unchanged files carried over from the reference run.
    Quick,
}

impl RunMode {
    /// Stable text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            RunMode::Full => "full",
            RunMode::Quick => "quick",
        }
    }

    /// Parse the text form.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(RunMode::Full),
            "quick" => Some(RunMode::Quick),
            _ => None,
        }
    }
}

/// Summary of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunInfo {
    /// Run id.
    pub id: i64,
    /// Host name.
    pub host: String,
    /// Start time (ns since epoch).
    pub started_ns: i64,
    /// End time, `None` while running or after a crash.
    pub finished_ns: Option<i64>,
    /// Hash of the config text.
    pub config_hash: String,
    /// Tool version.
    pub tool_version: String,
    /// Full or quick.
    pub mode: RunMode,
    /// True if this run is the current baseline.
    pub baseline: bool,
    /// Number of file records.
    pub files: u64,
    /// Bytes hashed.
    pub bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_forms_round_trip() {
        for k in [
            FileKind::File,
            FileKind::Dir,
            FileKind::Symlink,
            FileKind::Other,
        ] {
            assert_eq!(FileKind::parse(k.as_str()), Some(k));
        }
        for s in [
            EntryStatus::Hashed,
            EntryStatus::MetadataOnly,
            EntryStatus::Carried,
            EntryStatus::Unstable,
        ] {
            assert_eq!(EntryStatus::parse(s.as_str()), Some(s));
        }
        for m in [RunMode::Full, RunMode::Quick] {
            assert_eq!(RunMode::parse(m.as_str()), Some(m));
        }
        assert_eq!(FileKind::parse("x"), None);
        assert_eq!(EntryStatus::parse("x"), None);
        assert_eq!(RunMode::parse("x"), None);
    }
}
