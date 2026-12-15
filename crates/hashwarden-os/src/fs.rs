//! File system access behind a small trait, so the same walker and hasher
//! work in-process ([`Direct`]) or through the privileged reader process
//! (`crate::broker`).

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::Path;

use hashwarden_core::model::FileMeta;
use hashwarden_core::sortkey::name_bytes;

use crate::AtimeMode;

/// One directory entry with its (not followed) metadata.
#[derive(Debug)]
pub struct Entry {
    /// File name.
    pub name: OsString,
    /// Metadata, or why it could not be read.
    pub meta: io::Result<FileMeta>,
}

/// Read-only access to the file system.
pub trait FsAccess: Send + Sync {
    /// Metadata of a path (symlinks not followed).
    fn stat(&self, path: &Path) -> io::Result<FileMeta>;
    /// Entries of a directory with their metadata, sorted by name bytes.
    fn list(&self, dir: &Path) -> io::Result<Vec<Entry>>;
    /// Open a regular file read-only for hashing (symlinks not followed).
    fn open(&self, path: &Path) -> io::Result<(File, AtimeMode)>;
    /// Privilege situation of whoever reads the files.
    fn privileges(&self) -> Vec<(bool, String)> {
        crate::privilege_status()
    }
    /// Apply a priority to a separate reading process, if there is one.
    /// `None` means "same process, nothing to do here".
    fn apply_priority(&self, _p: hashwarden_core::config::Priority) -> Option<String> {
        None
    }
}

/// Direct access from the current process.
#[derive(Debug, Default, Clone, Copy)]
pub struct Direct;

impl FsAccess for Direct {
    fn stat(&self, path: &Path) -> io::Result<FileMeta> {
        let md = std::fs::symlink_metadata(path)?;
        Ok(crate::meta::collect(path, &md))
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map(|md| crate::meta::collect(&path, &md));
            out.push(Entry {
                name: entry.file_name(),
                meta,
            });
        }
        sort_entries(&mut out);
        Ok(out)
    }

    fn open(&self, path: &Path) -> io::Result<(File, AtimeMode)> {
        crate::open_for_hash(path)
    }
}

/// Sort entries by the bytes used in sort keys.
pub fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by_cached_key(|e| name_bytes(&e.name));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_access() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b"), b"2").unwrap();
        std::fs::write(dir.path().join("a"), b"1").unwrap();
        std::fs::create_dir(dir.path().join("c")).unwrap();
        let fs = Direct;
        let names: Vec<_> = fs
            .list(dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["a", "b", "c"]);
        assert_eq!(fs.stat(&dir.path().join("a")).unwrap().size, 1);
        assert!(fs.open(&dir.path().join("a")).is_ok());
        assert!(fs.list(&dir.path().join("zzz")).is_err());
        assert!(!fs.privileges().is_empty());
        assert!(
            fs.apply_priority(hashwarden_core::config::Priority::Normal)
                .is_none()
        );
        assert!(fs.stat(&dir.path().join("zzz")).is_err());
    }
}
