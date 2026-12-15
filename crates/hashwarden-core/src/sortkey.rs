//! Sort key of a path: its components joined with a `0x00` byte.
//!
//! Sorting by this key gives exactly the order of a depth-first walk that
//! visits each directory right before its contents and siblings in byte
//! order of their names. Because the walker, the stored runs and every
//! reader use this order, two runs can be compared, and a quick check can
//! look up its reference, by streaming both sides in lock-step (merge join)
//! with constant memory, whatever the number of files.

use std::ffi::OsStr;
use std::path::{Component, Path};

/// Bytes of one name as used in sort keys (Unix: raw bytes, Windows: UTF-8).
pub fn name_bytes(name: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().as_bytes().to_vec()
    }
}

/// Sort key of a path.
pub fn sort_key(path: &Path) -> Vec<u8> {
    let mut key = Vec::with_capacity(path.as_os_str().len() + 8);
    for c in path.components() {
        if !key.is_empty() {
            key.push(0);
        }
        match c {
            Component::Prefix(p) => key.extend(name_bytes(p.as_os_str())),
            Component::RootDir => key.push(b'/'),
            Component::CurDir => key.push(b'.'),
            Component::ParentDir => key.extend_from_slice(b".."),
            Component::Normal(n) => key.extend(name_bytes(n)),
        }
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parent_sorts_before_children_and_children_before_next_sibling() {
        let mut paths: Vec<PathBuf> = ["/a.txt", "/a/b", "/a", "/", "/a/b/c", "/a-b", "/b"]
            .iter()
            .map(PathBuf::from)
            .collect();
        paths.sort_by_key(|p| sort_key(p));
        let got: Vec<_> = paths
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(
            got,
            vec!["/", "/a", "/a/b", "/a/b/c", "/a-b", "/a.txt", "/b"]
        );
    }

    #[test]
    fn components() {
        assert_eq!(sort_key(Path::new("/x/y")), b"/\0x\0y".to_vec());
        assert_eq!(sort_key(Path::new("./..")), b".\0..".to_vec());
        assert!(sort_key(Path::new("")).is_empty());
        assert_eq!(name_bytes(OsStr::new("abc")), b"abc".to_vec());
    }
}
