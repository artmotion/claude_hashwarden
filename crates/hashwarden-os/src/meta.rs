//! Metadata collection without following symlinks.

use std::fs::Metadata;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hashwarden_core::model::{FileKind, FileMeta};

/// Convert a `SystemTime` into nanoseconds since the Unix epoch.
pub fn to_ns(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_nanos()).unwrap_or(i64::MAX),
    }
}

/// Classify an entry type from `symlink_metadata`.
pub fn kind_of(md: &Metadata) -> FileKind {
    let ft = md.file_type();
    if ft.is_symlink() {
        FileKind::Symlink
    } else if ft.is_dir() {
        FileKind::Dir
    } else if ft.is_file() {
        FileKind::File
    } else {
        FileKind::Other
    }
}

/// Collect metadata for `path` from an already fetched `symlink_metadata`.
pub fn collect(path: &Path, md: &Metadata) -> FileMeta {
    let kind = kind_of(md);
    let mut m = FileMeta {
        kind: Some(kind),
        size: if kind == FileKind::File { md.len() } else { 0 },
        mtime_ns: md.modified().ok().map(to_ns),
        atime_ns: md.accessed().ok().map(to_ns),
        btime_ns: md.created().ok().map(to_ns),
        ..FileMeta::default()
    };
    if kind == FileKind::Symlink {
        m.link_target = std::fs::read_link(path)
            .ok()
            .map(|t| t.to_string_lossy().into_owned());
    }
    platform(path, md, &mut m);
    m
}

#[cfg(unix)]
fn platform(_path: &Path, md: &Metadata, m: &mut FileMeta) {
    use std::os::unix::fs::MetadataExt;
    m.mode = Some(md.mode());
    m.uid = Some(md.uid());
    m.gid = Some(md.gid());
    m.file_id = Some(md.ino());
    m.device = Some(md.dev());
    m.nlink = Some(md.nlink());
    m.ctime_ns = Some(
        md.ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(md.ctime_nsec()),
    );
}

#[cfg(windows)]
fn platform(path: &Path, md: &Metadata, m: &mut FileMeta) {
    use std::os::windows::fs::MetadataExt;
    m.attributes = Some(md.file_attributes());
    if let Some(info) = crate::win::file_info(path) {
        m.file_id = Some(info.file_id);
        m.device = Some(info.volume_serial);
        m.nlink = Some(info.links);
    }
}

/// Metadata of an already opened regular file, taken from the handle
/// (no path lookup, so it describes exactly the file that was read).
pub fn collect_open(file: &std::fs::File) -> std::io::Result<FileMeta> {
    let md = file.metadata()?;
    let mut m = FileMeta {
        kind: Some(kind_of(&md)),
        size: md.len(),
        mtime_ns: md.modified().ok().map(to_ns),
        atime_ns: md.accessed().ok().map(to_ns),
        btime_ns: md.created().ok().map(to_ns),
        ..FileMeta::default()
    };
    #[cfg(unix)]
    platform(Path::new(""), &md, &mut m);
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.attributes = Some(md.file_attributes());
        if let Some(info) = crate::win::handle_info(file) {
            m.file_id = Some(info.file_id);
            m.device = Some(info.volume_serial);
            m.nlink = Some(info.links);
        }
    }
    Ok(m)
}

#[cfg(not(any(unix, windows)))]
fn platform(_path: &Path, _md: &Metadata, _m: &mut FileMeta) {}

/// Raw path bytes for storage and IPC: Unix bytes, UTF-16LE on Windows.
pub fn raw_path(path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        path.to_string_lossy().as_bytes().to_vec()
    }
}

/// Inverse of [`raw_path`].
pub fn path_from_raw(raw: &[u8]) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(raw))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let wide: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&wide))
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::path::PathBuf::from(String::from_utf8_lossy(raw).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn time_conversion() {
        assert_eq!(to_ns(UNIX_EPOCH), 0);
        assert_eq!(to_ns(UNIX_EPOCH + Duration::from_secs(2)), 2_000_000_000);
        assert_eq!(to_ns(UNIX_EPOCH - Duration::from_micros(5)), -5000);
    }

    #[test]
    fn collects_file_dir_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.txt");
        std::fs::write(&f, b"hello").unwrap();
        let md = std::fs::symlink_metadata(&f).unwrap();
        let m = collect(&f, &md);
        assert_eq!(m.kind, Some(FileKind::File));
        assert_eq!(m.size, 5);
        assert!(m.mtime_ns.is_some());
        assert!(m.file_id.is_some());

        let dmd = std::fs::symlink_metadata(dir.path()).unwrap();
        let d = collect(dir.path(), &dmd);
        assert_eq!(d.kind, Some(FileKind::Dir));
        assert_eq!(d.size, 0);

        #[cfg(unix)]
        {
            let l = dir.path().join("link");
            std::os::unix::fs::symlink(&f, &l).unwrap();
            let lm = collect(&l, &std::fs::symlink_metadata(&l).unwrap());
            assert_eq!(lm.kind, Some(FileKind::Symlink));
            assert_eq!(
                lm.link_target.as_deref(),
                Some(f.to_string_lossy().as_ref())
            );
            assert!(lm.mode.is_some() && lm.uid.is_some() && lm.ctime_ns.is_some());
        }
    }

    #[test]
    fn open_metadata_matches_path_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"12345").unwrap();
        let by_path = collect(&f, &std::fs::symlink_metadata(&f).unwrap());
        let by_handle = collect_open(&std::fs::File::open(&f).unwrap()).unwrap();
        assert_eq!(by_handle.size, 5);
        assert_eq!(by_handle.kind, Some(FileKind::File));
        assert_eq!(by_handle.file_id, by_path.file_id);
        assert_eq!(by_handle.mtime_ns, by_path.mtime_ns);
        assert_eq!(by_handle.ctime_ns, by_path.ctime_ns);
    }

    #[test]
    fn raw_path_is_not_empty() {
        assert!(!raw_path(Path::new("abc")).is_empty());
        let p = Path::new("dir/ä b.txt");
        assert_eq!(path_from_raw(&raw_path(p)), p);
    }

    #[cfg(unix)]
    #[test]
    fn special_files_are_other() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let md = std::fs::symlink_metadata(&sock).unwrap();
        assert_eq!(kind_of(&md), FileKind::Other);
    }
}
