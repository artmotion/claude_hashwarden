//! Hashwarden OS layer: directory walking, metadata, read-only opens that do
//! not change access times, process priority and privileges.

#![warn(missing_docs)]

use std::fs::File;
use std::io;
use std::path::Path;

use hashwarden_core::config::Priority;

pub mod broker;
pub mod fs;
pub mod meta;
pub mod walk;
#[cfg(windows)]
pub mod win;

/// Whether reading a file may change its last-access time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtimeMode {
    /// The OS was told not to update the access time.
    Preserved,
    /// Access time may change (no rights or not supported).
    MayChange,
}

/// Open a file read-only for hashing, trying not to change its access time.
pub fn open_for_hash(path: &Path) -> io::Result<(File, AtimeMode)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => return Ok((f, AtimeMode::Preserved)),
            // EPERM: not the owner and no CAP_FOWNER -> retry without O_NOATIME.
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {}
            Err(e) => return Err(e),
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        Ok((f, AtimeMode::MayChange))
    }
    #[cfg(windows)]
    {
        win::open_for_hash(path)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        Ok((f, AtimeMode::MayChange))
    }
}

/// True if the error means the file is locked by another process.
pub fn is_locked(e: &io::Error) -> bool {
    #[cfg(windows)]
    {
        win::is_locked(e)
    }
    #[cfg(not(windows))]
    {
        let _ = e;
        false
    }
}

/// Apply CPU and I/O priority to the current process. Returns a description
/// of what was done, or an error text (the run continues either way).
pub fn apply_priority(p: Priority) -> Result<String, String> {
    #[cfg(windows)]
    {
        win::set_priority(p)
    }
    #[cfg(unix)]
    {
        let (nice, label) = match p {
            Priority::Background => (19, "nice 19"),
            Priority::Low => (10, "nice 10"),
            Priority::Normal => (0, "nice unchanged"),
        };
        let mut done = vec![label.to_string()];
        if nice > 0 {
            // SAFETY: plain syscall on the current process.
            let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) };
            if rc != 0 {
                return Err(io::Error::last_os_error().to_string());
            }
        }
        #[cfg(target_os = "linux")]
        {
            // ioprio_set(IOPRIO_WHO_PROCESS, self, class << 13 | level)
            let prio: i64 = match p {
                Priority::Background => 3 << 13,
                Priority::Low => (2 << 13) | 7,
                Priority::Normal => -1,
            };
            if prio >= 0 {
                // SAFETY: documented syscall with plain integer arguments.
                let rc = unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, prio) };
                done.push(if rc == 0 {
                    if prio == 3 << 13 {
                        "I/O class idle"
                    } else {
                        "I/O best-effort low"
                    }
                    .to_string()
                } else {
                    "I/O priority unchanged".to_string()
                });
            }
        }
        Ok(done.join(", "))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = p;
        Ok("priority not supported on this OS".into())
    }
}

/// Privilege situation, as human readable lines (for `config check` and logs).
pub fn privilege_status() -> Vec<(bool, String)> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if win::enable_backup_privilege() {
            out.push((
                true,
                "SeBackupPrivilege enabled: all files can be read".to_string(),
            ));
        } else {
            out.push((
                false,
                "SeBackupPrivilege not available: run elevated (as Administrator) or as a service to read all files".to_string(),
            ));
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid never fails.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            out.push((true, "running as root: all files can be read".to_string()));
        } else {
            out.push((
                false,
                "not running as root: files of other users may be unreadable (grant CAP_DAC_READ_SEARCH or run via the systemd unit)"
                    .to_string(),
            ));
        }
        if cfg!(target_os = "macos") {
            out.push((false, "macOS: the binary needs Full Disk Access (System Settings > Privacy) to read protected folders".to_string()));
        }
    }
    out
}

/// Host name of this machine.
pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: buffer is valid and its length is passed.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Number of logical CPUs.
pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn open_reads_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a");
        std::fs::write(&p, b"data").unwrap();
        let (mut f, mode) = open_for_hash(&p).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "data");
        if cfg!(any(target_os = "linux", windows)) {
            assert_eq!(mode, AtimeMode::Preserved);
        }
        assert!(open_for_hash(&dir.path().join("missing")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn open_does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a");
        std::fs::write(&p, b"data").unwrap();
        let l = dir.path().join("l");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert!(open_for_hash(&l).is_err());
    }

    #[test]
    fn misc_helpers() {
        assert!(!hostname().is_empty());
        assert!(cpu_count() >= 1);
        assert!(!privilege_status().is_empty());
        assert!(!is_locked(&io::Error::other("x")));
    }

    #[test]
    fn priority_can_be_lowered() {
        // Normal is a no-op on Unix; lowering is always allowed.
        assert!(apply_priority(Priority::Normal).is_ok());
        let r = apply_priority(Priority::Background);
        assert!(r.is_ok(), "{r:?}");
    }
}
