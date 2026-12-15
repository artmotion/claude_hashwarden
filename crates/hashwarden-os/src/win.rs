//! Windows specific calls (compiled only on Windows).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, FILETIME, GENERIC_READ, GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_BACKUP_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    GetFileInformationByHandle, SetFileTime,
};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, NORMAL_PRIORITY_CLASS, OpenProcessToken,
    PROCESS_MODE_BACKGROUND_BEGIN, SetPriorityClass,
};

use crate::AtimeMode;

/// Identity data from `GetFileInformationByHandle`.
pub struct FileInfo {
    /// 64-bit NTFS file index.
    pub file_id: u64,
    /// Volume serial number.
    pub volume_serial: u64,
    /// Hard link count.
    pub links: u64,
}

/// File id, volume serial and link count, without following reparse points.
pub fn file_info(path: &Path) -> Option<FileInfo> {
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    handle_info(&f)
}

/// File id, volume serial and link count of an open handle.
pub fn handle_info(f: &File) -> Option<FileInfo> {
    // SAFETY: the handle is valid for the lifetime of `f`; the struct is plain data.
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(f.as_raw_handle(), &mut info) == 0 {
            return None;
        }
        Some(FileInfo {
            file_id: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            volume_serial: u64::from(info.dwVolumeSerialNumber),
            links: u64::from(info.nNumberOfLinks),
        })
    }
}

/// Open for sequential reading with backup semantics. Tries to freeze the
/// last-access time with the documented `SetFileTime(-1)` trick.
pub fn open_for_hash(path: &Path) -> io::Result<(File, AtimeMode)> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN;
    match OpenOptions::new()
        .access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES)
        .custom_flags(flags)
        .open(path)
    {
        Ok(f) => {
            let keep = FILETIME {
                dwLowDateTime: u32::MAX,
                dwHighDateTime: u32::MAX,
            };
            // SAFETY: valid handle, pointer to a live FILETIME, null for untouched times.
            let ok = unsafe {
                SetFileTime(f.as_raw_handle(), std::ptr::null(), &keep, std::ptr::null())
            };
            let mode = if ok != 0 {
                AtimeMode::Preserved
            } else {
                AtimeMode::MayChange
            };
            Ok((f, mode))
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let f = OpenOptions::new()
                .access_mode(GENERIC_READ)
                .custom_flags(flags)
                .open(path)?;
            Ok((f, AtimeMode::MayChange))
        }
        Err(e) => Err(e),
    }
}

/// True if the error means another process holds the file open exclusively.
pub fn is_locked(e: &io::Error) -> bool {
    // ERROR_SHARING_VIOLATION = 32, ERROR_LOCK_VIOLATION = 33
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

/// Set the process priority class.
pub fn set_priority(p: hashwarden_core::config::Priority) -> Result<String, String> {
    use hashwarden_core::config::Priority;
    let (class, text) = match p {
        Priority::Background => (
            PROCESS_MODE_BACKGROUND_BEGIN,
            "background mode (low CPU, I/O and memory priority)",
        ),
        Priority::Low => (BELOW_NORMAL_PRIORITY_CLASS, "below normal priority class"),
        Priority::Normal => (NORMAL_PRIORITY_CLASS, "normal priority class"),
    };
    // SAFETY: pseudo handle of the current process, constant flag.
    let ok = unsafe { SetPriorityClass(GetCurrentProcess(), class) };
    if ok != 0 {
        Ok(text.to_string())
    } else {
        Err(io::Error::last_os_error().to_string())
    }
}

/// Try to enable SeBackupPrivilege. Returns true if it is now enabled.
pub fn enable_backup_privilege() -> bool {
    // SAFETY: standard token adjustment sequence; all pointers refer to live locals.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let mut ok = LookupPrivilegeValueW(std::ptr::null(), SE_BACKUP_NAME, &mut luid) != 0;
        if ok {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            ok =
                AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut())
                    != 0
                    && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
        }
        let _ = CloseHandle(token);
        ok
    }
}
