//! Windows specific calls (compiled only on Windows).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_NOT_ALL_ASSIGNED, FILETIME,
    GENERIC_READ, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, LUID, SetHandleInformation,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_BACKUP_NAME, SE_CHANGE_NOTIFY_NAME, SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_REMOVED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenPrivileges,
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

/// Pseudo handle of the current process, as a number (for tests).
pub fn current_process() -> usize {
    // SAFETY: returns a constant pseudo handle.
    unsafe { GetCurrentProcess() as usize }
}

/// Duplicate an open file handle into another process; returns its value there.
pub fn duplicate_into(f: &File, target: usize) -> io::Result<u64> {
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: valid source handle and process handles; `out` receives the new value.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            f.as_raw_handle(),
            target as HANDLE,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(out as usize as u64)
    }
}

/// Take ownership of a handle value received from the broker or inherited.
///
/// # Safety
/// The value must be a valid handle owned by nobody else in this process.
pub unsafe fn file_from_handle(value: u64) -> File {
    // SAFETY: guaranteed by the caller.
    unsafe { File::from_raw_handle(value as usize as *mut core::ffi::c_void) }
}

/// Allow or forbid a handle to be inherited by child processes.
pub fn set_inheritable(h: &OwnedHandle, inherit: bool) -> io::Result<()> {
    // SAFETY: valid handle owned by the caller.
    let ok = unsafe {
        SetHandleInformation(
            h.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            if inherit { HANDLE_FLAG_INHERIT } else { 0 },
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Remove every privilege from this process token except SeChangeNotify
/// (needed for normal path traversal). Removal is permanent for the process.
pub fn remove_all_privileges() -> io::Result<usize> {
    // SAFETY: standard token query/adjust sequence on our own token; buffers sized by the API.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenPrivileges, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize + 64];
        if GetTokenInformation(
            token,
            TokenPrivileges,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut len,
        ) == 0
        {
            let e = io::Error::last_os_error();
            CloseHandle(token);
            return Err(e);
        }
        let tp = buf.as_mut_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = (*tp).PrivilegeCount as usize;
        let mut keep = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        LookupPrivilegeValueW(std::ptr::null(), SE_CHANGE_NOTIFY_NAME, &mut keep);
        let first = std::ptr::addr_of_mut!((*tp).Privileges).cast::<LUID_AND_ATTRIBUTES>();
        let mut removed = 0;
        for i in 0..count {
            let p = &mut *first.add(i);
            if p.Luid.LowPart == keep.LowPart && p.Luid.HighPart == keep.HighPart {
                p.Attributes = SE_PRIVILEGE_ENABLED;
            } else {
                p.Attributes = SE_PRIVILEGE_REMOVED;
                removed += 1;
            }
        }
        let ok = AdjustTokenPrivileges(token, 0, tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        let e = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 { Err(e) } else { Ok(removed) }
    }
}

// ------------------------------------------------------------------
// Restricted worker process (privilege split on Windows)

use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawHandle;
use windows_sys::Win32::Foundation::{GENERIC_ALL, INVALID_HANDLE_VALUE, LocalFree, WAIT_FAILED};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddAccessAllowedAce, CheckTokenMembership, CreateRestrictedToken,
    DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, GetLengthSid, InitializeAcl, PSID,
    SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE,
    TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_USER, TokenDefaultDacl, TokenIntegrityLevel,
    TokenOwner, TokenUser,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

/// Groups that become deny-only in the worker token: Administrators,
/// "local account and member of Administrators", Backup Operators.
const DENY_ONLY: [&str; 3] = ["S-1-5-32-544", "S-1-5-114", "S-1-5-32-551"];
/// Medium mandatory integrity level.
const MEDIUM_IL: &str = "S-1-16-8192";
const SYSTEM_SID: &str = "S-1-5-18";
const SE_GROUP_INTEGRITY: u32 = 0x20;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// A SID allocated by `ConvertStringSidToSidW`, freed on drop.
struct Sid(PSID);

impl Sid {
    fn parse(s: &str) -> io::Result<Sid> {
        let w = wide(std::ffi::OsStr::new(s));
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated string; `sid` receives a LocalAlloc'd SID.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sid(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by ConvertStringSidToSidW.
        unsafe { LocalFree(self.0) };
    }
}

fn sid_string(sid: PSID) -> String {
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: valid SID; output is LocalAlloc'd and freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut out) == 0 {
            return "?".into();
        }
        let mut n = 0;
        while *out.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, n));
        LocalFree(out.cast());
        s
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we own this handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Read a variable-size token information block.
fn token_info(token: HANDLE, class: i32) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: size query, then a buffer of that size (u64 for alignment).
    unsafe {
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8) + 1];
        if GetTokenInformation(
            token,
            class,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }
}

/// User SID of the current process, as a string.
fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: our own process token, closed by `Handle`.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let token = Handle(token);
    let buf = token_info(token.0, TokenUser)?;
    // SAFETY: buffer holds a TOKEN_USER followed by its SID.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    Ok(sid_string(user.User.Sid))
}

/// Build the worker token: Administrators (and friends) deny-only, every
/// privilege except SeChangeNotify removed, medium integrity, the user as
/// owner of new objects and a default DACL of user + SYSTEM.
fn restricted_token() -> io::Result<Handle> {
    // SAFETY: standard token calls; every buffer outlives the call using it.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let sids: Vec<Sid> = DENY_ONLY
            .iter()
            .map(|s| Sid::parse(s))
            .collect::<io::Result<_>>()?;
        let disable: Vec<SID_AND_ATTRIBUTES> = sids
            .iter()
            .map(|s| SID_AND_ATTRIBUTES {
                Sid: s.0,
                Attributes: 0,
            })
            .collect();
        let mut rt: HANDLE = std::ptr::null_mut();
        if CreateRestrictedToken(
            token.0,
            DISABLE_MAX_PRIVILEGE,
            disable.len() as u32,
            disable.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut rt,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let rt = Handle(rt);

        // Medium integrity.
        let medium = Sid::parse(MEDIUM_IL)?;
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: medium.0,
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        if SetTokenInformation(
            rt.0,
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            (std::mem::size_of::<TOKEN_MANDATORY_LABEL>() + GetLengthSid(medium.0) as usize) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }

        // Owner of new objects = the user, not the (now deny-only) Administrators group.
        let ubuf = token_info(rt.0, TokenUser)?;
        let user = (*(ubuf.as_ptr() as *const TOKEN_USER)).User.Sid;
        let owner = TOKEN_OWNER { Owner: user };
        if SetTokenInformation(
            rt.0,
            TokenOwner,
            (&owner as *const TOKEN_OWNER).cast(),
            std::mem::size_of::<TOKEN_OWNER>() as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }

        // Default DACL for objects without inherited ACEs: user + SYSTEM.
        let system = Sid::parse(SYSTEM_SID)?;
        let mut acl = vec![0u64; 64]; // 512 bytes, plenty for two ACEs
        let pacl = acl.as_mut_ptr() as *mut ACL;
        if InitializeAcl(pacl, 512, ACL_REVISION) == 0
            || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_ALL, user) == 0
            || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_ALL, system.0) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: pacl };
        if SetTokenInformation(
            rt.0,
            TokenDefaultDacl,
            (&dacl as *const TOKEN_DEFAULT_DACL).cast(),
            std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(rt)
    }
}

/// Quote one argument for the Windows command line (CommandLineToArgvW rules).
fn quote_arg(arg: &std::ffi::OsStr, out: &mut Vec<u16>) {
    let a: Vec<u16> = arg.encode_wide().collect();
    let needs = a.is_empty()
        || a.iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs {
        out.extend_from_slice(&a);
        return;
    }
    out.push(b'"' as u16);
    let mut backslashes = 0;
    for &c in &a {
        if c == b'\\' as u16 {
            backslashes += 1;
        } else {
            if c == b'"' as u16 {
                out.extend(std::iter::repeat_n(b'\\' as u16, backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
    out.push(b'"' as u16);
}

/// Full command line: program followed by the arguments.
pub fn command_line(exe: &Path, args: &[OsString]) -> Vec<u16> {
    let mut line = Vec::new();
    quote_arg(exe.as_os_str(), &mut line);
    for a in args {
        line.push(b' ' as u16);
        quote_arg(a, &mut line);
    }
    line.push(0);
    line
}

fn env_block(extra: &[(String, String)]) -> Vec<u16> {
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| !extra.iter().any(|(e, _)| k.eq_ignore_ascii_case(e)))
        .collect();
    vars.extend(extra.iter().map(|(k, v)| (k.into(), v.into())));
    vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    let mut block = Vec::new();
    for (k, v) in vars {
        block.extend(k.encode_wide());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// A worker process started with the restricted token.
pub struct RestrictedChild {
    process: Handle,
}

impl RestrictedChild {
    /// Raw process handle (for `DuplicateHandle` targets).
    pub fn raw(&self) -> usize {
        self.process.0 as usize
    }

    /// Wait for the worker and return its exit code.
    pub fn wait(&self) -> io::Result<i32> {
        let mut code = 0u32;
        // SAFETY: valid process handle we own.
        unsafe {
            if WaitForSingleObject(self.process.0, INFINITE) == WAIT_FAILED
                || GetExitCodeProcess(self.process.0, &mut code) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(code as i32)
    }
}

/// Start `exe args` with the restricted token. Only `inherit` (plus copies
/// of our standard handles) are inherited.
pub fn spawn_restricted(
    exe: &Path,
    args: &[OsString],
    env: &[(String, String)],
    inherit: &[RawHandle],
) -> io::Result<RestrictedChild> {
    let token = restricted_token()?;
    let mut cmd = command_line(exe, args);
    let app = wide(exe.as_os_str());
    let envb = env_block(env);
    // SAFETY: standard extended-startup-info process creation; all buffers
    // (attribute list, handle list, strings) live until CreateProcessAsUserW returns.
    unsafe {
        let me = GetCurrentProcess();
        // Inheritable copies of stdin/stdout/stderr.
        let mut std_dups: Vec<Handle> = Vec::new();
        let mut std_h = [std::ptr::null_mut(); 3];
        for (i, which) in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
            .into_iter()
            .enumerate()
        {
            let h = GetStdHandle(which);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut dup: HANDLE = std::ptr::null_mut();
            if DuplicateHandle(me, h, me, &mut dup, 0, 1, DUPLICATE_SAME_ACCESS) != 0 {
                std_h[i] = dup;
                std_dups.push(Handle(dup));
            }
        }
        let mut list: Vec<HANDLE> = inherit.iter().map(|h| *h as HANDLE).collect();
        list.extend(std_dups.iter().map(|h| h.0));

        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        let mut attr = vec![0u64; size.div_ceil(8)];
        let attr_ptr = attr.as_mut_ptr().cast();
        if InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        // An empty handle list is invalid: then nothing is inherited at all.
        let inherit_any = !list.is_empty();
        let ok = if inherit_any {
            UpdateProcThreadAttribute(
                attr_ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                list.as_ptr().cast(),
                list.len() * std::mem::size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } else {
            1
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            DeleteProcThreadAttributeList(attr_ptr);
            return Err(e);
        }
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = std_h[0];
        si.StartupInfo.hStdOutput = std_h[1];
        si.StartupInfo.hStdError = std_h[2];
        si.lpAttributeList = attr_ptr;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessAsUserW(
            token.0,
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            i32::from(inherit_any),
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            envb.as_ptr().cast(),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        );
        let err = io::Error::last_os_error();
        DeleteProcThreadAttributeList(attr_ptr);
        drop(std_dups);
        if ok == 0 {
            return Err(err);
        }
        CloseHandle(pi.hThread);
        Ok(RestrictedChild {
            process: Handle(pi.hProcess),
        })
    }
}

/// Give the current user full control of `dir` (inherited by everything
/// below it), so the restricted worker can use it as its data_dir.
pub fn grant_user_full_control(dir: &Path) -> io::Result<()> {
    let user = Sid::parse(&current_user_sid()?)?;
    let name = wide(dir.as_os_str());
    // SAFETY: Get/SetNamedSecurityInfoW with buffers freed by LocalFree.
    unsafe {
        let mut old: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user.0.cast(),
            },
        };
        let mut new: *mut ACL = std::ptr::null_mut();
        let rc = SetEntriesInAclW(1, &ea, old, &mut new);
        if rc != 0 {
            LocalFree(sd);
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let rc = SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new,
            std::ptr::null(),
        );
        LocalFree(new.cast());
        LocalFree(sd);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
    }
    Ok(())
}

/// What the current process token can do (shown by `config check` in the worker).
pub fn token_status() -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let admins = match Sid::parse(DENY_ONLY[0]) {
        Ok(s) => s,
        Err(e) => return vec![(false, format!("worker token: {e}"))],
    };
    let mut member = 0;
    // SAFETY: null token = the calling thread's effective token.
    let ok = unsafe { CheckTokenMembership(std::ptr::null_mut(), admins.0, &mut member) };
    out.push(match (ok != 0, member != 0) {
        (true, false) => (
            true,
            "worker: Administrators group is deny-only".to_string(),
        ),
        (true, true) => (
            false,
            "worker: Administrators group is ENABLED (not restricted)".to_string(),
        ),
        (false, _) => (
            false,
            format!(
                "worker: membership check failed: {}",
                io::Error::last_os_error()
            ),
        ),
    });
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: our own token, closed by `Handle`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0 {
        let token = Handle(token);
        if let Ok(buf) = token_info(token.0, TokenIntegrityLevel) {
            // SAFETY: buffer holds a TOKEN_MANDATORY_LABEL.
            let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid };
            let s = sid_string(sid);
            let name = match s.as_str() {
                "S-1-16-4096" => "low",
                "S-1-16-8192" => "medium",
                "S-1-16-12288" => "high",
                "S-1-16-16384" => "system",
                _ => "unknown",
            };
            out.push((
                name == "medium" || name == "low",
                format!("worker: integrity level {name}"),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> String {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let w = command_line(Path::new(r"C:\Program Files\hw\hashwarden.exe"), &args);
        String::from_utf16(&w[..w.len() - 1]).unwrap()
    }

    #[test]
    fn command_line_quoting() {
        assert_eq!(
            line(&["check", "a b", "", r#"say "hi""#, r"dir\", r"sp ace\"]),
            r#""C:\Program Files\hw\hashwarden.exe" check "a b" "" "say \"hi\"" dir\ "sp ace\\""#
        );
        assert_eq!(line(&[]), r#""C:\Program Files\hw\hashwarden.exe""#);
    }

    #[test]
    fn env_block_overrides_and_terminates() {
        let b = env_block(&[
            ("HW_TEST_VAR".into(), "1".into()),
            ("PATH".into(), "x".into()),
        ]);
        assert_eq!(&b[b.len() - 2..], &[0, 0]);
        let text = String::from_utf16_lossy(&b);
        let entries: Vec<&str> = text.split('\0').filter(|s| !s.is_empty()).collect();
        assert!(entries.contains(&"HW_TEST_VAR=1"));
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.to_ascii_uppercase().starts_with("PATH="))
                .count(),
            1
        );
        assert!(entries.contains(&"PATH=x"));
    }

    #[test]
    fn sids_and_status() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        let parsed = Sid::parse(&sid).unwrap();
        assert_eq!(sid_string(parsed.0), sid);
        assert!(Sid::parse("not a sid").is_err());
        let status = token_status();
        assert!(status.iter().any(|(_, l)| l.contains("Administrators")));
        assert!(status.iter().any(|(_, l)| l.contains("integrity level")));
    }

    #[test]
    fn grant_on_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        grant_user_full_control(dir.path()).unwrap();
        // Still usable afterwards, and inherited by new children.
        std::fs::write(dir.path().join("f"), b"x").unwrap();
        assert!(grant_user_full_control(&dir.path().join("missing")).is_err());
    }

    /// The real restricted start. Needs an elevated (admin) process, as in
    /// CI and for the privilege split itself; skipped otherwise.
    #[test]
    fn restricted_child_runs_and_reports_exit_code() {
        if !enable_backup_privilege() {
            eprintln!("not elevated: restricted spawn not tested");
            return;
        }
        let token = restricted_token().unwrap();
        drop(token);
        let cmd =
            std::env::var_os("ComSpec").unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into());
        let child = spawn_restricted(
            Path::new(&cmd),
            &["/C".into(), "exit 7".into()],
            &[("HW_TEST".into(), "1".into())],
            &[],
        )
        .unwrap();
        assert!(child.raw() != 0);
        assert_eq!(child.wait().unwrap(), 7);
        // A program that does not exist fails cleanly.
        assert!(spawn_restricted(Path::new(r"C:\no\such\program.exe"), &[], &[], &[]).is_err());
    }
}
