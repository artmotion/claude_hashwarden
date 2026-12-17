//! Privilege split: a small privileged **broker** process and an unprivileged
//! **worker** process.
//!
//! The broker only does what needs privileges: `stat`, `list` a directory and
//! `open` a file read-only (never following symlinks). It never parses the
//! config, never touches the database and never renders reports. An opened
//! file is handed to the worker as a descriptor (Unix, `SCM_RIGHTS`) or a
//! duplicated handle (Windows), so file content is read and hashed in the
//! worker without being copied through the channel.
//!
//! Wire format: frames of `u32` little-endian length + JSON. Requests carry
//! an id; the broker answers out of order from a small thread pool, the
//! client routes answers back by id, so several workers can use one channel.

use std::collections::HashMap;
use std::fs::File;
use std::io;
#[cfg(test)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crossbeam_channel::{Sender, bounded};
use hashwarden_core::config::Priority;
use hashwarden_core::model::FileMeta;
use serde::{Deserialize, Serialize};

use crate::AtimeMode;
use crate::fs::{Direct, Entry, FsAccess};
use crate::meta::{path_from_raw, raw_path};

/// Largest accepted frame (a directory with millions of entries still fits).
const MAX_FRAME: usize = 1 << 30;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Op {
    Stat { path: String },
    List { path: String },
    Open { path: String },
    Status,
    Priority { mode: String },
}

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    id: u64,
    #[serde(flatten)]
    op: Op,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireError {
    kind: String,
    raw: Option<i32>,
    msg: String,
}

impl From<&io::Error> for WireError {
    fn from(e: &io::Error) -> Self {
        let kind = match e.kind() {
            io::ErrorKind::NotFound => "not_found",
            io::ErrorKind::PermissionDenied => "permission_denied",
            _ => "other",
        };
        WireError {
            kind: kind.into(),
            raw: e.raw_os_error(),
            msg: e.to_string(),
        }
    }
}

impl From<WireError> for io::Error {
    fn from(w: WireError) -> Self {
        if let Some(raw) = w.raw {
            return io::Error::from_raw_os_error(raw);
        }
        let kind = match w.kind.as_str() {
            "not_found" => io::ErrorKind::NotFound,
            "permission_denied" => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, w.msg)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct WireEntry {
    name: String,
    meta: Option<FileMeta>,
    err: Option<WireError>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Body {
    Meta {
        meta: FileMeta,
    },
    Entries {
        entries: Vec<WireEntry>,
    },
    Opened {
        preserved: bool,
        handle: Option<u64>,
    },
    Status {
        lines: Vec<(bool, String)>,
    },
    Text {
        text: String,
    },
    Error {
        err: WireError,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct Response {
    id: u64,
    #[serde(flatten)]
    body: Body,
}

fn enc(path: &Path) -> String {
    hex::encode(raw_path(path))
}

fn dec(s: &str) -> io::Result<PathBuf> {
    hex::decode(s)
        .map(|b| path_from_raw(&b))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn name_from_raw(raw: &[u8]) -> std::ffi::OsString {
    path_from_raw(raw).into_os_string()
}

fn name_to_raw(name: &std::ffi::OsStr) -> Vec<u8> {
    raw_path(Path::new(name))
}

fn bad_data(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

// ---------------------------------------------------------------- transport

#[cfg(unix)]
mod transport {
    //! Unix: one stream socket; descriptors travel as `SCM_RIGHTS` ancillary
    //! data attached to the first byte of a frame.

    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;

    /// Send one frame, optionally with a file descriptor.
    pub fn send(sock: &UnixStream, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
        let mut frame = Vec::with_capacity(4 + data.len());
        frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
        frame.extend_from_slice(data);
        let mut sent = 0;
        if let Some(fd) = fd {
            // SAFETY: msghdr/iovec/cmsg set up per sendmsg(2); buffers outlive the call.
            unsafe {
                let mut iov = libc::iovec {
                    iov_base: frame.as_ptr() as *mut _,
                    iov_len: frame.len(),
                };
                let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
                let mut cbuf = vec![0u8; space];
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf.as_mut_ptr().cast();
                msg.msg_controllen = space as _;
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                std::ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(cmsg).cast::<RawFd>(), 1);
                loop {
                    let n = libc::sendmsg(sock.as_raw_fd(), &msg, 0);
                    if n >= 0 {
                        sent = n as usize;
                        break;
                    }
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
            }
        }
        (&*sock).write_all(&frame[sent..])
    }

    /// Receive one frame and the descriptor sent with it, if any. `Ok(None)` on clean EOF.
    pub fn recv(sock: &UnixStream) -> io::Result<Option<(Vec<u8>, Option<File>)>> {
        let mut head = [0u8; 4];
        let mut fd: Option<OwnedFd> = None;
        // SAFETY: recvmsg(2) with a control buffer large enough for one descriptor.
        let got = unsafe {
            let mut iov = libc::iovec {
                iov_base: head.as_mut_ptr().cast(),
                iov_len: 4,
            };
            let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
            let mut cbuf = vec![0u8; space];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let n = loop {
                let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
                if n >= 0 {
                    break n as usize;
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            };
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            {
                let mut raw: RawFd = -1;
                std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg).cast::<RawFd>(), &mut raw, 1);
                if raw >= 0 {
                    libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                    fd = Some(OwnedFd::from_raw_fd(raw));
                }
            }
            n
        };
        if got == 0 {
            return Ok(None);
        }
        (&*sock).read_exact(&mut head[got..])?;
        let len = u32::from_le_bytes(head) as usize;
        if len > super::MAX_FRAME {
            return Err(super::bad_data(format!("frame of {len} bytes")));
        }
        let mut body = vec![0u8; len];
        (&*sock).read_exact(&mut body)?;
        Ok(Some((body, fd.map(File::from))))
    }
}

#[cfg(windows)]
mod transport {
    //! Windows: two anonymous pipes; handles are duplicated into the worker
    //! process and their numeric value travels in the JSON body.

    use std::fs::File;
    use std::io::{self, Read, Write};

    /// Send one frame.
    pub fn send(w: &mut File, data: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(4 + data.len());
        frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
        frame.extend_from_slice(data);
        w.write_all(&frame)?;
        w.flush()
    }

    /// Receive one frame. `Ok(None)` on EOF.
    pub fn recv(r: &mut File) -> io::Result<Option<Vec<u8>>> {
        let mut head = [0u8; 4];
        match r.read_exact(&mut head) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let len = u32::from_le_bytes(head) as usize;
        if len > super::MAX_FRAME {
            return Err(super::bad_data(format!("frame of {len} bytes")));
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        Ok(Some(body))
    }
}

/// Broker side of a channel.
pub struct ServerChannel {
    #[cfg(unix)]
    sock: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    rx: File,
    #[cfg(windows)]
    tx: File,
    /// Process that receives duplicated handles (Windows).
    #[cfg(windows)]
    target: usize,
}

/// Worker side of a channel.
pub struct ClientChannel {
    #[cfg(unix)]
    sock: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    rx: File,
    #[cfg(windows)]
    tx: File,
}

/// A connected pair inside one process (tests, and the in-process fallback).
pub fn channel_pair() -> io::Result<(ServerChannel, ClientChannel)> {
    #[cfg(unix)]
    {
        let (a, b) = std::os::unix::net::UnixStream::pair()?;
        Ok((ServerChannel { sock: a }, ClientChannel { sock: b }))
    }
    #[cfg(windows)]
    {
        let (req_r, req_w) = std::io::pipe()?;
        let (resp_r, resp_w) = std::io::pipe()?;
        let f = |h: std::os::windows::io::OwnedHandle| File::from(h);
        Ok((
            ServerChannel {
                rx: f(req_r.into()),
                tx: f(resp_w.into()),
                target: crate::win::current_process(),
            },
            ClientChannel {
                rx: f(resp_r.into()),
                tx: f(req_w.into()),
            },
        ))
    }
}

// ---------------------------------------------------------------- server

fn handle(op: Op) -> (Body, Option<File>) {
    let fs = Direct;
    let err = |e: &io::Error| Body::Error { err: e.into() };
    match op {
        Op::Stat { path } => match dec(&path).and_then(|p| fs.stat(&p)) {
            Ok(meta) => (Body::Meta { meta }, None),
            Err(e) => (err(&e), None),
        },
        Op::List { path } => match dec(&path).and_then(|p| fs.list(&p)) {
            Ok(entries) => {
                let entries = entries
                    .into_iter()
                    .map(|e| {
                        let name = hex::encode(name_to_raw(&e.name));
                        match e.meta {
                            Ok(m) => WireEntry {
                                name,
                                meta: Some(m),
                                err: None,
                            },
                            Err(x) => WireEntry {
                                name,
                                meta: None,
                                err: Some((&x).into()),
                            },
                        }
                    })
                    .collect();
                (Body::Entries { entries }, None)
            }
            Err(e) => (err(&e), None),
        },
        Op::Open { path } => match dec(&path).and_then(|p| fs.open(&p)) {
            Ok((f, mode)) => (
                Body::Opened {
                    preserved: mode == AtimeMode::Preserved,
                    handle: None,
                },
                Some(f),
            ),
            Err(e) => (err(&e), None),
        },
        Op::Status => (
            Body::Status {
                lines: crate::privilege_status(),
            },
            None,
        ),
        Op::Priority { mode } => match mode.parse::<Priority>() {
            Ok(p) => match crate::apply_priority(p) {
                Ok(text) => (Body::Text { text }, None),
                Err(e) => (
                    Body::Text {
                        text: format!("not changed: {e}"),
                    },
                    None,
                ),
            },
            Err(e) => (Body::Text { text: e }, None),
        },
    }
}

/// Serve requests until the worker closes the channel.
pub fn serve(chan: ServerChannel, threads: usize) -> io::Result<()> {
    let (job_tx, job_rx) = bounded::<Request>(threads.max(1) * 4);
    #[cfg(unix)]
    let (reader, writer) = (chan.sock.try_clone()?, Arc::new(Mutex::new(chan.sock)));
    #[cfg(windows)]
    let (mut reader, writer, target) = (chan.rx, Arc::new(Mutex::new(chan.tx)), chan.target);
    std::thread::scope(|s| -> io::Result<()> {
        for _ in 0..threads.max(1) {
            let rx = job_rx.clone();
            let writer = Arc::clone(&writer);
            s.spawn(move || {
                for req in rx {
                    #[allow(unused_mut)]
                    let (mut body, file) = handle(req.op);
                    let w = writer.lock().expect("writer lock");
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        let data = serde_json::to_vec(&Response { id: req.id, body })
                            .expect("serialisable");
                        let _ = transport::send(&w, &data, file.as_ref().map(|f| f.as_raw_fd()));
                    }
                    #[cfg(windows)]
                    {
                        let mut w = w;
                        if let (Some(f), Body::Opened { handle, .. }) = (file.as_ref(), &mut body) {
                            match crate::win::duplicate_into(f, target) {
                                Ok(h) => *handle = Some(h),
                                Err(e) => body = Body::Error { err: (&e).into() },
                            }
                        }
                        let data = serde_json::to_vec(&Response { id: req.id, body })
                            .expect("serialisable");
                        let _ = transport::send(&mut w, &data);
                    }
                    drop(file);
                }
            });
        }
        drop(job_rx);
        loop {
            #[cfg(unix)]
            let frame = transport::recv(&reader)?.map(|(b, _)| b);
            #[cfg(windows)]
            let frame = transport::recv(&mut reader)?;
            let Some(frame) = frame else { break };
            let req: Request = serde_json::from_slice(&frame).map_err(bad_data)?;
            if job_tx.send(req).is_err() {
                break;
            }
        }
        drop(job_tx);
        Ok(())
    })
}

// ---------------------------------------------------------------- client

type Waiter = Sender<io::Result<(Body, Option<File>)>>;

/// Worker-side access to the file system through the broker.
pub struct BrokerClient {
    #[cfg(unix)]
    writer: Mutex<std::os::unix::net::UnixStream>,
    #[cfg(windows)]
    writer: Mutex<File>,
    pending: Arc<Mutex<HashMap<u64, Waiter>>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    next: AtomicU64,
}

impl BrokerClient {
    /// Start the response reader and return the client.
    pub fn new(chan: ClientChannel) -> io::Result<Self> {
        let pending: Arc<Mutex<HashMap<u64, Waiter>>> = Arc::default();
        #[cfg(unix)]
        let (reader, writer) = (chan.sock.try_clone()?, chan.sock);
        #[cfg(windows)]
        let (mut reader, writer) = (chan.rx, chan.tx);
        let routes = Arc::clone(&pending);
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_flag = Arc::clone(&closed);
        std::thread::spawn(move || {
            let fail = |msg: String| {
                // Set the flag first, so a request registered after the drain sees it.
                closed_flag.store(true, Ordering::SeqCst);
                for (_, w) in routes.lock().expect("pending lock").drain() {
                    let _ = w.send(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone())));
                }
            };
            loop {
                #[cfg(unix)]
                let got = transport::recv(&reader);
                #[cfg(windows)]
                let got = transport::recv(&mut reader).map(|o| o.map(|b| (b, None::<File>)));
                let (frame, mut file) = match got {
                    Ok(Some(x)) => x,
                    Ok(None) => return fail("broker closed the channel".into()),
                    Err(e) => return fail(format!("broker channel failed: {e}")),
                };
                let resp: Response = match serde_json::from_slice(&frame) {
                    Ok(r) => r,
                    Err(e) => return fail(format!("bad broker message: {e}")),
                };
                #[cfg(windows)]
                if let Body::Opened {
                    handle: Some(h), ..
                } = &resp.body
                {
                    // SAFETY: the broker duplicated this handle into our process for us alone.
                    file = Some(unsafe { crate::win::file_from_handle(*h) });
                }
                if let Some(w) = routes.lock().expect("pending lock").remove(&resp.id) {
                    let _ = w.send(Ok((resp.body, file.take())));
                }
            }
        });
        Ok(BrokerClient {
            writer: Mutex::new(writer),
            pending,
            closed,
            next: AtomicU64::new(1),
        })
    }

    fn call(&self, op: Op) -> io::Result<(Body, Option<File>)> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = bounded(1);
        self.pending.lock().expect("pending lock").insert(id, tx);
        if self.closed.load(Ordering::SeqCst) {
            self.pending.lock().expect("pending lock").remove(&id);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broker closed the channel",
            ));
        }
        let data = serde_json::to_vec(&Request { id, op }).expect("serialisable");
        let sent = {
            #[cfg(unix)]
            {
                transport::send(&self.writer.lock().expect("writer lock"), &data, None)
            }
            #[cfg(windows)]
            {
                transport::send(&mut self.writer.lock().expect("writer lock"), &data)
            }
        };
        if let Err(e) = sent {
            self.pending.lock().expect("pending lock").remove(&id);
            return Err(e);
        }
        let (body, file) = rx
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "broker gone"))??;
        match body {
            Body::Error { err } => Err(err.into()),
            other => Ok((other, file)),
        }
    }
}

impl Drop for BrokerClient {
    fn drop(&mut self) {
        // The response reader holds a clone of the socket, so closing our
        // handle alone would not tell the broker we are done.
        #[cfg(unix)]
        if let Ok(w) = self.writer.lock() {
            let _ = w.shutdown(std::net::Shutdown::Write);
        }
    }
}

fn unexpected() -> io::Error {
    bad_data("unexpected broker answer")
}

impl FsAccess for BrokerClient {
    fn stat(&self, path: &Path) -> io::Result<FileMeta> {
        match self.call(Op::Stat { path: enc(path) })? {
            (Body::Meta { meta }, _) => Ok(meta),
            _ => Err(unexpected()),
        }
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<Entry>> {
        match self.call(Op::List { path: enc(dir) })? {
            (Body::Entries { entries }, _) => entries
                .into_iter()
                .map(|e| {
                    let name = name_from_raw(&hex::decode(&e.name).map_err(bad_data)?);
                    let meta = match (e.meta, e.err) {
                        (Some(m), _) => Ok(m),
                        (None, Some(err)) => Err(err.into()),
                        (None, None) => Err(unexpected()),
                    };
                    Ok(Entry { name, meta })
                })
                .collect(),
            _ => Err(unexpected()),
        }
    }

    fn open(&self, path: &Path) -> io::Result<(File, AtimeMode)> {
        match self.call(Op::Open { path: enc(path) })? {
            (Body::Opened { preserved, .. }, Some(f)) => Ok((
                f,
                if preserved {
                    AtimeMode::Preserved
                } else {
                    AtimeMode::MayChange
                },
            )),
            _ => Err(unexpected()),
        }
    }

    fn privileges(&self) -> Vec<(bool, String)> {
        match self.call(Op::Status) {
            Ok((Body::Status { lines }, _)) => {
                let mut lines: Vec<(bool, String)> = lines
                    .into_iter()
                    .map(|(ok, l)| (ok, format!("privileged reader: {l}")))
                    .collect();
                lines.push((
                    true,
                    "privilege split active: config, database and reports run unprivileged".into(),
                ));
                lines
            }
            Ok(_) => vec![(false, "privileged reader: unexpected answer".into())],
            Err(e) => vec![(false, format!("privileged reader unreachable: {e}"))],
        }
    }

    fn apply_priority(&self, p: Priority) -> Option<String> {
        match self.call(Op::Priority {
            mode: p.to_string(),
        }) {
            Ok((Body::Text { text }, _)) => Some(format!("privileged reader: {text}")),
            Ok(_) => Some("privileged reader: unexpected answer".into()),
            Err(e) => Some(format!("privileged reader: {e}")),
        }
    }
}

// ---------------------------------------------------------------- process split

/// Environment variable naming the worker's end of the channel.
pub const ENV_CHANNEL: &str = "HASHWARDEN_BROKER";
/// Set to `1` to never split, to `force` to split even without privileges (tests).
pub const ENV_SPLIT: &str = "HASHWARDEN_SPLIT";
/// Unix: account the worker runs as when started as root (default `hashwarden`).
pub const ENV_WORKER_USER: &str = "HASHWARDEN_WORKER_USER";

/// What the starting process should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitPlan {
    /// Run everything in this process. The text says why (empty: nothing to protect).
    Direct(String),
    /// Become the broker and start a worker.
    Split {
        /// Unix: run the worker as this uid/gid (root start).
        #[cfg(unix)]
        user: Option<(u32, u32, String)>,
    },
}

#[cfg(unix)]
fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: getpwnam returns a pointer into static storage or null.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some(((*pw).pw_uid, (*pw).pw_gid))
        }
    }
}

/// True if the effective capability set contains CAP_DAC_READ_SEARCH (Linux).
#[cfg(unix)]
fn has_read_search_cap() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("CapEff:"))
                .map(|l| l[7..].trim().to_string())
        })
        .and_then(|hex| u64::from_str_radix(&hex, 16).ok())
        .is_some_and(|caps| caps & (1 << 2) != 0)
}

/// Decide whether to split, from the raw command line and environment.
pub fn plan(args: &[std::ffi::OsString]) -> SplitPlan {
    let env = std::env::var(ENV_SPLIT).unwrap_or_default();
    if env == "0" || env == "off" || args.iter().any(|a| a == "--no-split") {
        return SplitPlan::Direct("privilege split disabled".into());
    }
    let force = env == "force";
    #[cfg(unix)]
    {
        // SAFETY: geteuid never fails.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            let name = std::env::var(ENV_WORKER_USER).unwrap_or_else(|_| "hashwarden".into());
            return match lookup_user(&name) {
                Some((uid, gid)) if uid != 0 => SplitPlan::Split {
                    user: Some((uid, gid, name)),
                },
                _ if force => SplitPlan::Split { user: None },
                _ => SplitPlan::Direct(format!(
                    "running as root without privilege split: create a system user '{name}' that owns the data_dir \
                     (or set {ENV_WORKER_USER}) so config, database and reports run unprivileged"
                )),
            };
        }
        if force || has_read_search_cap() {
            return SplitPlan::Split { user: None };
        }
        SplitPlan::Direct(String::new())
    }
    #[cfg(windows)]
    {
        if force || crate::win::enable_backup_privilege() {
            return SplitPlan::Split {};
        }
        SplitPlan::Direct(String::new())
    }
}

/// Become the broker: start the worker (same executable and arguments) with
/// fewer rights, serve it until it exits, return its exit code.
pub fn run_broker(
    args: &[std::ffi::OsString],
    plan: &SplitPlan,
    threads: usize,
) -> io::Result<i32> {
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(args.iter().skip(1));
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, IntoRawFd};
        use std::os::unix::process::CommandExt;
        let (server, worker_end) = std::os::unix::net::UnixStream::pair()?;
        let fd = worker_end.as_raw_fd();
        // Let exactly this descriptor survive exec.
        // SAFETY: fcntl on a descriptor we own.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, 0);
        }
        cmd.env(ENV_CHANNEL, fd.to_string());
        if let SplitPlan::Split {
            user: Some((uid, gid, _)),
        } = plan
        {
            // std drops supplementary groups when changing uid as root.
            cmd.uid(*uid).gid(*gid);
        }
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                #[cfg(target_os = "linux")]
                {
                    libc::prctl(
                        libc::PR_CAP_AMBIENT,
                        libc::PR_CAP_AMBIENT_CLEAR_ALL,
                        0,
                        0,
                        0,
                    );
                    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        // Close our copy of the worker's end so EOF is seen when the worker exits.
        // SAFETY: we own the descriptor and close it exactly once.
        unsafe {
            libc::close(worker_end.into_raw_fd());
        }
        let served = serve(ServerChannel { sock: server }, threads);
        let status = child.wait()?;
        served?;
        Ok(exit_code(status))
    }
    #[cfg(windows)]
    {
        let _ = plan;
        use std::os::windows::io::{AsRawHandle, OwnedHandle};
        let (req_r, req_w) = std::io::pipe()?;
        let (resp_r, resp_w) = std::io::pipe()?;
        let req_w: OwnedHandle = req_w.into();
        let resp_r: OwnedHandle = resp_r.into();
        crate::win::set_inheritable(&req_w, true)?;
        crate::win::set_inheritable(&resp_r, true)?;
        let chan_value = format!(
            "{},{}",
            req_w.as_raw_handle() as usize,
            resp_r.as_raw_handle() as usize
        );
        let wait: Box<dyn FnOnce() -> io::Result<i32>>;
        let target: usize;
        let worker_args: Vec<std::ffi::OsString> = args.iter().skip(1).cloned().collect();
        match crate::win::spawn_restricted(
            &exe,
            &worker_args,
            &[(ENV_CHANNEL.to_string(), chan_value.clone())],
            &[req_w.as_raw_handle(), resp_r.as_raw_handle()],
        ) {
            Ok(child) => {
                target = child.raw();
                wait = Box::new(move || child.wait());
            }
            Err(e) => {
                // Fall back to a worker with all privileges removed but still
                // in the Administrators group, and say so loudly.
                eprintln!(
                    "warning: could not start the worker with a restricted token ({e}); \
                     the worker keeps the Administrators group (privileges are still removed)"
                );
                cmd.env(ENV_CHANNEL, &chan_value);
                let mut child = cmd.spawn()?;
                target = child.as_raw_handle() as usize;
                wait = Box::new(move || child.wait().map(exit_code));
            }
        }
        drop(req_w);
        drop(resp_r);
        let chan = ServerChannel {
            rx: File::from(OwnedHandle::from(req_r)),
            tx: File::from(OwnedHandle::from(resp_w)),
            target,
        };
        let served = serve(chan, threads);
        let code = wait()?;
        served?;
        Ok(code)
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(c) = status.code() {
        return c;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    2
}

/// In the worker: the channel to the broker, if this process is a worker.
pub fn worker_channel() -> Option<io::Result<ClientChannel>> {
    let value = std::env::var(ENV_CHANNEL).ok()?;
    // Do not pass the channel on to anything this process starts.
    // SAFETY: removing our own variable before any other thread reads the environment.
    unsafe { std::env::remove_var(ENV_CHANNEL) };
    Some(open_worker_channel(&value))
}

fn open_worker_channel(value: &str) -> io::Result<ClientChannel> {
    let bad = || bad_data(format!("bad {ENV_CHANNEL} value '{value}'"));
    #[cfg(unix)]
    {
        use std::os::fd::FromRawFd;
        let fd: i32 = value.parse().map_err(|_| bad())?;
        // SAFETY: the broker handed this descriptor to us; it is owned from here on.
        let sock = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        // SAFETY: fcntl on our own descriptor.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok(ClientChannel { sock })
    }
    #[cfg(windows)]
    {
        let (a, b) = value.split_once(',').ok_or_else(bad)?;
        let tx: u64 = a.parse().map_err(|_| bad())?;
        let rx: u64 = b.parse().map_err(|_| bad())?;
        // SAFETY: inherited handles created by the broker for this worker.
        unsafe {
            Ok(ClientChannel {
                tx: crate::win::file_from_handle(tx),
                rx: crate::win::file_from_handle(rx),
            })
        }
    }
}

/// In the worker: how restricted this process is, for `config check`.
pub fn worker_status() -> Vec<(bool, String)> {
    #[cfg(unix)]
    {
        // SAFETY: plain getters.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let caps = has_read_search_cap();
        vec![
            (euid != 0, format!("worker: uid {euid}, gid {egid}")),
            (
                !caps,
                if caps {
                    "worker: still has CAP_DAC_READ_SEARCH".to_string()
                } else {
                    "worker: no read-bypass capability".to_string()
                },
            ),
        ]
    }
    #[cfg(windows)]
    {
        crate::win::token_status()
    }
}

/// Where the worker writes: refuse anything that does not look like a
/// Hashwarden data directory, so a wrong `data_dir` (say `C:\` or `/`) can
/// never be handed over to the worker account.
pub fn data_dir_is_safe(dir: &Path, created: bool) -> Result<(), String> {
    if !dir.is_absolute() {
        return Err(format!(
            "data_dir {} is not an absolute path",
            dir.display()
        ));
    }
    let depth = dir
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    if depth < 2 {
        return Err(format!(
            "data_dir {} is too close to the root of the file system",
            dir.display()
        ));
    }
    if created {
        return Ok(());
    }
    let marker = dir.join("hashwarden.db").exists() || dir.join("parquet/catalog.json").exists();
    let empty = std::fs::read_dir(dir)
        .map(|mut d| d.next().is_none())
        .unwrap_or(false);
    if marker || empty {
        Ok(())
    } else {
        Err(format!(
            "data_dir {} is neither empty nor a Hashwarden data directory",
            dir.display()
        ))
    }
}

/// In the broker, before the worker starts: create the data_dir and make it
/// writable for the worker account. Returns a note for the user when it
/// could not (the worker then reports the access problem itself).
pub fn prepare_data_dir(dir: &Path, plan: &SplitPlan) -> Option<String> {
    let created = !dir.exists();
    if created && let Err(e) = std::fs::create_dir_all(dir) {
        return Some(format!("cannot create data_dir {}: {e}", dir.display()));
    }
    if let Err(why) = data_dir_is_safe(dir, created) {
        return Some(format!("{why}; not handing it to the worker"));
    }
    #[cfg(unix)]
    {
        if let SplitPlan::Split {
            user: Some((uid, gid, name)),
        } = plan
            && let Err(e) = chown_tree(dir, *uid, *gid)
        {
            return Some(format!(
                "cannot give data_dir {} to user {name}: {e}",
                dir.display()
            ));
        }
        None
    }
    #[cfg(windows)]
    {
        let _ = plan;
        crate::win::grant_user_full_control(dir).err().map(|e| {
            format!(
                "cannot grant the worker access to data_dir {}: {e}",
                dir.display()
            )
        })
    }
}

/// `lchown` a directory tree (never follows symlinks).
#[cfg(unix)]
fn chown_tree(dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.uid() != uid || meta.gid() != gid {
        std::os::unix::fs::lchown(dir, Some(uid), Some(gid))?;
    }
    if meta.is_dir() {
        for e in std::fs::read_dir(dir)? {
            chown_tree(&e?.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// In the worker: give up every privilege that is not needed. Unix workers
/// were already started with a plain account / no capabilities; this checks
/// it. Windows workers remove all token privileges except change-notify.
pub fn drop_worker_privileges() -> io::Result<String> {
    #[cfg(unix)]
    {
        // SAFETY: plain getters.
        let euid = unsafe { libc::geteuid() };
        let caps = has_read_search_cap();
        Ok(format!(
            "worker runs as uid {euid}{}",
            if caps {
                " (WARNING: still has CAP_DAC_READ_SEARCH)"
            } else {
                ""
            }
        ))
    }
    #[cfg(windows)]
    {
        let removed = crate::win::remove_all_privileges()?;
        Ok(format!("worker removed {removed} token privileges"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (BrokerClient, std::thread::JoinHandle<io::Result<()>>) {
        let (server, client) = channel_pair().unwrap();
        let h = std::thread::spawn(move || serve(server, 3));
        (BrokerClient::new(client).unwrap(), h)
    }

    #[test]
    fn broker_serves_stat_list_open_and_status() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.txt"), b"bee").unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let (client, h) = pair();
        assert_eq!(client.stat(&dir.path().join("b.txt")).unwrap().size, 3);
        let names: Vec<_> = client
            .list(dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["a.txt", "b.txt"]);
        let (mut f, _) = client.open(&dir.path().join("b.txt")).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "bee");
        let e = client.stat(&dir.path().join("missing")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(client.open(&dir.path().join("missing")).is_err());
        assert!(client.list(&dir.path().join("missing")).is_err());
        assert!(
            client
                .privileges()
                .iter()
                .any(|(_, l)| l.contains("privilege split active"))
        );
        assert!(
            client
                .apply_priority(Priority::Normal)
                .unwrap()
                .starts_with("privileged reader")
        );
        drop(client);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn concurrent_requests_are_routed_by_id() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..40 {
            std::fs::write(dir.path().join(format!("f{i}")), vec![b'x'; i]).unwrap();
        }
        let (client, h) = pair();
        std::thread::scope(|s| {
            for t in 0..4 {
                let client = &client;
                let dir = dir.path();
                s.spawn(move || {
                    for i in (t..40).step_by(4) {
                        let (mut f, _) = client.open(&dir.join(format!("f{i}"))).unwrap();
                        let mut buf = Vec::new();
                        f.read_to_end(&mut buf).unwrap();
                        assert_eq!(buf.len(), i);
                        assert_eq!(
                            client.stat(&dir.join(format!("f{i}"))).unwrap().size,
                            i as u64
                        );
                    }
                });
            }
        });
        drop(client);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn walker_through_broker_equals_direct() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("x/y")).unwrap();
        std::fs::write(dir.path().join("x/y/z"), b"z").unwrap();
        std::fs::write(dir.path().join("x/a"), b"a").unwrap();
        let cfg = hashwarden_core::config::Config::from_toml(&format!(
            "data_dir = '{}'\n[lists]\ns = [\"sha256\"]\n[[rule]]\npath = '{}'\nlist = \"s\"\n",
            dir.path().join("data").display(),
            dir.path().join("x").display()
        ))
        .unwrap();
        let rules = hashwarden_core::rules::RuleSet::compile(&cfg).unwrap();
        let collect = |fs: &dyn FsAccess| {
            let mut out = Vec::new();
            crate::walk::walk(fs, &rules, Default::default(), &mut |e| {
                // Directory atimes move while listing; compare everything else.
                let text = format!("{e:?}");
                let cut = text
                    .find("atime_ns")
                    .map(|i| i + text[i..].find(')').unwrap_or(0));
                out.push(match cut {
                    Some(end) => format!(
                        "{}{}",
                        &text[..text.find("atime_ns").unwrap()],
                        &text[end..]
                    ),
                    None => text,
                });
                true
            });
            out
        };
        let (client, h) = pair();
        assert_eq!(collect(&client), collect(&Direct));
        drop(client);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn broken_channel_and_wire_errors() {
        let (server, client) = channel_pair().unwrap();
        let client = BrokerClient::new(client).unwrap();
        drop(server);
        let e = client.stat(Path::new("/")).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected | io::ErrorKind::Other
            ) || e.raw_os_error().is_some()
        );
        assert!(client.privileges()[0].1.contains("unreachable"));
        assert!(
            client
                .apply_priority(Priority::Normal)
                .unwrap()
                .contains("privileged reader")
        );

        let w: io::Error = WireError {
            kind: "not_found".into(),
            raw: None,
            msg: "x".into(),
        }
        .into();
        assert_eq!(w.kind(), io::ErrorKind::NotFound);
        let w: io::Error = WireError {
            kind: "permission_denied".into(),
            raw: None,
            msg: "x".into(),
        }
        .into();
        assert_eq!(w.kind(), io::ErrorKind::PermissionDenied);
        let w: io::Error = WireError {
            kind: "x".into(),
            raw: None,
            msg: "boom".into(),
        }
        .into();
        assert_eq!(w.kind(), io::ErrorKind::Other);
        assert!(dec("zz").is_err());
        assert!(open_worker_channel("not-a-number").is_err());
        assert!(matches!(
            handle(Op::Priority {
                mode: "turbo".into()
            })
            .0,
            Body::Text { .. }
        ));
    }

    #[test]
    fn data_dir_guard() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("data");
        // Relative and near-root paths are never handed over.
        assert!(data_dir_is_safe(Path::new("data"), true).is_err());
        let root = if cfg!(windows) {
            Path::new("C:\\")
        } else {
            Path::new("/")
        };
        assert!(data_dir_is_safe(root, true).is_err());
        assert!(data_dir_is_safe(&root.join("var"), true).is_err());
        // Newly created, empty, or a Hashwarden directory: fine.
        std::fs::create_dir(&d).unwrap();
        assert!(data_dir_is_safe(&d, true).is_ok());
        assert!(data_dir_is_safe(&d, false).is_ok());
        std::fs::write(d.join("other.txt"), b"x").unwrap();
        assert!(data_dir_is_safe(&d, false).is_err(), "foreign content");
        std::fs::write(d.join("hashwarden.db"), b"").unwrap();
        assert!(data_dir_is_safe(&d, false).is_ok());
        // prepare: creates missing directories; refuses foreign ones.
        let plan = SplitPlan::Direct(String::new());
        let fresh = dir.path().join("fresh/dir");
        let note = prepare_data_dir(&fresh, &plan);
        assert!(fresh.is_dir());
        if cfg!(unix) {
            assert!(note.is_none(), "{note:?}");
        }
        std::fs::remove_file(d.join("hashwarden.db")).unwrap();
        assert!(prepare_data_dir(&d, &plan).unwrap().contains("not handing"));
    }

    #[cfg(unix)]
    #[test]
    fn chown_tree_to_own_ids() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/f"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("a/link")).unwrap();
        // SAFETY: plain getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        chown_tree(dir.path(), uid, gid).unwrap();
        let plan = SplitPlan::Split {
            user: Some((uid, gid, "me".into())),
        };
        assert!(prepare_data_dir(&dir.path().join("new"), &plan).is_none());
        assert!(!worker_status().is_empty());
    }

    #[test]
    fn plan_respects_switches() {
        let args: Vec<std::ffi::OsString> = vec!["hashwarden".into(), "--no-split".into()];
        assert!(matches!(plan(&args), SplitPlan::Direct(_)));
        assert_eq!(
            exit_code(
                std::process::Command::new(if cfg!(windows) { "cmd" } else { "true" })
                    .args(if cfg!(windows) {
                        &["/C", "exit 0"][..]
                    } else {
                        &[][..]
                    })
                    .status()
                    .unwrap()
            ),
            0
        );
    }
}
