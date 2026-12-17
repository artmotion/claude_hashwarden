//! `hashwarden` binary.
//!
//! When started with read privileges (root / CAP_DAC_READ_SEARCH on Unix,
//! elevated with SeBackupPrivilege on Windows) the process becomes a small
//! privileged reader ("broker") and starts itself again as an unprivileged
//! worker that does everything else. See `hashwarden_os::broker`.

#![forbid(unsafe_code)]

use std::ffi::OsString;

use hashwarden_os::broker::{self, BrokerClient, SplitPlan};

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if let Some(chan) = broker::worker_channel() {
        let client = chan.and_then(BrokerClient::new);
        match client {
            Ok(client) => {
                if let Err(e) = broker::drop_worker_privileges() {
                    eprintln!("error: worker could not drop privileges: {e}");
                    std::process::exit(2);
                }
                hashwarden::cli::set_worker_lines(broker::worker_status());
                hashwarden::cli::set_fs(Box::new(client));
            }
            Err(e) => {
                eprintln!("error: cannot reach the privileged reader: {e}");
                std::process::exit(2);
            }
        }
    } else {
        let plan = broker::plan(&args);
        match &plan {
            SplitPlan::Split { .. } => {
                if let Some(dir) = hashwarden::cli::data_dir_for(&args)
                    && let Some(note) = broker::prepare_data_dir(&dir, &plan)
                {
                    eprintln!("warning: {note}");
                }
                match broker::run_broker(&args, &plan, hashwarden_os::cpu_count().clamp(2, 16)) {
                    Ok(code) => std::process::exit(code),
                    Err(e) => hashwarden::cli::set_split_note(format!(
                        "privilege split failed ({e}); everything runs in the privileged process"
                    )),
                }
            }
            SplitPlan::Direct(note) => hashwarden::cli::set_split_note(note.clone()),
        }
    }
    let code =
        hashwarden::cli::main_with_args(args, &mut std::io::stdout(), &mut std::io::stderr());
    std::process::exit(code);
}
