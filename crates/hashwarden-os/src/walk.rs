//! Directory walker: classifies every path before touching it, never follows
//! symlinks, prunes ignored directories and records why things were skipped.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use hashwarden_core::config::SkipLedger;
use hashwarden_core::model::{FileKind, FileMeta, SkipRecord};
use hashwarden_core::rules::{Decision, RuleSet, SkipReason};

/// Walk options.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalkOptions {
    /// Do not descend into directories on another device / volume.
    pub one_filesystem: bool,
    /// Skip ledger detail.
    pub ledger: SkipLedger,
}

/// Something the walker found.
#[derive(Debug, Clone, PartialEq)]
pub enum WalkEvent {
    /// An entry to record (file, directory, symlink, special file).
    Entry {
        /// Full path.
        path: PathBuf,
        /// Metadata (symlinks not followed).
        meta: FileMeta,
        /// Rule decision (never `Skip`).
        decision: Decision,
    },
    /// A skip ledger line.
    Skip(SkipRecord),
}

fn error_reason(e: &io::Error) -> SkipReason {
    if crate::is_locked(e) {
        SkipReason::Locked
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        SkipReason::PermissionDenied
    } else {
        SkipReason::Unreadable
    }
}

struct Walker<'a> {
    rules: &'a RuleSet,
    opts: WalkOptions,
    sink: &'a mut dyn FnMut(WalkEvent),
}

impl Walker<'_> {
    fn skip(&mut self, path: &Path, reason: SkipReason, detail: String, count: u64) {
        let rule_based = matches!(
            reason,
            SkipReason::IgnorePath
                | SkipReason::IgnoreGlob
                | SkipReason::DataDir
                | SkipReason::NotCovered
        );
        if rule_based && self.opts.ledger == SkipLedger::Off {
            return;
        }
        (self.sink)(WalkEvent::Skip(SkipRecord {
            path: path.display().to_string(),
            reason,
            detail,
            count,
        }));
    }

    /// Stat and emit one path. Returns `Some(device)` if it is a directory to descend into.
    fn visit(&mut self, path: &Path, root_dev: Option<u64>) -> Option<Option<u64>> {
        let md = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                self.skip(path, error_reason(&e), e.to_string(), 1);
                return None;
            }
        };
        let meta = crate::meta::collect(path, &md);
        let decision = self.rules.classify(path);
        let is_dir = meta.kind == Some(FileKind::Dir);
        if is_dir
            && self.opts.one_filesystem
            && root_dev.is_some()
            && meta.device.is_some()
            && meta.device != root_dev
        {
            self.skip(
                path,
                SkipReason::OtherFilesystem,
                "one_filesystem".into(),
                1,
            );
            return None;
        }
        let dev = meta.device;
        (self.sink)(WalkEvent::Entry {
            path: path.to_path_buf(),
            meta,
            decision,
        });
        is_dir.then_some(root_dev.or(dev))
    }

    fn run(&mut self, root: &Path) {
        if let Decision::Skip { reason, by } = self.rules.classify(root) {
            self.skip(root, reason, by, 1);
            return;
        }
        let Some(root_dev) = self.visit(root, None) else {
            return;
        };
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) => {
                    self.skip(&dir, error_reason(&e), e.to_string(), 1);
                    continue;
                }
            };
            let mut children: Vec<PathBuf> = Vec::new();
            for entry in entries {
                match entry {
                    Ok(e) => children.push(e.path()),
                    Err(e) => self.skip(&dir, error_reason(&e), e.to_string(), 1),
                }
            }
            children.sort();
            let mut glob_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut subdirs = Vec::new();
            for child in children {
                match self.rules.classify(&child) {
                    Decision::Skip {
                        reason: SkipReason::IgnoreGlob,
                        by,
                    } if self.opts.ledger == SkipLedger::Roots => {
                        *glob_counts.entry(by).or_default() += 1;
                    }
                    Decision::Skip { reason, by } => self.skip(&child, reason, by, 1),
                    _ => {
                        if self.visit(&child, root_dev).is_some() {
                            subdirs.push(child);
                        }
                    }
                }
            }
            for (pattern, count) in glob_counts {
                self.skip(&dir, SkipReason::IgnoreGlob, pattern, count);
            }
            // Reverse so the stack pops children in sorted order.
            stack.extend(subdirs.into_iter().rev());
        }
    }
}

/// Walk all rule roots, sending every event to `sink`.
pub fn walk(rules: &RuleSet, opts: WalkOptions, sink: &mut dyn FnMut(WalkEvent)) {
    let mut w = Walker { rules, opts, sink };
    for root in rules.roots() {
        w.run(&root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashwarden_core::config::Config;

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("scan");
        let mk = |p: &str, c: &str| {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        };
        mk("a.txt", "a");
        mk("b.tmp", "b");
        mk("c.tmp", "c");
        mk("logs/app.log", "log");
        mk("skipme/x.txt", "x");
        mk("sub/deep/d.txt", "d");
        (dir, root)
    }

    fn rules(root: &Path, data: &Path, extra: &str) -> RuleSet {
        let text = format!(
            "data_dir = '{}'\n{extra}\n[lists]\ns = [\"sha256\"]\n[[rule]]\npath = '{}'\nlist = \"s\"\n[ignore]\npaths = ['{}']\nglobs = [\"*.tmp\"]\n[metadata_only]\nglobs = [\"*.log\"]\n",
            data.display(),
            root.display(),
            root.join("skipme").display()
        );
        RuleSet::compile(&Config::from_toml(&text).unwrap()).unwrap()
    }

    fn collect(rs: &RuleSet, opts: WalkOptions) -> Vec<WalkEvent> {
        let mut out = Vec::new();
        walk(rs, opts, &mut |e| out.push(e));
        out
    }

    fn names(events: &[WalkEvent], root: &Path) -> Vec<String> {
        events
            .iter()
            .filter_map(|e| match e {
                WalkEvent::Entry { path, .. } => Some(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                ),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn walks_classifies_and_ledgers() {
        let (dir, root) = setup();
        let rs = rules(&root, &dir.path().join("data"), "");
        let ev = collect(&rs, WalkOptions::default());
        assert_eq!(
            names(&ev, &root),
            vec![
                "",
                "a.txt",
                "logs",
                "sub",
                "logs/app.log",
                "sub/deep",
                "sub/deep/d.txt"
            ]
        );
        let skips: Vec<_> = ev
            .iter()
            .filter_map(|e| {
                if let WalkEvent::Skip(s) = e {
                    Some(s)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(skips.len(), 2, "{skips:?}");
        assert!(
            skips
                .iter()
                .any(|s| s.reason == SkipReason::IgnorePath && s.path.ends_with("skipme"))
        );
        assert!(
            skips
                .iter()
                .any(|s| s.reason == SkipReason::IgnoreGlob && s.count == 2 && s.detail == "*.tmp")
        );
        let log = ev.iter().find_map(|e| match e {
            WalkEvent::Entry { path, decision, .. } if path.ends_with("app.log") => {
                Some(decision.clone())
            }
            _ => None,
        });
        assert!(matches!(log, Some(Decision::MetadataOnly { .. })));
    }

    #[test]
    fn full_and_off_ledger_modes() {
        let (dir, root) = setup();
        let rs = rules(&root, &dir.path().join("data"), "");
        let full = collect(
            &rs,
            WalkOptions {
                ledger: SkipLedger::Full,
                one_filesystem: true,
            },
        );
        let n_skips = full
            .iter()
            .filter(|e| matches!(e, WalkEvent::Skip(_)))
            .count();
        assert_eq!(n_skips, 3);
        let off = collect(
            &rs,
            WalkOptions {
                ledger: SkipLedger::Off,
                one_filesystem: false,
            },
        );
        assert!(off.iter().all(|e| matches!(e, WalkEvent::Entry { .. })));
    }

    #[test]
    fn missing_and_ignored_roots() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        let rs = rules(&missing, &dir.path().join("data"), "");
        let ev = collect(&rs, WalkOptions::default());
        assert!(matches!(&ev[..], [WalkEvent::Skip(s)] if s.reason == SkipReason::Unreadable));

        // Root equal to data dir is skipped as data_dir.
        let rs = rules(&dir.path().join("data"), &dir.path().join("data"), "");
        let ev = collect(&rs, WalkOptions::default());
        assert!(matches!(&ev[..], [WalkEvent::Skip(s)] if s.reason == SkipReason::DataDir));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directory_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid never fails.
        if unsafe { libc::geteuid() } == 0 {
            return; // root can read everything; nothing to test
        }
        let (dir, root) = setup();
        let locked = root.join("sub");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let rs = rules(&root, &dir.path().join("data"), "");
        let ev = collect(&rs, WalkOptions::default());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            ev.iter().any(
                |e| matches!(e, WalkEvent::Skip(s) if s.reason == SkipReason::PermissionDenied)
            )
        );
    }

    #[test]
    fn error_mapping() {
        assert_eq!(
            error_reason(&io::Error::from(io::ErrorKind::PermissionDenied)),
            SkipReason::PermissionDenied
        );
        assert_eq!(
            error_reason(&io::Error::from(io::ErrorKind::NotFound)),
            SkipReason::Unreadable
        );
    }
}
