//! Compare two runs and list what changed.

use std::collections::{BTreeMap, HashMap};

use hashwarden_core::config::Check;
use hashwarden_core::model::{EntryStatus, FileKind, FileRecord};
use serde::Serialize;

/// Kind of change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ChangeKind {
    /// Content hash differs.
    ContentChanged,
    /// One or more watched attributes differ.
    MetadataChanged,
    /// Present only in the new run.
    New,
    /// Present only in the old run.
    Removed,
    /// Same file found under another path.
    Moved {
        /// Old path.
        from: String,
    },
    /// File changed while it was being read.
    Unstable,
    /// Both runs hashed the file but with no algorithm in common.
    Unverifiable,
}

/// One reported change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Path in the new run (old run for `Removed`).
    pub path: String,
    /// What happened.
    #[serde(flatten)]
    pub kind: ChangeKind,
    /// Human readable details, for example `size 10 -> 12`.
    pub details: Vec<String>,
}

fn fmt_opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref()
        .map(|x| x.to_string())
        .unwrap_or_else(|| "-".into())
}

fn diff_field<T: PartialEq + std::fmt::Display>(
    name: &str,
    a: &Option<T>,
    b: &Option<T>,
    out: &mut Vec<String>,
) {
    if a != b {
        out.push(format!("{name} {} -> {}", fmt_opt(a), fmt_opt(b)));
    }
}

/// True for entries whose content and size are expected to change (growing logs).
fn is_growing(r: &FileRecord) -> bool {
    r.status == EntryStatus::MetadataOnly && r.meta.kind == Some(FileKind::File)
}

/// Compare content hashes; `None` if there is no common algorithm.
fn content_differs(a: &FileRecord, b: &FileRecord) -> Option<Vec<String>> {
    let common: Vec<_> = a
        .hashes
        .keys()
        .filter(|k| b.hashes.contains_key(*k))
        .collect();
    if common.is_empty() {
        return None;
    }
    Some(
        common
            .into_iter()
            .filter(|k| a.hashes[*k] != b.hashes[*k])
            .map(|k| format!("{k} differs"))
            .collect(),
    )
}

/// Compare one entry present in both runs.
fn compare_entry(old: &FileRecord, new: &FileRecord, checks: &[Check]) -> Option<Change> {
    let growing = is_growing(new) || is_growing(old);
    let mut meta = Vec::new();
    let (a, b) = (&old.meta, &new.meta);
    for c in checks {
        match c {
            Check::Content => {}
            Check::Size if !growing && b.kind != Some(FileKind::Dir) => {
                if a.size != b.size {
                    meta.push(format!("size {} -> {}", a.size, b.size));
                }
            }
            Check::Mtime if !growing => diff_field("mtime", &a.mtime_ns, &b.mtime_ns, &mut meta),
            Check::Ctime if !growing => diff_field("ctime", &a.ctime_ns, &b.ctime_ns, &mut meta),
            Check::Owner => {
                diff_field("uid", &a.uid, &b.uid, &mut meta);
                diff_field("gid", &a.gid, &b.gid, &mut meta);
            }
            Check::Mode => {
                diff_field(
                    "mode",
                    &a.mode.map(|m| format!("{m:o}")),
                    &b.mode.map(|m| format!("{m:o}")),
                    &mut meta,
                );
                diff_field(
                    "attributes",
                    &a.attributes.map(|m| format!("{m:#x}")),
                    &b.attributes.map(|m| format!("{m:#x}")),
                    &mut meta,
                );
            }
            Check::Type => {
                diff_field(
                    "type",
                    &a.kind.map(|k| k.as_str()),
                    &b.kind.map(|k| k.as_str()),
                    &mut meta,
                );
                diff_field("link", &a.link_target, &b.link_target, &mut meta);
            }
            Check::Inode => diff_field("file_id", &a.file_id, &b.file_id, &mut meta),
            _ => {}
        }
    }
    if new.status == EntryStatus::Unstable {
        return Some(Change {
            path: new.path.clone(),
            kind: ChangeKind::Unstable,
            details: meta,
        });
    }
    if checks.contains(&Check::Content)
        && !growing
        && !old.hashes.is_empty()
        && !new.hashes.is_empty()
    {
        match content_differs(old, new) {
            None => {
                let mut details = vec!["no common hash algorithm (rule list changed?)".to_string()];
                details.extend(meta);
                return Some(Change {
                    path: new.path.clone(),
                    kind: ChangeKind::Unverifiable,
                    details,
                });
            }
            Some(diffs) if !diffs.is_empty() => {
                let mut details = diffs;
                details.extend(meta);
                return Some(Change {
                    path: new.path.clone(),
                    kind: ChangeKind::ContentChanged,
                    details,
                });
            }
            Some(_) => {}
        }
    }
    (!meta.is_empty()).then(|| Change {
        path: new.path.clone(),
        kind: ChangeKind::MetadataChanged,
        details: meta,
    })
}

/// Same identity (file id on the same device) or same size and equal hashes.
fn same_file(old: &FileRecord, new: &FileRecord) -> bool {
    if old.meta.kind != Some(FileKind::File) || new.meta.kind != Some(FileKind::File) {
        return false;
    }
    if old.meta.file_id.is_some()
        && old.meta.file_id == new.meta.file_id
        && old.meta.device == new.meta.device
    {
        return true;
    }
    old.meta.size == new.meta.size
        && !old.hashes.is_empty()
        && content_differs(old, new).is_some_and(|d| d.is_empty())
}

/// Compare two runs. `checks_for` maps a rule path to its watched attributes.
pub fn compare(
    old: &[FileRecord],
    new: &[FileRecord],
    checks_for: &dyn Fn(&str) -> Vec<Check>,
) -> Vec<Change> {
    let old_by: HashMap<&str, &FileRecord> = old.iter().map(|r| (r.path.as_str(), r)).collect();
    let new_by: HashMap<&str, &FileRecord> = new.iter().map(|r| (r.path.as_str(), r)).collect();
    let mut changes = Vec::new();
    let mut added: Vec<&FileRecord> = Vec::new();
    for n in new {
        match old_by.get(n.path.as_str()) {
            Some(o) => {
                if let Some(c) = compare_entry(o, n, &checks_for(&n.rule)) {
                    changes.push(c);
                }
            }
            None => added.push(n),
        }
    }
    let mut removed: Vec<&FileRecord> = old
        .iter()
        .filter(|o| !new_by.contains_key(o.path.as_str()))
        .collect();
    for n in added {
        if let Some(pos) = removed.iter().position(|o| same_file(o, n)) {
            let o = removed.remove(pos);
            changes.push(Change {
                path: n.path.clone(),
                kind: ChangeKind::Moved {
                    from: o.path.clone(),
                },
                details: vec![],
            });
        } else {
            changes.push(Change {
                path: n.path.clone(),
                kind: ChangeKind::New,
                details: vec![],
            });
        }
    }
    for o in removed {
        changes.push(Change {
            path: o.path.clone(),
            kind: ChangeKind::Removed,
            details: vec![],
        });
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path).then(a.kind.cmp(&b.kind)));
    changes
}

/// Count changes per kind name (for summaries).
pub fn summary(changes: &[Change]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for c in changes {
        let k = match c.kind {
            ChangeKind::ContentChanged => "content_changed",
            ChangeKind::MetadataChanged => "metadata_changed",
            ChangeKind::New => "new",
            ChangeKind::Removed => "removed",
            ChangeKind::Moved { .. } => "moved",
            ChangeKind::Unstable => "unstable",
            ChangeKind::Unverifiable => "unverifiable",
        };
        *m.entry(k).or_default() += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashwarden_core::model::FileMeta;

    pub(crate) fn file(path: &str, size: u64, h: &[(&str, &[u8])]) -> FileRecord {
        FileRecord {
            path: path.into(),
            path_raw: vec![],
            meta: FileMeta {
                kind: Some(FileKind::File),
                size,
                mtime_ns: Some(1),
                ctime_ns: Some(1),
                mode: Some(0o644),
                uid: Some(1000),
                gid: Some(1000),
                file_id: Some(size + 100),
                device: Some(1),
                ..FileMeta::default()
            },
            rule: "/".into(),
            status: EntryStatus::Hashed,
            hashes: h.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect(),
        }
    }

    fn all(_: &str) -> Vec<Check> {
        Check::ALL.to_vec()
    }

    #[test]
    fn identical_runs_have_no_changes() {
        let a = vec![
            file("/a", 1, &[("sha256", b"x")]),
            file("/b", 2, &[("sha256", b"y")]),
        ];
        assert!(compare(&a, &a, &all).is_empty());
    }

    #[test]
    fn detects_every_kind() {
        let old = vec![
            file("/content", 1, &[("sha256", b"x")]),
            file("/meta", 2, &[("sha256", b"y")]),
            file("/gone", 3, &[("sha256", b"z")]),
            file("/moved-old", 4, &[("sha256", b"m")]),
            file("/algo", 5, &[("md5", b"q")]),
            file("/shaky", 6, &[("sha256", b"s")]),
        ];
        let mut content = file("/content", 1, &[("sha256", b"X")]);
        content.meta.mtime_ns = Some(2);
        let mut meta = file("/meta", 2, &[("sha256", b"y")]);
        meta.meta.mode = Some(0o600);
        meta.meta.uid = Some(0);
        let mut moved = file("/moved-new", 4, &[("sha256", b"m")]);
        moved.meta.file_id = Some(999);
        let mut shaky = file("/shaky", 6, &[("sha256", b"s")]);
        shaky.status = EntryStatus::Unstable;
        let new = vec![
            content,
            meta,
            moved,
            file("/algo", 5, &[("sha256", b"q")]),
            file("/fresh", 7, &[]),
            shaky,
        ];
        let ch = compare(&old, &new, &all);
        let kinds: BTreeMap<_, _> = ch
            .iter()
            .map(|c| (c.path.as_str(), c.kind.clone()))
            .collect();
        assert_eq!(kinds["/content"], ChangeKind::ContentChanged);
        assert_eq!(kinds["/meta"], ChangeKind::MetadataChanged);
        assert_eq!(kinds["/gone"], ChangeKind::Removed);
        assert_eq!(
            kinds["/moved-new"],
            ChangeKind::Moved {
                from: "/moved-old".into()
            }
        );
        assert_eq!(kinds["/algo"], ChangeKind::Unverifiable);
        assert_eq!(kinds["/fresh"], ChangeKind::New);
        assert_eq!(kinds["/shaky"], ChangeKind::Unstable);
        let c = ch.iter().find(|c| c.path == "/content").unwrap();
        assert_eq!(c.details, vec!["sha256 differs", "mtime 1 -> 2"]);
        let m = ch.iter().find(|c| c.path == "/meta").unwrap();
        assert_eq!(m.details, vec!["uid 1000 -> 0", "mode 644 -> 600"]);
        let s = summary(&ch);
        assert_eq!(s["moved"], 1);
        assert_eq!(s.values().sum::<usize>(), 7);
    }

    #[test]
    fn checks_limit_what_alarms() {
        let old = vec![file("/a", 1, &[("sha256", b"x")])];
        let mut n = file("/a", 1, &[("sha256", b"x")]);
        n.meta.mtime_ns = Some(9);
        n.meta.link_target = Some("t".into());
        n.meta.file_id = Some(5);
        n.meta.attributes = Some(0x20);
        assert!(
            compare(&old, std::slice::from_ref(&n), &|_| vec![
                Check::Content,
                Check::Size
            ])
            .is_empty()
        );
        let ch = compare(&old, &[n], &all);
        assert_eq!(
            ch[0].details,
            vec![
                "mtime 1 -> 9",
                "attributes - -> 0x20",
                "link - -> t",
                "file_id 101 -> 5"
            ]
        );
    }

    #[test]
    fn growing_logs_only_alarm_on_owner_mode() {
        let mut o = file("/app.log", 10, &[]);
        o.status = EntryStatus::MetadataOnly;
        let mut n = o.clone();
        n.meta.size = 99;
        n.meta.mtime_ns = Some(50);
        n.meta.ctime_ns = Some(50);
        assert!(compare(std::slice::from_ref(&o), std::slice::from_ref(&n), &all).is_empty());
        n.meta.gid = Some(0);
        assert_eq!(
            compare(&[o], &[n], &all)[0].kind,
            ChangeKind::MetadataChanged
        );
    }

    #[test]
    fn directories_ignore_size_and_moves_need_files() {
        let mut d = file("/d", 0, &[]);
        d.meta.kind = Some(FileKind::Dir);
        d.status = EntryStatus::MetadataOnly;
        let mut d2 = d.clone();
        d2.meta.size = 4096;
        assert!(compare(std::slice::from_ref(&d), &[d2], &all).is_empty());
        let mut moved_dir = d.clone();
        moved_dir.path = "/e".into();
        let ch = compare(&[d], &[moved_dir], &all);
        assert_eq!(ch.len(), 2);
    }

    #[test]
    fn move_by_identical_hashes() {
        let o = file("/x", 3, &[("sha256", b"k")]);
        let mut n = file("/y", 3, &[("sha256", b"k")]);
        n.meta.device = Some(2);
        let ch = compare(&[o], &[n], &all);
        assert_eq!(ch[0].kind, ChangeKind::Moved { from: "/x".into() });
    }
}
