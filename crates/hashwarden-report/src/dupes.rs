//! Duplicate detection from recorded runs (size + hashes, no re-reading).

use std::collections::{BTreeMap, HashMap};

use hashwarden_core::algo::{self, Kind, Status};
use hashwarden_core::model::{EntryStatus, FileKind, FileRecord};
use serde::Serialize;

/// A group of files with identical content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DupGroup {
    /// Size of each file in bytes.
    pub size: u64,
    /// Algorithm used to group.
    pub algo: String,
    /// Hex digest.
    pub digest: String,
    /// Suggested file to keep (oldest modification, then shortest path).
    pub keep: String,
    /// The other copies.
    pub copies: Vec<String>,
    /// Bytes that could be freed.
    pub wasted: u64,
    /// True if grouped by a 256-bit+ unbroken hash or two equal independent hashes.
    pub safe: bool,
}

/// Paths that already share data (same device and file id).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardlinkGroup {
    /// Size in bytes.
    pub size: u64,
    /// All paths of the same data.
    pub paths: Vec<String>,
}

/// Duplicate report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DupReport {
    /// Duplicate groups, most wasted space first.
    pub groups: Vec<DupGroup>,
    /// Hard link groups (not duplicates).
    pub hardlinks: Vec<HardlinkGroup>,
    /// Number of empty files (never reported as duplicates).
    pub empty_files: u64,
    /// Total bytes that could be freed.
    pub total_wasted: u64,
}

/// Rank an algorithm for grouping: unbroken crypto first, then by size.
fn strength(id: &str) -> (u8, u32) {
    match algo::lookup(id) {
        Some(a) if a.kind == Kind::Cryptographic && a.status != Status::Broken => (3, a.bits),
        Some(a) if a.kind == Kind::Cryptographic => (2, a.bits),
        Some(a) => (1, a.bits),
        None => (0, 0),
    }
}

fn is_safe(algo_id: &str, equal_hashes: usize) -> bool {
    let (rank, bits) = strength(algo_id);
    (rank == 3 && bits >= 256) || equal_hashes >= 2
}

/// Find duplicates among the given records (one or more runs, concatenated).
pub fn find_duplicates(records: &[FileRecord], min_size: u64) -> DupReport {
    let mut report = DupReport::default();
    let mut by_size: BTreeMap<u64, Vec<&FileRecord>> = BTreeMap::new();
    for r in records {
        let usable = r.meta.kind == Some(FileKind::File)
            && matches!(r.status, EntryStatus::Hashed | EntryStatus::Carried)
            && !r.hashes.is_empty();
        if !usable {
            continue;
        }
        if r.meta.size == 0 {
            report.empty_files += 1;
        } else if r.meta.size >= min_size.max(1) {
            by_size.entry(r.meta.size).or_default().push(r);
        }
    }
    for (size, members) in by_size {
        if members.len() < 2 {
            continue;
        }
        // Collapse hard links: same device + file id = same data.
        let mut identity: BTreeMap<(u64, u64), Vec<&FileRecord>> = BTreeMap::new();
        let mut singles: Vec<&FileRecord> = Vec::new();
        for m in &members {
            match (m.meta.device, m.meta.file_id, m.meta.nlink) {
                (Some(d), Some(i), Some(n)) if n > 1 => identity.entry((d, i)).or_default().push(m),
                _ => singles.push(m),
            }
        }
        let mut reps: Vec<&FileRecord> = singles;
        for (_, group) in identity {
            if group.len() > 1 {
                let mut paths: Vec<String> = group.iter().map(|r| r.path.clone()).collect();
                paths.sort();
                report.hardlinks.push(HardlinkGroup { size, paths });
            }
            reps.push(group[0]);
        }
        // Algorithms present in every candidate of this size.
        let mut common: Vec<&String> = reps[0]
            .hashes
            .keys()
            .filter(|k| reps.iter().all(|r| r.hashes.contains_key(*k)))
            .collect();
        common.sort_by_key(|k| std::cmp::Reverse(strength(k)));
        let Some(best) = common.first().copied() else {
            continue;
        };
        let mut buckets: HashMap<&[u8], Vec<&FileRecord>> = HashMap::new();
        for r in &reps {
            buckets
                .entry(r.hashes[best].as_slice())
                .or_default()
                .push(r);
        }
        for (digest, mut files) in buckets {
            if files.len() < 2 {
                continue;
            }
            // Count how many common algorithms agree across the whole bucket.
            let equal = common
                .iter()
                .filter(|k| files.iter().all(|f| f.hashes[**k] == files[0].hashes[**k]))
                .count();
            files.sort_by(|a, b| {
                a.meta
                    .mtime_ns
                    .unwrap_or(i64::MAX)
                    .cmp(&b.meta.mtime_ns.unwrap_or(i64::MAX))
                    .then(a.path.len().cmp(&b.path.len()))
                    .then(a.path.cmp(&b.path))
            });
            let keep = files[0].path.clone();
            let mut copies: Vec<String> = files[1..].iter().map(|f| f.path.clone()).collect();
            copies.sort();
            let wasted = size * copies.len() as u64;
            report.total_wasted += wasted;
            report.groups.push(DupGroup {
                size,
                algo: best.clone(),
                digest: hex::encode(digest),
                keep,
                copies,
                wasted,
                safe: is_safe(best, equal),
            });
        }
    }
    report
        .groups
        .sort_by(|a, b| b.wasted.cmp(&a.wasted).then(a.keep.cmp(&b.keep)));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashwarden_core::model::FileMeta;

    fn f(path: &str, size: u64, mtime: i64, h: &[(&str, &[u8])]) -> FileRecord {
        FileRecord {
            path: path.into(),
            path_raw: vec![],
            meta: FileMeta {
                kind: Some(FileKind::File),
                size,
                mtime_ns: Some(mtime),
                file_id: Some(path.len() as u64 * 1000 + size),
                device: Some(1),
                nlink: Some(1),
                ..FileMeta::default()
            },
            rule: "/".into(),
            status: EntryStatus::Hashed,
            hashes: h.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect(),
        }
    }

    #[test]
    fn groups_by_size_and_strongest_hash() {
        let recs = vec![
            f("/photos/a.jpg", 100, 5, &[("sha256", b"A"), ("md5", b"a")]),
            f("/backup/a.jpg", 100, 3, &[("sha256", b"A"), ("md5", b"a")]),
            f("/nas/old/a.jpg", 100, 3, &[("sha256", b"A"), ("md5", b"a")]),
            f("/other.jpg", 100, 1, &[("sha256", b"B"), ("md5", b"b")]),
            f("/lonely", 7, 1, &[("sha256", b"C")]),
            f("/empty1", 0, 1, &[("sha256", b"E")]),
            f("/empty2", 0, 1, &[("sha256", b"E")]),
        ];
        let r = find_duplicates(&recs, 0);
        assert_eq!(r.groups.len(), 1);
        let g = &r.groups[0];
        assert_eq!(g.algo, "sha256");
        assert_eq!(g.keep, "/backup/a.jpg");
        assert_eq!(g.copies, vec!["/nas/old/a.jpg", "/photos/a.jpg"]);
        assert_eq!(g.wasted, 200);
        assert!(g.safe);
        assert_eq!(g.digest, hex::encode(b"A"));
        assert_eq!(r.empty_files, 2);
        assert_eq!(r.total_wasted, 200);
    }

    #[test]
    fn weak_hash_is_not_safe_unless_two_agree() {
        let one = vec![
            f("/a", 5, 1, &[("crc32", b"1")]),
            f("/b", 5, 1, &[("crc32", b"1")]),
        ];
        assert!(!find_duplicates(&one, 0).groups[0].safe);
        let two = vec![
            f("/a", 5, 1, &[("crc32", b"1"), ("md5", b"m")]),
            f("/b", 5, 1, &[("crc32", b"1"), ("md5", b"m")]),
        ];
        let g = &find_duplicates(&two, 0).groups[0];
        assert_eq!(g.algo, "md5");
        assert!(g.safe);
    }

    #[test]
    fn hardlinks_are_not_duplicates() {
        let mut a = f("/a", 9, 1, &[("sha256", b"H")]);
        let mut b = f("/b", 9, 1, &[("sha256", b"H")]);
        for r in [&mut a, &mut b] {
            r.meta.file_id = Some(77);
            r.meta.nlink = Some(2);
        }
        let c = f("/c", 9, 1, &[("sha256", b"H")]);
        let r = find_duplicates(&[a, b, c], 0);
        assert_eq!(
            r.hardlinks,
            vec![HardlinkGroup {
                size: 9,
                paths: vec!["/a".into(), "/b".into()]
            }]
        );
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].copies.len(), 1);
    }

    #[test]
    fn filters_min_size_status_and_missing_common_algos() {
        let mut meta_only = f("/m", 50, 1, &[("sha256", b"Z")]);
        meta_only.status = EntryStatus::MetadataOnly;
        let recs = vec![
            f("/s1", 2, 1, &[("sha256", b"S")]),
            f("/s2", 2, 1, &[("sha256", b"S")]),
            f("/x", 50, 1, &[("sha256", b"Z")]),
            meta_only,
            f("/p", 60, 1, &[("sha256", b"P")]),
            f("/q", 60, 1, &[("blake3", b"P")]),
            f("/u", 70, 1, &[("unknown_algo", b"U")]),
            f("/v", 70, 1, &[("unknown_algo", b"U")]),
        ];
        let r = find_duplicates(&recs, 10);
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].algo, "unknown_algo");
        assert!(!r.groups[0].safe);
    }
}
