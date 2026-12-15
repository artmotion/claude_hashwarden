//! Duplicate detection from recorded runs (size + hashes, no re-reading).
//!
//! Input is a stream of `(grouping algorithm, record)` candidates ordered so
//! that files with the same size and the same digest of the grouping
//! algorithm are adjacent (the store sorts on disk). Only one bucket of
//! actually identical files is in memory at a time, and every group goes to a
//! sink as soon as it is complete.

use std::collections::BTreeMap;
use std::io;

use hashwarden_core::model::{EntryStatus, FileKind, FileRecord};
use serde::Serialize;

use crate::{is_safe, strength};

/// One candidate: grouping algorithm and record.
pub type Candidate = (String, FileRecord);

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

/// Receives duplicate and hard link groups as they are found.
pub trait DupSink {
    /// A duplicate group.
    fn group(&mut self, g: &DupGroup) -> io::Result<()>;
    /// A hard link group (informational, not a duplicate).
    fn hardlinks(&mut self, h: &HardlinkGroup) -> io::Result<()>;
}

/// Totals of a duplicate search.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DupStats {
    /// Duplicate groups.
    pub groups: u64,
    /// Hard link groups.
    pub hardlink_groups: u64,
    /// Bytes that could be freed.
    pub total_wasted: u64,
    /// Candidate files looked at.
    pub candidates: u64,
}

/// In-memory collection (tests and small reports).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DupReport {
    /// Duplicate groups in the order found (largest files first).
    pub groups: Vec<DupGroup>,
    /// Hard link groups.
    pub hardlinks: Vec<HardlinkGroup>,
    /// Total bytes that could be freed.
    pub total_wasted: u64,
}

impl DupSink for DupReport {
    fn group(&mut self, g: &DupGroup) -> io::Result<()> {
        self.total_wasted += g.wasted;
        self.groups.push(g.clone());
        Ok(())
    }
    fn hardlinks(&mut self, h: &HardlinkGroup) -> io::Result<()> {
        self.hardlinks.push(h.clone());
        Ok(())
    }
}

/// True if a record can take part in duplicate detection.
pub fn usable(r: &FileRecord) -> bool {
    r.meta.kind == Some(FileKind::File)
        && matches!(r.status, EntryStatus::Hashed | EntryStatus::Carried)
        && !r.hashes.is_empty()
        && r.meta.size > 0
}

/// Handle one bucket: files of equal size whose `algo` digests are equal.
fn process_bucket(
    algo: &str,
    members: Vec<FileRecord>,
    stats: &mut DupStats,
    sink: &mut dyn DupSink,
) -> io::Result<()> {
    if members.len() < 2 {
        return Ok(());
    }
    let size = members[0].meta.size;
    // Collapse hard links: same device + file id = same data.
    let mut identity: BTreeMap<(u64, u64), Vec<FileRecord>> = BTreeMap::new();
    let mut files: Vec<FileRecord> = Vec::new();
    for m in members {
        match (m.meta.device, m.meta.file_id, m.meta.nlink) {
            (Some(d), Some(i), Some(n)) if n > 1 => identity.entry((d, i)).or_default().push(m),
            _ => files.push(m),
        }
    }
    for (_, mut group) in identity {
        if group.len() > 1 {
            let mut paths: Vec<String> = group.iter().map(|r| r.path.clone()).collect();
            paths.sort();
            stats.hardlink_groups += 1;
            sink.hardlinks(&HardlinkGroup { size, paths })?;
        }
        files.push(group.swap_remove(0));
    }
    if files.len() < 2 {
        return Ok(());
    }
    // How many algorithms present in all files agree (for the safety rating).
    let equal = files[0]
        .hashes
        .iter()
        .filter(|(k, v)| files.iter().all(|f| f.hashes.get(*k) == Some(*v)))
        .count();
    files.sort_by(|a, b| {
        a.meta
            .mtime_ns
            .unwrap_or(i64::MAX)
            .cmp(&b.meta.mtime_ns.unwrap_or(i64::MAX))
            .then(a.path.len().cmp(&b.path.len()))
            .then(a.path.cmp(&b.path))
    });
    let digest = hex::encode(&files[0].hashes[algo]);
    let mut paths = files.into_iter().map(|f| f.path);
    let keep = paths.next().expect("two or more files");
    let mut copies: Vec<String> = paths.collect();
    copies.sort();
    let wasted = size * copies.len() as u64;
    stats.groups += 1;
    stats.total_wasted += wasted;
    sink.group(&DupGroup {
        size,
        algo: algo.to_string(),
        digest,
        keep,
        copies,
        wasted,
        safe: is_safe(algo, equal),
    })
}

/// Find duplicates in a candidate stream (see module docs for the order).
/// Records that are not [`usable`] or lack the grouping digest are skipped.
pub fn find_duplicates_stream<E: std::fmt::Display>(
    candidates: &mut dyn Iterator<Item = Result<Candidate, E>>,
    sink: &mut dyn DupSink,
) -> io::Result<DupStats> {
    let mut stats = DupStats::default();
    let mut key: Option<(u64, String, Vec<u8>)> = None;
    let mut bucket: Vec<FileRecord> = Vec::new();
    for item in candidates {
        let (algo, mut r) = item.map_err(|e| io::Error::other(e.to_string()))?;
        if !usable(&r) {
            continue;
        }
        let Some(digest) = r.hashes.get(&algo).cloned() else {
            continue;
        };
        stats.candidates += 1;
        // Only what the report needs stays in memory.
        r.path_raw = Vec::new();
        r.skey = Vec::new();
        r.rule = String::new();
        let k = (r.meta.size, algo, digest);
        if key.as_ref() != Some(&k) {
            if let Some((_, a, _)) = key.take() {
                process_bucket(&a, std::mem::take(&mut bucket), &mut stats, sink)?;
            }
            key = Some(k);
        }
        bucket.push(r);
    }
    if let Some((_, a, _)) = key {
        process_bucket(&a, bucket, &mut stats, sink)?;
    }
    Ok(stats)
}

/// Prepare in-memory records the way a store does: keep sizes that occur at
/// least twice, pick per size the strongest algorithm all files have, and sort
/// by size (descending), digest and sort key.
pub fn candidates_from_records(records: &[FileRecord], min_size: u64) -> Vec<Candidate> {
    let usable: Vec<&FileRecord> = records
        .iter()
        .filter(|r| usable(r) && r.meta.size >= min_size)
        .collect();
    let mut by_size: BTreeMap<u64, Vec<&FileRecord>> = BTreeMap::new();
    for r in usable {
        by_size.entry(r.meta.size).or_default().push(r);
    }
    let mut out: Vec<(Vec<u8>, Vec<u8>, Candidate)> = Vec::new();
    for (_, group) in by_size {
        if group.len() < 2 {
            continue;
        }
        let best = group[0]
            .hashes
            .keys()
            .filter(|k| group.iter().all(|r| r.hashes.contains_key(*k)))
            .max_by_key(|k| strength(k));
        let Some(best) = best.cloned() else { continue };
        for r in group {
            out.push((
                r.hashes[&best].clone(),
                r.skey.clone(),
                (best.clone(), r.clone()),
            ));
        }
    }
    out.sort_by(|a, b| {
        b.2.1
            .meta
            .size
            .cmp(&a.2.1.meta.size)
            .then(a.0.cmp(&b.0))
            .then(a.1.cmp(&b.1))
    });
    out.into_iter().map(|(_, _, c)| c).collect()
}

/// Convenience for in-memory records: prepare candidates and collect the result.
pub fn find_duplicates(records: &[FileRecord], min_size: u64) -> DupReport {
    let mut report = DupReport::default();
    let mut it = candidates_from_records(records, min_size)
        .into_iter()
        .map(Ok::<_, String>);
    find_duplicates_stream(&mut it, &mut report).expect("in-memory sink");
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
            skey: hashwarden_core::sortkey::sort_key(std::path::Path::new(path)),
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
        let r = find_duplicates(&[a.clone(), b.clone(), c], 0);
        assert_eq!(
            r.hardlinks,
            vec![HardlinkGroup {
                size: 9,
                paths: vec!["/a".into(), "/b".into()]
            }]
        );
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].copies.len(), 1);
        // Only hard links: no duplicate group.
        let r = find_duplicates(&[a, b], 0);
        assert!(r.groups.is_empty());
        assert_eq!(r.hardlinks.len(), 1);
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

    #[test]
    fn stream_errors_propagate_and_missing_digests_are_skipped() {
        let mut it = vec![Err::<Candidate, String>("bad".into())].into_iter();
        let mut rep = DupReport::default();
        assert!(find_duplicates_stream(&mut it, &mut rep).is_err());
        let a = f("/a", 5, 1, &[("sha256", b"1")]);
        let mut it = vec![
            Ok::<_, String>(("blake3".to_string(), a.clone())),
            Ok(("blake3".to_string(), a)),
        ]
        .into_iter();
        let stats = find_duplicates_stream(&mut it, &mut rep).unwrap();
        assert_eq!(stats.candidates, 0);
    }
}
