//! Hashwarden reports: compare two runs, find duplicates, render output.
//! Everything works on streams, so report size does not depend on memory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub(crate) use hashwarden_core::algo::strength;

pub mod compare;
pub mod dupes;
pub mod render;

/// Grouping is "safe" with a 256-bit+ unbroken hash or two independent equal hashes.
pub(crate) fn is_safe(algo_id: &str, equal_hashes: usize) -> bool {
    let (rank, bits) = strength(algo_id);
    (rank == 3 && bits >= 256) || equal_hashes >= 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn strength_order() {
        assert!(super::strength("sha256") > super::strength("md5"));
        assert!(super::strength("md5") > super::strength("crc32"));
        assert_eq!(super::strength("nope"), (0, 0));
        assert!(super::is_safe("blake3", 1));
        assert!(!super::is_safe("md5", 1));
    }
}
