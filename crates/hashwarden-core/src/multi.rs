//! Read-once hashing: one pass over the data feeds every selected algorithm.
//!
//! Two strategies are available:
//! * [`hash_sequential`]: one thread reads a chunk and feeds all hash states.
//!   Best for small and medium files (no hand-off cost).
//! * [`hash_fanout`]: the reading thread sends each chunk (shared, read-only)
//!   to one worker thread per algorithm. Best for big files with several or
//!   slow algorithms, because every algorithm runs on its own core.
//!
//! Both produce identical results; [`hash_auto`] picks one by file size.

use std::io::{self, Read};
use std::sync::Arc;
use std::thread;

use crate::algo::AlgoInfo;

/// Default read chunk size (1 MiB).
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// Files at or above this size use the fan-out strategy when more than one
/// algorithm is selected.
pub const DEFAULT_FANOUT_THRESHOLD: u64 = 8 * 1024 * 1024;

/// Result of hashing one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    /// `(algorithm id, digest bytes)` in the order the algorithms were given.
    pub values: Vec<(&'static str, Vec<u8>)>,
    /// Number of bytes read.
    pub bytes: u64,
}

impl Digests {
    /// Digest for one algorithm id.
    pub fn get(&self, id: &str) -> Option<&[u8]> {
        self.values
            .iter()
            .find(|(a, _)| *a == id)
            .map(|(_, v)| v.as_slice())
    }
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    // Fill as much of the buffer as possible; fewer bytes only at EOF.
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Hash a stream on the current thread, feeding every algorithm per chunk.
pub fn hash_sequential<R: Read>(
    mut reader: R,
    algos: &[&'static AlgoInfo],
    chunk_size: usize,
) -> io::Result<Digests> {
    let mut states: Vec<_> = algos.iter().map(|a| a.hasher()).collect();
    let mut buf = vec![0u8; chunk_size.max(1)];
    let mut total = 0u64;
    loop {
        let n = read_full(&mut reader, &mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        for s in states.iter_mut() {
            s.update(&buf[..n]);
        }
        if n < buf.len() {
            break;
        }
    }
    let values = algos
        .iter()
        .zip(states)
        .map(|(a, s)| (a.id, s.finalize()))
        .collect();
    Ok(Digests {
        values,
        bytes: total,
    })
}

/// Hash a stream with one worker thread per algorithm sharing each chunk.
pub fn hash_fanout<R: Read>(
    mut reader: R,
    algos: &[&'static AlgoInfo],
    chunk_size: usize,
) -> io::Result<Digests> {
    if algos.len() <= 1 {
        return hash_sequential(reader, algos, chunk_size);
    }
    let chunk_size = chunk_size.max(1);
    thread::scope(|scope| {
        let mut senders = Vec::with_capacity(algos.len());
        let mut handles = Vec::with_capacity(algos.len());
        for algo in algos {
            let (tx, rx) = crossbeam_channel::bounded::<Arc<Vec<u8>>>(4);
            senders.push(tx);
            handles.push(scope.spawn(move || {
                let mut h = algo.hasher();
                for chunk in rx {
                    h.update(&chunk);
                }
                (algo.id, h.finalize())
            }));
        }
        let mut total = 0u64;
        let read_result = (|| -> io::Result<()> {
            loop {
                let mut buf = vec![0u8; chunk_size];
                let n = read_full(&mut reader, &mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                buf.truncate(n);
                total += n as u64;
                let chunk = Arc::new(buf);
                for tx in &senders {
                    // A worker only stops after its channel closes, so send cannot fail.
                    tx.send(Arc::clone(&chunk)).expect("hash worker alive");
                }
                if n < chunk_size {
                    return Ok(());
                }
            }
        })();
        drop(senders);
        let values: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("hash worker panicked"))
            .collect();
        read_result.map(|()| Digests {
            values,
            bytes: total,
        })
    })
}

/// Pick the strategy by size: fan-out for big files with several algorithms.
pub fn hash_auto<R: Read>(
    reader: R,
    size_hint: u64,
    algos: &[&'static AlgoInfo],
    chunk_size: usize,
    fanout_threshold: u64,
) -> io::Result<Digests> {
    if algos.len() > 1 && size_hint >= fanout_threshold {
        hash_fanout(reader, algos, chunk_size)
    } else {
        hash_sequential(reader, algos, chunk_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algo::{ALGORITHMS, hash_bytes, lookup};
    use proptest::prelude::*;

    fn set(ids: &[&str]) -> Vec<&'static AlgoInfo> {
        ids.iter().map(|i| lookup(i).unwrap()).collect()
    }

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    /// Reader returning short reads to exercise the fill loop.
    struct Trickle<'a>(&'a [u8]);
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.0.len()).min(3);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("boom"))
        }
    }

    struct InterruptOnce(bool, &'static [u8]);
    impl Read for InterruptOnce {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.0 {
                self.0 = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(self.1.len());
            buf[..n].copy_from_slice(&self.1[..n]);
            self.1 = &self.1[n..];
            Ok(n)
        }
    }

    #[test]
    fn read_once_equals_each_algorithm_alone() {
        let data = sample(100_003);
        let all: Vec<_> = ALGORITHMS.iter().collect();
        let seq = hash_sequential(&data[..], &all, 4096).unwrap();
        let fan = hash_fanout(&data[..], &all, 4096).unwrap();
        assert_eq!(seq, fan);
        assert_eq!(seq.bytes, data.len() as u64);
        for a in &all {
            assert_eq!(
                seq.get(a.id).unwrap(),
                hash_bytes(a.id, &data).unwrap(),
                "{}",
                a.id
            );
        }
    }

    #[test]
    fn empty_input() {
        let algos = set(&["sha256", "blake3"]);
        let d = hash_fanout(&b""[..], &algos, 16).unwrap();
        assert_eq!(d.bytes, 0);
        assert_eq!(d.get("sha256").unwrap(), hash_bytes("sha256", b"").unwrap());
        assert!(d.get("md5").is_none());
    }

    #[test]
    fn short_reads_and_interrupts_are_handled() {
        let data = sample(1000);
        let algos = set(&["sha1", "crc32"]);
        let a = hash_sequential(Trickle(&data), &algos, 64).unwrap();
        let b = hash_fanout(Trickle(&data), &algos, 64).unwrap();
        let c = hash_sequential(InterruptOnce(false, b"hello"), &algos, 64).unwrap();
        assert_eq!(a, b);
        assert_eq!(
            c.get("sha1").unwrap(),
            hash_bytes("sha1", b"hello").unwrap()
        );
    }

    #[test]
    fn errors_propagate() {
        let algos = set(&["sha256", "md5"]);
        assert!(hash_sequential(Failing, &algos, 64).is_err());
        assert!(hash_fanout(Failing, &algos, 64).is_err());
    }

    #[test]
    fn single_algorithm_fanout_falls_back() {
        let algos = set(&["sha256"]);
        let d = hash_fanout(&b"abc"[..], &algos, 0).unwrap();
        assert_eq!(
            d.get("sha256").unwrap(),
            hash_bytes("sha256", b"abc").unwrap()
        );
    }

    #[test]
    fn auto_selects_by_size() {
        let algos = set(&["sha256", "blake3"]);
        let data = sample(5000);
        let small = hash_auto(&data[..], 5000, &algos, 512, 1_000_000).unwrap();
        let big = hash_auto(&data[..], 5000, &algos, 512, 10).unwrap();
        assert_eq!(small, big);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]
        #[test]
        fn chunk_size_never_changes_result(len in 0usize..20_000, chunk in 1usize..5000) {
            let data = sample(len);
            let algos = set(&["sha256", "blake3", "crc32c", "streebog256"]);
            let reference = hash_sequential(&data[..], &algos, DEFAULT_CHUNK_SIZE).unwrap();
            let seq = hash_sequential(&data[..], &algos, chunk).unwrap();
            let fan = hash_fanout(&data[..], &algos, chunk).unwrap();
            prop_assert_eq!(&reference, &seq);
            prop_assert_eq!(&reference, &fan);
        }
    }
}
