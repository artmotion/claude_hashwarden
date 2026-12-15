//! Algorithm registry: canonical ids, metadata and streaming hasher factories.
//!
//! Every algorithm is identified by a lower-case canonical id (for example
//! `sha256`, `streebog512`, `crc32`). The id is what appears in configs, in the
//! database and in reports, so ids must never change once released.

use std::fmt;

use digest::{Digest, ExtendableOutput, Update, XofReader};

/// Security status of an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Practical collisions known. Only for compatibility or change detection.
    Broken,
    /// Old, weakened or deprecated. Keep for compatibility.
    Legacy,
    /// No practical attack known.
    Ok,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Broken => "broken",
            Status::Legacy => "legacy",
            Status::Ok => "ok",
        })
    }
}

/// Kind of algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Non-cryptographic checksum: detects accidental change, not tampering.
    Checksum,
    /// Cryptographic hash function.
    Cryptographic,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Checksum => "checksum",
            Kind::Cryptographic => "crypto",
        })
    }
}

/// Static description of one algorithm.
#[derive(Debug, Clone, Copy)]
pub struct AlgoInfo {
    /// Canonical id used in configs and stored runs.
    pub id: &'static str,
    /// Human readable name.
    pub name: &'static str,
    /// Country or region of origin.
    pub origin: &'static str,
    /// Standard or reference document.
    pub standard: &'static str,
    /// Output size in bits.
    pub bits: u32,
    /// Security status.
    pub status: Status,
    /// Checksum or cryptographic hash.
    pub kind: Kind,
    /// Design family, used by the diversity check.
    pub family: &'static str,
    constructor: fn() -> Box<dyn StreamHasher>,
}

impl AlgoInfo {
    /// Create a fresh streaming hasher for this algorithm.
    pub fn hasher(&self) -> Box<dyn StreamHasher> {
        (self.constructor)()
    }
}

/// A hash state that is fed chunk by chunk and finalised once.
pub trait StreamHasher: Send {
    /// Feed the next chunk of data.
    fn update(&mut self, data: &[u8]);
    /// Finish and return the digest bytes (big-endian for integer checksums).
    fn finalize(self: Box<Self>) -> Vec<u8>;
}

struct DigestHasher<D>(D);

impl<D: Digest + Send> StreamHasher for DigestHasher<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

fn digest<D: Digest + Send + 'static>() -> Box<dyn StreamHasher> {
    Box::new(DigestHasher(D::new()))
}

struct XofHasher<X, const N: usize>(X);

impl<X: Update + ExtendableOutput + Send, const N: usize> StreamHasher for XofHasher<X, N> {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        let mut out = vec![0u8; N];
        self.0.finalize_xof().read(&mut out);
        out
    }
}

struct Blake3Hasher(blake3::Hasher);

impl StreamHasher for Blake3Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().as_bytes().to_vec()
    }
}

struct Crc32Hasher(crc32fast::Hasher);

impl StreamHasher for Crc32Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_be_bytes().to_vec()
    }
}

struct Crc32cHasher(u32);

impl StreamHasher for Crc32cHasher {
    fn update(&mut self, data: &[u8]) {
        self.0 = crc32c::crc32c_append(self.0, data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }
}

struct Adler32Hasher(adler2::Adler32);

impl StreamHasher for Adler32Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.write_slice(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.checksum().to_be_bytes().to_vec()
    }
}

static CRC64_XZ: crc::Crc<u64> = crc::Crc::<u64>::new(&crc::CRC_64_XZ);

struct Crc64Hasher(crc::Digest<'static, u64>);

impl StreamHasher for Crc64Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_be_bytes().to_vec()
    }
}

struct Xxh64Hasher(xxhash_rust::xxh64::Xxh64);

impl StreamHasher for Xxh64Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.digest().to_be_bytes().to_vec()
    }
}

struct Xxh3Hasher<const WIDE: bool>(Box<xxhash_rust::xxh3::Xxh3>);

impl<const WIDE: bool> StreamHasher for Xxh3Hasher<WIDE> {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self: Box<Self>) -> Vec<u8> {
        if WIDE {
            self.0.digest128().to_be_bytes().to_vec()
        } else {
            self.0.digest().to_be_bytes().to_vec()
        }
    }
}

macro_rules! algo {
    ($id:literal, $name:literal, $origin:literal, $std:literal, $bits:literal, $status:ident, $kind:ident, $family:literal, $ctor:expr) => {
        AlgoInfo {
            id: $id,
            name: $name,
            origin: $origin,
            standard: $std,
            bits: $bits,
            status: Status::$status,
            kind: Kind::$kind,
            family: $family,
            constructor: $ctor,
        }
    };
}

/// All supported algorithms, in display order.
pub static ALGORITHMS: &[AlgoInfo] = &[
    // Non-cryptographic checksums
    algo!(
        "crc32",
        "CRC-32 (IEEE)",
        "International",
        "ISO-HDLC / zlib",
        32,
        Broken,
        Checksum,
        "crc",
        || Box::new(Crc32Hasher(crc32fast::Hasher::new()))
    ),
    algo!(
        "crc32c",
        "CRC-32C (Castagnoli)",
        "International",
        "RFC 3720",
        32,
        Broken,
        Checksum,
        "crc",
        || Box::new(Crc32cHasher(0))
    ),
    algo!(
        "adler32",
        "Adler-32",
        "International",
        "RFC 1950",
        32,
        Broken,
        Checksum,
        "adler",
        || Box::new(Adler32Hasher(adler2::Adler32::new()))
    ),
    algo!(
        "crc64",
        "CRC-64/XZ",
        "International",
        "ECMA-182 (XZ variant)",
        64,
        Broken,
        Checksum,
        "crc",
        || Box::new(Crc64Hasher(CRC64_XZ.digest()))
    ),
    algo!(
        "xxh64",
        "XXH64",
        "International",
        "xxHash spec",
        64,
        Broken,
        Checksum,
        "xxhash",
        || Box::new(Xxh64Hasher(xxhash_rust::xxh64::Xxh64::new(0)))
    ),
    algo!(
        "xxh3_64",
        "XXH3-64",
        "International",
        "xxHash spec",
        64,
        Broken,
        Checksum,
        "xxhash",
        || Box::new(Xxh3Hasher::<false>(
            Box::new(xxhash_rust::xxh3::Xxh3::new())
        ))
    ),
    algo!(
        "xxh3_128",
        "XXH3-128",
        "International",
        "xxHash spec",
        128,
        Broken,
        Checksum,
        "xxhash",
        || Box::new(Xxh3Hasher::<true>(Box::new(xxhash_rust::xxh3::Xxh3::new())))
    ),
    // USA
    algo!(
        "md5",
        "MD5",
        "USA",
        "RFC 1321",
        128,
        Broken,
        Cryptographic,
        "md",
        digest::<md5::Md5>
    ),
    algo!(
        "sha1",
        "SHA-1",
        "USA",
        "FIPS 180-4",
        160,
        Broken,
        Cryptographic,
        "md",
        digest::<sha1::Sha1>
    ),
    algo!(
        "sha224",
        "SHA-224",
        "USA",
        "FIPS 180-4",
        224,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha224>
    ),
    algo!(
        "sha256",
        "SHA-256",
        "USA",
        "FIPS 180-4",
        256,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha256>
    ),
    algo!(
        "sha384",
        "SHA-384",
        "USA",
        "FIPS 180-4",
        384,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha384>
    ),
    algo!(
        "sha512",
        "SHA-512",
        "USA",
        "FIPS 180-4",
        512,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha512>
    ),
    algo!(
        "sha512_224",
        "SHA-512/224",
        "USA",
        "FIPS 180-4",
        224,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha512_224>
    ),
    algo!(
        "sha512_256",
        "SHA-512/256",
        "USA",
        "FIPS 180-4",
        256,
        Ok,
        Cryptographic,
        "sha2",
        digest::<sha2::Sha512_256>
    ),
    algo!(
        "sha3_224",
        "SHA3-224",
        "USA",
        "FIPS 202",
        224,
        Ok,
        Cryptographic,
        "keccak",
        digest::<sha3::Sha3_224>
    ),
    algo!(
        "sha3_256",
        "SHA3-256",
        "USA",
        "FIPS 202",
        256,
        Ok,
        Cryptographic,
        "keccak",
        digest::<sha3::Sha3_256>
    ),
    algo!(
        "sha3_384",
        "SHA3-384",
        "USA",
        "FIPS 202",
        384,
        Ok,
        Cryptographic,
        "keccak",
        digest::<sha3::Sha3_384>
    ),
    algo!(
        "sha3_512",
        "SHA3-512",
        "USA",
        "FIPS 202",
        512,
        Ok,
        Cryptographic,
        "keccak",
        digest::<sha3::Sha3_512>
    ),
    algo!(
        "ascon_hash256",
        "Ascon-Hash256",
        "USA",
        "NIST SP 800-232",
        256,
        Ok,
        Cryptographic,
        "ascon",
        digest::<ascon_hash::AsconHash256>
    ),
    algo!(
        "skein256",
        "Skein-256-256",
        "USA",
        "SHA-3 finalist",
        256,
        Ok,
        Cryptographic,
        "skein",
        digest::<skein::Skein256_256>
    ),
    algo!(
        "skein512",
        "Skein-512-512",
        "USA",
        "SHA-3 finalist",
        512,
        Ok,
        Cryptographic,
        "skein",
        digest::<skein::Skein512_512>
    ),
    algo!(
        "skein1024",
        "Skein-1024-1024",
        "USA",
        "SHA-3 finalist",
        1024,
        Ok,
        Cryptographic,
        "skein",
        digest::<skein::Skein1024_1024>
    ),
    // Europe
    algo!(
        "k12",
        "KangarooTwelve (KT128, 256-bit output)",
        "Europe",
        "RFC 9861",
        256,
        Ok,
        Cryptographic,
        "keccak",
        || Box::new(XofHasher::<k12::Kt128, 32>(k12::Kt128::default()))
    ),
    algo!(
        "ripemd160",
        "RIPEMD-160",
        "Europe",
        "ISO/IEC 10118-3",
        160,
        Legacy,
        Cryptographic,
        "md",
        digest::<ripemd::Ripemd160>
    ),
    algo!(
        "ripemd256",
        "RIPEMD-256",
        "Europe",
        "ISO/IEC 10118-3",
        256,
        Legacy,
        Cryptographic,
        "md",
        digest::<ripemd::Ripemd256>
    ),
    algo!(
        "ripemd320",
        "RIPEMD-320",
        "Europe",
        "ISO/IEC 10118-3",
        320,
        Legacy,
        Cryptographic,
        "md",
        digest::<ripemd::Ripemd320>
    ),
    algo!(
        "whirlpool",
        "Whirlpool",
        "Europe",
        "ISO/IEC 10118-3",
        512,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<whirlpool::Whirlpool>
    ),
    algo!(
        "groestl256",
        "Groestl-256",
        "Europe",
        "SHA-3 finalist",
        256,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<groestl::Groestl256>
    ),
    algo!(
        "groestl512",
        "Groestl-512",
        "Europe",
        "SHA-3 finalist",
        512,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<groestl::Groestl512>
    ),
    algo!(
        "shabal256",
        "Shabal-256",
        "Europe",
        "SHA-3 round 2",
        256,
        Ok,
        Cryptographic,
        "shabal",
        digest::<shabal::Shabal256>
    ),
    algo!(
        "shabal512",
        "Shabal-512",
        "Europe",
        "SHA-3 round 2",
        512,
        Ok,
        Cryptographic,
        "shabal",
        digest::<shabal::Shabal512>
    ),
    algo!(
        "fsb256",
        "FSB-256",
        "Europe",
        "SHA-3 round 1",
        256,
        Ok,
        Cryptographic,
        "fsb",
        digest::<fsb::Fsb256>
    ),
    algo!(
        "fsb512",
        "FSB-512",
        "Europe",
        "SHA-3 round 1",
        512,
        Ok,
        Cryptographic,
        "fsb",
        digest::<fsb::Fsb512>
    ),
    // International
    algo!(
        "blake2b512",
        "BLAKE2b-512",
        "International",
        "RFC 7693",
        512,
        Ok,
        Cryptographic,
        "blake2",
        digest::<blake2::Blake2b512>
    ),
    algo!(
        "blake2s256",
        "BLAKE2s-256",
        "International",
        "RFC 7693",
        256,
        Ok,
        Cryptographic,
        "blake2",
        digest::<blake2::Blake2s256>
    ),
    algo!(
        "blake3",
        "BLAKE3",
        "International",
        "BLAKE3 spec (C2SP)",
        256,
        Ok,
        Cryptographic,
        "blake3",
        || Box::new(Blake3Hasher(blake3::Hasher::new()))
    ),
    algo!(
        "tiger",
        "Tiger",
        "UK/Israel",
        "Anderson/Biham 1995",
        192,
        Legacy,
        Cryptographic,
        "md",
        digest::<tiger::Tiger>
    ),
    // Russia
    algo!(
        "gost94",
        "GOST R 34.11-94 (CryptoPro)",
        "Russia",
        "RFC 5831",
        256,
        Legacy,
        Cryptographic,
        "gost",
        digest::<gost94::Gost94CryptoPro>
    ),
    algo!(
        "streebog256",
        "Streebog-256",
        "Russia",
        "GOST R 34.11-2012 / RFC 6986",
        256,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<streebog::Streebog256>
    ),
    algo!(
        "streebog512",
        "Streebog-512",
        "Russia",
        "GOST R 34.11-2012 / RFC 6986",
        512,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<streebog::Streebog512>
    ),
    // Ukraine
    algo!(
        "kupyna256",
        "Kupyna-256",
        "Ukraine",
        "DSTU 7564:2014",
        256,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<kupyna::Kupyna256>
    ),
    algo!(
        "kupyna512",
        "Kupyna-512",
        "Ukraine",
        "DSTU 7564:2014",
        512,
        Ok,
        Cryptographic,
        "aes-like",
        digest::<kupyna::Kupyna512>
    ),
    // Belarus
    algo!(
        "belt_hash",
        "BelT-hash",
        "Belarus",
        "STB 34.101.31",
        256,
        Ok,
        Cryptographic,
        "belt",
        digest::<belt_hash::BeltHash>
    ),
    // China
    algo!(
        "sm3",
        "SM3",
        "China",
        "GM/T 0004-2012",
        256,
        Ok,
        Cryptographic,
        "sm3",
        digest::<sm3::Sm3>
    ),
    // Singapore
    algo!(
        "jh256",
        "JH-256",
        "Singapore",
        "SHA-3 finalist",
        256,
        Ok,
        Cryptographic,
        "jh",
        digest::<jh::Jh256>
    ),
    algo!(
        "jh512",
        "JH-512",
        "Singapore",
        "SHA-3 finalist",
        512,
        Ok,
        Cryptographic,
        "jh",
        digest::<jh::Jh512>
    ),
];

/// Look up an algorithm by its canonical id (case-insensitive, `-` accepted for `_`).
pub fn lookup(id: &str) -> Option<&'static AlgoInfo> {
    let wanted = normalize_id(id);
    ALGORITHMS.iter().find(|a| a.id == wanted)
}

/// Normalise a user supplied algorithm id to the canonical form.
pub fn normalize_id(id: &str) -> String {
    id.trim().to_ascii_lowercase().replace('-', "_")
}

/// Rank of an algorithm for picking the "strongest": unbroken cryptographic
/// hashes first, then broken cryptographic ones, then checksums, unknown ids
/// last; ties broken by output size.
pub fn strength(id: &str) -> (u8, u32) {
    match lookup(id) {
        Some(a) if a.kind == Kind::Cryptographic && a.status != Status::Broken => (3, a.bits),
        Some(a) if a.kind == Kind::Cryptographic => (2, a.bits),
        Some(a) => (1, a.bits),
        None => (0, 0),
    }
}

/// Hash a byte slice with one algorithm (convenience for tests and tools).
pub fn hash_bytes(id: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut h = lookup(id)?.hasher();
    h.update(data);
    Some(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(id: &str, data: &[u8]) -> String {
        hex::encode(hash_bytes(id, data).expect("known id"))
    }

    #[test]
    fn ids_are_unique_and_canonical() {
        let mut seen = std::collections::HashSet::new();
        for a in ALGORITHMS {
            assert!(seen.insert(a.id), "duplicate id {}", a.id);
            assert_eq!(normalize_id(a.id), a.id, "id not canonical: {}", a.id);
        }
    }

    #[test]
    fn output_length_matches_declared_bits() {
        for a in ALGORITHMS {
            let out = hash_bytes(a.id, b"abc").unwrap();
            assert_eq!(out.len() * 8, a.bits as usize, "{}", a.id);
        }
    }

    #[test]
    fn lookup_is_case_and_dash_insensitive() {
        assert_eq!(lookup("SHA3-256").unwrap().id, "sha3_256");
        assert_eq!(lookup(" Blake3 ").unwrap().id, "blake3");
        assert!(lookup("md6").is_none());
    }

    #[test]
    fn display_impls() {
        assert_eq!(Status::Broken.to_string(), "broken");
        assert_eq!(Status::Legacy.to_string(), "legacy");
        assert_eq!(Status::Ok.to_string(), "ok");
        assert_eq!(Kind::Checksum.to_string(), "checksum");
        assert_eq!(Kind::Cryptographic.to_string(), "crypto");
    }

    // Official / widely published test vectors for the message "abc" and "".
    #[test]
    fn known_answer_vectors() {
        let cases: &[(&str, &[u8], &str)] = &[
            ("crc32", b"123456789", "cbf43926"),
            ("crc32c", b"123456789", "e3069283"),
            ("adler32", b"Wikipedia", "11e60398"),
            ("crc64", b"123456789", "995dc9bbdf1939fa"),
            ("xxh64", b"", "ef46db3751d8e999"),
            ("xxh3_64", b"", "2d06800538d394c2"),
            ("md5", b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("sha1", b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "sha224",
                b"abc",
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                "sha256",
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "sha384",
                b"abc",
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                "sha512",
                b"abc",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                "sha512_256",
                b"abc",
                "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            ),
            (
                "sha3_256",
                b"abc",
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            ),
            (
                "sha3_512",
                b"abc",
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            ),
            (
                "ripemd160",
                b"abc",
                "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
            ),
            (
                "blake2b512",
                b"abc",
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            ),
            (
                "blake2s256",
                b"abc",
                "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            ),
            (
                "blake3",
                b"",
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                "sm3",
                b"abc",
                "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
            ),
            (
                "streebog256",
                b"",
                "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb",
            ),
            (
                "streebog512",
                b"",
                "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a",
            ),
            (
                "whirlpool",
                b"abc",
                "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
            ),
            (
                "tiger",
                b"abc",
                "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93",
            ),
            (
                "k12",
                b"",
                "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5",
            ),
        ];
        for (id, msg, expected) in cases {
            assert_eq!(hx(id, msg), *expected, "vector mismatch for {id}");
        }
    }

    #[test]
    fn strength_order() {
        assert!(strength("sha256") > strength("md5"));
        assert!(strength("md5") > strength("crc32"));
        assert!(strength("sha512") > strength("sha256"));
        assert_eq!(strength("nope"), (0, 0));
    }

    #[test]
    fn xxh3_128_differs_from_64() {
        let a = hash_bytes("xxh3_128", b"hashwarden").unwrap();
        let b = hash_bytes("xxh3_64", b"hashwarden").unwrap();
        assert_eq!(a.len(), 16);
        assert_ne!(&a[8..], &b[..]);
    }
}
