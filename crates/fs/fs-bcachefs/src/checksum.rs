//! Clean-room CRC32C (slicing-by-8), SipHash-2-4, casefold, and poison checks.

/// Standard bcachefs 16-byte superblock magic UUID
/// (`c68573f6-66ce-90a9-d96a-60cf803df7ef`).
pub const BCH_SB_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9, 0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
];

/// Castagnoli CRC-32C reversed polynomial.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time slicing-by-8 lookup tables for Castagnoli CRC-32C.
const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ CRC32C_POLY;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1;
    while t < 8 {
        let mut j = 0;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

/// Refines a Castagnoli CRC-32C accumulator over `bytes` using slicing-by-8.
#[must_use]
pub const fn crc32c_raw(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let d0 = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) ^ crc;
        let d1 = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
        crc = CRC32C_TABLES[7][(d0 & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((d0 >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((d0 >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][((d0 >> 24) & 0xFF) as usize]
            ^ CRC32C_TABLES[3][(d1 & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((d1 >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((d1 >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][((d1 >> 24) & 0xFF) as usize];
        i += 8;
    }
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
        i += 1;
    }
    crc
}

/// Computes standard finalized Castagnoli CRC-32C (`crc32c_raw(!0, bytes) ^ !0`).
///
/// Matches the `bch_csum` CRC32C digest verified against `bcachefs-tools 1.39.7`.
#[must_use]
pub const fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_raw(0xFFFF_FFFF, bytes) ^ 0xFFFF_FFFF
}

/// Checksum algorithm identifiers encoded in bcachefs superblock and journal headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BchCsumType {
    /// No checksum.
    None = 0,
    /// Inverted CRC-32C stored in `lo` low 32 bits.
    Crc32c = 1,
    /// 64-bit CRC stored in `lo`.
    Crc64 = 2,
    /// 64-bit xxHash stored in `lo`.
    Xxhash = 3,
    /// Non-zero-clamped CRC-32C.
    Crc32cNonzero = 4,
}

impl BchCsumType {
    /// Decodes a raw 5-bit checksum type identifier.
    #[must_use]
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Crc32c),
            2 => Some(Self::Crc64),
            3 => Some(Self::Xxhash),
            4 => Some(Self::Crc32cNonzero),
            _ => None,
        }
    }
}

/// 16-byte on-disk `bch_csum` header structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BchCsum {
    /// Low 64 bits of checksum (CRC-32C occupies bits `0..32`).
    pub lo: u64,
    /// High 64 bits of checksum (zero for CRC-32C/CRC-64/xxHash64).
    pub hi: u64,
}

impl BchCsum {
    /// Creates a CRC-32C checksum record for `bytes`.
    #[must_use]
    pub const fn from_crc32c(bytes: &[u8]) -> Self {
        Self {
            lo: crc32c(bytes) as u64,
            hi: 0,
        }
    }

    /// Encodes into 16 little-endian bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; 16] {
        let lo = self.lo.to_le_bytes();
        let hi = self.hi.to_le_bytes();
        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    /// Decodes from 16 little-endian bytes.
    #[must_use]
    pub fn decode(src: &[u8; 16]) -> Self {
        let lo = u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        let hi = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        Self { lo, hi }
    }

    /// Checks whether this record matches the CRC-32C digest of `bytes`.
    #[must_use]
    pub const fn matches_crc32c(self, bytes: &[u8]) -> bool {
        self.lo == crc32c(bytes) as u64 && self.hi == 0
    }
}

#[inline]
const fn sipround(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

/// Clean-room SipHash-2-4 digest used for directory entry name hashing.
#[must_use]
pub fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let m = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        v[3] ^= m;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= m;
        i += 8;
    }
    let mut tail = ((data.len() as u64) & 0xFF) << 56;
    let rem = data.len() - i;
    let mut j = 0usize;
    while j < rem {
        tail |= u64::from(data[i + j]) << (j * 8);
        j += 1;
    }
    v[3] ^= tail;
    sipround(&mut v);
    sipround(&mut v);
    v[0] ^= tail;
    v[2] ^= 0xFF;
    sipround(&mut v);
    sipround(&mut v);
    sipround(&mut v);
    sipround(&mut v);
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Folds ASCII uppercase bytes to lowercase.
#[inline]
#[must_use]
pub const fn fold_ascii_byte(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { b + 32 } else { b }
}

/// Compares two directory entry names, optionally applying ASCII case folding.
#[must_use]
pub fn names_equal(a: &[u8], b: &[u8], casefold: bool) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if !casefold {
        return a == b;
    }
    let mut i = 0;
    while i < a.len() {
        if fold_ascii_byte(a[i]) != fold_ascii_byte(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Computes a directory entry SipHash-2-4 key hash seeded by `(dir_ino, salt)`.
#[must_use]
pub fn dentry_hash(dir_ino: u64, salt: u64, name: &[u8], casefold: bool) -> u64 {
    if !casefold {
        return siphash24(dir_ino, salt, name);
    }
    let mut folded = [0u8; 255];
    let len = name.len().min(folded.len());
    let mut i = 0;
    while i < len {
        folded[i] = fold_ascii_byte(name[i]);
        i += 1;
    }
    siphash24(dir_ino, salt, &folded[..len])
}

/// Validates a POSIX file/directory entry name against bcachefs rules.
#[must_use]
pub fn is_valid_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 255 || name == b"." || name == b".." {
        return false;
    }
    !name.iter().any(|&b| b == 0 || b == b'/')
}

/// Returns `true` if every byte in `buf` equals `0xFF` (common poisoned read).
#[must_use]
pub fn is_all_ones(buf: &[u8]) -> bool {
    !buf.is_empty() && buf.iter().all(|&b| b == 0xFF)
}

/// Returns `true` if every byte in `buf` equals `0x00`.
#[must_use]
pub fn is_all_zeros(buf: &[u8]) -> bool {
    !buf.is_empty() && buf.iter().all(|&b| b == 0x00)
}
