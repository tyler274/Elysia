//! Clean-room F2FS CRC32 and dentry hashing helpers.

/// Seed and superblock magic constant defined by the F2FS on-disk specification.
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

/// Bit 31 marks a hash collision entry in F2FS directory blocks.
pub const F2FS_HASH_COL_BIT: u32 = 0x8000_0000;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Refines a standard IEEE 802.3 CRC-32 (`0xEDB8_8320`, un-inverted) over `bytes`.
///
/// F2FS initializes the accumulator with [`F2FS_SUPER_MAGIC`] (`0xF2F5_2010`)
/// and stores the raw un-inverted accumulator in little-endian order.
#[must_use]
pub const fn f2fs_crc32_raw(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
        i += 1;
    }
    crc
}

/// Computes the F2FS CRC32 checksum over `bytes` using the standard seed.
#[must_use]
pub const fn f2fs_crc32(bytes: &[u8]) -> u32 {
    f2fs_crc32_raw(F2FS_SUPER_MAGIC, bytes)
}

/// Computes an F2FS directory entry TEA hash for `name`.
///
/// Special `.` and `..` entries always hash to `0`. Other names follow the
/// F2FS specification TEA mixing schedule (length-padded big-endian 4-word
/// chunks with feed-forward addition), returning a non-zero 32-bit hash code
/// matching `fsck.f2fs`.
#[must_use]
pub fn dentry_hash(name: &[u8]) -> u32 {
    if name.is_empty() || name == b"." || name == b".." {
        return 0;
    }
    let len = name.len() as u32;
    let pad = len | (len << 8) | (len << 16) | (len << 24);
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut buf = [0u32; 4];
    let mut idx = 0usize;
    while idx < name.len() {
        let mut word_idx = 0usize;
        while word_idx < 4 {
            let mut val = pad;
            let mut b = 0usize;
            while b < 4 {
                if idx < name.len() {
                    val = (val << 8).wrapping_add(u32::from(name[idx]));
                    idx += 1;
                }
                b += 1;
            }
            buf[word_idx] = val;
            word_idx += 1;
        }
        let b0 = h0;
        let b1 = h1;
        let mut sum: u32 = 0;
        let delta: u32 = 0x9E37_79B9;
        let mut round = 0u32;
        while round < 16 {
            sum = sum.wrapping_add(delta);
            h0 = h0.wrapping_add(
                (h1 << 4).wrapping_add(buf[0])
                    ^ h1.wrapping_add(sum)
                    ^ (h1 >> 5).wrapping_add(buf[1]),
            );
            h1 = h1.wrapping_add(
                (h0 << 4).wrapping_add(buf[2])
                    ^ h0.wrapping_add(sum)
                    ^ (h0 >> 5).wrapping_add(buf[3]),
            );
            round += 1;
        }
        h0 = h0.wrapping_add(b0);
        h1 = h1.wrapping_add(b1);
    }
    if h0 == 0 { 1 } else { h0 }
}

/// Folds ASCII uppercase bytes to lowercase for case-insensitive matching.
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

/// Computes a case-insensitive or exact dentry hash.
#[must_use]
pub fn dentry_hash_with_casefold(name: &[u8], casefold: bool) -> u32 {
    if !casefold || name == b"." || name == b".." {
        return dentry_hash(name);
    }
    let mut folded = [0u8; 255];
    let len = name.len().min(folded.len());
    let mut i = 0;
    while i < len {
        folded[i] = fold_ascii_byte(name[i]);
        i += 1;
    }
    dentry_hash(&folded[..len])
}

/// Validates a POSIX file/directory entry name against F2FS rules.
#[must_use]
pub fn is_valid_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 255 || name == b"." || name == b".." {
        return false;
    }
    !name.iter().any(|&b| b == 0 || b == b'/')
}

/// Returns `true` if every byte in `buf` equals `0xFF` (common poisoned flash read).
#[must_use]
pub fn is_all_ones(buf: &[u8]) -> bool {
    !buf.is_empty() && buf.iter().all(|&b| b == 0xFF)
}

/// Returns `true` if every byte in `buf` equals `0x00`.
#[must_use]
pub fn is_all_zeros(buf: &[u8]) -> bool {
    !buf.is_empty() && buf.iter().all(|&b| b == 0x00)
}
