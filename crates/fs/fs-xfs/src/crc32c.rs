//! Pure-safe Castagnoli CRC32C checksum matching XFS v5 metadata headers.

/// Reflected Castagnoli polynomial used by XFS v5 (`CRC32C`).
pub const CRC32C_POLY: u32 = 0x82f6_3b78;

/// Computes standard Castagnoli CRC32C (initial `0xFFFF_FFFF`, final XOR `0xFFFF_FFFF`).
#[must_use]
pub const fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0xffff_ffff, data) ^ 0xffff_ffff
}

/// Continues a CRC32C computation with an unfinalized seed.
#[must_use]
pub const fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        i += 1;
    }
    crc
}

/// Computes the XFS v5 metadata CRC32C over `buf`, treating the 4-byte checksum
/// field at `crc_offset..crc_offset+4` as zeros.
///
/// Returns `None` if `crc_offset + 4 > buf.len()`.
#[must_use]
pub fn xfs_verify_crc_value(buf: &[u8], crc_offset: usize) -> Option<u32> {
    let end = crc_offset.checked_add(4)?;
    if end > buf.len() {
        return None;
    }
    let mut c = crc32c_update(0xffff_ffff, &buf[..crc_offset]);
    c = crc32c_update(c, &[0u8; 4]);
    c = crc32c_update(c, &buf[end..]);
    Some(c ^ 0xffff_ffff)
}

/// Writes the XFS v5 little-endian CRC32C checksum into `buf[crc_offset..crc_offset+4]`.
///
/// Linux XFS v5 (`xfs_update_cksum`) stores inverted Castagnoli CRC32C in
/// little-endian byte order even though other header fields are big-endian.
/// Returns `false` if `crc_offset + 4 > buf.len()`.
pub fn xfs_write_crc(buf: &mut [u8], crc_offset: usize) -> bool {
    let Some(crc) = xfs_verify_crc_value(buf, crc_offset) else {
        return false;
    };
    buf[crc_offset..crc_offset + 4].copy_from_slice(&crc.to_le_bytes());
    true
}

/// Checks whether the little-endian checksum stored at `crc_offset` matches the
/// computed XFS v5 CRC32C of `buf`.
#[must_use]
pub fn xfs_check_crc(buf: &[u8], crc_offset: usize) -> bool {
    let Some(expected) = xfs_verify_crc_value(buf, crc_offset) else {
        return false;
    };
    let stored = u32::from_le_bytes([
        buf[crc_offset],
        buf[crc_offset + 1],
        buf[crc_offset + 2],
        buf[crc_offset + 3],
    ]);
    stored == expected
}

/// Pure helper checking whether flipping a single byte in a 4-byte window
/// changes the resulting CRC32C (used in bounded formal verification).
#[must_use]
pub const fn crc32c_4bytes(bytes: [u8; 4]) -> u32 {
    crc32c(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn castagnoli_standard_vector() {
        // RFC 3720 / iSCSI standard CRC32C check value for "123456789".
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn xfs_header_crc_write_check_and_tamper() {
        let mut buf = [0x42u8; 512];
        assert!(xfs_write_crc(&mut buf, 224));
        assert!(xfs_check_crc(&buf, 224));
        buf[12] ^= 0x01;
        assert!(!xfs_check_crc(&buf, 224));
    }
}
