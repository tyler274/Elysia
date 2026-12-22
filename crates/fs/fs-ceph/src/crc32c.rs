//! Castagnoli CRC32C checksum implementation used by Ceph `msgr2` and `OSD` objects.

/// Reflected Castagnoli CRC32C polynomial (`0x82F6_3B78`).
const POLY: u32 = 0x82F6_3B78;

/// Update a running CRC32C state (initial value `u32::MAX`) with `data`.
#[must_use]
pub const fn update(mut crc: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Compute CRC32C over a single byte slice.
#[must_use]
pub const fn checksum(data: &[u8]) -> u32 {
    !update(u32::MAX, data)
}

/// Compute CRC32C over multiple contiguous byte slices without copying.
#[must_use]
pub fn checksum_parts(parts: &[&[u8]]) -> u32 {
    let mut crc = u32::MAX;
    for part in parts {
        crc = update(crc, part);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3720_check_vector() {
        assert_eq!(checksum(b"123456789"), 0xE306_9283);
        assert_eq!(checksum_parts(&[b"1234", b"56789"]), 0xE306_9283);
        assert_eq!(checksum(b""), 0x0000_0000);
    }

    #[test]
    fn single_bit_flip_changes_checksum() {
        let base = checksum(b"ceph-msgr2-payload");
        let flipped = checksum(b"ceph-msgr3-payload");
        assert_ne!(base, flipped);
    }
}
