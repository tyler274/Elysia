//! OpenZFS Fletcher-2 and Fletcher-4 checksum implementations.
//!
//! Matches OpenZFS `module/zcommon/zfs_fletcher.c` word-for-word, supporting
//! both native-endian and byte-swapped inputs for cross-endian pool reading.

use crate::checksum::ZioCksum;
use crate::error::ZfsError;

/// Streaming Fletcher-4 hasher matching OpenZFS `fletcher_4_scalar_{native,byteswap}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fletcher4Hasher {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    byteswap: bool,
}

impl Fletcher4Hasher {
    /// Create a new native-endian Fletcher-4 hasher.
    #[must_use]
    pub const fn new_native() -> Self {
        Self {
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            byteswap: false,
        }
    }

    /// Create a new byte-swapped Fletcher-4 hasher.
    #[must_use]
    pub const fn new_byteswap() -> Self {
        Self {
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            byteswap: true,
        }
    }

    /// Update the checksum with a 4-byte-aligned slice of bytes.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ZfsError> {
        if !data.len().is_multiple_of(4) {
            return Err(ZfsError::InvalidBufferLength {
                expected: data.len().saturating_add(4 - (data.len() % 4)),
                actual: data.len(),
            });
        }
        let mut a = self.a;
        let mut b = self.b;
        let mut c = self.c;
        let mut d = self.d;

        let (chunks, _) = data.as_chunks::<4>();
        for chunk in chunks {
            let word = u32::from_ne_bytes(*chunk);
            let val = if self.byteswap {
                u64::from(word.swap_bytes())
            } else {
                u64::from(word)
            };
            a = a.wrapping_add(val);
            b = b.wrapping_add(a);
            c = c.wrapping_add(b);
            d = d.wrapping_add(c);
        }

        self.a = a;
        self.b = b;
        self.c = c;
        self.d = d;
        Ok(())
    }

    /// Finalize and return the 256-bit `ZioCksum`.
    #[must_use]
    pub const fn finalize(self) -> ZioCksum {
        ZioCksum::new([self.a, self.b, self.c, self.d])
    }
}

/// Compute OpenZFS `fletcher_4_native` over `data` (length must be a multiple of 4).
pub fn fletcher4_native(data: &[u8]) -> Result<ZioCksum, ZfsError> {
    let mut hasher = Fletcher4Hasher::new_native();
    hasher.update(data)?;
    Ok(hasher.finalize())
}

/// Compute OpenZFS `fletcher_4_byteswap` over `data` (length must be a multiple of 4).
pub fn fletcher4_byteswap(data: &[u8]) -> Result<ZioCksum, ZfsError> {
    let mut hasher = Fletcher4Hasher::new_byteswap();
    hasher.update(data)?;
    Ok(hasher.finalize())
}

/// Compute OpenZFS `fletcher_2_native` over `data` (length must be a multiple of 16).
pub fn fletcher2_native(data: &[u8]) -> Result<ZioCksum, ZfsError> {
    fletcher2_impl(data, false)
}

/// Compute OpenZFS `fletcher_2_byteswap` over `data` (length must be a multiple of 16).
pub fn fletcher2_byteswap(data: &[u8]) -> Result<ZioCksum, ZfsError> {
    fletcher2_impl(data, true)
}

fn fletcher2_impl(data: &[u8], byteswap: bool) -> Result<ZioCksum, ZfsError> {
    if !data.len().is_multiple_of(16) {
        return Err(ZfsError::InvalidBufferLength {
            expected: data.len().saturating_add(16 - (data.len() % 16)),
            actual: data.len(),
        });
    }

    let mut a0: u64 = 0;
    let mut a1: u64 = 0;
    let mut b0: u64 = 0;
    let mut b1: u64 = 0;

    let (pairs, _) = data.as_chunks::<16>();
    for pair in pairs {
        let w0 = u64::from_ne_bytes([
            pair[0], pair[1], pair[2], pair[3], pair[4], pair[5], pair[6], pair[7],
        ]);
        let w1 = u64::from_ne_bytes([
            pair[8], pair[9], pair[10], pair[11], pair[12], pair[13], pair[14], pair[15],
        ]);
        let (v0, v1) = if byteswap {
            (w0.swap_bytes(), w1.swap_bytes())
        } else {
            (w0, w1)
        };
        a0 = a0.wrapping_add(v0);
        a1 = a1.wrapping_add(v1);
        b0 = b0.wrapping_add(a0);
        b1 = b1.wrapping_add(a1);
    }

    Ok(ZioCksum::new([a0, a1, b0, b1]))
}
