// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NTFS non-resident attribute data-run (runlist) decoder, encoder, and bounds verifier.

use alloc::vec::Vec;

use crate::NtfsError;

/// Decoded contiguous cluster run inside a non-resident NTFS attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRun {
    /// Starting Logical Cluster Number (`None` denotes a sparse zero-filled run).
    pub lcn: Option<i64>,
    /// Run length in clusters (always `> 0`).
    pub length: u64,
}

/// Decodes an NTFS runlist byte stream while enforcing strict bounds against `max_clusters`.
pub fn decode_runlist(bytes: &[u8], max_clusters: u64) -> Result<Vec<DataRun>, NtfsError> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut prev_lcn = 0i64;

    while pos < bytes.len() {
        let header = bytes[pos];
        pos += 1;
        if header == 0 {
            return Ok(runs);
        }
        let len_bytes = usize::from(header & 0x0F);
        let off_bytes = usize::from(header >> 4);
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return Err(NtfsError::InvalidRunlist);
        }
        let needed = len_bytes
            .checked_add(off_bytes)
            .ok_or(NtfsError::Overflow)?;
        if pos.checked_add(needed).is_none_or(|e| e > bytes.len()) {
            return Err(NtfsError::InvalidRunlist);
        }

        let mut length = 0u64;
        for i in 0..len_bytes {
            length |= u64::from(bytes[pos + i]) << (i * 8);
        }
        pos += len_bytes;
        if length == 0 {
            return Err(NtfsError::InvalidRunlist);
        }

        let lcn = if off_bytes == 0 {
            None
        } else {
            let mut raw = 0i64;
            for i in 0..off_bytes {
                raw |= i64::from(bytes[pos + i]) << (i * 8);
            }
            // Sign-extend from `off_bytes * 8` bits.
            let sign_bit = 1u64 << (off_bytes * 8 - 1);
            if off_bytes < 8 && ((raw as u64) & sign_bit) != 0 {
                let mask = !((1u64 << (off_bytes * 8)) - 1);
                raw = ((raw as u64) | mask) as i64;
            }
            pos += off_bytes;
            let cur_lcn = prev_lcn.checked_add(raw).ok_or(NtfsError::Overflow)?;
            if cur_lcn < 0 {
                return Err(NtfsError::InvalidRunlist);
            }
            let start = cur_lcn as u64;
            let end = start.checked_add(length).ok_or(NtfsError::Overflow)?;
            if end > max_clusters {
                return Err(NtfsError::InvalidRunlist);
            }
            prev_lcn = cur_lcn;
            Some(cur_lcn)
        };

        runs.push(DataRun { lcn, length });
    }

    Err(NtfsError::InvalidRunlist)
}

/// Encodes a slice of [`DataRun`] records into a NUL-terminated NTFS runlist byte vector.
pub fn encode_runlist(runs: &[DataRun]) -> Result<Vec<u8>, NtfsError> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;

    for run in runs {
        if run.length == 0 {
            return Err(NtfsError::InvalidRunlist);
        }
        let len_bytes = min_unsigned_bytes(run.length);
        let (off_bytes, delta) = match run.lcn {
            None => (0usize, 0i64),
            Some(lcn) => {
                if lcn < 0 {
                    return Err(NtfsError::InvalidRunlist);
                }
                let d = lcn.checked_sub(prev_lcn).ok_or(NtfsError::Overflow)?;
                prev_lcn = lcn;
                (min_signed_bytes(d), d)
            }
        };
        let header = ((off_bytes as u8) << 4) | (len_bytes as u8);
        out.push(header);
        for i in 0..len_bytes {
            out.push(((run.length >> (i * 8)) & 0xFF) as u8);
        }
        for i in 0..off_bytes {
            out.push((((delta as u64) >> (i * 8)) & 0xFF) as u8);
        }
    }
    out.push(0);
    Ok(out)
}

/// Computes the total cluster count covered by `runs` using checked addition.
#[must_use]
pub fn runlist_total_clusters(runs: &[DataRun]) -> Option<u64> {
    let mut total = 0u64;
    for r in runs {
        total = total.checked_add(r.length)?;
    }
    Some(total)
}

fn min_unsigned_bytes(val: u64) -> usize {
    let mut n = 1usize;
    let mut v = val >> 8;
    while v > 0 {
        n += 1;
        v >>= 8;
    }
    n
}

fn min_signed_bytes(val: i64) -> usize {
    for n in 1..8usize {
        let bits = n * 8;
        let min = -(1i64 << (bits - 1));
        let max = (1i64 << (bits - 1)) - 1;
        if val >= min && val <= max {
            return n;
        }
    }
    8
}
