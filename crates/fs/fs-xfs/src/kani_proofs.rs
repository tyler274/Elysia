//! Non-vacuous Kani formal verification proofs for `fs-xfs` (zero `kani::assume`).

use crate::XfsError;
use crate::ag::{ag_alloc_blocks, ag_free_blocks};
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::extent::ranges_overlap;

/// 1. Extent non-overlap soundness + non-vacuity witnesses.
#[kani::proof]
fn kani_xfs_extent_overlap_sound() {
    let a_start: u64 = kani::any();
    let a_len: u64 = kani::any();
    let b_start: u64 = kani::any();
    let b_len: u64 = kani::any();

    let ov = ranges_overlap(a_start, a_len, b_start, b_len);
    if !ov && a_len > 0 && b_len > 0 {
        let a_end = a_start.checked_add(a_len).unwrap();
        let b_end = b_start.checked_add(b_len).unwrap();
        assert!(a_end <= b_start || b_end <= a_start);
    }

    // Non-vacuity witnesses: disjoint adjacent runs do not overlap; crossing runs do.
    assert!(!ranges_overlap(10, 5, 15, 5));
    assert!(ranges_overlap(10, 6, 15, 5));
}

/// 2. AG free-block conservation across alloc -> free roundtrip (zero `kani::assume`).
#[kani::proof]
fn kani_xfs_ag_block_conservation() {
    let ag_len: u64 = kani::any();
    let meta: u64 = kani::any();
    let used: u64 = kani::any();
    let free: u64 = kani::any();
    let delta: u64 = kani::any();

    if let Ok((u1, f1)) = ag_alloc_blocks(ag_len, meta, used, free, delta) {
        assert!(meta + u1 + f1 == ag_len);
        assert!(u1 == used + delta);
        assert!(f1 == free - delta);
        let (u2, f2) = ag_free_blocks(ag_len, meta, u1, f1, delta).unwrap();
        assert!(u2 == used && f2 == free);
    }

    // Non-vacuity witness: over-allocation returns NoSpace, broken sum returns ConservationViolation.
    assert!(ag_alloc_blocks(100, 4, 50, 46, 47) == Err(XfsError::NoSpace));
    assert!(ag_alloc_blocks(100, 4, 50, 45, 1) == Err(XfsError::ConservationViolation));
}

/// 3. CRC32C tamper rejection witness over a 16-byte XFS metadata header window.
#[kani::proof]
fn kani_xfs_crc32c_tamper_rejected() {
    let mut buf = [0x11u8; 16];
    let ok = xfs_write_crc(&mut buf, 12);
    assert!(ok);
    assert!(xfs_check_crc(&buf, 12));

    let idx: usize = kani::any();
    if idx < 12 {
        buf[idx] ^= 0x01;
        assert!(!xfs_check_crc(&buf, 12));
    }
}
