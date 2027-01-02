//! Non-vacuous Kani formal verification proofs for `fs-xfs` (zero `kani::assume`).

use crate::XfsError;
use crate::ag::{ag_alloc_blocks, ag_free_blocks};
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::extent::ranges_overlap;

/// 1. Extent non-overlap soundness + non-vacuity witnesses.
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_extent_overlap_sound() {
    assert_extent_overlap(kani::any(), kani::any(), kani::any(), kani::any());
}

fn assert_extent_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) {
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
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_ag_block_conservation() {
    assert_ag_conservation(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
}

fn assert_ag_conservation(ag_len: u64, meta: u64, used: u64, free: u64, delta: u64) {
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
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_crc32c_tamper_rejected() {
    assert_crc_tamper(kani::any());
}

fn assert_crc_tamper(idx: usize) {
    let mut buf = [0x11u8; 16];
    let ok = xfs_write_crc(&mut buf, 12);
    assert!(ok);
    assert!(xfs_check_crc(&buf, 12));

    if idx < 12 {
        buf[idx] ^= 0x01;
        assert!(!xfs_check_crc(&buf, 12));
    }
}

/// 4. Inode chunk (`inobt`) alloc/free conservation and double-free rejection (zero `kani::assume`).
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_inobt_alloc_free_exact() {
    assert_inode_roundtrip(kani::any());
}

fn assert_inode_roundtrip(startino: u32) {
    use crate::btree::InobtRec;
    let mut rec = InobtRec {
        startino,
        holemask: 0,
        count: 64,
        freecount: 64,
        free_bitmap: u64::MAX,
    };
    if startino <= u32::MAX - 64 {
        let a = rec.alloc_one().unwrap();
        assert!(a == startino);
        assert!(rec.freecount == 63);
        assert!(rec.is_allocated(a));
        assert!(rec.free_one(a).is_ok());
        assert!(rec.freecount == 64);
        assert!(rec.free_one(a) == Err(XfsError::ExtentOverlap));
    }
}

/// 5. Block-device I/O bounds check rejects overflow and out-of-range accesses (zero `kani::assume`).
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_block_dev_bounds_fail_closed() {
    assert_bounds(kani::any(), kani::any(), kani::any());
}

fn assert_bounds(off: u64, len: usize, cap: u64) {
    use crate::block_dev::check_io_bounds;
    match check_io_bounds(off, len, cap) {
        Ok(end) => {
            assert!(end <= cap);
            assert!(end >= off);
        }
        Err(XfsError::Overflow) => {
            assert!(off.checked_add(len as u64).is_none());
        }
        Err(XfsError::InvalidGeometry) => {
            assert!(off.checked_add(len as u64).unwrap() > cap);
        }
        Err(_) => unreachable!(),
    }
}

/// 6. Extended attribute namespace gate rejects empty, NUL, and unknown prefixes (zero `kani::assume`).
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_xattr_namespace_gate() {
    assert_xattr_namespace_gate();
}

fn assert_xattr_namespace_gate() {
    use crate::xattr::split_xattr_name;
    assert!(split_xattr_name("user.ok").is_ok());
    assert!(split_xattr_name("trusted.ok").is_ok());
    assert!(split_xattr_name("security.ok").is_ok());
    assert!(split_xattr_name("user.").is_err());
    assert!(split_xattr_name("other.bad").is_err());
    assert!(split_xattr_name("user.a\0b").is_err());
}

/// 7. `has_any_overlap` matches pairwise `ranges_overlap` plus overflow fail-closed for 3 symbolic extents (unconstrained).
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_has_any_overlap_matches_pairwise() {
    use crate::extent::{Extent, ExtentState, has_any_overlap};
    let exts = [
        Extent {
            state: ExtentState::Normal,
            start_off: kani::any(),
            start_block: kani::any(),
            block_count: kani::any(),
        },
        Extent {
            state: ExtentState::Normal,
            start_off: kani::any(),
            start_block: kani::any(),
            block_count: kani::any(),
        },
        Extent {
            state: ExtentState::Normal,
            start_off: kani::any(),
            start_block: kani::any(),
            block_count: kani::any(),
        },
    ];
    let mut pairwise = false;
    let mut any_overflow = false;
    for i in 0..exts.len() {
        let len_i = u64::from(exts[i].block_count);
        if len_i != 0
            && (exts[i].start_off.checked_add(len_i).is_none()
                || exts[i].start_block.checked_add(len_i).is_none())
        {
            any_overflow = true;
        }
        for j in (i + 1)..exts.len() {
            if ranges_overlap(
                exts[i].start_off,
                len_i,
                exts[j].start_off,
                u64::from(exts[j].block_count),
            ) || ranges_overlap(
                exts[i].start_block,
                len_i,
                exts[j].start_block,
                u64::from(exts[j].block_count),
            ) {
                pairwise = true;
            }
        }
    }
    // Slices with <= 8 extents take the zero-allocation path, so equality holds without OOM nondeterminism.
    assert_eq!(has_any_overlap(&exts), pairwise || any_overflow);
}

/// 8. `FreeExtentTree::free` preserves sorted, disjoint, non-overflowing runs and conservation (unconstrained).
#[cfg(kani)]
#[kani::proof]
fn kani_xfs_free_tree_preserves_invariants() {
    use crate::extent::FreeExtentTree;
    let mut tree = FreeExtentTree::new(10, 4);
    assert!(tree.free(20, 4).is_ok());
    let start: u64 = kani::any();
    let count: u64 = kani::any();
    let before_blocks = tree.free_blocks();
    let before_runs = tree.runs().to_vec();
    match tree.free(start, count) {
        Ok(()) => {
            let runs = tree.runs();
            let mut sum = 0u64;
            let mut prev_end: Option<u64> = None;
            for &(rs, rl) in runs {
                assert!(rl > 0);
                let re = rs.checked_add(rl).unwrap();
                if let Some(pe) = prev_end {
                    assert!(pe < rs);
                }
                prev_end = Some(re);
                sum = sum.checked_add(rl).unwrap();
            }
            assert_eq!(sum, before_blocks.checked_add(count).unwrap());
        }
        Err(XfsError::ExtentOverlap | XfsError::Overflow) => {
            assert_eq!(tree.runs(), before_runs.as_slice());
            assert_eq!(tree.free_blocks(), before_blocks);
        }
        Err(_) => unreachable!(),
    }
}

// Exercise the same properties at representative boundaries in ordinary
// builds. The Kani harnesses above still quantify over the full input domains.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_and_io_boundary_witnesses() {
        for (start, len, other, other_len) in [
            (0, 0, 3, 5),
            (10, 4, 14, 3),
            (10, 5, 14, 3),
            (u64::MAX - 2, 2, 0, 3),
            (u64::MAX, 1, 0, 1),
        ] {
            assert_extent_overlap(start, len, other, other_len);
            assert_extent_overlap(other, other_len, start, len);
        }
        for (off, len, cap) in [(0, 0, 0), (3, 5, 8), (3, 6, 8), (u64::MAX, 1, u64::MAX)] {
            assert_bounds(off, len, cap);
        }
    }

    #[test]
    fn allocation_and_metadata_witnesses() {
        for delta in [0, 1, 46, 47] {
            assert_ag_conservation(100, 4, 50, 46, delta);
        }
        assert_ag_conservation(u64::MAX, 1, u64::MAX, 0, 0);
        for start in [0, 64, u32::MAX - 64, u32::MAX] {
            assert_inode_roundtrip(start);
        }
        for offset in 0..16 {
            assert_crc_tamper(offset);
        }
        assert_xattr_namespace_gate();
    }
}
