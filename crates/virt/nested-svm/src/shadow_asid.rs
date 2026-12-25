//! Nested SVM L1->L2 `VMCB` shadowing invariants, two-dimensional NPT
//! permission composition, and generation-stamped ASID isolation tracking.

#![forbid(unsafe_code)]

use vmm::{npt::NptPerm, vmcb::Vmcb};

use crate::{WalkError, walk};

/// Maximum supported nested AMD SVM depth (`L0 = 0`, `L1 = 1`, `L2 = 2`).
pub const MAX_NESTED_DEPTH: u8 = 2;

/// Architectural 4 KiB NPT page size.
const NPT_FRAME_BYTES: u64 = 4096;

/// Architectural AMD SVM I/O permission bitmap size (12 KiB).
pub const IOPM_SIZE_BYTES: u64 = 12 * 1024;

/// Architectural AMD SVM MSR permission bitmap size (8 KiB).
pub const MSRPM_SIZE_BYTES: u64 = 8 * 1024;

/// Checks whether two non-zero half-open bitmap regions overlap (failing closed on overflow).
#[inline]
const fn bitmap_ranges_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    if a_base == 0 || b_base == 0 {
        return false;
    }
    let Some(a_end) = a_base.checked_add(a_size) else {
        return true;
    };
    let Some(b_end) = b_base.checked_add(b_size) else {
        return true;
    };
    a_base < b_end && b_base < a_end
}

/// Errors reported by nested SVM shadowing and ASID isolation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowError {
    /// `VMCB02` omitted an intercept required by L0 (`VMCB01`) or L1 (`VMCB12`).
    InterceptWeakened,
    /// `VMCB02` guest ASID is `0`, exceeds `max_asid`, or collides with L0/L1.
    InvalidGuestAsid,
    /// `VMCB02` exported L1's guest `IOPM` or `MSRPM` physical address directly.
    BitmapAliased,
    /// Two-dimensional NPT walk rejected by L0's second-level slot table.
    L0Denied,
    /// No free ASID slots remain in [`NestedAsidPool`].
    AsidPoolExhausted,
    /// Caller attempted to recycle or free an unknown/unallocated ASID.
    AsidNotFound,
    /// Requested nesting depth exceeds [`MAX_NESTED_DEPTH`].
    NestedDepthExceeded,
    /// L1 or L2 NPT frame range is misaligned, empty, or overflows `u64`.
    InvalidNptFrameRange,
    /// L1 and L2 NPT backing frame ranges overlap.
    NptFrameOverlap,
}

/// Validates that `depth` stays within `0..=MAX_NESTED_DEPTH` (blocks `L3+`).
#[inline]
pub const fn validate_nested_depth(depth: u8) -> Result<(), ShadowError> {
    if depth > MAX_NESTED_DEPTH {
        return Err(ShadowError::NestedDepthExceeded);
    }
    Ok(())
}

/// Validates that L1 and L2 NPT backing GPA ranges are 4 KiB aligned,
/// non-empty, overflow-free, and strictly disjoint.
#[inline]
pub const fn validate_npt_frame_disjointness(
    l1_base_gpa: u64,
    l1_pages: u64,
    l2_base_gpa: u64,
    l2_pages: u64,
) -> Result<(), ShadowError> {
    if l1_pages == 0
        || l2_pages == 0
        || (l1_base_gpa & (NPT_FRAME_BYTES - 1)) != 0
        || (l2_base_gpa & (NPT_FRAME_BYTES - 1)) != 0
    {
        return Err(ShadowError::InvalidNptFrameRange);
    }
    let l1_bytes = match l1_pages.checked_mul(NPT_FRAME_BYTES) {
        Some(v) => v,
        None => return Err(ShadowError::InvalidNptFrameRange),
    };
    let l2_bytes = match l2_pages.checked_mul(NPT_FRAME_BYTES) {
        Some(v) => v,
        None => return Err(ShadowError::InvalidNptFrameRange),
    };
    let l1_end = match l1_base_gpa.checked_add(l1_bytes) {
        Some(v) => v,
        None => return Err(ShadowError::InvalidNptFrameRange),
    };
    let l2_end = match l2_base_gpa.checked_add(l2_bytes) {
        Some(v) => v,
        None => return Err(ShadowError::InvalidNptFrameRange),
    };
    if l1_base_gpa < l2_end && l2_base_gpa < l1_end {
        return Err(ShadowError::NptFrameOverlap);
    }
    Ok(())
}

/// Verifies that the merged `VMCB02` preserves both L0 (`VMCB01`) and L1 (`VMCB12`)
/// intercepts, isolates the guest ASID, and never aliases L1 bitmap addresses.
pub const fn verify_vmcb02_isolation(
    l0_asid: u32,
    max_asid: u32,
    vmcb01: &Vmcb,
    vmcb12: &Vmcb,
    vmcb02: &Vmcb,
) -> Result<(), ShadowError> {
    let c01 = &vmcb01.control;
    let c12 = &vmcb12.control;
    let c02 = &vmcb02.control;

    let req_cr = c01.intercept_cr_rw | c12.intercept_cr_rw;
    let req_dr = c01.intercept_dr_rw | c12.intercept_dr_rw;
    let req_exc = c01.intercept_exceptions | c12.intercept_exceptions;
    let req_m1 = c01.intercept_misc1 | c12.intercept_misc1;
    let req_m2 = c01.intercept_misc2 | c12.intercept_misc2;
    let req_m3 = c01.intercept_misc3 | c12.intercept_misc3;

    if (c02.intercept_cr_rw & req_cr) != req_cr
        || (c02.intercept_dr_rw & req_dr) != req_dr
        || (c02.intercept_exceptions & req_exc) != req_exc
        || (c02.intercept_misc1 & req_m1) != req_m1
        || (c02.intercept_misc2 & req_m2) != req_m2
        || (c02.intercept_misc3 & req_m3) != req_m3
    {
        return Err(ShadowError::InterceptWeakened);
    }

    let asid02 = c02.guest_asid;
    if asid02 == 0 || asid02 >= max_asid || asid02 == l0_asid || asid02 == c01.guest_asid {
        return Err(ShadowError::InvalidGuestAsid);
    }

    if bitmap_ranges_overlap(
        c02.iopm_base_pa,
        IOPM_SIZE_BYTES,
        c12.iopm_base_pa,
        IOPM_SIZE_BYTES,
    ) || bitmap_ranges_overlap(
        c02.msrpm_base_pa,
        MSRPM_SIZE_BYTES,
        c12.msrpm_base_pa,
        MSRPM_SIZE_BYTES,
    ) || bitmap_ranges_overlap(
        c02.iopm_base_pa,
        IOPM_SIZE_BYTES,
        c12.msrpm_base_pa,
        MSRPM_SIZE_BYTES,
    ) || bitmap_ranges_overlap(
        c02.msrpm_base_pa,
        MSRPM_SIZE_BYTES,
        c12.iopm_base_pa,
        IOPM_SIZE_BYTES,
    ) {
        return Err(ShadowError::BitmapAliased);
    }

    Ok(())
}

/// Computes the strict intersection of L1 (`nCR3`) and L0 (`nCR3`) page permissions.
///
/// The composed leaf permission never grants read, write, or execute rights absent
/// from either level, and clears `exec` if both `write` and `exec` would otherwise
/// be set so the result is always `W^X`-safe.
#[inline]
#[must_use]
pub const fn compose_2d_npt_perm(l1_perm: NptPerm, l0_perm: NptPerm) -> NptPerm {
    let read = l1_perm.read && l0_perm.read;
    let write = l1_perm.write && l0_perm.write;
    let exec = l1_perm.exec && l0_perm.exec && !write;
    NptPerm { read, write, exec }
}

/// Performs a full two-dimensional NPT lookup (`L2 GPA -> L1 GPA -> HPA`).
///
/// First resolves `l2_gpa` through L1's guest NPT via [`walk`], then validates
/// the resulting L1 GPA against L0's host slot mapper, returning `(hpa, effective_perm)`.
pub fn walk_2d_npt(
    vmcb12: &Vmcb,
    l2_gpa: u64,
    error: u64,
    read_l1_pte: impl FnMut(u64) -> Option<u64>,
    update_l1_pte: impl FnMut(u64, u64, u64) -> bool,
    map_l1_to_hpa: impl FnOnce(u64) -> Option<(u64, NptPerm)>,
) -> Result<(u64, NptPerm), WalkError> {
    let l1_gpa = walk(vmcb12, l2_gpa, error, read_l1_pte, update_l1_pte)?;
    let (hpa, l0_perm) = map_l1_to_hpa(l1_gpa).ok_or(WalkError::Backing)?;
    let l1_perm = match error & 0x12 {
        0 => NptPerm::RO,
        2 => NptPerm::RW,
        16 => NptPerm::RX,
        _ => return Err(WalkError::Reflect(error | 1)),
    };
    let effective = compose_2d_npt_perm(l1_perm, l0_perm);
    let write = (error & 2) != 0;
    let exec = (error & 16) != 0;
    if !effective.read || (write && !effective.write) || (exec && !effective.exec) {
        return Err(WalkError::Reflect(error | 1));
    }
    Ok((hpa, effective))
}

/// Ownership record for a single hardware ASID inside [`NestedAsidPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidSlot {
    /// Hardware guest ASID (`>= 1`).
    pub asid: u32,
    /// Owning L1/L2 guest identifier.
    pub vm_id: u32,
    /// `true` when assigned to a nested L2 guest, `false` for L1.
    pub is_l2: bool,
    /// TLB generation stamp recorded on allocation/flush.
    pub flush_epoch: u64,
}

/// Fixed-capacity ASID allocator guaranteeing unique non-zero ASIDs and an
/// explicit TLB flush epoch bump before recycling any released ASID.
#[derive(Clone, Debug)]
pub struct NestedAsidPool<const N: usize> {
    max_asid: u32,
    flush_epoch: u64,
    slots: [Option<AsidSlot>; N],
}

impl<const N: usize> NestedAsidPool<N> {
    /// Creates an empty pool allocating ASIDs strictly within `[1, max_asid)`.
    #[inline]
    pub const fn new(max_asid: u32) -> Self {
        Self {
            max_asid,
            flush_epoch: 1,
            slots: [None; N],
        }
    }

    /// Returns the current global TLB flush epoch.
    #[inline]
    pub const fn flush_epoch(&self) -> u64 {
        self.flush_epoch
    }

    /// Allocates a unique non-zero ASID for `(vm_id, is_l2)`.
    pub fn allocate(&mut self, vm_id: u32, is_l2: bool) -> Result<AsidSlot, ShadowError> {
        let mut candidate: u32 = 1;
        while candidate < self.max_asid {
            let mut used = false;
            let mut i = 0;
            while i < N {
                if let Some(s) = self.slots[i]
                    && s.asid == candidate
                {
                    used = true;
                    break;
                }
                i += 1;
            }
            if !used {
                let mut free_idx = None;
                let mut j = 0;
                while j < N {
                    if self.slots[j].is_none() {
                        free_idx = Some(j);
                        break;
                    }
                    j += 1;
                }
                let idx = free_idx.ok_or(ShadowError::AsidPoolExhausted)?;
                let slot = AsidSlot {
                    asid: candidate,
                    vm_id,
                    is_l2,
                    flush_epoch: self.flush_epoch,
                };
                self.slots[idx] = Some(slot);
                return Ok(slot);
            }
            candidate += 1;
        }
        Err(ShadowError::AsidPoolExhausted)
    }

    /// Releases `asid` and bumps `flush_epoch` so the next tenant cannot inherit stale TLB entries.
    pub fn release_and_flush(&mut self, asid: u32) -> Result<u64, ShadowError> {
        let mut i = 0;
        while i < N {
            if let Some(s) = self.slots[i]
                && s.asid == asid
            {
                self.slots[i] = None;
                self.flush_epoch = self.flush_epoch.saturating_add(1);
                return Ok(self.flush_epoch);
            }
            i += 1;
        }
        Err(ShadowError::AsidNotFound)
    }

    /// Returns `true` iff all currently active slots hold distinct non-zero ASIDs.
    pub fn invariants_hold(&self) -> bool {
        let mut i = 0;
        while i < N {
            if let Some(a) = self.slots[i] {
                if a.asid == 0 || a.asid >= self.max_asid {
                    return false;
                }
                let mut j = i + 1;
                while j < N {
                    if let Some(b) = self.slots[j]
                        && a.asid == b.asid
                    {
                        return false;
                    }
                    j += 1;
                }
            }
            i += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmcb02_isolation_checks_intercepts_asid_and_bitmaps() {
        let mut l1 = Vmcb::default();
        l1.control.guest_asid = 1;
        l1.control.intercept_misc1 = 0x0100;
        l1.control.iopm_base_pa = 0x10_0000;
        l1.control.msrpm_base_pa = 0x20_0000;

        let mut v12 = Vmcb::default();
        v12.control.intercept_misc1 = 0x0020;
        v12.control.iopm_base_pa = 0x5000;
        v12.control.msrpm_base_pa = 0x6000;

        let mut v02 = l1;
        v02.control.guest_asid = 2;
        v02.control.intercept_misc1 = 0x0120;
        assert_eq!(verify_vmcb02_isolation(0, 64, &l1, &v12, &v02), Ok(()));

        // Weakening L1 intercept fails.
        let mut bad = v02;
        bad.control.intercept_misc1 = 0x0100;
        assert_eq!(
            verify_vmcb02_isolation(0, 64, &l1, &v12, &bad),
            Err(ShadowError::InterceptWeakened)
        );

        // Reusing L1 ASID fails.
        let mut bad_asid = v02;
        bad_asid.control.guest_asid = 1;
        assert_eq!(
            verify_vmcb02_isolation(0, 64, &l1, &v12, &bad_asid),
            Err(ShadowError::InvalidGuestAsid)
        );

        // Aliasing L1 IOPM base (exact and partial +4/+8 KiB overlap) fails.
        for offset in [0x0u64, 0x1000, 0x2000] {
            let mut bad_bm = v02;
            bad_bm.control.iopm_base_pa = 0x5000 + offset;
            assert_eq!(
                verify_vmcb02_isolation(0, 64, &l1, &v12, &bad_bm),
                Err(ShadowError::BitmapAliased)
            );
        }
        // Partial overlap of 8 KiB MSRPM at +4 KiB and cross-alias IOPM/MSRPM fail.
        for offset in [0x0u64, 0x1000] {
            let mut bad_msr = v02;
            bad_msr.control.msrpm_base_pa = 0x6000 + offset;
            assert_eq!(
                verify_vmcb02_isolation(0, 64, &l1, &v12, &bad_msr),
                Err(ShadowError::BitmapAliased)
            );
        }
        let mut cross = v02;
        cross.control.iopm_base_pa = 0x6000 + 0x1000;
        assert_eq!(
            verify_vmcb02_isolation(0, 64, &l1, &v12, &cross),
            Err(ShadowError::BitmapAliased)
        );
        // Overflowing bitmap end fails closed.
        let mut ov = v02;
        ov.control.iopm_base_pa = u64::MAX - 0x1000;
        assert_eq!(
            verify_vmcb02_isolation(0, 64, &l1, &v12, &ov),
            Err(ShadowError::BitmapAliased)
        );
    }

    #[test]
    fn compose_2d_perm_and_asid_pool_invariants() {
        assert_eq!(compose_2d_npt_perm(NptPerm::RW, NptPerm::RW), NptPerm::RW);
        assert_eq!(compose_2d_npt_perm(NptPerm::RW, NptPerm::RX), NptPerm::RO);
        assert_eq!(compose_2d_npt_perm(NptPerm::RX, NptPerm::RO), NptPerm::RO);
        assert_eq!(compose_2d_npt_perm(NptPerm::RX, NptPerm::RX), NptPerm::RX);

        let mut pool = NestedAsidPool::<4>::new(8);
        let s1 = pool.allocate(10, false).unwrap();
        let s2 = pool.allocate(10, true).unwrap();
        assert_ne!(s1.asid, s2.asid);
        assert!(pool.invariants_hold());

        let old_epoch = pool.flush_epoch();
        let new_epoch = pool.release_and_flush(s1.asid).unwrap();
        assert_eq!(new_epoch, old_epoch + 1);
        let s3 = pool.allocate(20, true).unwrap();
        assert_eq!(s3.flush_epoch, new_epoch);
        assert!(pool.invariants_hold());
        assert_eq!(pool.release_and_flush(99), Err(ShadowError::AsidNotFound));
    }

    #[test]
    fn nested_depth_cap_and_npt_frame_disjointness() {
        assert_eq!(validate_nested_depth(0), Ok(()));
        assert_eq!(validate_nested_depth(1), Ok(()));
        assert_eq!(validate_nested_depth(MAX_NESTED_DEPTH), Ok(()));
        assert_eq!(
            validate_nested_depth(MAX_NESTED_DEPTH + 1),
            Err(ShadowError::NestedDepthExceeded)
        );

        assert_eq!(
            validate_npt_frame_disjointness(0x10_0000, 16, 0x11_0000, 16),
            Ok(())
        );
        assert_eq!(
            validate_npt_frame_disjointness(0x10_0000, 16, 0x10_f000, 4),
            Err(ShadowError::NptFrameOverlap)
        );
        assert_eq!(
            validate_npt_frame_disjointness(0x10_0001, 16, 0x20_0000, 16),
            Err(ShadowError::InvalidNptFrameRange)
        );
        assert_eq!(
            validate_npt_frame_disjointness(u64::MAX - 0xfff, 2, 0x20_0000, 16),
            Err(ShadowError::InvalidNptFrameRange)
        );
    }
}
