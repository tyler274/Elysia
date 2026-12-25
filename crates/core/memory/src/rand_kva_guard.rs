//! Capstone randomized 64-bit KVA layout, entropy bounds, kernel guard-page
//! enforcement, and direct-map removal invariants wired onto
//! [`crate::direct_map_reserve`] (`DAB-296`, `M7.9a`).

#![forbid(unsafe_code)]

use crate::PAGE_SIZE;
use crate::direct_map_reserve::{DynamicMapReserve, MapSlotHandle, ReserveError, map_perms_valid};
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Default minimum randomization entropy (bits) required for KVA regions.
pub const MIN_KVA_ENTROPY_BITS: u32 = 16;
/// Removed legacy x86_64 static direct-map base (`PML4` index 273).
pub const X86_64_REMOVED_DIRECT_MAP_BASE: u64 = 0xffff_8880_0000_0000;
/// Removed legacy x86_64 static direct-map window size (`64 TiB`).
pub const X86_64_REMOVED_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;
/// Removed legacy arm64 static direct-map base (`TTBR1` start).
pub const ARM64_REMOVED_DIRECT_MAP_BASE: u64 = 0xffff_0000_0000_0000;
/// Removed legacy arm64 static direct-map window size (`64 TiB`).
pub const ARM64_REMOVED_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;
/// Minimum required leading guard pages around every guarded kernel region.
pub const MIN_LEAD_GUARD_PAGES: u64 = 1;
/// Minimum required trailing guard pages around every guarded kernel region.
pub const MIN_TRAIL_GUARD_PAGES: u64 = 1;

const CUTOVER_EARLY_BOOT: u64 = 0;
const CUTOVER_RAND_KVA_ACTIVE: u64 = 1;

/// Target 64-bit architecture for canonicality and removed direct-map checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvaArch {
    /// 64-bit x86 (`48`-bit sign-extended canonical VA).
    X86_64,
    /// 64-bit ARM (`T0SZ = T1SZ = 16` split `TTBR0`/`TTBR1`).
    Arm64,
}

impl KvaArch {
    /// Returns the removed legacy static direct-map `[base, base + size)`.
    #[must_use]
    pub const fn removed_direct_map(self) -> (u64, u64) {
        match self {
            Self::X86_64 => (
                X86_64_REMOVED_DIRECT_MAP_BASE,
                X86_64_REMOVED_DIRECT_MAP_SIZE,
            ),
            Self::Arm64 => (ARM64_REMOVED_DIRECT_MAP_BASE, ARM64_REMOVED_DIRECT_MAP_SIZE),
        }
    }

    /// Returns `true` if `va` satisfies 48-bit architectural canonicality.
    #[must_use]
    pub const fn is_canonical(self, va: u64) -> bool {
        match self {
            Self::X86_64 => {
                let top = va >> 47;
                top == 0 || top == 0x1_ffff
            }
            Self::Arm64 => {
                let top = va >> 48;
                top == 0x0000 || top == 0xffff
            }
        }
    }
}

/// Class of randomized kernel virtual address region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvaRegionKind {
    /// Per-task or interrupt kernel stack.
    KernelStack,
    /// Randomized kernel heap arena.
    KernelHeap,
    /// Dynamic direct-map reserve slot window.
    DirectMapReserve,
}

/// Errors produced by randomized KVA layout and guard-page validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvaGuardError {
    /// Region or alignment is zero or not a valid power of two / page multiple.
    InvalidAlignmentOrSize,
    /// Address arithmetic overflowed `u64`.
    Overflow,
    /// Virtual address range violates architectural canonicality.
    NonCanonical,
    /// Region overlaps the removed static direct-map advertisement window.
    StaticDirectMapForbidden,
    /// Missing mandatory leading or trailing guard page.
    MissingGuardPage,
    /// Available window cannot satisfy the guarded region size.
    WindowTooSmall,
    /// Available randomization slots fall below the required entropy floor.
    InsufficientEntropy,
    /// Underlying dynamic map-entry reserve rejected the request.
    Reserve(ReserveError),
}

impl From<ReserveError> for KvaGuardError {
    fn from(err: ReserveError) -> Self {
        Self::Reserve(err)
    }
}

/// Returns `true` if half-open ranges `[a_s, a_e)` and `[b_s, b_e)` overlap.
#[must_use]
pub const fn ranges_overlap(a_s: u64, a_e: u64, b_s: u64, b_e: u64) -> bool {
    a_s < b_e && b_s < a_e
}

/// Checks whether `[va, va + size)` overlaps the removed static direct-map window.
#[must_use]
pub const fn overlaps_removed_direct_map(arch: KvaArch, va: u64, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let Some(end) = va.checked_add(size) else {
        return true;
    };
    let (dm_base, dm_size) = arch.removed_direct_map();
    let Some(dm_end) = dm_base.checked_add(dm_size) else {
        return true;
    };
    ranges_overlap(va, end, dm_base, dm_end)
}

/// Computes exact `(slot_count, entropy_bits)` for placing a region of
/// `guarded_size` bytes inside a `window_bytes` window at `align_bytes` stride.
pub const fn entropy_bits_for_window(
    window_bytes: u64,
    guarded_size: u64,
    align_bytes: u64,
) -> Result<(u64, u32), KvaGuardError> {
    let page = PAGE_SIZE as u64;
    if window_bytes == 0
        || guarded_size == 0
        || align_bytes < page
        || !align_bytes.is_power_of_two()
        || !window_bytes.is_multiple_of(page)
        || !guarded_size.is_multiple_of(page)
    {
        return Err(KvaGuardError::InvalidAlignmentOrSize);
    }
    if window_bytes < guarded_size {
        return Err(KvaGuardError::WindowTooSmall);
    }
    let slack = window_bytes - guarded_size;
    let slot_count = (slack / align_bytes) + 1;
    let bits = 63 - slot_count.leading_zeros();
    Ok((slot_count, bits))
}

/// Pure SplitMix64 mixing step used for deterministic, host-testable slot selection.
#[inline]
#[must_use]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Selects a page-aligned, canonical, entropy-checked randomized KVA base inside
/// `[window_base, window_base + window_bytes)`.
#[allow(clippy::too_many_arguments)]
pub const fn compute_randomized_base(
    arch: KvaArch,
    window_base: u64,
    window_bytes: u64,
    guarded_size: u64,
    align_bytes: u64,
    min_entropy_bits: u32,
    seed: u64,
) -> Result<u64, KvaGuardError> {
    let page = PAGE_SIZE as u64;
    let (slot_count, bits) = match entropy_bits_for_window(window_bytes, guarded_size, align_bytes)
    {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };
    if bits < min_entropy_bits {
        return Err(KvaGuardError::InsufficientEntropy);
    }
    if !window_base.is_multiple_of(page) || (window_base & (align_bytes - 1)) != 0 {
        return Err(KvaGuardError::InvalidAlignmentOrSize);
    }
    let Some(window_end) = window_base.checked_add(window_bytes) else {
        return Err(KvaGuardError::Overflow);
    };
    if !arch.is_canonical(window_base) || !arch.is_canonical(window_end - 1) {
        return Err(KvaGuardError::NonCanonical);
    }
    if overlaps_removed_direct_map(arch, window_base, window_bytes) {
        return Err(KvaGuardError::StaticDirectMapForbidden);
    }
    let slot_idx = splitmix64(seed) % slot_count;
    let offset = slot_idx * align_bytes;
    let Some(base) = window_base.checked_add(offset) else {
        return Err(KvaGuardError::Overflow);
    };
    let Some(end) = base.checked_add(guarded_size) else {
        return Err(KvaGuardError::Overflow);
    };
    if end > window_end {
        return Err(KvaGuardError::WindowTooSmall);
    }
    Ok(base)
}

/// Classification of a memory access against a [`GuardedRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardCheckResult {
    /// Access lies strictly inside the mapped payload.
    PayloadAccess,
    /// Access touches the leading unmapped guard region (must fault).
    LeadGuardFault,
    /// Access touches the trailing unmapped guard region (must fault).
    TrailGuardFault,
    /// Access lies completely outside the guarded span (or overflowed/empty).
    Outside,
}

/// Kernel virtual region framed by mandatory leading and trailing guard pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardedRegion {
    /// Region classification.
    pub kind: KvaRegionKind,
    /// Target architecture.
    pub arch: KvaArch,
    /// Start address of the leading guard page(s).
    pub base: u64,
    /// Leading guard length in bytes (`>= PAGE_SIZE`).
    pub lead_guard_bytes: u64,
    /// Mapped payload length in bytes (`>= PAGE_SIZE`).
    pub payload_bytes: u64,
    /// Trailing guard length in bytes (`>= PAGE_SIZE`).
    pub trail_guard_bytes: u64,
}

impl GuardedRegion {
    /// Validates alignment, canonicality, non-overflow, mandatory guard pages,
    /// and absence of overlap with the removed static direct-map window.
    pub const fn new(
        kind: KvaRegionKind,
        arch: KvaArch,
        base: u64,
        lead_guard_pages: u64,
        payload_pages: u64,
        trail_guard_pages: u64,
    ) -> Result<Self, KvaGuardError> {
        let page = PAGE_SIZE as u64;
        if lead_guard_pages < MIN_LEAD_GUARD_PAGES || trail_guard_pages < MIN_TRAIL_GUARD_PAGES {
            return Err(KvaGuardError::MissingGuardPage);
        }
        if payload_pages == 0 || !base.is_multiple_of(page) {
            return Err(KvaGuardError::InvalidAlignmentOrSize);
        }
        let Some(lead_guard_bytes) = lead_guard_pages.checked_mul(page) else {
            return Err(KvaGuardError::Overflow);
        };
        let Some(payload_bytes) = payload_pages.checked_mul(page) else {
            return Err(KvaGuardError::Overflow);
        };
        let Some(trail_guard_bytes) = trail_guard_pages.checked_mul(page) else {
            return Err(KvaGuardError::Overflow);
        };
        let Some(after_lead) = base.checked_add(lead_guard_bytes) else {
            return Err(KvaGuardError::Overflow);
        };
        let Some(after_payload) = after_lead.checked_add(payload_bytes) else {
            return Err(KvaGuardError::Overflow);
        };
        let Some(total_end) = after_payload.checked_add(trail_guard_bytes) else {
            return Err(KvaGuardError::Overflow);
        };
        let total_size = total_end - base;
        if !arch.is_canonical(base) || !arch.is_canonical(total_end - 1) {
            return Err(KvaGuardError::NonCanonical);
        }
        if overlaps_removed_direct_map(arch, base, total_size) {
            return Err(KvaGuardError::StaticDirectMapForbidden);
        }
        Ok(Self {
            kind,
            arch,
            base,
            lead_guard_bytes,
            payload_bytes,
            trail_guard_bytes,
        })
    }

    /// Start address of the mapped payload.
    #[must_use]
    pub const fn payload_start(&self) -> u64 {
        self.base + self.lead_guard_bytes
    }

    /// Exclusive end address of the mapped payload.
    #[must_use]
    pub const fn payload_end(&self) -> u64 {
        self.base + self.lead_guard_bytes + self.payload_bytes
    }

    /// Total guarded byte span including both guard regions.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.lead_guard_bytes + self.payload_bytes + self.trail_guard_bytes
    }

    /// Exclusive end address of the trailing guard region.
    #[must_use]
    pub const fn total_end(&self) -> u64 {
        self.base + self.total_bytes()
    }

    /// Classifies memory access `[va, va + size)` against guard boundaries.
    /// Guard faults take precedence over payload overlap so straddling accesses
    /// fail closed.
    #[must_use]
    pub const fn classify_access(&self, va: u64, size: u64) -> GuardCheckResult {
        if size == 0 {
            return GuardCheckResult::Outside;
        }
        let Some(end) = va.checked_add(size) else {
            return GuardCheckResult::Outside;
        };
        let p_start = self.payload_start();
        let p_end = self.payload_end();
        let t_end = self.total_end();
        if ranges_overlap(va, end, self.base, p_start) {
            GuardCheckResult::LeadGuardFault
        } else if ranges_overlap(va, end, p_end, t_end) {
            GuardCheckResult::TrailGuardFault
        } else if va >= p_start && end <= p_end {
            GuardCheckResult::PayloadAccess
        } else {
            GuardCheckResult::Outside
        }
    }

    /// Returns `true` when two guarded regions (including guards) are disjoint.
    #[must_use]
    pub const fn is_disjoint_from(&self, other: &Self) -> bool {
        !ranges_overlap(self.base, self.total_end(), other.base, other.total_end())
    }
}

/// Capstone coordinator pairing randomized KVA cutover locking with
/// [`DynamicMapReserve`] slot allocation and static direct-map lockout.
pub struct RandKvaGuardState<const N: usize> {
    arch: KvaArch,
    cutover_state: AtomicU64,
    reserve: DynamicMapReserve<N>,
}

impl<const N: usize> RandKvaGuardState<N> {
    /// Creates a new coordinator in early-boot mode (`const` outside Loom builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(arch: KvaArch) -> Self {
        Self {
            arch,
            cutover_state: AtomicU64::new(CUTOVER_EARLY_BOOT),
            reserve: DynamicMapReserve::new(),
        }
    }

    /// Creates a new coordinator in early-boot mode under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(arch: KvaArch) -> Self {
        Self {
            arch,
            cutover_state: AtomicU64::new(CUTOVER_EARLY_BOOT),
            reserve: DynamicMapReserve::new(),
        }
    }

    /// Returns target architecture.
    #[must_use]
    pub const fn arch(&self) -> KvaArch {
        self.arch
    }

    /// Atomically transitions early-boot -> randomized KVA active (one-way, idempotent).
    /// Returns `true` if this call performed the cutover transition.
    pub fn complete_cutover(&self) -> bool {
        self.cutover_state
            .compare_exchange(
                CUTOVER_EARLY_BOOT,
                CUTOVER_RAND_KVA_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Returns `true` once randomized KVA cutover has completed.
    #[must_use]
    pub fn is_cutover_complete(&self) -> bool {
        self.cutover_state.load(Ordering::Acquire) == CUTOVER_RAND_KVA_ACTIVE
    }

    /// Always returns `false` when `[va, va + size)` overlaps the removed static
    /// direct-map window for this architecture.
    #[must_use]
    pub const fn static_direct_map_access_allowed(&self, va: u64, size: u64) -> bool {
        !overlaps_removed_direct_map(self.arch, va, size)
    }

    /// Reserves a guarded dynamic direct-map slot enforcing `W^X`, page alignment,
    /// and mandatory leading/trailing guard pages.
    pub fn reserve_guarded_dynamic_page(
        &self,
        pa: u64,
        perms: u8,
        lead_guard_pages: u64,
        trail_guard_pages: u64,
    ) -> Result<MapSlotHandle, KvaGuardError> {
        if lead_guard_pages < MIN_LEAD_GUARD_PAGES || trail_guard_pages < MIN_TRAIL_GUARD_PAGES {
            return Err(KvaGuardError::MissingGuardPage);
        }
        if !map_perms_valid(perms) {
            return Err(KvaGuardError::Reserve(ReserveError::InvalidPermissions));
        }
        Ok(self.reserve.reserve_and_map(pa, perms)?)
    }

    /// Releases a previously reserved dynamic direct-map slot.
    pub fn release_dynamic_page(&self, handle: MapSlotHandle) -> Result<u64, KvaGuardError> {
        Ok(self.reserve.release(handle)?)
    }

    /// Returns the number of active dynamic direct-map reserve slots.
    #[must_use]
    pub fn active_dynamic_slots(&self) -> usize {
        self.reserve.active_count()
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_entropy_window_yields_in_bounds_slot_count() {
        let window_pages: u64 = kani::any();
        let guarded_pages: u64 = kani::any();
        let align_shift: u32 = kani::any::<u32>() & 7;
        let page = PAGE_SIZE as u64;
        if window_pages <= 65_536 && guarded_pages <= 65_536 {
            let align = page << align_shift;
            if let Ok((slots, bits)) =
                entropy_bits_for_window(window_pages * page, guarded_pages * page, align)
            {
                assert!(slots >= 1);
                assert!(bits <= 63);
                assert!((1u64 << bits) <= slots);
            }
        }
    }

    #[kani::proof]
    fn kani_guarded_region_never_classifies_guard_as_payload() {
        let base = 0xffff_c900_0000_0000u64;
        let lead_pages: u64 = 1;
        let payload_pages: u64 = 2;
        let trail_pages: u64 = 1;
        let region = GuardedRegion::new(
            KvaRegionKind::KernelStack,
            KvaArch::X86_64,
            base,
            lead_pages,
            payload_pages,
            trail_pages,
        )
        .unwrap();
        let offset: u64 = kani::any();
        if offset < region.total_bytes() {
            let va = base + offset;
            let res = region.classify_access(va, 1);
            if va < region.payload_start() {
                assert!(res == GuardCheckResult::LeadGuardFault);
            } else if va >= region.payload_end() {
                assert!(res == GuardCheckResult::TrailGuardFault);
            } else {
                assert!(res == GuardCheckResult::PayloadAccess);
            }
        }
    }

    #[kani::proof]
    fn kani_removed_direct_map_always_denied() {
        let offset: u64 = kani::any();
        let size: u64 = kani::any();
        if size > 0 && size <= 16 * 4096 && offset < X86_64_REMOVED_DIRECT_MAP_SIZE {
            let va = X86_64_REMOVED_DIRECT_MAP_BASE + offset;
            assert!(overlaps_removed_direct_map(KvaArch::X86_64, va, size));
            assert!(
                GuardedRegion::new(KvaRegionKind::KernelHeap, KvaArch::X86_64, va, 1, 1, 1)
                    .is_err()
            );
        }
    }

    #[kani::proof]
    fn kani_randomized_base_stays_inside_window_and_aligned() {
        let seed: u64 = kani::any();
        let window_base = 0xffff_d000_0000_0000u64;
        let window_bytes = 0x1000_0000u64; // 256 MiB -> 65536 - 4 slots (15..16 bits)
        let guarded_size = 4 * 4096u64;
        let align = 4096u64;
        let res = compute_randomized_base(
            KvaArch::X86_64,
            window_base,
            window_bytes,
            guarded_size,
            align,
            15,
            seed,
        );
        let base = res.unwrap();
        assert!(base >= window_base);
        assert!(base + guarded_size <= window_base + window_bytes);
        assert!(base.is_multiple_of(align));
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::direct_map_reserve::{MAP_PERM_EXEC, MAP_PERM_READ, MAP_PERM_WRITE};

    #[test]
    fn randomized_kva_base_enforces_entropy_canonicality_and_exclusion() {
        let window_base = 0xffff_d000_0000_0000u64;
        let window_bytes = 512 * 1024 * 1024u64; // 512 MiB
        let guarded_size = 4 * PAGE_SIZE as u64;
        let (slots, bits) =
            entropy_bits_for_window(window_bytes, guarded_size, PAGE_SIZE as u64).unwrap();
        assert!(slots > 65_536);
        assert!(bits >= MIN_KVA_ENTROPY_BITS);

        let b1 = compute_randomized_base(
            KvaArch::X86_64,
            window_base,
            window_bytes,
            guarded_size,
            PAGE_SIZE as u64,
            MIN_KVA_ENTROPY_BITS,
            0x1234_5678,
        )
        .unwrap();
        let b2 = compute_randomized_base(
            KvaArch::X86_64,
            window_base,
            window_bytes,
            guarded_size,
            PAGE_SIZE as u64,
            MIN_KVA_ENTROPY_BITS,
            0xdead_beef,
        )
        .unwrap();
        assert_ne!(b1, b2);
        assert!(b1.is_multiple_of(PAGE_SIZE as u64));
        assert!(b1 >= window_base && b1 + guarded_size <= window_base + window_bytes);

        // Reject zero-sized windows without underflowing `window_end - 1`.
        assert_eq!(
            compute_randomized_base(
                KvaArch::X86_64,
                0,
                0,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                1,
            ),
            Err(KvaGuardError::InvalidAlignmentOrSize)
        );
        assert_eq!(
            compute_randomized_base(
                KvaArch::X86_64,
                window_base,
                0,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                1,
            ),
            Err(KvaGuardError::InvalidAlignmentOrSize)
        );
        // Reject insufficient entropy.
        assert_eq!(
            compute_randomized_base(
                KvaArch::X86_64,
                window_base,
                16 * PAGE_SIZE as u64,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                1,
            ),
            Err(KvaGuardError::InsufficientEntropy)
        );
        // Reject removed static direct-map windows on both architectures.
        assert_eq!(
            compute_randomized_base(
                KvaArch::X86_64,
                X86_64_REMOVED_DIRECT_MAP_BASE,
                window_bytes,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                1,
            ),
            Err(KvaGuardError::StaticDirectMapForbidden)
        );
        assert_eq!(
            compute_randomized_base(
                KvaArch::Arm64,
                ARM64_REMOVED_DIRECT_MAP_BASE,
                window_bytes,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                1,
            ),
            Err(KvaGuardError::StaticDirectMapForbidden)
        );
        // Valid arm64 TTBR1 window above removed direct map succeeds.
        assert!(
            compute_randomized_base(
                KvaArch::Arm64,
                0xffff_8000_0000_0000,
                window_bytes,
                guarded_size,
                PAGE_SIZE as u64,
                MIN_KVA_ENTROPY_BITS,
                7,
            )
            .is_ok()
        );
    }

    #[test]
    fn guarded_regions_enforce_boundaries_and_straddle_faults() {
        let base = 0xffff_c900_0000_0000u64;
        assert_eq!(
            GuardedRegion::new(KvaRegionKind::KernelStack, KvaArch::X86_64, base, 0, 2, 1),
            Err(KvaGuardError::MissingGuardPage)
        );
        let stack =
            GuardedRegion::new(KvaRegionKind::KernelStack, KvaArch::X86_64, base, 1, 2, 1).unwrap();
        let heap = GuardedRegion::new(
            KvaRegionKind::KernelHeap,
            KvaArch::X86_64,
            stack.total_end(),
            1,
            4,
            1,
        )
        .unwrap();
        assert!(stack.is_disjoint_from(&heap));
        assert_eq!(
            stack.classify_access(base, 8),
            GuardCheckResult::LeadGuardFault
        );
        assert_eq!(
            stack.classify_access(stack.payload_start() - 4, 8),
            GuardCheckResult::LeadGuardFault
        );
        assert_eq!(
            stack.classify_access(stack.payload_start(), 16),
            GuardCheckResult::PayloadAccess
        );
        assert_eq!(
            stack.classify_access(stack.payload_end() - 4, 8),
            GuardCheckResult::TrailGuardFault
        );
        assert_eq!(
            stack.classify_access(stack.total_end(), 8),
            GuardCheckResult::Outside
        );
    }

    #[test]
    fn cutover_state_locks_permanently_and_wires_dynamic_reserve() {
        let state: RandKvaGuardState<2> = RandKvaGuardState::new(KvaArch::X86_64);
        assert!(!state.is_cutover_complete());
        assert!(!state.static_direct_map_access_allowed(X86_64_REMOVED_DIRECT_MAP_BASE, 4096));
        assert!(state.static_direct_map_access_allowed(0xffff_d000_0000_0000, 4096));
        assert_eq!(
            state.reserve_guarded_dynamic_page(0x1000, MAP_PERM_WRITE | MAP_PERM_EXEC, 1, 1),
            Err(KvaGuardError::Reserve(ReserveError::InvalidPermissions))
        );
        assert_eq!(
            state.reserve_guarded_dynamic_page(0x1000, MAP_PERM_READ, 0, 1),
            Err(KvaGuardError::MissingGuardPage)
        );
        let h = state
            .reserve_guarded_dynamic_page(0x2000, MAP_PERM_READ | MAP_PERM_WRITE, 1, 1)
            .unwrap();
        assert_eq!(state.active_dynamic_slots(), 1);
        assert!(state.complete_cutover());
        assert!(!state.complete_cutover());
        assert!(state.is_cutover_complete());
        assert_eq!(state.release_dynamic_page(h), Ok(0x2000));
        assert_eq!(state.active_dynamic_slots(), 0);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use crate::direct_map_reserve::MAP_PERM_READ;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_cutover_is_single_winner_and_monotonic() {
        loom::model(|| {
            let state = Arc::new(RandKvaGuardState::<1>::new(KvaArch::X86_64));
            let s1 = Arc::clone(&state);
            let s2 = Arc::clone(&state);
            let t1 = thread::spawn(move || s1.complete_cutover());
            let t2 = thread::spawn(move || s2.complete_cutover());
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
            assert!(state.is_cutover_complete());
        });
    }

    #[test]
    fn loom_guarded_dynamic_reserve_exclusive_slot() {
        loom::model(|| {
            let state = Arc::new(RandKvaGuardState::<1>::new(KvaArch::Arm64));
            let s1 = Arc::clone(&state);
            let s2 = Arc::clone(&state);
            let t1 =
                thread::spawn(move || s1.reserve_guarded_dynamic_page(0x1000, MAP_PERM_READ, 1, 1));
            let t2 =
                thread::spawn(move || s2.reserve_guarded_dynamic_page(0x2000, MAP_PERM_READ, 1, 1));
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_ok(), r2.is_ok());
            assert_eq!(state.active_dynamic_slots(), 1);
            let winner = r1.or(r2).unwrap();
            assert!(state.release_dynamic_page(winner).is_ok());
            assert_eq!(state.active_dynamic_slots(), 0);
        });
    }
}
