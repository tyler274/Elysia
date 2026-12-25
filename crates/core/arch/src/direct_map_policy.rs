//! Static direct-map advertisement removal policy for `x86_64` and `arm64`
//! (`DAB-298`).
//!
//! New kernel virtual address allocators and early-boot accounting consult
//! [`DirectMapPolicy`] instead of assuming a static linear physical mapping
//! covering all RAM. Legacy `PAGE_OFFSET` bases remain documented constants
//! solely for overlap detection and rejection checks when static direct-map
//! advertisement is disabled.

#![forbid(unsafe_code)]

use crate::paging_arch::{BASE_PAGE_SIZE, is_canonical_va_bits};

/// Compile-time policy flag declaring static direct-map advertisement removed.
pub const DIRECT_MAP_ADVERTISED: bool = false;

/// Legacy x86_64 linear direct-map base (`PML4` index 273) used for rejection checks.
pub const X86_64_LEGACY_DIRECT_MAP_BASE: u64 = 0xffff_8880_0000_0000;

/// Legacy x86_64 linear direct-map window size (`64 TiB`).
pub const X86_64_LEGACY_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;

/// Legacy arm64 linear direct-map base (`TTBR1` start) used for rejection checks.
pub const ARM64_LEGACY_DIRECT_MAP_BASE: u64 = 0xffff_0000_0000_0000;

/// Legacy arm64 linear direct-map window size (`64 TiB`).
pub const ARM64_LEGACY_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;

/// Target architecture for direct-map policy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectMapArch {
    /// 64-bit x86 (`48`-bit canonical VA).
    X86_64,
    /// 64-bit ARM (`48`-bit canonical VA).
    Arm64,
}

impl DirectMapArch {
    /// Legacy static direct-map `(base, size)` pair reserved for rejection checks.
    #[must_use]
    pub const fn legacy_window(self) -> (u64, u64) {
        match self {
            Self::X86_64 => (X86_64_LEGACY_DIRECT_MAP_BASE, X86_64_LEGACY_DIRECT_MAP_SIZE),
            Self::Arm64 => (ARM64_LEGACY_DIRECT_MAP_BASE, ARM64_LEGACY_DIRECT_MAP_SIZE),
        }
    }
}

/// Direct-map advertisement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectMapAdvertisement {
    /// Static linear direct-map advertisement is removed; dynamic map slots must be used.
    StaticRemoved,
    /// Transitional compatibility window (only permitted for legacy early bring-up).
    LegacyLinear {
        /// Base virtual address of the linear mapping window.
        base: u64,
        /// Byte length of the linear mapping window.
        size: u64,
    },
}

/// Errors returned when validating a virtual range against [`DirectMapPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectMapPolicyError {
    /// Size is zero or virtual/size is not 4 KiB page-aligned.
    UnalignedOrEmpty,
    /// `va + size` overflowed `u64`.
    Overflow,
    /// Range fails 48-bit canonical virtual address rules.
    NonCanonical,
    /// Range overlaps the removed static direct-map advertisement window.
    StaticDirectMapForbidden,
}

/// Per-architecture policy governing static direct-map advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectMapPolicy {
    /// Target architecture.
    pub arch: DirectMapArch,
    /// Advertisement mode (`StaticRemoved` by default).
    pub mode: DirectMapAdvertisement,
}

impl DirectMapPolicy {
    /// Default hardened policy for `x86_64` with static direct-map removed.
    #[must_use]
    pub const fn x86_64_no_direct_map() -> Self {
        Self {
            arch: DirectMapArch::X86_64,
            mode: DirectMapAdvertisement::StaticRemoved,
        }
    }

    /// Default hardened policy for `arm64` with static direct-map removed.
    #[must_use]
    pub const fn arm64_no_direct_map() -> Self {
        Self {
            arch: DirectMapArch::Arm64,
            mode: DirectMapAdvertisement::StaticRemoved,
        }
    }

    /// Returns `true` only when a caller explicitly opted into legacy linear advertisement.
    #[must_use]
    pub const fn allows_static_linear_map(&self) -> bool {
        matches!(self.mode, DirectMapAdvertisement::LegacyLinear { .. })
    }

    /// Validates that `[va, va + size)` is page-aligned, canonical, overflow-free,
    /// and does not rely on a removed static direct-map window.
    pub const fn validate_kva_region(
        &self,
        va: u64,
        size: u64,
    ) -> Result<(), DirectMapPolicyError> {
        let mask = (BASE_PAGE_SIZE as u64) - 1;
        if size == 0 || (va & mask) != 0 || (size & mask) != 0 {
            return Err(DirectMapPolicyError::UnalignedOrEmpty);
        }
        let end = match va.checked_add(size) {
            Some(e) => e,
            None => return Err(DirectMapPolicyError::Overflow),
        };
        if !is_canonical_for_arch(self.arch, va) || !is_canonical_for_arch(self.arch, end - 1) {
            return Err(DirectMapPolicyError::NonCanonical);
        }
        if matches!(self.mode, DirectMapAdvertisement::StaticRemoved) {
            let (dm_base, dm_size) = self.arch.legacy_window();
            let dm_end = match dm_base.checked_add(dm_size) {
                Some(e) => e,
                None => return Err(DirectMapPolicyError::Overflow),
            };
            if ranges_overlap(va, end, dm_base, dm_end) {
                return Err(DirectMapPolicyError::StaticDirectMapForbidden);
            }
        }
        Ok(())
    }
}

/// Checks whether `va` satisfies the 48-bit architectural canonicality rules for `arch`.
///
/// `x86_64` requires sign-extension from bit 47 (`is_canonical_va_bits(va, 48)`),
/// while `arm64` (`T0SZ = T1SZ = 16`) splits on bits `63..48`: `0x0000` (`TTBR0`)
/// or `0xffff` (`TTBR1`, starting at `0xffff_0000_0000_0000`).
#[inline]
const fn is_canonical_for_arch(arch: DirectMapArch, va: u64) -> bool {
    match arch {
        DirectMapArch::X86_64 => is_canonical_va_bits(va, 48),
        DirectMapArch::Arm64 => {
            let top = va >> 48;
            top == 0x0000 || top == 0xffff
        }
    }
}

/// Returns `true` when half-open intervals `[a_start, a_end)` and `[b_start, b_end)` overlap.
#[must_use]
pub const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_direct_map_is_not_advertised_by_default() {
        const { assert!(!DIRECT_MAP_ADVERTISED) };
        let x86 = DirectMapPolicy::x86_64_no_direct_map();
        let arm = DirectMapPolicy::arm64_no_direct_map();
        assert!(!x86.allows_static_linear_map());
        assert!(!arm.allows_static_linear_map());
    }

    #[test]
    fn rejects_legacy_direct_map_and_accepts_dynamic_kva() {
        let x86 = DirectMapPolicy::x86_64_no_direct_map();
        assert_eq!(
            x86.validate_kva_region(X86_64_LEGACY_DIRECT_MAP_BASE, 4096),
            Err(DirectMapPolicyError::StaticDirectMapForbidden)
        );
        // Dynamic KVA region above the removed legacy window is permitted.
        assert_eq!(x86.validate_kva_region(0xffff_c900_0000_0000, 8192), Ok(()));

        let arm = DirectMapPolicy::arm64_no_direct_map();
        assert_eq!(
            arm.validate_kva_region(ARM64_LEGACY_DIRECT_MAP_BASE, 4096),
            Err(DirectMapPolicyError::StaticDirectMapForbidden)
        );
        assert_eq!(arm.validate_kva_region(0xffff_8000_0000_0000, 4096), Ok(()));
    }

    #[test]
    fn rejects_unaligned_zero_overflow_and_non_canonical() {
        let x86 = DirectMapPolicy::x86_64_no_direct_map();
        assert_eq!(
            x86.validate_kva_region(0xffff_c900_0000_0000, 0),
            Err(DirectMapPolicyError::UnalignedOrEmpty)
        );
        assert_eq!(
            x86.validate_kva_region(0xffff_c900_0000_0001, 4096),
            Err(DirectMapPolicyError::UnalignedOrEmpty)
        );
        assert_eq!(
            x86.validate_kva_region(u64::MAX - 4095, 8192),
            Err(DirectMapPolicyError::Overflow)
        );
        assert_eq!(
            x86.validate_kva_region(0x0001_0000_0000_0000, 4096),
            Err(DirectMapPolicyError::NonCanonical)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_x86_64_direct_map_policy_rejects_legacy_base() {
        let pages: u64 = kani::any();
        if pages > 0 && pages <= 16 {
            let policy = DirectMapPolicy::x86_64_no_direct_map();
            assert_eq!(
                policy.validate_kva_region(X86_64_LEGACY_DIRECT_MAP_BASE, pages * 4096),
                Err(DirectMapPolicyError::StaticDirectMapForbidden)
            );
        }
    }

    #[kani::proof]
    fn kani_arm64_direct_map_policy_rejects_legacy_base() {
        let pages: u64 = kani::any();
        if pages > 0 && pages <= 16 {
            let policy = DirectMapPolicy::arm64_no_direct_map();
            assert_eq!(
                policy.validate_kva_region(ARM64_LEGACY_DIRECT_MAP_BASE, pages * 4096),
                Err(DirectMapPolicyError::StaticDirectMapForbidden)
            );
        }
    }

    #[kani::proof]
    fn kani_direct_map_overlap_symmetric() {
        let a_s: u64 = kani::any();
        let a_e: u64 = kani::any();
        let b_s: u64 = kani::any();
        let b_e: u64 = kani::any();
        assert_eq!(
            ranges_overlap(a_s, a_e, b_s, b_e),
            ranges_overlap(b_s, b_e, a_s, a_e)
        );
    }
}
