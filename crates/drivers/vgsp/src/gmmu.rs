//! Shadowed per-VM GMMU PDE/PTE validation and BAR0/BAR1 trap-and-emulate
//! aperture remapping (`DAB-1831`, Milestone M40.2).

use crate::VgspError;
use crate::vram::{VramSlice, VramSliceState};

/// Standard GMMU 4 KiB page size in bytes.
pub const GMMU_PAGE_BYTES: u64 = 4_096;
/// Large GMMU 2 MiB page size in bytes.
pub const GMMU_LARGE_PAGE_BYTES: u64 = 2_097_152;
/// Guest-allowed GMMU PTE flag: page present.
pub const GMMU_PTE_PRESENT: u64 = 1;
/// Guest-allowed GMMU PTE flag: page writable.
pub const GMMU_PTE_WRITABLE: u64 = 2;
/// Mask of all GMMU PTE flags permitted on guest-submitted mappings.
pub const GMMU_PTE_VALID_FLAGS: u64 = 3;
/// Virtualized BAR0 register window accessible to guests (first 1 MiB).
pub const BAR0_MAX_GUEST_OFFSET: u64 = 1_048_576;
/// Read-only BAR0 identification/capability prefix (256 bytes).
pub const BAR0_READONLY_END: u64 = 256;

/// Shadowed per-VM GMMU page-table entry awaiting hypervisor validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmmuPte {
    /// Guest virtual address mapped by this entry.
    pub gva: u64,
    /// Requested backing physical address (must reside inside tenant's VRAM slice).
    pub target_pa: u64,
    /// Page mapping size (`4 KiB` or `2 MiB`).
    pub size_bytes: u64,
    /// Guest-supplied PTE flags (only [`GMMU_PTE_VALID_FLAGS`] permitted).
    pub flags: u64,
}

/// Validates a shadowed per-VM GMMU entry strictly against the tenant's active VRAM slice.
///
/// Rejects unscrubbed/unallocated slices, privileged/unknown flags, unaligned
/// addresses, non-standard page sizes, overflow, and any physical address outside
/// `[slice.base_pa, slice.base_pa + slice.size_bytes)`.
pub const fn validate_gmmu_pte(pte: GmmuPte, slice: &VramSlice) -> Result<(), VgspError> {
    if !matches!(slice.state, VramSliceState::Allocated) {
        return Err(VgspError::VramSliceNotReady);
    }
    if (pte.flags & !GMMU_PTE_VALID_FLAGS) != 0 {
        return Err(VgspError::InvalidGmmuPte);
    }
    if pte.size_bytes != GMMU_PAGE_BYTES && pte.size_bytes != GMMU_LARGE_PAGE_BYTES {
        return Err(VgspError::InvalidGmmuPte);
    }
    let align_mask = pte.size_bytes - 1;
    if (pte.gva & align_mask) != 0 || (pte.target_pa & align_mask) != 0 {
        return Err(VgspError::InvalidGmmuPte);
    }
    let Some(target_end) = pte.target_pa.checked_add(pte.size_bytes) else {
        return Err(VgspError::ArithmeticOverflow);
    };
    let Some(slice_end) = slice.base_pa.checked_add(slice.size_bytes) else {
        return Err(VgspError::ArithmeticOverflow);
    };
    if pte.target_pa < slice.base_pa || target_end > slice_end {
        return Err(VgspError::GmmuOutOfSlice);
    }
    Ok(())
}

/// Confines a trapped guest BAR0 register access strictly to virtualized offsets.
pub const fn validate_bar0_access(
    offset: u64,
    width: u64,
    is_write: bool,
) -> Result<u64, VgspError> {
    if width != 4 && width != 8 {
        return Err(VgspError::BarTrapDenied);
    }
    if (offset & (width - 1)) != 0 {
        return Err(VgspError::BarTrapDenied);
    }
    let Some(end) = offset.checked_add(width) else {
        return Err(VgspError::ArithmeticOverflow);
    };
    if end > BAR0_MAX_GUEST_OFFSET {
        return Err(VgspError::BarTrapDenied);
    }
    if is_write && offset < BAR0_READONLY_END {
        return Err(VgspError::BarTrapDenied);
    }
    Ok(offset)
}

/// Remaps a guest BAR1 VRAM aperture access strictly within the tenant's active slice.
pub const fn translate_bar1_access(
    offset: u64,
    width: u64,
    slice: &VramSlice,
) -> Result<u64, VgspError> {
    if !matches!(slice.state, VramSliceState::Allocated) {
        return Err(VgspError::VramSliceNotReady);
    }
    if width != 1 && width != 2 && width != 4 && width != 8 {
        return Err(VgspError::BarTrapDenied);
    }
    if (offset & (width - 1)) != 0 {
        return Err(VgspError::BarTrapDenied);
    }
    let Some(end) = offset.checked_add(width) else {
        return Err(VgspError::ArithmeticOverflow);
    };
    if end > slice.size_bytes {
        return Err(VgspError::GmmuOutOfSlice);
    }
    match slice.base_pa.checked_add(offset) {
        Some(pa) => Ok(pa),
        None => Err(VgspError::ArithmeticOverflow),
    }
}
