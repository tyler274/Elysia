//! Pure-safe IOMMU and DMA physical-window isolation guards (`DAB-1356`, `DAB-1213`).

/// Rejects null, 32-bit/64-bit all-ones poison addresses, overflow, out-of-range
/// physical addresses, and overlaps against a protected kernel/IOMMU region.
#[must_use]
pub const fn check_iommu_dma_window(
    dma_base: u64,
    dma_len: u64,
    max_pa: u64,
    protected_base: u64,
    protected_len: u64,
) -> bool {
    if dma_base == 0
        || dma_base == 0xFFFF_FFFF
        || dma_base == 0xFFFF_FFFF_FFFF_FFFF
        || dma_len == 0
        || max_pa == 0
    {
        return false;
    }
    let Some(dma_end) = dma_base.checked_add(dma_len) else {
        return false;
    };
    if dma_end > max_pa {
        return false;
    }
    if protected_len == 0 {
        return true;
    }
    let Some(prot_end) = protected_base.checked_add(protected_len) else {
        return false;
    };
    dma_end <= protected_base || prot_end <= dma_base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iommu_dma_window_rejects_poison_overflow_and_overlap() {
        assert!(check_iommu_dma_window(
            0x0200_0000,
            0x1000,
            0x1000_0000,
            0x0100_0000,
            0x0010_0000
        ));
        assert!(!check_iommu_dma_window(
            0,
            0x1000,
            0x1000_0000,
            0x0100_0000,
            0x0010_0000
        ));
        assert!(!check_iommu_dma_window(
            0xFFFF_FFFF,
            0x1000,
            u64::MAX,
            0x0100_0000,
            0x0010_0000
        ));
        assert!(!check_iommu_dma_window(
            u64::MAX - 8,
            32,
            u64::MAX,
            0x0100_0000,
            0x0010_0000
        ));
        assert!(!check_iommu_dma_window(
            0x0108_0000,
            0x1000,
            0x1000_0000,
            0x0100_0000,
            0x0010_0000
        ));
        assert!(!check_iommu_dma_window(
            0x0200_0000,
            0x1000,
            0x1000_0000,
            u64::MAX - 8,
            32
        ));
    }
}
