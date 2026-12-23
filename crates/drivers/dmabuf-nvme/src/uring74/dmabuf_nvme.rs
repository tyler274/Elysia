// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Registered `DMA-BUF` <-> NVMe P2P scatter-gather alignment, non-overlap, and
//! IOMMU aperture verifier.

/// Minimum NVMe PRP/SGL alignment boundary (4 KiB).
pub const NVME_PAGE_SIZE: u64 = 4096;
/// Maximum NVMe single-command P2P transfer bytes (2 MiB).
pub const MAX_NVME_P2P_BYTES: u64 = 2 * 1024 * 1024;

/// Half-open IOMMU DMA aperture `[base, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuAperture {
    pub base: u64,
    pub end: u64,
}

impl IommuAperture {
    /// Returns `true` when `[addr, addr + len)` fits completely inside the aperture.
    #[must_use]
    pub const fn contains_range(self, addr: u64, len: u64) -> bool {
        if self.base >= self.end || len == 0 {
            return false;
        }
        let Some(seg_end) = addr.checked_add(len) else {
            return false;
        };
        addr >= self.base && seg_end <= self.end
    }
}

/// One registered `DMA-BUF` scatter-gather segment exposed to NVMe P2P DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pSegment {
    pub iova: u64,
    pub len: u64,
    pub buf_id: u32,
}

impl P2pSegment {
    /// Returns `true` when `self` and `other` overlap as half-open IOVA intervals.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        let Some(self_end) = self.iova.checked_add(self.len) else {
            return true;
        };
        let Some(other_end) = other.iova.checked_add(other.len) else {
            return true;
        };
        self.iova < other_end && other.iova < self_end
    }
}

/// Validation failures returned by [`validate_nvme_p2p_sg`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaBufP2pError {
    EmptyScatterGather,
    ZeroLengthSegment,
    UnalignedSegment,
    AddressOverflow,
    OutsideIommuAperture,
    OverlappingSegments,
    TransferTooLarge,
}

/// Summary of a validated zero-copy NVMe P2P scatter-gather plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeP2pPlan {
    pub segment_count: usize,
    pub total_bytes: u64,
    pub dma_pages: u64,
}

/// Validates a slice of registered `DMA-BUF` segments for zero-copy NVMe P2P submission.
pub fn validate_nvme_p2p_sg(
    segments: &[P2pSegment],
    aperture: IommuAperture,
    align: u64,
) -> Result<NvmeP2pPlan, DmaBufP2pError> {
    if segments.is_empty() {
        return Err(DmaBufP2pError::EmptyScatterGather);
    }
    let eff_align = if align >= NVME_PAGE_SIZE && align.is_power_of_two() {
        align
    } else {
        NVME_PAGE_SIZE
    };

    let mut total_bytes = 0u64;
    for (i, &seg) in segments.iter().enumerate() {
        if seg.len == 0 {
            return Err(DmaBufP2pError::ZeroLengthSegment);
        }
        if seg.iova.checked_add(seg.len).is_none() {
            return Err(DmaBufP2pError::AddressOverflow);
        }
        if !seg.iova.is_multiple_of(eff_align) || !seg.len.is_multiple_of(eff_align) {
            return Err(DmaBufP2pError::UnalignedSegment);
        }
        if !aperture.contains_range(seg.iova, seg.len) {
            return Err(DmaBufP2pError::OutsideIommuAperture);
        }
        for &prev in &segments[..i] {
            if prev.overlaps(seg) {
                return Err(DmaBufP2pError::OverlappingSegments);
            }
        }
        total_bytes = total_bytes
            .checked_add(seg.len)
            .ok_or(DmaBufP2pError::TransferTooLarge)?;
        if total_bytes > MAX_NVME_P2P_BYTES {
            return Err(DmaBufP2pError::TransferTooLarge);
        }
    }

    Ok(NvmeP2pPlan {
        segment_count: segments.len(),
        total_bytes,
        dma_pages: total_bytes / NVME_PAGE_SIZE,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn validates_disjoint_aligned_p2p_segments_and_rejects_violations() {
        let ap = IommuAperture {
            base: 0x1000_0000,
            end: 0x2000_0000,
        };
        let segs = [
            P2pSegment {
                iova: 0x1000_0000,
                len: 0x4000,
                buf_id: 1,
            },
            P2pSegment {
                iova: 0x1000_8000,
                len: 0x2000,
                buf_id: 2,
            },
        ];
        let plan = validate_nvme_p2p_sg(&segs, ap, NVME_PAGE_SIZE).unwrap();
        assert_eq!(plan.segment_count, 2);
        assert_eq!(plan.total_bytes, 0x6000);
        assert_eq!(plan.dma_pages, 6);

        let overlap = [
            segs[0],
            P2pSegment {
                iova: 0x1000_2000,
                len: 0x4000,
                buf_id: 3,
            },
        ];
        assert_eq!(
            validate_nvme_p2p_sg(&overlap, ap, NVME_PAGE_SIZE),
            Err(DmaBufP2pError::OverlappingSegments)
        );
        let oob = [P2pSegment {
            iova: 0x1FFF_F000,
            len: 0x4000,
            buf_id: 4,
        }];
        assert_eq!(
            validate_nvme_p2p_sg(&oob, ap, NVME_PAGE_SIZE),
            Err(DmaBufP2pError::OutsideIommuAperture)
        );
    }
}
