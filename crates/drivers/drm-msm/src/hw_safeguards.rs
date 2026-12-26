//! Faulty and malicious hardware safeguards for Qualcomm Adreno (`drm-msm`)
//! (`DAB-1278`, `DAB-1213`).

use crate::MsmError;

/// PCIe/MMIO 32-bit all-ones poison read.
pub const MSM_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe/MMIO 64-bit all-ones poison read.
pub const MSM_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Hard ceiling on bounded Adreno fence polling iterations.
pub const MSM_MAX_FENCE_POLL_ITERS: u32 = 1024;
/// Maximum permitted GMU firmware/HFI descriptor size (8 MiB).
pub const MSM_MAX_GMU_FW_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum permitted single GEM BO allocation size (8 GiB).
pub const MSM_MAX_BO_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Required 4 KiB page alignment for GMU HFI/IOVA apertures.
pub const MSM_PAGE_ALIGN: u64 = 4096;

/// Rejects an all-ones 32-bit MMIO poison read.
pub const fn check_msm_mmio_u32(val: u32) -> Result<u32, MsmError> {
    if val == MSM_MMIO_POISON_U32 {
        Err(MsmError::HfiError)
    } else {
        Ok(val)
    }
}

/// Rejects an all-ones 64-bit MMIO poison read.
pub const fn check_msm_mmio_u64(val: u64) -> Result<u64, MsmError> {
    if val == MSM_MMIO_POISON_U64 {
        Err(MsmError::HfiError)
    } else {
        Ok(val)
    }
}

/// Validates a GEM BO size from `width_bytes * height` rounded up to `align`.
pub const fn validate_msm_bo_size(
    width_bytes: u64,
    height: u64,
    align: u64,
) -> Result<u64, MsmError> {
    if width_bytes == 0 || height == 0 || align == 0 || !align.is_power_of_two() {
        return Err(MsmError::InvalidPipeline);
    }
    let Some(raw) = width_bytes.checked_mul(height) else {
        return Err(MsmError::InvalidPipeline);
    };
    let mask = align - 1;
    let Some(added) = raw.checked_add(mask) else {
        return Err(MsmError::InvalidPipeline);
    };
    let aligned = added & !mask;
    if aligned == 0 || aligned > MSM_MAX_BO_BYTES {
        return Err(MsmError::InvalidPipeline);
    }
    Ok(aligned)
}

/// Raw GMU HFI/firmware descriptor read once from untrusted memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmuHfiDescRaw {
    /// IOVA/aperture base address.
    pub base_addr: u64,
    /// Descriptor/firmware payload size in bytes.
    pub byte_len: u64,
    /// HFI sequence number.
    pub seq: u32,
}

/// Immutable validated copy-once snapshot of a GMU HFI descriptor (`CWE-367`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmuHfiDescSnapshot {
    base_addr: u64,
    byte_len: u64,
    seq: u32,
}

impl GmuHfiDescSnapshot {
    /// Reads the descriptor strictly once, rejects poison reads, checks 4 KiB
    /// alignment, firmware size cap, and aperture containment.
    pub fn capture_once<F>(read_desc: F, aper_base: u64, aper_len: u64) -> Result<Self, MsmError>
    where
        F: FnOnce() -> Option<GmuHfiDescRaw>,
    {
        check_msm_mmio_u64(aper_base)?;
        if aper_len == 0 || aper_len == MSM_MMIO_POISON_U64 {
            return Err(MsmError::HfiError);
        }
        let aper_end = aper_base.checked_add(aper_len).ok_or(MsmError::HfiError)?;
        let desc = read_desc().ok_or(MsmError::HfiError)?;
        check_msm_mmio_u64(desc.base_addr)?;
        check_msm_mmio_u64(desc.byte_len)?;
        check_msm_mmio_u32(desc.seq)?;
        if desc.byte_len == 0 || desc.byte_len > MSM_MAX_GMU_FW_BYTES {
            return Err(MsmError::HfiError);
        }
        if (desc.base_addr & (MSM_PAGE_ALIGN - 1)) != 0 {
            return Err(MsmError::HfiError);
        }
        let end = desc
            .base_addr
            .checked_add(desc.byte_len)
            .ok_or(MsmError::HfiError)?;
        if desc.base_addr < aper_base || end > aper_end {
            return Err(MsmError::HfiError);
        }
        Ok(Self {
            base_addr: desc.base_addr,
            byte_len: desc.byte_len,
            seq: desc.seq,
        })
    }

    /// Validated base address.
    #[must_use]
    pub const fn base_addr(self) -> u64 {
        self.base_addr
    }

    /// Validated byte length.
    #[must_use]
    pub const fn byte_len(self) -> u64 {
        self.byte_len
    }

    /// Validated sequence tag.
    #[must_use]
    pub const fn seq(self) -> u32 {
        self.seq
    }
}

/// Terminal outcome of [`poll_msm_fence_bounded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsmFencePollStatus {
    /// Fence reached or passed `target_seq`.
    Signaled(u32),
    /// MMIO all-ones poison read observed.
    Poisoned,
    /// Polling iteration cap exhausted.
    TimedOut,
}

/// Polls an Adreno fence register with a hard iteration cap, aborting on poison.
pub fn poll_msm_fence_bounded<F>(
    mut read_fence: F,
    target_seq: u32,
    max_iters: u32,
) -> MsmFencePollStatus
where
    F: FnMut() -> u32,
{
    let cap = if max_iters > MSM_MAX_FENCE_POLL_ITERS {
        MSM_MAX_FENCE_POLL_ITERS
    } else {
        max_iters
    };
    let mut i = 0u32;
    while i < cap {
        let val = read_fence();
        if val == MSM_MMIO_POISON_U32 {
            return MsmFencePollStatus::Poisoned;
        }
        if val >= target_seq {
            return MsmFencePollStatus::Signaled(val);
        }
        i += 1;
    }
    MsmFencePollStatus::TimedOut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msm_safeguards_poison_bo_gmu_and_fence() {
        assert_eq!(
            check_msm_mmio_u32(MSM_MMIO_POISON_U32),
            Err(MsmError::HfiError)
        );
        assert_eq!(
            check_msm_mmio_u64(MSM_MMIO_POISON_U64),
            Err(MsmError::HfiError)
        );
        assert_eq!(validate_msm_bo_size(1080 * 4, 2400, 4096), Ok(10_371_072));
        assert_eq!(
            validate_msm_bo_size(u64::MAX, 2, 4096),
            Err(MsmError::InvalidPipeline)
        );

        let mut reads = 0u32;
        let mut raw = GmuHfiDescRaw {
            base_addr: 0x20_0000,
            byte_len: 4096,
            seq: 9,
        };
        let snap = GmuHfiDescSnapshot::capture_once(
            || {
                reads += 1;
                let v = raw;
                raw.base_addr = MSM_MMIO_POISON_U64;
                Some(v)
            },
            0x20_0000,
            0x10_0000,
        )
        .unwrap();
        assert_eq!(reads, 1);
        assert_eq!(snap.base_addr(), 0x20_0000);
        assert_eq!(snap.byte_len(), 4096);
        assert_eq!(snap.seq(), 9);
        assert!(GmuHfiDescSnapshot::capture_once(|| Some(raw), 0x20_0000, 0x10_0000).is_err());

        assert_eq!(
            poll_msm_fence_bounded(|| MSM_MMIO_POISON_U32, 3, 8),
            MsmFencePollStatus::Poisoned
        );
        let mut calls = 0u32;
        assert_eq!(
            poll_msm_fence_bounded(
                || {
                    calls += 1;
                    0
                },
                3,
                MSM_MAX_FENCE_POLL_ITERS + 10,
            ),
            MsmFencePollStatus::TimedOut
        );
        assert_eq!(calls, MSM_MAX_FENCE_POLL_ITERS);
    }
}
