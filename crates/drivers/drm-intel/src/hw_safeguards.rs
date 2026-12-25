//! Faulty and malicious hardware safeguards for Intel Xe (`drm-intel`)
//! (`DAB-1278`, `DAB-1213`).

use crate::XeError;

/// PCIe 32-bit all-ones MMIO/BAR poison read.
pub const XE_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe 64-bit all-ones MMIO/BAR poison read.
pub const XE_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Hard ceiling on bounded Xe fence polling iterations.
pub const XE_MAX_FENCE_POLL_ITERS: u32 = 1024;
/// Maximum permitted GuC firmware/descriptor payload size (16 MiB).
pub const XE_MAX_GUC_FW_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum permitted single GEM BO allocation size (16 GiB).
pub const XE_MAX_BO_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Required 4 KiB alignment for GuC ring / GGTT apertures.
pub const XE_PAGE_ALIGN: u64 = 4096;

/// Rejects an all-ones 32-bit MMIO/BAR poison read.
pub const fn check_xe_mmio_u32(val: u32) -> Result<u32, XeError> {
    if val == XE_MMIO_POISON_U32 {
        Err(XeError::GucRingError)
    } else {
        Ok(val)
    }
}

/// Rejects an all-ones 64-bit MMIO/BAR poison read.
pub const fn check_xe_mmio_u64(val: u64) -> Result<u64, XeError> {
    if val == XE_MMIO_POISON_U64 {
        Err(XeError::GucRingError)
    } else {
        Ok(val)
    }
}

/// Validates a GEM BO size from `width_bytes * height` rounded up to `align`.
pub const fn validate_xe_bo_size(
    width_bytes: u64,
    height: u64,
    align: u64,
) -> Result<u64, XeError> {
    if width_bytes == 0 || height == 0 || align == 0 || !align.is_power_of_two() {
        return Err(XeError::InvalidPipe);
    }
    let Some(raw) = width_bytes.checked_mul(height) else {
        return Err(XeError::InvalidPipe);
    };
    let mask = align - 1;
    let Some(added) = raw.checked_add(mask) else {
        return Err(XeError::InvalidPipe);
    };
    let aligned = added & !mask;
    if aligned == 0 || aligned > XE_MAX_BO_BYTES {
        return Err(XeError::InvalidPipe);
    }
    Ok(aligned)
}

/// Raw GuC firmware/submission descriptor read once from untrusted memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GucDescRaw {
    /// Physical/GGTT base address.
    pub base_addr: u64,
    /// Payload size in bytes.
    pub byte_len: u64,
    /// Descriptor sequence/generation tag.
    pub seq: u32,
}

/// Immutable validated copy-once snapshot of a GuC descriptor (`CWE-367`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GucDescSnapshot {
    base_addr: u64,
    byte_len: u64,
    seq: u32,
}

impl GucDescSnapshot {
    /// Reads the descriptor strictly once, rejects poison reads, checks 4 KiB
    /// alignment, firmware size cap, and aperture containment.
    pub fn capture_once<F>(read_desc: F, bar_base: u64, bar_len: u64) -> Result<Self, XeError>
    where
        F: FnOnce() -> Option<GucDescRaw>,
    {
        check_xe_mmio_u64(bar_base)?;
        if bar_len == 0 || bar_len == XE_MMIO_POISON_U64 {
            return Err(XeError::GucRingError);
        }
        let bar_end = bar_base.checked_add(bar_len).ok_or(XeError::GucRingError)?;
        let desc = read_desc().ok_or(XeError::GucRingError)?;
        check_xe_mmio_u64(desc.base_addr)?;
        check_xe_mmio_u64(desc.byte_len)?;
        check_xe_mmio_u32(desc.seq)?;
        if desc.byte_len == 0 || desc.byte_len > XE_MAX_GUC_FW_BYTES {
            return Err(XeError::GucRingError);
        }
        if (desc.base_addr & (XE_PAGE_ALIGN - 1)) != 0 {
            return Err(XeError::InvalidPte);
        }
        let end = desc
            .base_addr
            .checked_add(desc.byte_len)
            .ok_or(XeError::GucRingError)?;
        if desc.base_addr < bar_base || end > bar_end {
            return Err(XeError::GucRingError);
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

/// Terminal outcome of [`poll_xe_fence_bounded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XeFencePollStatus {
    /// Fence reached or passed `target_seq`.
    Signaled(u32),
    /// MMIO all-ones poison read observed.
    Poisoned,
    /// Polling iteration cap exhausted.
    TimedOut,
}

/// Polls an Xe fence register with a hard iteration cap, aborting on poison.
pub fn poll_xe_fence_bounded<F>(
    mut read_fence: F,
    target_seq: u32,
    max_iters: u32,
) -> XeFencePollStatus
where
    F: FnMut() -> u32,
{
    let cap = if max_iters > XE_MAX_FENCE_POLL_ITERS {
        XE_MAX_FENCE_POLL_ITERS
    } else {
        max_iters
    };
    let mut i = 0u32;
    while i < cap {
        let val = read_fence();
        if val == XE_MMIO_POISON_U32 {
            return XeFencePollStatus::Poisoned;
        }
        if val >= target_seq {
            return XeFencePollStatus::Signaled(val);
        }
        i += 1;
    }
    XeFencePollStatus::TimedOut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xe_safeguards_poison_bo_guc_and_fence() {
        assert_eq!(
            check_xe_mmio_u32(XE_MMIO_POISON_U32),
            Err(XeError::GucRingError)
        );
        assert_eq!(
            check_xe_mmio_u64(XE_MMIO_POISON_U64),
            Err(XeError::GucRingError)
        );
        assert_eq!(validate_xe_bo_size(1920 * 4, 1080, 4096), Ok(8_294_400));
        assert_eq!(
            validate_xe_bo_size(u64::MAX, 2, 4096),
            Err(XeError::InvalidPipe)
        );

        let mut reads = 0u32;
        let mut raw = GucDescRaw {
            base_addr: 0x10_0000,
            byte_len: 8192,
            seq: 5,
        };
        let snap = GucDescSnapshot::capture_once(
            || {
                reads += 1;
                let v = raw;
                raw.base_addr = XE_MMIO_POISON_U64;
                Some(v)
            },
            0x10_0000,
            0x10_0000,
        )
        .unwrap();
        assert_eq!(reads, 1);
        assert_eq!(snap.base_addr(), 0x10_0000);
        assert_eq!(snap.byte_len(), 8192);
        assert_eq!(snap.seq(), 5);
        assert!(GucDescSnapshot::capture_once(|| Some(raw), 0x10_0000, 0x10_0000).is_err());

        let mut seq = [1u32, 2, 5].into_iter();
        assert_eq!(
            poll_xe_fence_bounded(|| seq.next().unwrap_or(0), 5, 8),
            XeFencePollStatus::Signaled(5)
        );
        assert_eq!(
            poll_xe_fence_bounded(|| XE_MMIO_POISON_U32, 5, 8),
            XeFencePollStatus::Poisoned
        );
        let mut calls = 0u32;
        assert_eq!(
            poll_xe_fence_bounded(
                || {
                    calls += 1;
                    0
                },
                5,
                XE_MAX_FENCE_POLL_ITERS + 50,
            ),
            XeFencePollStatus::TimedOut
        );
        assert_eq!(calls, XE_MAX_FENCE_POLL_ITERS);
    }
}
