// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared pure-safe NVMe flash geometry, `ashift` floor, and dynamic LBA sizing.
//!
//! Unifies the geometry rules from `elysia-zfs` so `fs-xfs`, `fs-f2fs`, and
//! `fs-bcachefs` share identical Identify Namespace validation, checked LBA
//! arithmetic, and hardware poison rejection (`DAB-1213`, `DAB-1398`).

/// OpenZFS `SPA_MINBLOCKSHIFT` (`512 B`), preserved for explicit overrides.
pub const FLASH_ASHIFT_MIN: u8 = 9;

/// Minimum flash-aware auto-detected block shift (`4096 B`).
pub const FLASH_ASHIFT_FLOOR: u8 = 12;

/// Maximum supported block shift (`65536 B`).
pub const FLASH_ASHIFT_MAX: u8 = 16;

/// Default auto-detected block shift when device geometry is unavailable.
pub const DEFAULT_FLASH_ASHIFT: u8 = 12;

/// NVMe legacy 512 B logical block exponent.
pub const NVME_LEGACY_LBADS: u8 = 9;

/// NVMe native 4 KiB logical block exponent.
pub const NVME_NATIVE_4K_LBADS: u8 = 12;

/// `NSFEAT` bit 4 (`OPTPERF`): indicates `NPWG` is populated by the controller.
pub const NVME_NSFEAT_OPTPERF: u8 = 1 << 4;

/// Maximum accepted `NPWG` blocks (prevents bogus hardware values inflating shift).
pub const MAX_NPWG_BLOCKS: u32 = 128;

/// All-ones bus-fault poison sentinel for 8-bit register reads.
pub const MMIO_POISON_U8: u8 = u8::MAX;

/// All-ones bus-fault poison sentinel for 16-bit register reads.
pub const MMIO_POISON_U16: u16 = u16::MAX;

/// All-ones bus-fault poison sentinel for 32-bit register reads.
pub const MMIO_POISON_U32: u32 = u32::MAX;

/// All-ones bus-fault poison sentinel for 64-bit register reads.
pub const MMIO_POISON_U64: u64 = u64::MAX;

/// Errors returned while validating NVMe flash geometry or converting LBAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashError {
    /// Identify Namespace field returned an all-ones bus-fault poison sentinel.
    PoisonValue,
    /// `lbads` is outside `FLASH_ASHIFT_MIN..=FLASH_ASHIFT_MAX`.
    InvalidLbads(u8),
    /// `NPWG` exceeds [`MAX_NPWG_BLOCKS`].
    InvalidNpwg(u32),
    /// Explicit filesystem shift is outside `FLASH_ASHIFT_MIN..=FLASH_ASHIFT_MAX`.
    InvalidShift(u8),
    /// Transfer byte length is zero where a non-empty transfer is required.
    EmptyLength,
    /// Transfer byte length is not aligned to the logical block size.
    UnalignedToLba {
        /// Transfer length in bytes.
        len_bytes: u64,
        /// Device logical block size in bytes.
        lba_bytes: u64,
    },
    /// Checked byte/LBA multiplication or rounding overflowed `u64`.
    Overflow,
}

/// Target filesystem family consuming shared flash geometry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// `elysia-zfs` (OpenZFS-compatible `ashift` 9..=16, auto floor 12).
    Zfs,
    /// `fs-xfs` (XFS v5 block size 4 KiB..=64 KiB, sector size >= logical block).
    Xfs,
    /// `fs-f2fs` (F2FS fixed 4 KiB block, segment write alignment from `NPWG`).
    F2fs,
    /// `fs-bcachefs` (512 B..=64 KiB block size, flash-aware write granularity).
    Bcachefs,
}

/// Validated NVMe namespace logical block and preferred write granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeFlashGeometry {
    /// NVMe `LBADS` exponent (`9..=16`, logical block size `1u64 << lbads`).
    pub lbads: u8,
    /// Preferred write granularity in logical blocks (`>= 1` after normalization).
    pub npwg_blocks: u32,
    /// Whether the controller reported `NSFEAT.OPTPERF` as valid.
    pub opt_perf_valid: bool,
}

/// Per-filesystem block and write-alignment policy derived from [`NvmeFlashGeometry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsBlockPolicy {
    /// Target filesystem family.
    pub kind: FsKind,
    /// Chosen block shift (`12..=16` on flash-aware auto-detection).
    pub block_shift: u8,
    /// Chosen logical filesystem block size in bytes (`1u64 << block_shift`).
    pub block_bytes: u64,
    /// Recommended write-allocation alignment in bytes (`>= block_bytes`).
    pub write_align_bytes: u64,
    /// Underlying device logical sector size in bytes.
    pub lba_bytes: u64,
}

impl NvmeFlashGeometry {
    /// Legacy 512 B logical sector namespace with unspecified `NPWG`.
    pub const LEGACY_512: Self = Self {
        lbads: NVME_LEGACY_LBADS,
        npwg_blocks: 1,
        opt_perf_valid: false,
    };

    /// Native 4 KiB logical sector namespace with 4 KiB write granularity.
    pub const NATIVE_4K: Self = Self {
        lbads: NVME_NATIVE_4K_LBADS,
        npwg_blocks: 1,
        opt_perf_valid: false,
    };

    /// Decode and validate raw NVMe Identify Namespace fields (`DAB-1213`).
    ///
    /// Note: NVMe `NPWG` is zero-based (`actual_blocks = npwg_raw + 1`) when
    /// `NSFEAT.OPTPERF` is set. All-ones values are rejected fail-closed.
    pub const fn from_identify_ns(
        lbads: u8,
        npwg_raw: u16,
        nsfeat: u8,
    ) -> Result<Self, FlashError> {
        if lbads == MMIO_POISON_U8 || nsfeat == MMIO_POISON_U8 {
            return Err(FlashError::PoisonValue);
        }
        if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
            return Err(FlashError::InvalidLbads(lbads));
        }
        let opt_perf_valid = (nsfeat & NVME_NSFEAT_OPTPERF) != 0;
        let npwg_blocks = if opt_perf_valid {
            if npwg_raw == MMIO_POISON_U16 {
                return Err(FlashError::PoisonValue);
            }
            let decoded = (npwg_raw as u32) + 1;
            if decoded > MAX_NPWG_BLOCKS {
                return Err(FlashError::InvalidNpwg(decoded));
            }
            decoded
        } else {
            1
        };
        Ok(Self {
            lbads,
            npwg_blocks,
            opt_perf_valid,
        })
    }

    /// Logical block size in bytes (`1u64 << lbads`), validated against bounds.
    pub const fn lba_bytes(&self) -> Result<u64, FlashError> {
        if self.lbads < FLASH_ASHIFT_MIN || self.lbads > FLASH_ASHIFT_MAX {
            return Err(FlashError::InvalidLbads(self.lbads));
        }
        Ok(1u64 << self.lbads)
    }

    /// Effective preferred write granularity in bytes (checked multiply).
    pub const fn effective_granularity_bytes(&self) -> Result<u64, FlashError> {
        let lba = match self.lba_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if self.npwg_blocks > MAX_NPWG_BLOCKS {
            return Err(FlashError::InvalidNpwg(self.npwg_blocks));
        }
        let blocks = if self.npwg_blocks == 0 {
            1u64
        } else {
            self.npwg_blocks as u64
        };
        match lba.checked_mul(blocks) {
            Some(bytes) => Ok(bytes),
            None => Err(FlashError::Overflow),
        }
    }

    /// Auto-detected flash-aware block shift clamped into `12..=16`.
    pub const fn auto_shift(&self) -> Result<u8, FlashError> {
        let gran = match self.effective_granularity_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let pow2_shift = ceil_log2_u64(gran);
        if pow2_shift < FLASH_ASHIFT_FLOOR {
            Ok(FLASH_ASHIFT_FLOOR)
        } else if pow2_shift > FLASH_ASHIFT_MAX {
            Ok(FLASH_ASHIFT_MAX)
        } else {
            Ok(pow2_shift)
        }
    }

    /// Validate an explicit shift override (`9..=16`, preserving `SPA_MINBLOCKSHIFT=9`).
    pub const fn validate_explicit_shift(shift: u8) -> Result<u8, FlashError> {
        if shift < FLASH_ASHIFT_MIN || shift > FLASH_ASHIFT_MAX {
            return Err(FlashError::InvalidShift(shift));
        }
        Ok(shift)
    }

    /// Convert a non-zero, LBA-aligned byte length to logical block count.
    pub const fn checked_bytes_to_lba(&self, bytes: u64) -> Result<u64, FlashError> {
        if bytes == MMIO_POISON_U64 {
            return Err(FlashError::PoisonValue);
        }
        if bytes == 0 {
            return Err(FlashError::EmptyLength);
        }
        let lba = match self.lba_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if bytes % lba != 0 {
            return Err(FlashError::UnalignedToLba {
                len_bytes: bytes,
                lba_bytes: lba,
            });
        }
        Ok(bytes / lba)
    }

    /// Convert a logical block offset or count to bytes with overflow checking.
    pub const fn checked_lba_to_bytes(&self, lba_count: u64) -> Result<u64, FlashError> {
        if lba_count == MMIO_POISON_U64 {
            return Err(FlashError::PoisonValue);
        }
        let lba = match self.lba_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        match lba_count.checked_mul(lba) {
            Some(bytes) => Ok(bytes),
            None => Err(FlashError::Overflow),
        }
    }

    /// Derive a shared [`FsBlockPolicy`] for `kind` from this namespace geometry.
    pub const fn policy_for(&self, kind: FsKind) -> Result<FsBlockPolicy, FlashError> {
        let lba_bytes = match self.lba_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let auto = match self.auto_shift() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let gran = match self.effective_granularity_bytes() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        // F2FS fixes its on-disk block size at 4 KiB while aligning segment writes to NPWG.
        let block_shift = match kind {
            FsKind::F2fs => FLASH_ASHIFT_FLOOR,
            FsKind::Zfs | FsKind::Xfs | FsKind::Bcachefs => auto,
        };
        let block_bytes = 1u64 << block_shift;
        let write_align_bytes = if gran > block_bytes {
            let max_align = 1u64 << FLASH_ASHIFT_MAX;
            if gran > max_align { max_align } else { gran }
        } else {
            block_bytes
        };
        Ok(FsBlockPolicy {
            kind,
            block_shift,
            block_bytes,
            write_align_bytes,
            lba_bytes,
        })
    }
}

/// Exact integer `ceil(log2(v))` for non-zero `v` (`0` returns `0`).
#[inline]
pub const fn ceil_log2_u64(v: u64) -> u8 {
    if v <= 1 {
        return 0;
    }
    (u64::BITS - (v - 1).leading_zeros()) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_ns_rejects_poison_and_enforces_floor() {
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(MMIO_POISON_U8, 0, 0),
            Err(FlashError::PoisonValue)
        );
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(12, 0, MMIO_POISON_U8),
            Err(FlashError::PoisonValue)
        );
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(12, MMIO_POISON_U16, NVME_NSFEAT_OPTPERF),
            Err(FlashError::PoisonValue)
        );
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(8, 0, 0),
            Err(FlashError::InvalidLbads(8))
        );
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(17, 0, 0),
            Err(FlashError::InvalidLbads(17))
        );
        assert_eq!(
            NvmeFlashGeometry::from_identify_ns(12, MAX_NPWG_BLOCKS as u16, NVME_NSFEAT_OPTPERF),
            Err(FlashError::InvalidNpwg(MAX_NPWG_BLOCKS + 1))
        );

        let g512 = NvmeFlashGeometry::from_identify_ns(9, 0, 0).unwrap();
        assert_eq!(g512.lba_bytes().unwrap(), 512);
        assert_eq!(g512.auto_shift().unwrap(), 12);

        // 4 KiB LBA with NPWG raw=7 -> 8 * 4 KiB = 32 KiB -> shift 15.
        let g32k = NvmeFlashGeometry::from_identify_ns(12, 7, NVME_NSFEAT_OPTPERF).unwrap();
        assert_eq!(g32k.effective_granularity_bytes().unwrap(), 32 * 1024);
        assert_eq!(g32k.auto_shift().unwrap(), 15);

        let f2fs = g32k.policy_for(FsKind::F2fs).unwrap();
        assert_eq!(f2fs.block_bytes, 4096);
        assert_eq!(f2fs.write_align_bytes, 32 * 1024);

        let xfs = g32k.policy_for(FsKind::Xfs).unwrap();
        assert_eq!(xfs.block_bytes, 32 * 1024);
        assert_eq!(xfs.write_align_bytes, 32 * 1024);
    }

    #[test]
    fn lba_byte_conversions_roundtrip_and_check_bounds() {
        let g = NvmeFlashGeometry::NATIVE_4K;
        assert_eq!(g.checked_bytes_to_lba(0), Err(FlashError::EmptyLength));
        assert_eq!(
            g.checked_bytes_to_lba(MMIO_POISON_U64),
            Err(FlashError::PoisonValue)
        );
        assert_eq!(
            g.checked_bytes_to_lba(512),
            Err(FlashError::UnalignedToLba {
                len_bytes: 512,
                lba_bytes: 4096,
            })
        );
        let lbas = g.checked_bytes_to_lba(16384).unwrap();
        assert_eq!(lbas, 4);
        assert_eq!(g.checked_lba_to_bytes(lbas).unwrap(), 16384);
        assert_eq!(
            g.checked_lba_to_bytes(u64::MAX - 1),
            Err(FlashError::Overflow)
        );
        assert_eq!(
            NvmeFlashGeometry::validate_explicit_shift(9),
            Ok(FLASH_ASHIFT_MIN)
        );
        assert_eq!(
            NvmeFlashGeometry::validate_explicit_shift(17),
            Err(FlashError::InvalidShift(17))
        );
    }
}
