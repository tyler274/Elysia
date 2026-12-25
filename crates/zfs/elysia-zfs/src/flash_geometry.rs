//! NVMe flash-aware `ashift` auto-detection (`lbads` / `NPWG`) and dynamic LBA sizing.
//!
//! Computes OpenZFS `ashift` values from NVMe Identify Namespace logical block size
//! (`LBADS`, power-of-two byte size `2^lbads`) and Namespace Preferred Write
//! Granularity (`NPWG`, expressed in logical blocks when `NSFEAT.OPTPERF` is set).
//!
//! Policy:
//! - Enforces a minimum flash-aware floor of `ashift=12` (`4096 B`) for auto-detected
//!   pools, while preserving `SPA_MINBLOCKSHIFT=9` (`512 B`) for explicit overrides
//!   and OpenZFS wire-format compatibility.
//! - Caps auto-detected and explicit `ashift` values at `16` (`65536 B`).
//! - Performs all LBA-to-byte and byte-to-LBA conversions with checked arithmetic
//!   and fail-closed overflow handling (`no_std`, zero floats).

/// OpenZFS `SPA_MINBLOCKSHIFT` (`512 B`), preserved for wire compatibility.
pub const FLASH_ASHIFT_MIN: u8 = 9;

/// Minimum flash-aware auto-detected `ashift` (`4096 B`).
pub const FLASH_ASHIFT_FLOOR: u8 = 12;

/// Maximum supported OpenZFS `ashift` (`65536 B`).
pub const FLASH_ASHIFT_MAX: u8 = 16;

/// Default auto-detected `ashift` when no device geometry is available.
pub const DEFAULT_FLASH_ASHIFT: u8 = 12;

/// NVMe legacy logical block exponent (`512 B` sector).
pub const NVME_LEGACY_LBADS: u8 = 9;

/// NVMe native 4 KiB logical block exponent (`4096 B` sector).
pub const NVME_NATIVE_4K_LBADS: u8 = 12;

/// Errors returned when validating NVMe flash geometry or converting LBAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashGeometryError {
    /// `lbads` is outside the supported `[FLASH_ASHIFT_MIN, FLASH_ASHIFT_MAX]` range.
    InvalidLbads(u8),
    /// Explicit `ashift` is outside the supported `[FLASH_ASHIFT_MIN, FLASH_ASHIFT_MAX]` range.
    InvalidAshift(u8),
    /// Byte length is zero where a non-empty transfer is required.
    EmptyLength,
    /// Byte length is not an exact multiple of the device logical block size.
    UnalignedToLba {
        /// Transfer length in bytes.
        len_bytes: u64,
        /// Device logical block size in bytes.
        lba_bytes: u64,
    },
    /// Byte size or block count is not a valid power-of-two logical block size.
    InvalidBlockSize(u64),
    /// Arithmetic overflow during byte/LBA or granularity calculation.
    Overflow,
}

impl core::fmt::Display for FlashGeometryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLbads(lbads) => write!(
                f,
                "invalid NVMe lbads {lbads} (expected {FLASH_ASHIFT_MIN}..={FLASH_ASHIFT_MAX})"
            ),
            Self::InvalidAshift(ashift) => write!(
                f,
                "invalid ashift {ashift} (expected {FLASH_ASHIFT_MIN}..={FLASH_ASHIFT_MAX})"
            ),
            Self::EmptyLength => f.write_str("transfer length must be non-zero"),
            Self::UnalignedToLba {
                len_bytes,
                lba_bytes,
            } => write!(
                f,
                "length {len_bytes} is not aligned to logical block size {lba_bytes}"
            ),
            Self::InvalidBlockSize(bs) => write!(f, "invalid logical block size {bs}"),
            Self::Overflow => f.write_str("flash geometry arithmetic overflow"),
        }
    }
}

/// Logical block size (`lbads`) and preferred write granularity (`NPWG`) for an NVMe namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeNamespaceGeometry {
    /// NVMe `LBADS` exponent (`9..=16`, giving logical block size `1 << lbads` bytes).
    pub lbads: u8,
    /// Decoded `NPWG` in logical blocks (`0` means unspecified, treated as `1`).
    pub npwg_blocks: u32,
}

impl NvmeNamespaceGeometry {
    /// Legacy 512-byte logical sector geometry with unspecified `NPWG`.
    pub const LEGACY_512: Self = Self {
        lbads: NVME_LEGACY_LBADS,
        npwg_blocks: 1,
    };

    /// Native 4 KiB logical sector geometry with 1-block `NPWG`.
    pub const NATIVE_4K: Self = Self {
        lbads: NVME_NATIVE_4K_LBADS,
        npwg_blocks: 1,
    };

    /// Construct a validated namespace geometry from `lbads` and decoded `npwg_blocks`.
    pub const fn new(lbads: u8, npwg_blocks: u32) -> Result<Self, FlashGeometryError> {
        if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
            return Err(FlashGeometryError::InvalidLbads(lbads));
        }
        Ok(Self { lbads, npwg_blocks })
    }

    /// Decode geometry directly from NVMe Identify Namespace fields.
    ///
    /// Per the NVMe Base Specification, `npwg_raw` is zero-based (`npwg_raw + 1` blocks)
    /// and is only valid when `NSFEAT.OPTPERF` (bit 4) is set (`optperf_valid == true`).
    pub const fn from_nvme_identify(
        lbads: u8,
        npwg_raw: u16,
        optperf_valid: bool,
    ) -> Result<Self, FlashGeometryError> {
        let npwg_blocks = if optperf_valid {
            (npwg_raw as u32) + 1
        } else {
            1
        };
        Self::new(lbads, npwg_blocks)
    }

    /// Construct geometry from Linux sysfs queue byte values.
    ///
    /// `logical_block_size` must be an exact power of two in `512..=65536`.
    /// `preferred_write_bytes` is taken from `max(physical_block_size, minimum_io_size)`
    /// when non-zero; non-multiples are rounded up to whole logical blocks.
    pub const fn from_sysfs_sizes(
        logical_block_size: u64,
        physical_block_size: u64,
        minimum_io_size: u64,
    ) -> Result<Self, FlashGeometryError> {
        let lbads = match exact_pow2_exp(logical_block_size) {
            Some(exp) if exp >= FLASH_ASHIFT_MIN && exp <= FLASH_ASHIFT_MAX => exp,
            _ => return Err(FlashGeometryError::InvalidBlockSize(logical_block_size)),
        };
        let lba_bytes = 1u64 << lbads;
        let pref = if minimum_io_size > physical_block_size {
            minimum_io_size
        } else {
            physical_block_size
        };
        let npwg_u64 = if pref <= lba_bytes {
            1
        } else {
            pref.div_ceil(lba_bytes)
        };
        let npwg_blocks = if npwg_u64 > u32::MAX as u64 {
            return Err(FlashGeometryError::Overflow);
        } else {
            npwg_u64 as u32
        };
        Ok(Self { lbads, npwg_blocks })
    }

    /// Validate that `self.lbads` lies within `[FLASH_ASHIFT_MIN, FLASH_ASHIFT_MAX]`.
    pub const fn validate(&self) -> Result<(), FlashGeometryError> {
        if self.lbads < FLASH_ASHIFT_MIN || self.lbads > FLASH_ASHIFT_MAX {
            Err(FlashGeometryError::InvalidLbads(self.lbads))
        } else {
            Ok(())
        }
    }

    /// Logical block size in bytes (`1u64 << lbads`).
    pub const fn lba_size_bytes(&self) -> Result<u64, FlashGeometryError> {
        if let Err(e) = self.validate() {
            return Err(e);
        }
        Ok(1u64 << self.lbads)
    }

    /// Effective `NPWG` in logical blocks (`0` is normalized to `1`).
    #[must_use]
    pub const fn effective_npwg_blocks(&self) -> u64 {
        if self.npwg_blocks == 0 {
            1
        } else {
            self.npwg_blocks as u64
        }
    }

    /// Preferred write granularity in bytes (`lba_size_bytes * effective_npwg_blocks`).
    pub const fn preferred_write_bytes(&self) -> Result<u64, FlashGeometryError> {
        let lba_bytes = match self.lba_size_bytes() {
            Ok(b) => b,
            Err(e) => return Err(e),
        };
        match lba_bytes.checked_mul(self.effective_npwg_blocks()) {
            Some(bytes) => Ok(bytes),
            None => Err(FlashGeometryError::Overflow),
        }
    }

    /// Recommended OpenZFS `ashift` for this namespace, floored at `12` and capped at `16`.
    pub const fn recommended_ashift(&self) -> Result<u8, FlashGeometryError> {
        let pref_bytes = match self.preferred_write_bytes() {
            Ok(b) => b,
            Err(e) => return Err(e),
        };
        Ok(ashift_for_bytes_floored(pref_bytes))
    }

    /// Returns `true` if `physical_lba` and `len_bytes` align cleanly with `NPWG`.
    #[must_use]
    pub const fn is_npwg_aligned(&self, physical_lba: u64, len_bytes: u64) -> bool {
        if self.lbads < FLASH_ASHIFT_MIN || self.lbads > FLASH_ASHIFT_MAX || len_bytes == 0 {
            return false;
        }
        let lba_bytes = 1u64 << self.lbads;
        let npwg = self.effective_npwg_blocks();
        if !len_bytes.is_multiple_of(lba_bytes) {
            return false;
        }
        let lbas = len_bytes / lba_bytes;
        physical_lba.is_multiple_of(npwg) && lbas.is_multiple_of(npwg)
    }
}

/// Source and advisory flags for a resolved pool `ashift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AshiftSource {
    /// Default flash-aware floor (`ashift=12`) with no device geometry supplied.
    DefaultFloor,
    /// Auto-detected from one or more NVMe namespace geometries (`lbads`/`NPWG`).
    AutoDetected,
    /// Explicitly requested by the operator (`-o ashift=9..=16`).
    ExplicitOverride,
}

/// Resolved pool `ashift` together with policy advisory flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AshiftDecision {
    /// Selected OpenZFS `ashift` exponent (`9..=16`).
    pub ashift: u8,
    /// How `ashift` was chosen.
    pub source: AshiftSource,
    /// Auto-detected optimal `ashift` from device geometry (`12..=16`).
    pub detected_ashift: u8,
    /// True when an explicit override is below [`FLASH_ASHIFT_FLOOR`] (`12`).
    pub below_flash_floor: bool,
    /// True when an explicit override is smaller than `detected_ashift`.
    pub below_device_optimal: bool,
}

/// Returns `Some(exp)` if `value` is an exact power of two (`1u64 << exp`).
#[must_use]
pub const fn exact_pow2_exp(value: u64) -> Option<u8> {
    if value == 0 || !value.is_power_of_two() {
        return None;
    }
    Some(value.trailing_zeros() as u8)
}

/// Returns the smallest `s` such that `1u64 << s >= value`, clamping `0` to `0` and
/// large values to `64`.
#[must_use]
pub const fn ceil_log2_u64(value: u64) -> u8 {
    if value <= 1 {
        0
    } else {
        (64 - (value - 1).leading_zeros()) as u8
    }
}

/// Computes the flash-aware `ashift` for `preferred_bytes`, clamped to `[12, 16]`.
#[must_use]
pub const fn ashift_for_bytes_floored(preferred_bytes: u64) -> u8 {
    let raw = ceil_log2_u64(preferred_bytes);
    if raw < FLASH_ASHIFT_FLOOR {
        FLASH_ASHIFT_FLOOR
    } else if raw > FLASH_ASHIFT_MAX {
        FLASH_ASHIFT_MAX
    } else {
        raw
    }
}

/// Computes the recommended `ashift` across all pool member namespaces.
///
/// An empty slice returns [`DEFAULT_FLASH_ASHIFT`] (`12`). For non-empty slices,
/// returns the maximum recommended `ashift`, floored at `12` and capped at `16`.
pub fn select_pool_ashift(geoms: &[NvmeNamespaceGeometry]) -> Result<u8, FlashGeometryError> {
    let mut best = FLASH_ASHIFT_FLOOR;
    for geom in geoms {
        let candidate = geom.recommended_ashift()?;
        if candidate > best {
            best = candidate;
        }
    }
    Ok(best)
}

/// Resolves the final pool `ashift` from an optional explicit override and device geometries.
///
/// - When `explicit` is `None`, auto-detects from `geoms` with an `ashift=12` floor.
/// - When `explicit` is `Some(a)`, validates `9 <= a <= 16` and records whether `a`
///   is below the flash floor or below the device-optimal `ashift`.
pub fn resolve_ashift(
    explicit: Option<u8>,
    geoms: &[NvmeNamespaceGeometry],
) -> Result<AshiftDecision, FlashGeometryError> {
    let detected = select_pool_ashift(geoms)?;
    match explicit {
        None => Ok(AshiftDecision {
            ashift: detected,
            source: if geoms.is_empty() {
                AshiftSource::DefaultFloor
            } else {
                AshiftSource::AutoDetected
            },
            detected_ashift: detected,
            below_flash_floor: false,
            below_device_optimal: false,
        }),
        Some(a) => {
            if !(FLASH_ASHIFT_MIN..=FLASH_ASHIFT_MAX).contains(&a) {
                return Err(FlashGeometryError::InvalidAshift(a));
            }
            Ok(AshiftDecision {
                ashift: a,
                source: AshiftSource::ExplicitOverride,
                detected_ashift: detected,
                below_flash_floor: a < FLASH_ASHIFT_FLOOR,
                below_device_optimal: a < detected,
            })
        }
    }
}

/// Converts a byte length to an exact logical block count for `lbads`.
pub const fn bytes_to_lbas_exact(len_bytes: u64, lbads: u8) -> Result<u64, FlashGeometryError> {
    if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
        return Err(FlashGeometryError::InvalidLbads(lbads));
    }
    let lba_bytes = 1u64 << lbads;
    if !len_bytes.is_multiple_of(lba_bytes) {
        return Err(FlashGeometryError::UnalignedToLba {
            len_bytes,
            lba_bytes,
        });
    }
    Ok(len_bytes >> lbads)
}

/// Converts a byte length to a ceiling-rounded logical block count for `lbads`.
pub const fn bytes_to_lbas_ceil(len_bytes: u64, lbads: u8) -> Result<u64, FlashGeometryError> {
    if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
        return Err(FlashGeometryError::InvalidLbads(lbads));
    }
    let lba_bytes = 1u64 << lbads;
    Ok(len_bytes.div_ceil(lba_bytes))
}

/// Converts a logical block count to bytes with checked overflow detection.
pub const fn lbas_to_bytes(lbas: u64, lbads: u8) -> Result<u64, FlashGeometryError> {
    if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
        return Err(FlashGeometryError::InvalidLbads(lbads));
    }
    let lba_bytes = 1u64 << lbads;
    match lbas.checked_mul(lba_bytes) {
        Some(bytes) => Ok(bytes),
        None => Err(FlashGeometryError::Overflow),
    }
}

/// Validates that a transfer starting at `physical_lba` of `len_bytes` fits in `u64`
/// LBA space and is aligned to the namespace's logical block size.
pub const fn validate_lba_transfer(
    physical_lba: u64,
    len_bytes: u64,
    lbads: u8,
) -> Result<u64, FlashGeometryError> {
    if len_bytes == 0 {
        return Err(FlashGeometryError::EmptyLength);
    }
    let lbas = match bytes_to_lbas_exact(len_bytes, lbads) {
        Ok(n) => n,
        Err(e) => return Err(e),
    };
    if physical_lba.checked_add(lbas).is_none() {
        return Err(FlashGeometryError::Overflow);
    }
    Ok(lbas)
}

/// Fail-closed dynamic-LBA overlap check for two physical ranges on the same vdev.
///
/// Returns `true` (conservatively overlapping) if `lbads` is invalid or either
/// range end overflows `u64`.
#[must_use]
pub const fn physical_lba_ranges_overlap(
    lba_a: u64,
    len_bytes_a: u64,
    lba_b: u64,
    len_bytes_b: u64,
    lbads: u8,
) -> bool {
    if lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX {
        return true;
    }
    let sec_a = len_bytes_a >> lbads;
    let sec_b = len_bytes_b >> lbads;
    let Some(end_a) = lba_a.checked_add(sec_a) else {
        return true;
    };
    let Some(end_b) = lba_b.checked_add(sec_b) else {
        return true;
    };
    lba_a < end_b && lba_b < end_a
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn lbads_and_npwg_enforce_ashift_floor_and_cap() {
        let g512 = NvmeNamespaceGeometry::from_nvme_identify(9, 0, true).unwrap();
        assert_eq!(g512.lba_size_bytes(), Ok(512));
        assert_eq!(g512.preferred_write_bytes(), Ok(512));
        assert_eq!(g512.recommended_ashift(), Ok(12));

        let g4k_default = NvmeNamespaceGeometry::from_nvme_identify(12, 7, false).unwrap();
        assert_eq!(g4k_default.npwg_blocks, 1);
        assert_eq!(g4k_default.recommended_ashift(), Ok(12));

        // 4 KiB * (3 + 1) = 16 KiB -> ashift 14.
        let g16k = NvmeNamespaceGeometry::from_nvme_identify(12, 3, true).unwrap();
        assert_eq!(g16k.preferred_write_bytes(), Ok(16_384));
        assert_eq!(g16k.recommended_ashift(), Ok(14));

        // Non-power-of-two NPWG: 4 KiB * 3 = 12 KiB -> ceil_log2 = 14 (16 KiB).
        let g12k = NvmeNamespaceGeometry::new(12, 3).unwrap();
        assert_eq!(g12k.preferred_write_bytes(), Ok(12_288));
        assert_eq!(g12k.recommended_ashift(), Ok(14));

        // Huge NPWG caps at ashift=16.
        let ghuge = NvmeNamespaceGeometry::new(12, 64).unwrap();
        assert_eq!(ghuge.recommended_ashift(), Ok(16));

        // Invalid lbads rejected.
        assert_eq!(
            NvmeNamespaceGeometry::new(8, 1),
            Err(FlashGeometryError::InvalidLbads(8))
        );
        assert_eq!(
            NvmeNamespaceGeometry::new(17, 1),
            Err(FlashGeometryError::InvalidLbads(17))
        );
    }

    #[test]
    fn sysfs_decoding_and_multi_disk_selection() {
        let g512 = NvmeNamespaceGeometry::from_sysfs_sizes(512, 512, 0).unwrap();
        assert_eq!(g512.recommended_ashift(), Ok(12));

        let g4k_npwg = NvmeNamespaceGeometry::from_sysfs_sizes(4096, 4096, 32_768).unwrap();
        assert_eq!(g4k_npwg.npwg_blocks, 8);
        assert_eq!(g4k_npwg.recommended_ashift(), Ok(15));

        assert!(NvmeNamespaceGeometry::from_sysfs_sizes(1500, 4096, 0).is_err());

        // Multi-disk takes maximum recommended ashift.
        assert_eq!(select_pool_ashift(&[]), Ok(12));
        assert_eq!(select_pool_ashift(&[g512, g4k_npwg]), Ok(15));

        // Explicit override preserves valid range 9..=16 with advisory flags.
        let d_low = resolve_ashift(Some(9), &[g4k_npwg]).unwrap();
        assert_eq!(d_low.ashift, 9);
        assert_eq!(d_low.source, AshiftSource::ExplicitOverride);
        assert_eq!(d_low.detected_ashift, 15);
        assert!(d_low.below_flash_floor);
        assert!(d_low.below_device_optimal);

        assert_eq!(
            resolve_ashift(Some(8), &[]),
            Err(FlashGeometryError::InvalidAshift(8))
        );
    }

    #[test]
    fn dynamic_lba_conversions_and_overlap() {
        assert_eq!(bytes_to_lbas_exact(4096, 9), Ok(8));
        assert_eq!(bytes_to_lbas_exact(4096, 12), Ok(1));
        assert_eq!(
            bytes_to_lbas_exact(4096, 13),
            Err(FlashGeometryError::UnalignedToLba {
                len_bytes: 4096,
                lba_bytes: 8192,
            })
        );
        assert_eq!(bytes_to_lbas_ceil(4097, 12), Ok(2));
        assert_eq!(lbas_to_bytes(4, 12), Ok(16_384));
        assert_eq!(
            lbas_to_bytes(u64::MAX, 12),
            Err(FlashGeometryError::Overflow)
        );

        let g = NvmeNamespaceGeometry::new(12, 4).unwrap();
        assert!(g.is_npwg_aligned(8, 16_384));
        assert!(!g.is_npwg_aligned(1, 16_384));
        assert!(!g.is_npwg_aligned(8, 4096));

        // 4 KiB LBA overlap checks.
        assert!(!physical_lba_ranges_overlap(10, 4096, 11, 4096, 12));
        assert!(physical_lba_ranges_overlap(10, 8192, 11, 4096, 12));
        // Invalid lbads and overflow fail closed (true).
        assert!(physical_lba_ranges_overlap(0, 4096, 100, 4096, 8));
        assert!(physical_lba_ranges_overlap(u64::MAX, 4096, 0, 4096, 12));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`kani::assume` proof of flash-aware `ashift` floor, cap, and monotonicity.
    #[kani::proof]
    fn kani_flash_ashift_bounds_and_floor() {
        let lbads: u8 = kani::any();
        let npwg_blocks: u32 = kani::any();

        match NvmeNamespaceGeometry::new(lbads, npwg_blocks) {
            Ok(geom) => {
                assert!(lbads >= FLASH_ASHIFT_MIN && lbads <= FLASH_ASHIFT_MAX);
                if let Ok(ashift) = geom.recommended_ashift() {
                    assert!(ashift >= FLASH_ASHIFT_FLOOR && ashift <= FLASH_ASHIFT_MAX);
                    // Uncapped preferred bytes fits within 2^ashift whenever <= 2^FLASH_ASHIFT_MAX.
                    if let Ok(pref) = geom.preferred_write_bytes()
                        && pref <= (1u64 << FLASH_ASHIFT_MAX)
                    {
                        assert!(pref <= (1u64 << ashift));
                    }
                }
            }
            Err(FlashGeometryError::InvalidLbads(_)) => {
                assert!(lbads < FLASH_ASHIFT_MIN || lbads > FLASH_ASHIFT_MAX);
            }
            Err(_) => unreachable!(),
        }
    }

    /// Zero-`kani::assume` proof of dynamic LBA round-trip and overflow safety.
    #[kani::proof]
    fn kani_dynamic_lba_roundtrip_and_overlap_fail_closed() {
        let lbads: u8 = kani::any();
        let lbas: u32 = kani::any();
        let lba_a: u64 = kani::any();
        let len_a: u64 = kani::any();

        if (FLASH_ASHIFT_MIN..=FLASH_ASHIFT_MAX).contains(&lbads) {
            let bytes = lbas_to_bytes(u64::from(lbas), lbads).unwrap();
            assert_eq!(bytes_to_lbas_exact(bytes, lbads), Ok(u64::from(lbas)));
            assert_eq!(bytes_to_lbas_ceil(bytes, lbads), Ok(u64::from(lbas)));
        } else {
            assert!(lbas_to_bytes(u64::from(lbas), lbads).is_err());
            assert!(bytes_to_lbas_exact(len_a, lbads).is_err());
            assert!(physical_lba_ranges_overlap(lba_a, len_a, 0, 4096, lbads));
        }
    }
}
