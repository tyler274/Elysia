//! Zen 5 L3 CAT/CDP CLOS bitmask validation, MBA throttling bounds,
//! `IA32_PQR_ASSOC` codec, and `DAB-1213` MSR/CPUID poison rejection.
//!
//! Reference: AMD64 Architecture Programmer's Manual Vol. 2 (PQOS/QoS
//! Enforcement) and Linux `v7.4` `arch/x86/kernel/cpu/resctrl/`.

/// Sentinel returned by faulty or hot-unplugged 64-bit MSR reads (`DAB-1213`).
pub const HW_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Sentinel returned by faulty or invalid 32-bit CPUID/register reads (`DAB-1213`).
pub const HW_POISON_U32: u32 = u32::MAX;

/// Maximum architectural L3 CAT Capacity Bitmask (CBM) width in bits.
pub const MAX_L3_CAT_WAY_BITS: u32 = 32;
/// Maximum supported Class-of-Service (CLOS) ID count.
pub const MAX_CLOS_IDS: u16 = 128;
/// Maximum allowed Memory Bandwidth Allocation (MBA) throttle delay percent.
pub const MBA_MAX_THROTTLE_PCT: u8 = 90;

/// Architectural `IA32_PQR_ASSOC` MSR (`0x0C8F`) binding RMID and CLOS ID.
pub const MSR_IA32_PQR_ASSOC: u32 = 0x0C8F;
/// Bitmask for the 10-bit RMID field in `IA32_PQR_ASSOC` (`bits [9:0]`).
pub const PQR_ASSOC_RMID_MASK: u32 = 0x03FF;

/// Errors returned by L3 CAT/CDP/MBA and `PQR_ASSOC` validation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatMbaError {
    /// Hardware returned an all-ones poison sentinel (`DAB-1213`).
    HardwarePoison,
    /// Advertised CBM width or CLOS count was zero or exceeded architectural bounds.
    InvalidCaps,
    /// Requested CLOS ID was outside `0..clos_count`.
    InvalidClosId,
    /// Requested RMID exceeded `PQR_ASSOC_RMID_MASK`.
    InvalidRmid,
    /// CAT bitmask was zero, exceeded `cbm_len`, or had non-contiguous set bits.
    InvalidBitmask,
    /// Operation required CDP support that was not advertised.
    CdpUnsupported,
    /// Operation required MBA support that was not advertised.
    MbaUnsupported,
    /// Advertised MBA maximum throttle percentage exceeded [`MBA_MAX_THROTTLE_PCT`].
    InvalidMbaThrottle,
}

/// Returns `true` if a 64-bit MSR read returned the all-ones poison sentinel.
#[inline]
#[must_use]
pub const fn is_poison_msr(raw: u64) -> bool {
    raw == HW_POISON_U64
}

/// Returns `true` if a 32-bit CPUID leaf word returned the all-ones poison sentinel.
#[inline]
#[must_use]
pub const fn is_poison_cpuid(raw: u32) -> bool {
    raw == HW_POISON_U32
}

/// Validates that a raw 64-bit MSR read is not the all-ones poison sentinel.
#[inline]
pub const fn validate_msr_read(raw: u64) -> Result<u64, CatMbaError> {
    if is_poison_msr(raw) {
        Err(CatMbaError::HardwarePoison)
    } else {
        Ok(raw)
    }
}

/// Returns `true` iff `mask` is non-zero, non-poison, fits within `cbm_len` bits
/// (`1..=MAX_L3_CAT_WAY_BITS`), and consists of a single contiguous run of `1` bits.
#[inline]
#[must_use]
pub const fn is_contiguous_nonzero_mask(mask: u64, cbm_len: u32) -> bool {
    if cbm_len == 0 || cbm_len > MAX_L3_CAT_WAY_BITS {
        return false;
    }
    if mask == 0 || is_poison_msr(mask) {
        return false;
    }
    let width_mask = (1u64 << cbm_len) - 1;
    if (mask & !width_mask) != 0 {
        return false;
    }
    let shifted = mask >> mask.trailing_zeros();
    match shifted.checked_add(1) {
        Some(next) => next.is_power_of_two(),
        None => false,
    }
}

/// Validated Zen 5 L3 CAT/CDP and MBA hardware capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3CatCaps {
    /// Width of L3 capacity bitmask in bits (`1..=MAX_L3_CAT_WAY_BITS`).
    pub cbm_len: u32,
    /// Number of hardware CLOS entries (`1..=MAX_CLOS_IDS`).
    pub clos_count: u16,
    /// Whether Code and Data Prioritization (CDP) is supported.
    pub cdp_supported: bool,
    /// Whether Memory Bandwidth Allocation (MBA) throttling is supported.
    pub mba_supported: bool,
    /// Maximum supported MBA throttle delay percentage (`0..=MBA_MAX_THROTTLE_PCT`).
    pub mba_max_throttle_pct: u8,
}

impl L3CatCaps {
    /// Parses and validates L3 CAT/CDP/MBA capability words, rejecting all-ones
    /// CPUID poison values (`DAB-1213`) and out-of-range hardware claims.
    pub const fn parse(
        cpuid_eax: u32,
        cpuid_edx: u32,
        cdp_supported: bool,
        mba_supported: bool,
        mba_max_throttle_pct: u8,
    ) -> Result<Self, CatMbaError> {
        if is_poison_cpuid(cpuid_eax) || is_poison_cpuid(cpuid_edx) {
            return Err(CatMbaError::HardwarePoison);
        }
        let cbm_len = (cpuid_eax & 0x1F) + 1;
        if cbm_len == 0 || cbm_len > MAX_L3_CAT_WAY_BITS {
            return Err(CatMbaError::InvalidCaps);
        }
        let clos_raw = (cpuid_edx & 0xFFFF) + 1;
        if clos_raw == 0 || clos_raw > MAX_CLOS_IDS as u32 {
            return Err(CatMbaError::InvalidCaps);
        }
        if mba_supported && mba_max_throttle_pct > MBA_MAX_THROTTLE_PCT {
            return Err(CatMbaError::InvalidMbaThrottle);
        }
        Ok(Self {
            cbm_len,
            clos_count: clos_raw as u16,
            cdp_supported,
            mba_supported,
            mba_max_throttle_pct: if mba_supported {
                mba_max_throttle_pct
            } else {
                0
            },
        })
    }

    /// Validates that `clos_id` falls inside `0..self.clos_count`.
    #[inline]
    pub const fn validate_clos_id(self, clos_id: u16) -> Result<u16, CatMbaError> {
        if self.clos_count == 0 || self.clos_count > MAX_CLOS_IDS {
            return Err(CatMbaError::InvalidCaps);
        }
        if clos_id >= self.clos_count {
            return Err(CatMbaError::InvalidClosId);
        }
        Ok(clos_id)
    }

    /// Validates a single L3 CAT CLOS bitmask against `self`.
    #[inline]
    pub const fn validate_cat_mask(self, clos_id: u16, mask: u64) -> Result<u64, CatMbaError> {
        if let Err(err) = self.validate_clos_id(clos_id) {
            return Err(err);
        }
        if !is_contiguous_nonzero_mask(mask, self.cbm_len) {
            return Err(CatMbaError::InvalidBitmask);
        }
        Ok(mask)
    }

    /// Validates a CDP `(code_mask, data_mask)` pair for `clos_id`.
    #[inline]
    pub const fn validate_cdp_pair(
        self,
        clos_id: u16,
        code_mask: u64,
        data_mask: u64,
    ) -> Result<(u64, u64), CatMbaError> {
        if !self.cdp_supported {
            return Err(CatMbaError::CdpUnsupported);
        }
        if let Err(err) = self.validate_clos_id(clos_id) {
            return Err(err);
        }
        if !is_contiguous_nonzero_mask(code_mask, self.cbm_len)
            || !is_contiguous_nonzero_mask(data_mask, self.cbm_len)
        {
            return Err(CatMbaError::InvalidBitmask);
        }
        Ok((code_mask, data_mask))
    }

    /// Clamps a requested MBA throttle percentage into `0..=min(mba_max_throttle_pct, MBA_MAX_THROTTLE_PCT)`.
    #[inline]
    pub const fn clamp_mba_throttle(self, requested_pct: u8) -> Result<u8, CatMbaError> {
        if !self.mba_supported {
            return Err(CatMbaError::MbaUnsupported);
        }
        let cap = if self.mba_max_throttle_pct < MBA_MAX_THROTTLE_PCT {
            self.mba_max_throttle_pct
        } else {
            MBA_MAX_THROTTLE_PCT
        };
        if requested_pct > cap {
            Ok(cap)
        } else {
            Ok(requested_pct)
        }
    }
}

/// Encodes `(rmid, clos_id)` into an `IA32_PQR_ASSOC` MSR value after bounds checking.
#[inline]
pub const fn encode_pqr_assoc(
    rmid: u32,
    clos_id: u16,
    clos_count: u16,
) -> Result<u64, CatMbaError> {
    if rmid > PQR_ASSOC_RMID_MASK {
        return Err(CatMbaError::InvalidRmid);
    }
    if clos_count == 0 || clos_count > MAX_CLOS_IDS {
        return Err(CatMbaError::InvalidCaps);
    }
    if clos_id >= clos_count {
        return Err(CatMbaError::InvalidClosId);
    }
    Ok((rmid as u64) | ((clos_id as u64) << 32))
}

/// Decodes a raw `IA32_PQR_ASSOC` MSR value, rejecting poison reads and invalid CLOS IDs.
#[inline]
pub const fn decode_pqr_assoc(raw: u64, clos_count: u16) -> Result<(u32, u16), CatMbaError> {
    if is_poison_msr(raw) {
        return Err(CatMbaError::HardwarePoison);
    }
    if clos_count == 0 || clos_count > MAX_CLOS_IDS {
        return Err(CatMbaError::InvalidCaps);
    }
    let rmid = (raw as u32) & PQR_ASSOC_RMID_MASK;
    let clos_id = ((raw >> 32) & 0xFFFF) as u16;
    if clos_id >= clos_count {
        return Err(CatMbaError::InvalidClosId);
    }
    Ok((rmid, clos_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zen5_cat_cdp_mba_and_poison_guards() {
        // Poison rejection.
        assert_eq!(
            validate_msr_read(HW_POISON_U64),
            Err(CatMbaError::HardwarePoison)
        );
        assert_eq!(
            L3CatCaps::parse(HW_POISON_U32, 15, true, true, 90),
            Err(CatMbaError::HardwarePoison)
        );
        assert_eq!(
            L3CatCaps::parse(15, HW_POISON_U32, true, true, 90),
            Err(CatMbaError::HardwarePoison)
        );
        assert_eq!(
            L3CatCaps::parse(15, 15, true, true, 95),
            Err(CatMbaError::InvalidMbaThrottle)
        );
        assert_eq!(
            L3CatCaps::parse(15, MAX_CLOS_IDS as u32, true, true, 90),
            Err(CatMbaError::InvalidCaps)
        );

        // 16-way L3, 16 CLOS entries, CDP + MBA (max 90%).
        let caps = L3CatCaps::parse(15, 15, true, true, 90).unwrap();
        assert_eq!(caps.cbm_len, 16);
        assert_eq!(caps.clos_count, 16);

        // Contiguous bitmasks accepted; zero, gaps, overflow, poison rejected.
        assert_eq!(caps.validate_cat_mask(0, 0x000F), Ok(0x000F));
        assert_eq!(caps.validate_cat_mask(15, 0xFFFF), Ok(0xFFFF));
        assert_eq!(caps.validate_cat_mask(15, 0x00F0), Ok(0x00F0));
        assert_eq!(
            caps.validate_cat_mask(0, 0),
            Err(CatMbaError::InvalidBitmask)
        );
        assert_eq!(
            caps.validate_cat_mask(0, 0x0015),
            Err(CatMbaError::InvalidBitmask)
        );
        assert_eq!(
            caps.validate_cat_mask(0, 0x1_0000),
            Err(CatMbaError::InvalidBitmask)
        );
        assert_eq!(
            caps.validate_cat_mask(0, HW_POISON_U64),
            Err(CatMbaError::InvalidBitmask)
        );
        assert_eq!(
            caps.validate_cat_mask(16, 0x000F),
            Err(CatMbaError::InvalidClosId)
        );

        // CDP pair validation.
        assert_eq!(
            caps.validate_cdp_pair(1, 0x00FF, 0xFF00),
            Ok((0x00FF, 0xFF00))
        );
        assert_eq!(
            caps.validate_cdp_pair(1, 0x00FF, 0x0101),
            Err(CatMbaError::InvalidBitmask)
        );
        let no_cdp = L3CatCaps::parse(15, 15, false, false, 0).unwrap();
        assert_eq!(
            no_cdp.validate_cdp_pair(0, 0x0F, 0xF0),
            Err(CatMbaError::CdpUnsupported)
        );
        assert_eq!(
            no_cdp.clamp_mba_throttle(50),
            Err(CatMbaError::MbaUnsupported)
        );

        // MBA throttle clamping.
        assert_eq!(caps.clamp_mba_throttle(40), Ok(40));
        assert_eq!(caps.clamp_mba_throttle(100), Ok(90));
        assert_eq!(caps.clamp_mba_throttle(u8::MAX), Ok(90));

        // PQR_ASSOC roundtrip and bounds.
        let encoded = encode_pqr_assoc(0x123, 7, caps.clos_count).unwrap();
        assert_eq!(decode_pqr_assoc(encoded, caps.clos_count), Ok((0x123, 7)));
        assert_eq!(
            encode_pqr_assoc(PQR_ASSOC_RMID_MASK + 1, 0, caps.clos_count),
            Err(CatMbaError::InvalidRmid)
        );
        assert_eq!(
            decode_pqr_assoc(HW_POISON_U64, caps.clos_count),
            Err(CatMbaError::HardwarePoison)
        );
        assert_eq!(
            decode_pqr_assoc(16u64 << 32, caps.clos_count),
            Err(CatMbaError::InvalidClosId)
        );
    }
}
