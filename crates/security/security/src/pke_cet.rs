//! Hardware `CR4.PKE` / `WRPKRU` (`PKU` / `XOM`) and `CET` control-register validators.
//!
//! Pure-safe `#![no_std]` encoders matching AMD64 / Zen 5 architectural definitions.

#![forbid(unsafe_code)]

use crate::SecurityError;
use crate::mitigations::{MitigationPolicy, PKEY_COUNT, PKEY_DISABLE_ACCESS, PKEY_DISABLE_WRITE};

/// `CR4` bit 22: Protection Keys Enable (`CR4.PKE`).
pub const CR4_PKE: u64 = 1 << 22;
/// `CR4` bit 23: Control-flow Enforcement Technology (`CR4.CET`).
pub const CR4_CET: u64 = 1 << 23;
/// `XCR0` bit 9: PKRU state enable for `XSAVE`/`XRSTOR`.
pub const XCR0_PKRU: u64 = 1 << 9;
/// `IA32_S_CET` (`0x6A2`) bit 0: Supervisor Shadow Stack Enable.
pub const MSR_S_CET_SH_STK_EN: u64 = 1 << 0;
/// `IA32_S_CET` (`0x6A2`) bit 2: Supervisor Indirect Branch Tracking (`ENDBR64`) Enable.
pub const MSR_S_CET_ENDBR_EN: u64 = 1 << 2;
/// `IA32_U_CET` (`0x6A0`) bit 0: User Shadow Stack Enable.
pub const MSR_U_CET_SH_STK_EN: u64 = 1 << 0;
/// `IA32_U_CET` (`0x6A0`) bit 2: User Indirect Branch Tracking Enable.
pub const MSR_U_CET_ENDBR_EN: u64 = 1 << 2;

/// Validated 32-bit `PKRU` register value governing protection keys `0..16`.
///
/// Each key `k` occupies 2 bits `[2k+1 : 2k]`:
/// - bit 0 (`AD`): Access Disable (`PKEY_DISABLE_ACCESS`)
/// - bit 1 (`WD`): Write Disable (`PKEY_DISABLE_WRITE`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PkruWord(u32);

impl Default for PkruWord {
    fn default() -> Self {
        Self::DEFAULT_ALL_RW
    }
}

impl PkruWord {
    /// Default `PKRU` word granting full read/write access on all 16 keys.
    pub const DEFAULT_ALL_RW: Self = Self(0);

    /// Wraps a raw 32-bit `PKRU` value, rejecting policies that lock out default key `0`.
    #[inline]
    pub const fn from_raw_safe(raw: u32) -> Result<Self, SecurityError> {
        // Key 0 governs normal executable/data mappings and must never be access-disabled.
        if (raw & 0x3) != 0 {
            return Err(SecurityError::Eperm);
        }
        Ok(Self(raw))
    }

    /// Returns the raw 32-bit `PKRU` word for `WRPKRU`.
    #[inline]
    pub const fn to_raw(self) -> u32 {
        self.0
    }

    /// Returns the 2-bit `(WD, AD)` field for protection key `pkey`.
    #[inline]
    pub const fn key_bits(self, pkey: usize) -> Result<u32, SecurityError> {
        if pkey >= PKEY_COUNT {
            return Err(SecurityError::Einval);
        }
        Ok((self.0 >> (pkey * 2)) & 0x3)
    }

    /// Sets `(AD, WD)` rights for a non-zero protection key (`1..16`).
    ///
    /// Refuses mutations to key `0` so kernel/runtime defaults remain accessible.
    #[inline]
    pub const fn with_key_rights(
        self,
        pkey: usize,
        access_rights: u64,
    ) -> Result<Self, SecurityError> {
        if pkey == 0 || pkey >= PKEY_COUNT {
            return Err(SecurityError::Einval);
        }
        if (access_rights & !(PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE)) != 0 {
            return Err(SecurityError::Einval);
        }
        let shift = pkey * 2;
        let cleared = self.0 & !(0x3u32 << shift);
        Ok(Self(cleared | ((access_rights as u32) << shift)))
    }

    /// Configures a non-zero key as Execute-Only Memory (`XOM`: `AD=1, WD=1`).
    ///
    /// On x86_64/Zen 5 with `CR4.PKE`, data reads and writes fault while instruction
    /// fetches still succeed on `PROT_EXEC` pages tagged with `pkey`.
    #[inline]
    pub const fn with_xom_key(self, pkey: usize) -> Result<Self, SecurityError> {
        self.with_key_rights(pkey, PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE)
    }

    /// Returns `true` if `pkey` permits data reads (`AD == 0`).
    #[inline]
    pub const fn can_read(self, pkey: usize) -> bool {
        if pkey >= PKEY_COUNT {
            return false;
        }
        ((self.0 >> (pkey * 2)) & (PKEY_DISABLE_ACCESS as u32)) == 0
    }

    /// Returns `true` if `pkey` permits data writes (`AD == 0 && WD == 0`).
    #[inline]
    pub const fn can_write(self, pkey: usize) -> bool {
        if pkey >= PKEY_COUNT {
            return false;
        }
        ((self.0 >> (pkey * 2)) & 0x3) == 0
    }
}

/// Validates that `CR4` and `XCR0` enable `PKU` consistently before issuing `WRPKRU`.
#[inline]
pub const fn validate_pku_hw_enable(cr4: u64, xcr0: u64) -> Result<(), SecurityError> {
    if (cr4 & CR4_PKE) == 0 || (xcr0 & XCR0_PKRU) == 0 {
        return Err(SecurityError::Eperm);
    }
    Ok(())
}

/// Derives the active mmap `MitigationPolicy` gated by live `CR4.PKE` and `XCR0.PKRU` bits.
///
/// Keeps `enable_pku` strictly `false` unless both hardware enable bits are set,
/// preventing `#GP` faults on guests or CPUs without PKU support.
#[inline]
pub const fn mmap_policy_for_hw(cr4: u64, xcr0: u64) -> MitigationPolicy {
    let mut policy = MitigationPolicy::nx_only();
    let pku_hw = matches!(validate_pku_hw_enable(cr4, xcr0), Ok(()));
    policy.caps.pku = pku_hw;
    policy.enable_pku = pku_hw;
    policy
}

/// Validates that supervisor `CET` (`CR4.CET`, `SHSTK`, `ENDBR64`) cannot be weakened.
#[inline]
pub const fn validate_supervisor_cet_update(
    cr4: u64,
    current_s_cet: u64,
    new_s_cet: u64,
) -> Result<(), SecurityError> {
    if (cr4 & CR4_CET) == 0 {
        return Err(SecurityError::Eperm);
    }
    let required = MSR_S_CET_SH_STK_EN | MSR_S_CET_ENDBR_EN;
    if (current_s_cet & required) == required && (new_s_cet & required) != required {
        return Err(SecurityError::Eperm);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkru_xom_and_cet_validators() {
        let base = PkruWord::DEFAULT_ALL_RW;
        assert_eq!(PkruWord::from_raw_safe(0x1), Err(SecurityError::Eperm));
        assert_eq!(
            base.with_key_rights(0, PKEY_DISABLE_ACCESS),
            Err(SecurityError::Einval)
        );
        let xom = base.with_xom_key(5).unwrap();
        assert!(!xom.can_read(5));
        assert!(!xom.can_write(5));
        assert!(xom.can_read(0) && xom.can_write(0));
        assert_eq!(xom.key_bits(5), Ok(0x3));
        assert_eq!(validate_pku_hw_enable(CR4_PKE, XCR0_PKRU), Ok(()));
        assert_eq!(
            validate_pku_hw_enable(0, XCR0_PKRU),
            Err(SecurityError::Eperm)
        );
        let pku_off = mmap_policy_for_hw(CR4_PKE, 0);
        assert!(pku_off.enable_nx && !pku_off.enable_pku && !pku_off.caps.pku);
        let pku_on = mmap_policy_for_hw(CR4_PKE, XCR0_PKRU);
        assert!(pku_on.enable_nx && pku_on.enable_pku && pku_on.caps.pku);

        let locked = MSR_S_CET_SH_STK_EN | MSR_S_CET_ENDBR_EN;
        assert_eq!(
            validate_supervisor_cet_update(CR4_CET, locked, MSR_S_CET_ENDBR_EN),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            validate_supervisor_cet_update(CR4_CET, locked, locked),
            Ok(())
        );
    }
}
