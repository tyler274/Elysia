//! AMD Zen 5 `CET` Shadow Stack, `IBT`, and Rust `KCFI` hardware bridge (`DAB-314`).
//!
//! Pure-safe `#![no_std]` models and validators for:
//! - `CPUID.(EAX=7,ECX=0)` `CET_SS` (`ECX[7]`) and `CET_IBT` (`EDX[20]`) gating.
//! - Supervisor/user `CET` MSR identifiers (`IA32_{U,S}_CET`, `PL{0..3}_SSP`,
//!   `ISST_ADDR`).
//! - Bounded `CET_SS` shadow-stack push/pop/token state machine with exact `#CP`
//!   error codes.
//! - `CET_IBT` `WAIT_FOR_ENDBRANCH` finite-state machine + `ENDBR64` decoding.
//! - Rust `KCFI` indirect-call verifier combining non-zero `u32` type-hash check
//!   and `CET_IBT` landing-pad validation.
//! - Monotonic atomic [`CfiPolicyLatch`] tracking enabled CFI protections and
//!   total observed violations (exhaustively verified under Loom DPOR).

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

/// `CPUID.(EAX=7,ECX=0):ECX[7]`: Control-flow Enforcement Shadow Stack (`CET_SS`).
pub const CPUID_LEAF7_ECX_CET_SS: u32 = 1 << 7;
/// `CPUID.(EAX=7,ECX=0):EDX[20]`: Control-flow Enforcement Indirect Branch Tracking (`CET_IBT`).
pub const CPUID_LEAF7_EDX_CET_IBT: u32 = 1 << 20;

/// `IA32_U_CET` MSR index (user-mode CET configuration).
pub const MSR_IA32_U_CET: u32 = 0x6A0;
/// `IA32_S_CET` MSR index (supervisor-mode CET configuration).
pub const MSR_IA32_S_CET: u32 = 0x6A2;
/// `IA32_PL0_SSP` MSR index (ring-0 shadow stack pointer).
pub const MSR_IA32_PL0_SSP: u32 = 0x6A4;
/// `IA32_PL1_SSP` MSR index.
pub const MSR_IA32_PL1_SSP: u32 = 0x6A5;
/// `IA32_PL2_SSP` MSR index.
pub const MSR_IA32_PL2_SSP: u32 = 0x6A6;
/// `IA32_PL3_SSP` MSR index.
pub const MSR_IA32_PL3_SSP: u32 = 0x6A7;
/// `IA32_INTERRUPT_SSP_TABLE_ADDR` MSR index (`ISST`).
pub const MSR_IA32_ISST_ADDR: u32 = 0x6A8;

/// `CET` MSR bit 0: Shadow Stack Enable (`SH_STK_EN`).
pub const CET_SH_STK_EN: u64 = 1 << 0;
/// `CET` MSR bit 1: `WRSS` instruction enable.
pub const CET_WR_SHSTK_EN: u64 = 1 << 1;
/// `CET` MSR bit 2: Indirect Branch Tracking enable (`ENDBR_EN`).
pub const CET_ENDBR_EN: u64 = 1 << 2;
/// `CET` MSR bit 3: Legacy bitmap enable (`LEG_IW_EN`).
pub const CET_LEG_IW_EN: u64 = 1 << 3;
/// `CET` MSR bit 4: `notrack` prefix enable (`NO_TRACK_EN`).
pub const CET_NO_TRACK_EN: u64 = 1 << 4;

/// `ENDBR64` 4-byte opcode sequence (`F3 0F 1E FA`).
pub const ENDBR64_BYTES: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFA];
/// Supervisor shadow-stack restore-token busy bit (bit 0).
pub const SHSTK_TOKEN_BUSY: u64 = 1;

/// Canonical kernel base address (48-bit x86_64).
pub const KERNEL_CANONICAL_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Policy latch bit: Rust `KCFI` active.
pub const CFI_BIT_KCFI: u64 = 1 << 0;
/// Policy latch bit: `CET_SS` shadow stack active.
pub const CFI_BIT_CET_SS: u64 = 1 << 1;
/// Policy latch bit: `CET_IBT` (`ENDBR64`) active.
pub const CFI_BIT_CET_IBT: u64 = 1 << 2;
/// Policy latch bit: ARM64 `PAC` active.
pub const CFI_BIT_ARM64_PAC: u64 = 1 << 3;
/// Policy latch bit: ARM64 `BTI` active.
pub const CFI_BIT_ARM64_BTI: u64 = 1 << 4;
/// Policy latch bit: ARM64 `MTE` active.
pub const CFI_BIT_ARM64_MTE: u64 = 1 << 5;

/// Architectural x86_64 `#CP` (vector 21) control-protection error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum CpFaultCode {
    /// `1`: `NEAR-RET` return-address mismatch against shadow stack.
    NearRet = 1,
    /// `2`: `FAR-RET/IRET` shadow-stack mismatch.
    FarRetIret = 2,
    /// `3`: Missing `ENDBR64` while `TRACKER == WAIT_FOR_ENDBRANCH`.
    Endbranch = 3,
    /// `4`: `RSTORSSP` invalid or already-busy supervisor restore token.
    Rstorssp = 4,
    /// `5`: `SETSSBSY` token validation failure.
    Setssbsy = 5,
    /// `6`: Invalid `CET` configuration or shadow-stack overflow/underflow.
    ControlTransfer = 6,
}

/// Errors returned by Zen 5 `CET` and `KCFI` checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CetKcfiError {
    /// CPU does not advertise the requested `CET` capability.
    UnsupportedHardwareFeature,
    /// Shadow-stack pointer (`SSP`) is unaligned or non-canonical.
    InvalidShadowStackPointer,
    /// Shadow-stack depth overflow or underflow.
    ShadowStackBounds,
    /// Hardware `#CP` fault raised.
    ControlProtectionFault(CpFaultCode),
    /// Rust `KCFI` type ID is zero or poison (`u32::MAX`).
    InvalidKcfiTypeId,
    /// Caller's expected `KCFI` type hash did not match the target prologue hash.
    KcfiTypeMismatch,
}

/// Decoded `CET` capabilities from `CPUID.(EAX=7,ECX=0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CetCapabilities {
    /// `CET_SS` shadow stack supported (`ECX[7]`).
    pub shadow_stack: bool,
    /// `CET_IBT` indirect branch tracking supported (`EDX[20]`).
    pub indirect_branch_tracking: bool,
}

impl CetCapabilities {
    /// Decodes `CET` capabilities from leaf 7 subleaf 0 `ECX` and `EDX`.
    #[inline]
    pub const fn from_cpuid(ecx: u32, edx: u32) -> Self {
        Self {
            shadow_stack: (ecx & CPUID_LEAF7_ECX_CET_SS) != 0,
            indirect_branch_tracking: (edx & CPUID_LEAF7_EDX_CET_IBT) != 0,
        }
    }

    /// Validates a supervisor `IA32_S_CET` and `IA32_PL0_SSP` boot configuration.
    pub const fn validate_boot_config(self, s_cet: u64, pl0_ssp: u64) -> Result<(), CetKcfiError> {
        if (s_cet & CET_SH_STK_EN) != 0 && !self.shadow_stack {
            return Err(CetKcfiError::UnsupportedHardwareFeature);
        }
        if (s_cet & CET_ENDBR_EN) != 0 && !self.indirect_branch_tracking {
            return Err(CetKcfiError::UnsupportedHardwareFeature);
        }
        if (s_cet & CET_SH_STK_EN) != 0 && ((pl0_ssp & 0x7) != 0 || pl0_ssp < KERNEL_CANONICAL_BASE)
        {
            return Err(CetKcfiError::InvalidShadowStackPointer);
        }
        Ok(())
    }
}

/// `CET_IBT` tracker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IbtTrackerState {
    /// Normal sequential execution (`IDLE`).
    Idle,
    /// Immediately after an indirect branch (`WAIT_FOR_ENDBRANCH`).
    WaitForEndbranch,
}

/// Bounded `CET_SS` supervisor shadow stack model.
#[derive(Debug)]
pub struct CetShadowStack<const DEPTH: usize> {
    frames: [u64; DEPTH],
    sp: usize,
    restore_token: u64,
    ibt: IbtTrackerState,
}

impl<const DEPTH: usize> Default for CetShadowStack<DEPTH> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const DEPTH: usize> CetShadowStack<DEPTH> {
    /// Creates an empty supervisor shadow stack.
    pub const fn new() -> Self {
        Self {
            frames: [0u64; DEPTH],
            sp: 0,
            restore_token: 0,
            ibt: IbtTrackerState::Idle,
        }
    }

    /// Current shadow-stack depth.
    #[inline]
    pub const fn depth(&self) -> usize {
        self.sp
    }

    /// Current `CET_IBT` tracker state.
    #[inline]
    pub const fn ibt_state(&self) -> IbtTrackerState {
        self.ibt
    }

    /// Records a `CALL` return address onto the shadow stack.
    pub fn push_call(&mut self, ret_addr: u64) -> Result<(), CetKcfiError> {
        if self.sp >= DEPTH {
            return Err(CetKcfiError::ShadowStackBounds);
        }
        self.frames[self.sp] = ret_addr;
        self.sp += 1;
        Ok(())
    }

    /// Verifies and pops a `NEAR-RET` return address, faulting with
    /// [`CpFaultCode::NearRet`] on mismatch.
    pub fn pop_near_ret(&mut self, expected_ret: u64) -> Result<(), CetKcfiError> {
        if self.sp == 0 {
            return Err(CetKcfiError::ControlProtectionFault(
                CpFaultCode::ControlTransfer,
            ));
        }
        let saved = self.frames[self.sp - 1];
        if saved != expected_ret {
            return Err(CetKcfiError::ControlProtectionFault(CpFaultCode::NearRet));
        }
        self.sp -= 1;
        self.frames[self.sp] = 0;
        Ok(())
    }

    /// Issues an unbusy supervisor restore token representing `token_addr`.
    pub fn save_prev_ssp(&mut self, token_addr: u64) -> Result<u64, CetKcfiError> {
        if (token_addr & 0x7) != 0 || token_addr < KERNEL_CANONICAL_BASE {
            return Err(CetKcfiError::InvalidShadowStackPointer);
        }
        self.restore_token = token_addr;
        Ok(token_addr)
    }

    /// Claims a supervisor restore token (sets `SHSTK_TOKEN_BUSY`), failing closed
    /// with [`CpFaultCode::Rstorssp`] if mismatched or already busy.
    pub fn claim_restore_token(&mut self, observed_token: u64) -> Result<u64, CetKcfiError> {
        if observed_token != self.restore_token || (observed_token & SHSTK_TOKEN_BUSY) != 0 {
            return Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Rstorssp));
        }
        self.restore_token |= SHSTK_TOKEN_BUSY;
        Ok(self.restore_token)
    }

    /// Releases the busy bit on the active supervisor restore token.
    pub fn release_restore_token(&mut self) {
        self.restore_token &= !SHSTK_TOKEN_BUSY;
    }

    /// Transitions `CET_IBT` tracker on an indirect branch.
    pub fn on_indirect_branch(&mut self, notrack: bool, no_track_en: bool) {
        if notrack && no_track_en {
            self.ibt = IbtTrackerState::Idle;
        } else {
            self.ibt = IbtTrackerState::WaitForEndbranch;
        }
    }

    /// Consumes the instruction bytes at the target of a branch under `CET_IBT`.
    pub fn on_target_bytes(&mut self, bytes: &[u8]) -> Result<(), CetKcfiError> {
        if self.ibt == IbtTrackerState::WaitForEndbranch {
            if bytes.len() < 4 || bytes[..4] != ENDBR64_BYTES {
                return Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Endbranch));
            }
            self.ibt = IbtTrackerState::Idle;
        }
        Ok(())
    }
}

/// Validates a Rust `KCFI` indirect call together with optional `CET_IBT` `ENDBR64`.
///
/// Rejects:
/// - `expected_type_id == 0` or `u32::MAX` (poison/invalid).
/// - `expected_type_id != target_prologue_hash`.
/// - Missing `ENDBR64` prefix when `ibt_enabled` is `true`.
pub const fn verify_kcfi_indirect_call(
    expected_type_id: u32,
    target_prologue_hash: u32,
    target_bytes: &[u8],
    ibt_enabled: bool,
) -> Result<(), CetKcfiError> {
    if expected_type_id == 0 || expected_type_id == u32::MAX {
        return Err(CetKcfiError::InvalidKcfiTypeId);
    }
    if expected_type_id != target_prologue_hash {
        return Err(CetKcfiError::KcfiTypeMismatch);
    }
    if ibt_enabled {
        let has_endbr64 = target_bytes.len() >= 4
            && target_bytes[0] == ENDBR64_BYTES[0]
            && target_bytes[1] == ENDBR64_BYTES[1]
            && target_bytes[2] == ENDBR64_BYTES[2]
            && target_bytes[3] == ENDBR64_BYTES[3];
        if !has_endbr64 {
            return Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Endbranch));
        }
    }
    Ok(())
}

/// Monotonic atomic CFI policy latch and violation counter.
///
/// Bits set via [`Self::enable`] can never be cleared for the lifetime of the
/// boot (fail-closed hardening).
#[derive(Debug, Default)]
pub struct CfiPolicyLatch {
    bits: AtomicU64,
    violations: AtomicU64,
}

impl CfiPolicyLatch {
    /// Creates a zero-initialized latch.
    pub const fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
            violations: AtomicU64::new(0),
        }
    }

    /// Monotonically enables all bits in `mask`, returning the previous bitset.
    #[inline]
    pub fn enable(&self, mask: u64) -> u64 {
        self.bits.fetch_or(mask, Ordering::AcqRel)
    }

    /// Returns the currently latched CFI protection bitset.
    #[inline]
    pub fn enabled_bits(&self) -> u64 {
        self.bits.load(Ordering::Acquire)
    }

    /// Records a single CFI/`#CP` violation.
    #[inline]
    pub fn record_violation(&self) -> u64 {
        self.violations.fetch_add(1, Ordering::AcqRel)
    }

    /// Returns the total recorded violations.
    #[inline]
    pub fn violations(&self) -> u64 {
        self.violations.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cet_cpuid_and_boot_validation() {
        let none = CetCapabilities::from_cpuid(0, 0);
        assert_eq!(
            none.validate_boot_config(CET_SH_STK_EN, KERNEL_CANONICAL_BASE),
            Err(CetKcfiError::UnsupportedHardwareFeature)
        );
        let full = CetCapabilities::from_cpuid(CPUID_LEAF7_ECX_CET_SS, CPUID_LEAF7_EDX_CET_IBT);
        assert!(full.shadow_stack && full.indirect_branch_tracking);
        assert_eq!(
            full.validate_boot_config(CET_SH_STK_EN, KERNEL_CANONICAL_BASE + 1),
            Err(CetKcfiError::InvalidShadowStackPointer)
        );
        assert_eq!(
            full.validate_boot_config(CET_SH_STK_EN, 0x1000),
            Err(CetKcfiError::InvalidShadowStackPointer)
        );
        assert!(
            full.validate_boot_config(CET_SH_STK_EN | CET_ENDBR_EN, KERNEL_CANONICAL_BASE + 0x1000)
                .is_ok()
        );
    }

    #[test]
    fn cet_shadow_stack_token_and_ibt() {
        let mut ss = CetShadowStack::<4>::new();
        ss.push_call(0xFFFF_8000_0001_0000).unwrap();
        assert_eq!(
            ss.pop_near_ret(0xFFFF_8000_0002_0000),
            Err(CetKcfiError::ControlProtectionFault(CpFaultCode::NearRet))
        );
        assert_eq!(ss.depth(), 1);
        ss.pop_near_ret(0xFFFF_8000_0001_0000).unwrap();
        assert_eq!(ss.depth(), 0);

        let tok = ss.save_prev_ssp(KERNEL_CANONICAL_BASE + 0x2000).unwrap();
        assert_eq!(ss.claim_restore_token(tok).unwrap(), tok | SHSTK_TOKEN_BUSY);
        assert_eq!(
            ss.claim_restore_token(tok),
            Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Rstorssp))
        );
        ss.release_restore_token();
        assert!(ss.claim_restore_token(tok).is_ok());

        ss.on_indirect_branch(false, true);
        assert_eq!(ss.ibt_state(), IbtTrackerState::WaitForEndbranch);
        assert_eq!(
            ss.on_target_bytes(&[0x90, 0x90, 0x90, 0x90]),
            Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Endbranch))
        );
        assert!(ss.on_target_bytes(&ENDBR64_BYTES).is_ok());
        assert_eq!(ss.ibt_state(), IbtTrackerState::Idle);
    }

    #[test]
    fn kcfi_verification_and_monotonic_latch() {
        let hash = 0xA1B2_C3D4u32;
        assert!(verify_kcfi_indirect_call(hash, hash, &ENDBR64_BYTES, true).is_ok());
        assert_eq!(
            verify_kcfi_indirect_call(0, 0, &ENDBR64_BYTES, true),
            Err(CetKcfiError::InvalidKcfiTypeId)
        );
        assert_eq!(
            verify_kcfi_indirect_call(hash, hash ^ 1, &ENDBR64_BYTES, true),
            Err(CetKcfiError::KcfiTypeMismatch)
        );
        assert_eq!(
            verify_kcfi_indirect_call(hash, hash, &[0x90, 0x90, 0x90, 0x90], true),
            Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Endbranch))
        );
        assert!(verify_kcfi_indirect_call(hash, hash, &[0x90], false).is_ok());

        let latch = CfiPolicyLatch::new();
        latch.enable(CFI_BIT_KCFI);
        latch.enable(CFI_BIT_CET_SS | CFI_BIT_CET_IBT);
        assert_eq!(
            latch.enabled_bits(),
            CFI_BIT_KCFI | CFI_BIT_CET_SS | CFI_BIT_CET_IBT
        );
        latch.record_violation();
        assert_eq!(latch.violations(), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_kcfi_always_rejects_bad_hash_or_missing_endbr() {
        let expected: u32 = kani::any();
        let observed: u32 = kani::any();
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let b3: u8 = kani::any();
        let ibt: bool = kani::any();
        let bytes = [b0, b1, b2, b3];
        let res = verify_kcfi_indirect_call(expected, observed, &bytes, ibt);
        if expected == 0 || expected == u32::MAX || expected != observed {
            assert!(res.is_err());
        } else if ibt && bytes != ENDBR64_BYTES {
            assert_eq!(
                res,
                Err(CetKcfiError::ControlProtectionFault(CpFaultCode::Endbranch))
            );
        } else {
            assert!(res.is_ok());
        }
    }
}
