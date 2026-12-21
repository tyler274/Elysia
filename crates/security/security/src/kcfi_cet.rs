//! Rust `kcfi` indirect-call verifier, AMD Zen 5 `CET SHSTK` / `IBT` (`ENDBR64`)
//! transition state machine, and `pinsyscalls` + `XOM` origin cross-check.
//!
//! All helpers are pure-safe `#![no_std]` with zero heap allocation and match
//! x86_64 / AMD Zen 5 control-flow enforcement semantics.

#![forbid(unsafe_code)]

use crate::mitigations::{PROT_EXEC, is_xom_request};
use crate::pinsyscalls::{PinDecision, PinSyscallsTable};
use crate::pke_cet::{
    CR4_CET, MSR_S_CET_ENDBR_EN, MSR_S_CET_SH_STK_EN, MSR_U_CET_ENDBR_EN, MSR_U_CET_SH_STK_EN,
    PkruWord,
};
use crate::uaccess::USER_VA_MAX;

/// Canonical 4-byte `ENDBR64` instruction opcode (`F3 0F 1E FA`).
pub const ENDBR64_BYTES: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFA];

/// Little-endian 32-bit encoding of `ENDBR64`.
pub const ENDBR64_OPCODE: u32 = u32::from_le_bytes(ENDBR64_BYTES);

/// Minimum kernel virtual address on canonical 48-bit x86_64 (`-128 TiB`).
pub const KERNEL_CANONICAL_START: u64 = 0xFFFF_8000_0000_0000;

/// Architectural busy bit (bit 0) inside a CET shadow-stack restore token.
pub const SHSTK_TOKEN_BUSY: u64 = 1 << 0;

/// Default fixed capacity for [`KcfiTable`].
pub const DEFAULT_MAX_KCFI_ENTRIES: usize = 32;

/// Execution privilege domain for control-flow and shadow-stack validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfiDomain {
    /// Supervisor / kernel mode (`CPL == 0`).
    Kernel,
    /// User mode (`CPL == 3`).
    User,
}

/// Non-zero 32-bit Rust/LLVM `kcfi` type identifier placed before indirect-call targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcfiTypeId(u32);

impl KcfiTypeId {
    /// Wraps a raw 32-bit `kcfi` type hash, rejecting `0` and `u32::MAX` sentinel values.
    #[inline]
    pub const fn new(raw: u32) -> Result<Self, KcfiCetError> {
        if raw == 0 || raw == u32::MAX {
            return Err(KcfiCetError::InvalidTypeId);
        }
        Ok(Self(raw))
    }

    /// Returns the underlying 32-bit hash value.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Errors returned by `kcfi`, `CET`, and `pinsyscalls`+`XOM` transition checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KcfiCetError {
    /// Indirect branch target address is null (`0`).
    NullTarget,
    /// Target or stack pointer violates required alignment.
    UnalignedAddress,
    /// Branch target or token address falls outside the caller's canonical privilege domain.
    CrossDomainAddress,
    /// `kcfi` type identifier is `0` or `u32::MAX` (reserved poison sentinel).
    InvalidTypeId,
    /// Observed prologue `kcfi` hash does not match the caller's expected type hash.
    TypeHashMismatch,
    /// Indirect-call target is not registered in the active [`KcfiTable`].
    UnregisteredTarget,
    /// Target prologue lacks the mandatory `ENDBR64` landing pad.
    MissingEndbr64,
    /// `CET` `WAIT_ENDBR` tracker received an unexpected non-landing-pad instruction.
    EndbrStateViolation,
    /// Mutation attempted on a sealed [`KcfiTable`] or locked `CET` configuration.
    Sealed,
    /// Fixed-capacity [`KcfiTable`] has no remaining slots.
    TableFull,
    /// Invalid or overflowing range/window bounds.
    InvalidBounds,
    /// Hardware `CR4.CET` or required `IA32_{S,U}_CET` bits are not active.
    CetNotEnabled,
    /// Shadow-stack pointer (`SSP`) would overflow or underflow its window.
    ShadowStackBounds,
    /// Shadow-stack `RSTORSSP` token already has its busy bit set or fails self-pointer check.
    InvalidRestoreToken,
    /// Saved return address on the shadow stack does not match the popped `RET` target (ROP).
    ReturnAddressMismatch,
    /// Syscall origin was rejected by [`PinSyscallsTable`].
    SyscallOriginDenied,
    /// Syscall origin is not backed by execute-only (`XOM`) memory (`PROT_EXEC` + `PKRU AD=1, WD=1`).
    OriginNotXom,
}

/// Returns `true` iff `addr` is canonical and strictly inside `domain`.
#[inline]
pub const fn addr_in_domain(addr: u64, domain: CfiDomain) -> bool {
    if addr == 0 {
        return false;
    }
    match domain {
        CfiDomain::User => addr < USER_VA_MAX,
        CfiDomain::Kernel => addr >= KERNEL_CANONICAL_START,
    }
}

/// Registered indirect-call target range bound to a specific [`KcfiTypeId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcfiEntry {
    /// Inclusive canonical start address of the allowed target range.
    pub start: u64,
    /// Exclusive canonical end address of the allowed target range (`end > start`).
    pub end: u64,
    /// Expected `kcfi` prologue type hash for targets in this range.
    pub type_id: KcfiTypeId,
    /// Privilege domain owning this target range.
    pub domain: CfiDomain,
}

/// Fixed-capacity, sealable registry of permitted `kcfi` indirect-call targets.
#[derive(Clone, Debug)]
pub struct KcfiTable<const N: usize = DEFAULT_MAX_KCFI_ENTRIES> {
    entries: [Option<KcfiEntry>; N],
    len: usize,
    sealed: bool,
}

impl<const N: usize> Default for KcfiTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KcfiTable<N> {
    /// Creates an empty, unsealed `kcfi` target table.
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
            sealed: false,
        }
    }

    /// Returns the number of registered target ranges.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no target ranges are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` once [`Self::seal`] has locked the table against further mutations.
    #[inline]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Monotonically seals the table so entries cannot be added after initialization.
    #[inline]
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    /// Registers an allowed indirect-call target range `[start, end)`.
    pub fn register(&mut self, entry: KcfiEntry) -> Result<(), KcfiCetError> {
        if self.sealed {
            return Err(KcfiCetError::Sealed);
        }
        if entry.start == 0 {
            return Err(KcfiCetError::NullTarget);
        }
        if entry.end <= entry.start {
            return Err(KcfiCetError::InvalidBounds);
        }
        if !addr_in_domain(entry.start, entry.domain)
            || !addr_in_domain(entry.end - 1, entry.domain)
        {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        if self.len >= N {
            return Err(KcfiCetError::TableFull);
        }
        self.entries[self.len] = Some(entry);
        self.len += 1;
        Ok(())
    }

    /// Validates an indirect-call target address and observed prologue `kcfi` hash.
    pub fn check_target(
        &self,
        target: u64,
        expected: KcfiTypeId,
        observed_raw: u32,
        domain: CfiDomain,
    ) -> Result<(), KcfiCetError> {
        let observed = KcfiTypeId::new(observed_raw)?;
        if target == 0 {
            return Err(KcfiCetError::NullTarget);
        }
        if (target & 0x3) != 0 {
            return Err(KcfiCetError::UnalignedAddress);
        }
        if !addr_in_domain(target, domain) {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        if observed != expected {
            return Err(KcfiCetError::TypeHashMismatch);
        }
        let mut i = 0;
        while i < self.len {
            if let Some(entry) = self.entries[i]
                && entry.domain == domain
                && target >= entry.start
                && target < entry.end
            {
                return if entry.type_id == expected {
                    Ok(())
                } else {
                    Err(KcfiCetError::TypeHashMismatch)
                };
            }
            i += 1;
        }
        Err(KcfiCetError::UnregisteredTarget)
    }
}

/// Hardware `CET` indirect-branch tracker (`IBT`) state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CetTrackMode {
    /// Normal execution; no indirect branch landing pad pending.
    Idle,
    /// An indirect `CALL`/`JMP` just executed; the very next instruction must be `ENDBR64`.
    WaitForEndbr,
}

/// Per-CPU or per-task `CET` state pairing `CR4.CET`, `IA32_{S,U}_CET`, and `WAIT_ENDBR` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CetTransitionState {
    domain: CfiDomain,
    cr4: u64,
    cet_msr: u64,
    mode: CetTrackMode,
    verified_branches: u64,
    verified_returns: u64,
}

impl CetTransitionState {
    /// Constructs a validated `CET` transition tracker, requiring `CR4.CET` plus both
    /// shadow-stack and `ENDBR64` bits for `domain`.
    pub const fn new(domain: CfiDomain, cr4: u64, cet_msr: u64) -> Result<Self, KcfiCetError> {
        if (cr4 & CR4_CET) == 0 {
            return Err(KcfiCetError::CetNotEnabled);
        }
        let required = match domain {
            CfiDomain::Kernel => MSR_S_CET_SH_STK_EN | MSR_S_CET_ENDBR_EN,
            CfiDomain::User => MSR_U_CET_SH_STK_EN | MSR_U_CET_ENDBR_EN,
        };
        if (cet_msr & required) != required {
            return Err(KcfiCetError::CetNotEnabled);
        }
        Ok(Self {
            domain,
            cr4,
            cet_msr,
            mode: CetTrackMode::Idle,
            verified_branches: 0,
            verified_returns: 0,
        })
    }

    /// Returns the owning privilege domain.
    #[inline]
    pub const fn domain(self) -> CfiDomain {
        self.domain
    }

    /// Returns the raw `CR4` snapshot.
    #[inline]
    pub const fn cr4(self) -> u64 {
        self.cr4
    }

    /// Returns the raw `IA32_{S,U}_CET` MSR snapshot.
    #[inline]
    pub const fn cet_msr(self) -> u64 {
        self.cet_msr
    }

    /// Returns the current `WAIT_ENDBR` state.
    #[inline]
    pub const fn mode(self) -> CetTrackMode {
        self.mode
    }

    /// Returns the count of indirect branches verified under both `kcfi` and `ENDBR64`.
    #[inline]
    pub const fn verified_branches(self) -> u64 {
        self.verified_branches
    }

    /// Returns the count of returns verified against the shadow stack.
    #[inline]
    pub const fn verified_returns(self) -> u64 {
        self.verified_returns
    }

    /// Begins an indirect branch transition (`IDLE -> WAIT_FOR_ENDBR`).
    pub fn enter_indirect_branch(&mut self) -> Result<(), KcfiCetError> {
        if self.mode != CetTrackMode::Idle {
            return Err(KcfiCetError::EndbrStateViolation);
        }
        self.mode = CetTrackMode::WaitForEndbr;
        Ok(())
    }

    /// Verifies that the landing instruction equals [`ENDBR64_OPCODE`] and clears `WAIT_FOR_ENDBR`.
    pub fn consume_endbr64(&mut self, opcode_le: u32) -> Result<(), KcfiCetError> {
        if self.mode != CetTrackMode::WaitForEndbr {
            return Err(KcfiCetError::EndbrStateViolation);
        }
        if opcode_le != ENDBR64_OPCODE {
            return Err(KcfiCetError::MissingEndbr64);
        }
        self.mode = CetTrackMode::Idle;
        self.verified_branches = self.verified_branches.saturating_add(1);
        Ok(())
    }

    /// Executes a combined `kcfi` + `ENDBR64` + `WAIT_ENDBR` indirect-call verification.
    ///
    /// On error, `self.mode` remains unchanged (fails closed before advancing state).
    pub fn verify_indirect_call<const N: usize>(
        &mut self,
        table: &KcfiTable<N>,
        target: u64,
        expected: KcfiTypeId,
        observed_raw: u32,
        landing_opcode_le: u32,
    ) -> Result<(), KcfiCetError> {
        table.check_target(target, expected, observed_raw, self.domain)?;
        self.enter_indirect_branch()?;
        if let Err(err) = self.consume_endbr64(landing_opcode_le) {
            self.mode = CetTrackMode::Idle;
            return Err(err);
        }
        Ok(())
    }
}

/// Pure-safe architectural model of a CET shadow stack (`[base, top)` growing downward).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowStackWindow<const DEPTH: usize> {
    domain: CfiDomain,
    base: u64,
    top: u64,
    ssp: u64,
    frames: [u64; DEPTH],
    sp_index: usize,
}

impl<const DEPTH: usize> ShadowStackWindow<DEPTH> {
    /// Creates an empty shadow stack spanning `[base, top)` (`base + DEPTH * 8 == top`).
    pub const fn new(domain: CfiDomain, base: u64) -> Result<Self, KcfiCetError> {
        if DEPTH == 0 {
            return Err(KcfiCetError::InvalidBounds);
        }
        if base == 0 {
            return Err(KcfiCetError::NullTarget);
        }
        if (base & 0x7) != 0 {
            return Err(KcfiCetError::UnalignedAddress);
        }
        let byte_len = match (DEPTH as u64).checked_mul(8) {
            Some(n) => n,
            None => return Err(KcfiCetError::InvalidBounds),
        };
        let top = match base.checked_add(byte_len) {
            Some(t) => t,
            None => return Err(KcfiCetError::InvalidBounds),
        };
        if !addr_in_domain(base, domain) || !addr_in_domain(top - 1, domain) {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        Ok(Self {
            domain,
            base,
            top,
            ssp: top,
            frames: [0; DEPTH],
            sp_index: 0,
        })
    }

    /// Returns the inclusive base address of the shadow stack window.
    #[inline]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// Returns the exclusive top address of the shadow stack window.
    #[inline]
    pub const fn top(&self) -> u64 {
        self.top
    }

    /// Returns the current architectural `SSP` value.
    #[inline]
    pub const fn ssp(&self) -> u64 {
        self.ssp
    }

    /// Returns the number of pushed return addresses currently live.
    #[inline]
    pub const fn depth(&self) -> usize {
        self.sp_index
    }

    /// Pushes a canonical return address on `CALL`, decrementing `SSP` by 8.
    pub fn push_call(&mut self, return_rip: u64) -> Result<(), KcfiCetError> {
        if !addr_in_domain(return_rip, self.domain) {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        if self.sp_index >= DEPTH || self.ssp < self.base.saturating_add(8) {
            return Err(KcfiCetError::ShadowStackBounds);
        }
        self.ssp -= 8;
        self.frames[self.sp_index] = return_rip;
        self.sp_index += 1;
        Ok(())
    }

    /// Pops and verifies `observed_rip` on `RET`, rejecting mismatches (ROP / stack pivot).
    ///
    /// On mismatch, `SSP` is left unmodified (fail-closed trap semantics).
    pub fn pop_ret(
        &mut self,
        observed_rip: u64,
        cet: &mut CetTransitionState,
    ) -> Result<(), KcfiCetError> {
        if cet.domain() != self.domain {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        if self.sp_index == 0 || self.ssp >= self.top {
            return Err(KcfiCetError::ShadowStackBounds);
        }
        let expected = self.frames[self.sp_index - 1];
        if expected != observed_rip {
            return Err(KcfiCetError::ReturnAddressMismatch);
        }
        self.frames[self.sp_index - 1] = 0;
        self.sp_index -= 1;
        self.ssp += 8;
        cet.verified_returns = cet.verified_returns.saturating_add(1);
        Ok(())
    }

    /// Validates an AMD/Intel `RSTORSSP` restore token stored at `token_addr`.
    ///
    /// Enforces:
    /// - `token_addr` is 8-byte aligned and strictly inside `[base, top)`
    /// - `token_value` does **not** have the busy bit (`bit 0`) set
    /// - `token_value` matches `token_addr` (self-pointer invariant)
    pub const fn validate_restore_token(
        &self,
        token_addr: u64,
        token_value: u64,
    ) -> Result<(), KcfiCetError> {
        if (token_addr & 0x7) != 0 {
            return Err(KcfiCetError::UnalignedAddress);
        }
        if !addr_in_domain(token_addr, self.domain) {
            return Err(KcfiCetError::CrossDomainAddress);
        }
        if token_addr < self.base || token_addr >= self.top {
            return Err(KcfiCetError::ShadowStackBounds);
        }
        if (token_value & SHSTK_TOKEN_BUSY) != 0 {
            return Err(KcfiCetError::InvalidRestoreToken);
        }
        if token_value != token_addr {
            return Err(KcfiCetError::InvalidRestoreToken);
        }
        Ok(())
    }
}

/// Cross-checks that a syscall origin passes [`PinSyscallsTable`] AND resides in
/// execute-only (`XOM`) memory (`PROT_EXEC` only, with `PKRU` disabling both reads and writes
/// on `pkey`).
pub fn verify_syscall_xom_origin<const N: usize>(
    table: &PinSyscallsTable<N>,
    syscall_nr: u32,
    rip: u64,
    page_prot: u64,
    pkru: PkruWord,
    pkey: usize,
) -> Result<(), KcfiCetError> {
    if !matches!(table.check_syscall(syscall_nr, rip), PinDecision::Allow) {
        return Err(KcfiCetError::SyscallOriginDenied);
    }
    if !is_xom_request(page_prot) || (page_prot & PROT_EXEC) == 0 {
        return Err(KcfiCetError::OriginNotXom);
    }
    if pkru.can_read(pkey) || pkru.can_write(pkey) {
        return Err(KcfiCetError::OriginNotXom);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mitigations::{PROT_READ, PROT_WRITE};

    const KERNEL_FN: u64 = 0xFFFF_FFFF_8100_1000;
    const KERNEL_RET: u64 = 0xFFFF_FFFF_8100_2040;
    const USER_RIP: u64 = 0x0000_0000_0040_1200;

    #[test]
    fn kcfi_table_and_endbr_verify_and_reject_mismatches() {
        let tid_a = KcfiTypeId::new(0x1122_3344).unwrap();
        let tid_b = KcfiTypeId::new(0x5566_7788).unwrap();
        assert_eq!(KcfiTypeId::new(0), Err(KcfiCetError::InvalidTypeId));
        assert_eq!(KcfiTypeId::new(u32::MAX), Err(KcfiCetError::InvalidTypeId));

        let mut table = KcfiTable::<4>::new();
        table
            .register(KcfiEntry {
                start: KERNEL_FN,
                end: KERNEL_FN + 0x100,
                type_id: tid_a,
                domain: CfiDomain::Kernel,
            })
            .unwrap();
        assert_eq!(
            table.register(KcfiEntry {
                start: USER_RIP,
                end: USER_RIP + 0x40,
                type_id: tid_b,
                domain: CfiDomain::Kernel,
            }),
            Err(KcfiCetError::CrossDomainAddress)
        );
        table.seal();
        assert!(table.is_sealed());
        assert_eq!(
            table.register(KcfiEntry {
                start: KERNEL_FN + 0x200,
                end: KERNEL_FN + 0x300,
                type_id: tid_b,
                domain: CfiDomain::Kernel,
            }),
            Err(KcfiCetError::Sealed)
        );

        let mut cet = CetTransitionState::new(
            CfiDomain::Kernel,
            CR4_CET,
            MSR_S_CET_SH_STK_EN | MSR_S_CET_ENDBR_EN,
        )
        .unwrap();

        // Happy path: matching kcfi hash + ENDBR64 landing pad.
        assert_eq!(
            cet.verify_indirect_call(&table, KERNEL_FN, tid_a, tid_a.raw(), ENDBR64_OPCODE),
            Ok(())
        );
        assert_eq!(cet.verified_branches(), 1);
        assert_eq!(cet.mode(), CetTrackMode::Idle);

        // Wrong kcfi hash fails before advancing WAIT_ENDBR.
        assert_eq!(
            cet.verify_indirect_call(&table, KERNEL_FN, tid_a, tid_b.raw(), ENDBR64_OPCODE),
            Err(KcfiCetError::TypeHashMismatch)
        );
        assert_eq!(cet.verified_branches(), 1);
        assert_eq!(cet.mode(), CetTrackMode::Idle);

        // Missing ENDBR64 fails closed and resets mode to Idle.
        assert_eq!(
            cet.verify_indirect_call(&table, KERNEL_FN, tid_a, tid_a.raw(), 0x9090_9090),
            Err(KcfiCetError::MissingEndbr64)
        );
        assert_eq!(cet.verified_branches(), 1);
        assert_eq!(cet.mode(), CetTrackMode::Idle);

        // Unaligned target, unregistered target, and cross-domain target fail closed.
        assert_eq!(
            table.check_target(KERNEL_FN + 2, tid_a, tid_a.raw(), CfiDomain::Kernel),
            Err(KcfiCetError::UnalignedAddress)
        );
        assert_eq!(
            table.check_target(KERNEL_FN + 0x200, tid_a, tid_a.raw(), CfiDomain::Kernel),
            Err(KcfiCetError::UnregisteredTarget)
        );
        assert_eq!(
            table.check_target(USER_RIP, tid_a, tid_a.raw(), CfiDomain::Kernel),
            Err(KcfiCetError::CrossDomainAddress)
        );
    }

    #[test]
    fn shadow_stack_enforces_bounds_rop_and_restore_tokens() {
        let mut cet = CetTransitionState::new(
            CfiDomain::Kernel,
            CR4_CET,
            MSR_S_CET_SH_STK_EN | MSR_S_CET_ENDBR_EN,
        )
        .unwrap();
        let base = 0xFFFF_FFFF_9000_0000;
        let mut shstk = ShadowStackWindow::<2>::new(CfiDomain::Kernel, base).unwrap();

        assert_eq!(
            shstk.push_call(USER_RIP),
            Err(KcfiCetError::CrossDomainAddress)
        );
        shstk.push_call(KERNEL_RET).unwrap();
        shstk.push_call(KERNEL_RET + 8).unwrap();
        assert_eq!(
            shstk.push_call(KERNEL_RET + 16),
            Err(KcfiCetError::ShadowStackBounds)
        );

        // ROP mismatch must not pop or increment verified_returns.
        assert_eq!(
            shstk.pop_ret(KERNEL_RET, &mut cet),
            Err(KcfiCetError::ReturnAddressMismatch)
        );
        assert_eq!(shstk.depth(), 2);
        assert_eq!(cet.verified_returns(), 0);

        assert_eq!(shstk.pop_ret(KERNEL_RET + 8, &mut cet), Ok(()));
        assert_eq!(shstk.pop_ret(KERNEL_RET, &mut cet), Ok(()));
        assert_eq!(cet.verified_returns(), 2);
        assert_eq!(
            shstk.pop_ret(KERNEL_RET, &mut cet),
            Err(KcfiCetError::ShadowStackBounds)
        );

        // Restore token validation.
        assert_eq!(shstk.validate_restore_token(base, base), Ok(()));
        assert_eq!(
            shstk.validate_restore_token(base, base | SHSTK_TOKEN_BUSY),
            Err(KcfiCetError::InvalidRestoreToken)
        );
        assert_eq!(
            shstk.validate_restore_token(base, base + 8),
            Err(KcfiCetError::InvalidRestoreToken)
        );
        assert_eq!(
            shstk.validate_restore_token(base + 16, base + 16),
            Err(KcfiCetError::ShadowStackBounds)
        );
    }

    #[test]
    fn syscall_xom_origin_requires_pin_and_execute_only_pkru() {
        let mut pins = PinSyscallsTable::<4>::empty();
        pins.add_pin(1, USER_RIP).unwrap();
        pins.enable().unwrap();
        pins.seal();

        let pkru = PkruWord::DEFAULT_ALL_RW.with_xom_key(3).unwrap();
        assert_eq!(
            verify_syscall_xom_origin(&pins, 1, USER_RIP, PROT_EXEC, pkru, 3),
            Ok(())
        );
        // Unpinned origin denied.
        assert_eq!(
            verify_syscall_xom_origin(&pins, 1, USER_RIP + 4, PROT_EXEC, pkru, 3),
            Err(KcfiCetError::SyscallOriginDenied)
        );
        // Readable or writable mapping is not XOM.
        assert_eq!(
            verify_syscall_xom_origin(&pins, 1, USER_RIP, PROT_EXEC | PROT_READ, pkru, 3),
            Err(KcfiCetError::OriginNotXom)
        );
        assert_eq!(
            verify_syscall_xom_origin(&pins, 1, USER_RIP, PROT_EXEC | PROT_WRITE, pkru, 3),
            Err(KcfiCetError::OriginNotXom)
        );
        // Default readable/writable key 0 is not XOM.
        assert_eq!(
            verify_syscall_xom_origin(&pins, 1, USER_RIP, PROT_EXEC, pkru, 0),
            Err(KcfiCetError::OriginNotXom)
        );
    }
}
