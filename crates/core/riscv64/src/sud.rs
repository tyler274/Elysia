//! Pure-safe `PR_SET_SYSCALL_USER_DISPATCH` (`prctl(59)`) policy state for `riscv64` (`DAB-166`, `DAB-174`).
//!
//! Mirrors Linux `include/uapi/linux/prctl.h` and `kernel/entry/syscall_user_dispatch.c`
//! with zero `unsafe`, overflow-free bypass-window arithmetic, LP64 `siginfo_t` wire
//! serialization, and deterministic verdicts.

use crate::sv_mmu::{SatpMode, is_canonical_va};
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Linux LP64 `SI_MAX_SIZE` for `siginfo_t` in bytes.
pub const SI_MAX_SIZE: usize = 128;

/// Byte length of the populated `_sigsys` prefix within LP64 `siginfo_t`.
pub const SIGSYS_INFO_PREFIX_BYTES: usize = 32;

/// Linux `riscv64` syscall number for `prctl(2)`.
pub const SYS_PRCTL: u64 = 167;

/// `prctl(2)` option enabling/disabling Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`).
pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;

/// Disable Syscall User Dispatch (`arg2`).
pub const PR_SYS_DISPATCH_OFF: u64 = 0;

/// Enable Syscall User Dispatch (`arg2`).
pub const PR_SYS_DISPATCH_ON: u64 = 1;

/// Selector byte value allowing the current syscall to execute normally.
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;

/// Selector byte value blocking the syscall and raising `SIGSYS` (`SYS_USER_DISPATCH`).
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;

/// Linux `SIGSYS` signal number.
pub const SIGSYS: u32 = 31;

/// `siginfo.si_code` for Syscall User Dispatch (`SYS_USER_DISPATCH`).
pub const SYS_USER_DISPATCH: u32 = 2;

/// Validation errors returned by [`SudState::configure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudError {
    /// `op` was neither `PR_SYS_DISPATCH_OFF` nor `PR_SYS_DISPATCH_ON`.
    InvalidOp,
    /// Arguments violated Linux contract (e.g. non-zero fields with `OFF`).
    InvalidArg,
    /// `offset + len` overflowed `u64`.
    RangeOverflow,
}

/// Decision produced by inspecting the userspace selector byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorVerdict {
    /// `SYSCALL_DISPATCH_FILTER_ALLOW` (`0`): execute the syscall normally.
    Allow,
    /// `SYSCALL_DISPATCH_FILTER_BLOCK` (`1`): suppress syscall and raise `SIGSYS`.
    Block,
    /// Any other selector value (`>= 2`): invalid selector, force-kill with `SIGSYS`.
    Kill,
}

/// Per-task `PR_SET_SYSCALL_USER_DISPATCH` configuration state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SudState {
    active: bool,
    always_on_offset: u64,
    always_on_len: u64,
    selector_va: Option<u64>,
}

impl SudState {
    /// Construct a disabled [`SudState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            always_on_offset: 0,
            always_on_len: 0,
            selector_va: None,
        }
    }

    /// Returns `true` when Syscall User Dispatch is currently enabled.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the optional userspace selector byte virtual address.
    #[must_use]
    pub const fn selector_va(&self) -> Option<u64> {
        self.selector_va
    }

    /// Configure or disable SUD using Linux `prctl(PR_SET_SYSCALL_USER_DISPATCH, op, offset, len, selector)`.
    pub const fn configure(
        &mut self,
        op: u64,
        offset: u64,
        len: u64,
        selector: u64,
    ) -> Result<(), SudError> {
        match op {
            PR_SYS_DISPATCH_OFF => {
                if offset != 0 || len != 0 || selector != 0 {
                    return Err(SudError::InvalidArg);
                }
                self.active = false;
                self.always_on_offset = 0;
                self.always_on_len = 0;
                self.selector_va = None;
                Ok(())
            }
            PR_SYS_DISPATCH_ON => {
                if offset.checked_add(len).is_none() {
                    return Err(SudError::RangeOverflow);
                }
                if len == 0 && offset != 0 {
                    return Err(SudError::InvalidArg);
                }
                self.active = true;
                self.always_on_offset = offset;
                self.always_on_len = len;
                self.selector_va = if selector == 0 { None } else { Some(selector) };
                Ok(())
            }
            _ => Err(SudError::InvalidOp),
        }
    }

    /// Returns `true` when `sepc` bypasses dispatch (SUD disabled or inside the always-allow region).
    #[must_use]
    pub const fn bypasses(&self, sepc: u64) -> bool {
        if !self.active {
            return true;
        }
        if self.always_on_len == 0 {
            return false;
        }
        match self.always_on_offset.checked_add(self.always_on_len) {
            Some(end) => sepc >= self.always_on_offset && sepc < end,
            None => false,
        }
    }

    /// Classify a raw userspace selector byte according to Linux semantics.
    #[must_use]
    pub const fn selector_verdict(val: u8) -> SelectorVerdict {
        match val {
            SYSCALL_DISPATCH_FILTER_ALLOW => SelectorVerdict::Allow,
            SYSCALL_DISPATCH_FILTER_BLOCK => SelectorVerdict::Block,
            _ => SelectorVerdict::Kill,
        }
    }

    /// Configure SUD while enforcing that any non-zero selector VA is canonical for `mode`.
    pub fn configure_canonical(
        &mut self,
        op: u64,
        offset: u64,
        len: u64,
        selector: u64,
        mode: SatpMode,
    ) -> Result<(), SudError> {
        if op == PR_SYS_DISPATCH_ON && selector != 0 && !is_canonical_va(mode, selector) {
            return Err(SudError::InvalidArg);
        }
        self.configure(op, offset, len, selector)
    }

    /// Evaluate a `riscv64` `ecall` trap against this SUD policy and selector read result.
    ///
    /// - If SUD is disabled or `sepc` is inside the always-allow region: [`SudTrapDecision::Allow`].
    /// - If reading the selector byte faulted (`Err(())`) or held an invalid value (`>= 2`):
    ///   [`SudTrapDecision::ForceKillSigsys`].
    /// - If the selector byte is `SYSCALL_DISPATCH_FILTER_BLOCK` (`1`):
    ///   [`SudTrapDecision::TrapSigsys`].
    #[must_use]
    pub const fn evaluate_syscall_trap(
        &self,
        sepc: u64,
        syscall_nr: i32,
        selector_read: Result<u8, ()>,
    ) -> SudTrapDecision {
        if self.bypasses(sepc) {
            return SudTrapDecision::Allow;
        }
        let info = RiscvSigsysInfo::for_sud(sepc, syscall_nr);
        match selector_read {
            Ok(val) => match Self::selector_verdict(val) {
                SelectorVerdict::Allow => SudTrapDecision::Allow,
                SelectorVerdict::Block => SudTrapDecision::TrapSigsys(info),
                SelectorVerdict::Kill => SudTrapDecision::ForceKillSigsys(info),
            },
            Err(()) => SudTrapDecision::ForceKillSigsys(info),
        }
    }
}

/// Complete trap verdict produced on a `riscv64` `ecall` under SUD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudTrapDecision {
    /// Proceed with normal kernel syscall dispatch.
    Allow,
    /// Suppress syscall execution and deliver catchable `SIGSYS` (`SYS_USER_DISPATCH`).
    TrapSigsys(RiscvSigsysInfo),
    /// Suppress syscall execution and force-kill the task with `SIGSYS`.
    ForceKillSigsys(RiscvSigsysInfo),
}

/// Lock-free atomic `(generation, active)` latch for cross-hart SUD state visibility.
///
/// Bit `0` stores the `active` flag and bits `1..64` store a monotonic update generation.
pub struct SudAtomicFlag {
    packed: AtomicU64,
}

impl SudAtomicFlag {
    /// Construct a disabled atomic flag at generation `0`.
    #[must_use]
    pub fn new(active: bool) -> Self {
        Self {
            packed: AtomicU64::new(u64::from(active)),
        }
    }

    /// Update the `active` flag atomically and return the new generation.
    pub fn set_active(&self, active: bool) -> u64 {
        let bit = u64::from(active);
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_gen = (cur >> 1).wrapping_add(1);
            let next = (next_gen << 1) | bit;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_gen,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically load `(generation, active)`.
    #[must_use]
    pub fn load(&self) -> (u64, bool) {
        let raw = self.packed.load(Ordering::Acquire);
        (raw >> 1, (raw & 1) != 0)
    }
}

/// Linux `AUDIT_ARCH_RISCV64` (`EM_RISCV | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;
/// Linux `si_code` for `seccomp` `SIGSYS` delivery.
pub const SYS_SECCOMP: i32 = 1;

/// Structured `siginfo_t` payload fields for `riscv64` `SIGSYS` delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiscvSigsysInfo {
    /// Signal number (always [`SIGSYS`] = `31`).
    pub si_signo: u32,
    /// Origin code ([`SYS_SECCOMP`] or [`SYS_USER_DISPATCH`]).
    pub si_code: i32,
    /// Address of the trapped `ecall` return PC.
    pub si_call_addr: u64,
    /// Trapped syscall number (`a7`).
    pub si_syscall: i32,
    /// Audit architecture tag (always [`AUDIT_ARCH_RISCV64`]).
    pub si_arch: u32,
}

impl RiscvSigsysInfo {
    /// Constructs a `SIGSYS` payload for `SYS_USER_DISPATCH` on `riscv64`.
    #[inline]
    pub const fn for_sud(call_addr: u64, syscall_nr: i32) -> Self {
        Self {
            si_signo: SIGSYS,
            si_code: SYS_USER_DISPATCH as i32,
            si_call_addr: call_addr,
            si_syscall: syscall_nr,
            si_arch: AUDIT_ARCH_RISCV64,
        }
    }

    /// Constructs a `SIGSYS` payload for `SECCOMP_RET_TRAP` on `riscv64`.
    #[inline]
    pub const fn for_seccomp(call_addr: u64, syscall_nr: i32) -> Self {
        Self {
            si_signo: SIGSYS,
            si_code: SYS_SECCOMP,
            si_call_addr: call_addr,
            si_syscall: syscall_nr,
            si_arch: AUDIT_ARCH_RISCV64,
        }
    }

    /// Serialize into a zero-padded 128-byte LP64 Linux `siginfo_t` buffer.
    ///
    /// Layout matches `include/uapi/asm-generic/siginfo.h` on `riscv64`:
    /// `si_signo` `[0..4]`, `si_errno=0` `[4..8]`, `si_code` `[8..12]`,
    /// alignment pad `0` `[12..16]`, `si_call_addr` `[16..24]`,
    /// `si_syscall` `[24..28]`, `si_arch` `[28..32]`, reserved `0` `[32..128]`.
    #[must_use]
    pub const fn to_siginfo_bytes(self) -> [u8; SI_MAX_SIZE] {
        let mut out = [0u8; SI_MAX_SIZE];
        let signo = self.si_signo.to_le_bytes();
        let code = self.si_code.to_le_bytes();
        let addr = self.si_call_addr.to_le_bytes();
        let nr = self.si_syscall.to_le_bytes();
        let arch = self.si_arch.to_le_bytes();

        out[0] = signo[0];
        out[1] = signo[1];
        out[2] = signo[2];
        out[3] = signo[3];
        // out[4..8] = si_errno = 0
        out[8] = code[0];
        out[9] = code[1];
        out[10] = code[2];
        out[11] = code[3];
        // out[12..16] = LP64 padding = 0
        out[16] = addr[0];
        out[17] = addr[1];
        out[18] = addr[2];
        out[19] = addr[3];
        out[20] = addr[4];
        out[21] = addr[5];
        out[22] = addr[6];
        out[23] = addr[7];
        out[24] = nr[0];
        out[25] = nr[1];
        out[26] = nr[2];
        out[27] = nr[3];
        out[28] = arch[0];
        out[29] = arch[1];
        out[30] = arch[2];
        out[31] = arch[3];
        out
    }

    /// Decode a `SIGSYS` payload from an LP64 `siginfo_t` buffer (`len >= 32`).
    ///
    /// Returns `None` if `buf` is too short or does not describe `SIGSYS`.
    #[must_use]
    pub fn from_siginfo_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < SIGSYS_INFO_PREFIX_BYTES {
            return None;
        }
        let si_signo = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if si_signo != SIGSYS {
            return None;
        }
        let si_code = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let si_call_addr = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let si_syscall = i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let si_arch = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        Some(Self {
            si_signo,
            si_code,
            si_call_addr,
            si_syscall,
            si_arch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sud_configure_bypass_and_verdicts() {
        let mut sud = SudState::new();
        assert!(!sud.is_active());
        assert!(sud.bypasses(0x1234));

        assert_eq!(sud.configure(99, 0, 0, 0), Err(SudError::InvalidOp));
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_OFF, 1, 0, 0),
            Err(SudError::InvalidArg)
        );
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_ON, u64::MAX, 2, 0),
            Err(SudError::RangeOverflow)
        );
        assert_eq!(
            sud.configure(PR_SYS_DISPATCH_ON, 0x1000, 0, 0),
            Err(SudError::InvalidArg)
        );

        sud.configure(PR_SYS_DISPATCH_ON, 0x10000, 0x1000, 0x20000)
            .unwrap();
        assert!(sud.is_active());
        assert_eq!(sud.selector_va(), Some(0x20000));
        assert!(sud.bypasses(0x10000));
        assert!(sud.bypasses(0x10fff));
        assert!(!sud.bypasses(0x11000));
        assert!(!sud.bypasses(0x0ffff));

        assert_eq!(
            SudState::selector_verdict(SYSCALL_DISPATCH_FILTER_ALLOW),
            SelectorVerdict::Allow
        );
        assert_eq!(
            SudState::selector_verdict(SYSCALL_DISPATCH_FILTER_BLOCK),
            SelectorVerdict::Block
        );
        assert_eq!(SudState::selector_verdict(2), SelectorVerdict::Kill);
        assert_eq!(SudState::selector_verdict(0xff), SelectorVerdict::Kill);

        sud.configure(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
        assert!(!sud.is_active());
        assert_eq!(sud.selector_va(), None);
        assert!(sud.bypasses(0x11000));
    }

    #[test]
    fn riscv64_sigsys_info_matches_linux_uapi() {
        let info = RiscvSigsysInfo::for_sud(0x40_1234, 64);
        assert_eq!(info.si_signo, SIGSYS);
        assert_eq!(info.si_code, SYS_USER_DISPATCH as i32);
        assert_eq!(info.si_call_addr, 0x40_1234);
        assert_eq!(info.si_syscall, 64);
        assert_eq!(info.si_arch, AUDIT_ARCH_RISCV64);

        let seccomp = RiscvSigsysInfo::for_seccomp(0x40_5678, 93);
        assert_eq!(seccomp.si_code, SYS_SECCOMP);
        assert_eq!(seccomp.si_arch, AUDIT_ARCH_RISCV64);

        let bytes = info.to_siginfo_bytes();
        assert_eq!(bytes.len(), SI_MAX_SIZE);
        assert!(bytes[4..8].iter().all(|&b| b == 0));
        assert!(bytes[12..16].iter().all(|&b| b == 0));
        assert!(bytes[SIGSYS_INFO_PREFIX_BYTES..].iter().all(|&b| b == 0));
        assert_eq!(RiscvSigsysInfo::from_siginfo_bytes(&bytes), Some(info));
        assert_eq!(RiscvSigsysInfo::from_siginfo_bytes(&bytes[..16]), None);
        let mut wrong_sig = bytes;
        wrong_sig[0] = 11;
        assert_eq!(RiscvSigsysInfo::from_siginfo_bytes(&wrong_sig), None);
    }

    #[test]
    fn sud_evaluate_trap_and_canonical_selector() {
        let mut sud = SudState::new();
        assert_eq!(
            sud.evaluate_syscall_trap(0x2000, 64, Ok(SYSCALL_DISPATCH_FILTER_BLOCK)),
            SudTrapDecision::Allow
        );
        // Non-canonical Sv39 selector VA must be rejected.
        assert_eq!(
            sud.configure_canonical(
                PR_SYS_DISPATCH_ON,
                0x1000,
                0x1000,
                0x0000_0040_0000_0000,
                SatpMode::Sv39,
            ),
            Err(SudError::InvalidArg)
        );
        sud.configure_canonical(
            PR_SYS_DISPATCH_ON,
            0x1000,
            0x1000,
            0x0000_0000_0002_0000,
            SatpMode::Sv39,
        )
        .unwrap();
        assert_eq!(
            sud.evaluate_syscall_trap(0x1234, 64, Ok(SYSCALL_DISPATCH_FILTER_BLOCK)),
            SudTrapDecision::Allow
        );
        assert_eq!(
            sud.evaluate_syscall_trap(0x3000, 64, Ok(SYSCALL_DISPATCH_FILTER_ALLOW)),
            SudTrapDecision::Allow
        );
        assert_eq!(
            sud.evaluate_syscall_trap(0x3000, 64, Ok(SYSCALL_DISPATCH_FILTER_BLOCK)),
            SudTrapDecision::TrapSigsys(RiscvSigsysInfo::for_sud(0x3000, 64))
        );
        assert_eq!(
            sud.evaluate_syscall_trap(0x3000, 64, Ok(7)),
            SudTrapDecision::ForceKillSigsys(RiscvSigsysInfo::for_sud(0x3000, 64))
        );
        assert_eq!(
            sud.evaluate_syscall_trap(0x3000, 64, Err(())),
            SudTrapDecision::ForceKillSigsys(RiscvSigsysInfo::for_sud(0x3000, 64))
        );
    }
}
