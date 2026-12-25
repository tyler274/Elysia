//! End-to-end Wine/Proton Syscall User Dispatch (SUD) integration oracle (`DAB-166`).
//!
//! Models the full `x86_64` and `aarch64` SUD lifecycle without unsafe code:
//! 1. `prctl(PR_SET_SYSCALL_USER_DISPATCH, ...)` selector/range validation.
//! 2. Exclusive/inclusive bypass region and default `rt_sigreturn` trampoline checks.
//! 3. Selector memory access check (`Mapped(u8)`, `Unmapped`, `Unreadable`).
//! 4. Exact 32-byte `SIGSYS` (`SYS_USER_DISPATCH`) `siginfo_t` payload encoding/decoding.
//! 5. Wine/Proton `SIGSYS` handler emulation and `rt_sigreturn` trampoline restoration.
//! 6. Lock-free cross-thread/ptrace `(generation, armed)` latch visibility.

#![forbid(unsafe_code)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::SecurityError;
use crate::seccomp::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64};
use crate::sud::{
    PR_SYS_DISPATCH_EXCLUSIVE_ON, PR_SYS_DISPATCH_INCLUSIVE_ON, PR_SYS_DISPATCH_OFF,
    PtraceSudConfig, SYS_USER_DISPATCH, SYSCALL_DISPATCH_FILTER_ALLOW,
    SYSCALL_DISPATCH_FILTER_BLOCK, SelectorVerdict, SudConfig, selector_verdict,
};
use crate::uaccess::USER_VA_MAX;

/// Linux `SIGSYS` signal number on `x86_64` and `aarch64`.
pub const SIGSYS_SIGNUM: i32 = 31;
/// Size in bytes of the `siginfo_t` prefix populated for `SIGSYS`.
pub const SIGSYS_PREFIX_BYTES: usize = 32;
/// `SYS_rt_sigreturn` on Linux `x86_64`.
pub const X86_64_SYS_RT_SIGRETURN: u64 = 15;
/// `SYS_rt_sigreturn` on Linux `aarch64`.
pub const ARM64_SYS_RT_SIGRETURN: u64 = 0x8b;
/// Post-`syscall` return IP of Elysia's default `x86_64` sigreturn trampoline (`SIGTRAMP_VA + 7`).
pub const X86_64_SIGTRAMP_RET_VA: u64 = 0x0000_7f00_0000_0007;
/// Base VA of Elysia's `aarch64` vDSO sigreturn page.
pub const ARM64_VDSO_BASE_VA: u64 = 0xffff_8100_0000_0000;
/// Size in bytes of Elysia's `aarch64` vDSO sigreturn page.
pub const ARM64_VDSO_PAGE_SIZE: u64 = 4096;
/// Post-`svc #0` return PC of Elysia's `aarch64` vDSO sigreturn trampoline (`VDSO_BASE + 8`).
pub const ARM64_VDSO_RET_VA: u64 = ARM64_VDSO_BASE_VA + 8;
/// Bitmask of unmaskable signals (`SIGKILL` = 9, `SIGSTOP` = 19; 0-indexed bits 8 and 18).
pub const UNMASKABLE_SIGMASK_BITS: u64 = (1u64 << 8) | (1u64 << 18);

/// Target architecture profile for SUD trap and trampoline evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudArch {
    /// Linux `x86_64` ABI (`syscall`, 2-byte instruction).
    X86_64,
    /// Linux `aarch64` ABI (`svc #0`, 4-byte instruction).
    Aarch64,
}

impl SudArch {
    /// Returns the Linux `AUDIT_ARCH_*` constant for this architecture.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    /// Returns the `SYS_rt_sigreturn` syscall number for this architecture.
    #[must_use]
    pub const fn rt_sigreturn_nr(self) -> u64 {
        match self {
            Self::X86_64 => X86_64_SYS_RT_SIGRETURN,
            Self::Aarch64 => ARM64_SYS_RT_SIGRETURN,
        }
    }

    /// Returns the syscall instruction length in bytes.
    #[must_use]
    pub const fn syscall_insn_len(self) -> u64 {
        match self {
            Self::X86_64 => 2,
            Self::Aarch64 => 4,
        }
    }

    /// Returns the exact post-syscall IP of the default kernel `rt_sigreturn` trampoline.
    #[must_use]
    pub const fn default_sigtramp_ret(self) -> u64 {
        match self {
            Self::X86_64 => X86_64_SIGTRAMP_RET_VA,
            Self::Aarch64 => ARM64_VDSO_RET_VA,
        }
    }
}

/// Result of attempting to read the 1-byte userspace SUD selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorMemState {
    /// No selector address was configured (`selector == 0`).
    NoSelector,
    /// Selector page is mapped and readable, yielding this byte value.
    Mapped(u8),
    /// Selector page is unmapped (`copy_from_user` fails with fault).
    Unmapped,
    /// Selector page is mapped without read permission (`PROT_NONE`).
    Unreadable,
}

/// Structured LP64 `siginfo_t` prefix delivered on `SIGSYS` (`SYS_USER_DISPATCH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigsysPayload {
    /// Signal number (always [`SIGSYS_SIGNUM`] = 31).
    pub si_signo: i32,
    /// Signal error code (always `0`).
    pub si_errno: i32,
    /// Dispatch origin code (always [`SYS_USER_DISPATCH`] = 2).
    pub si_code: i32,
    /// Return IP immediately after the trapped syscall instruction.
    pub si_call_addr: u64,
    /// Dispatched syscall number.
    pub si_syscall: i32,
    /// `AUDIT_ARCH_*` value matching the trapped task.
    pub si_arch: u32,
}

impl SigsysPayload {
    /// Constructs a `SYS_USER_DISPATCH` `SIGSYS` payload for `arch`.
    #[must_use]
    pub const fn for_dispatch(arch: SudArch, call_addr: u64, syscall_nr: u64) -> Self {
        Self {
            si_signo: SIGSYS_SIGNUM,
            si_errno: 0,
            si_code: SYS_USER_DISPATCH,
            si_call_addr: call_addr,
            si_syscall: syscall_nr as i32,
            si_arch: arch.audit_arch(),
        }
    }

    /// Encodes the payload into the first 32 bytes of an LP64 `siginfo_t` buffer.
    #[must_use]
    pub const fn encode_prefix(self) -> [u8; SIGSYS_PREFIX_BYTES] {
        let mut out = [0u8; SIGSYS_PREFIX_BYTES];
        let signo = self.si_signo.to_le_bytes();
        let errno = self.si_errno.to_le_bytes();
        let code = self.si_code.to_le_bytes();
        let addr = self.si_call_addr.to_le_bytes();
        let syscall = self.si_syscall.to_le_bytes();
        let arch = self.si_arch.to_le_bytes();
        out[0] = signo[0];
        out[1] = signo[1];
        out[2] = signo[2];
        out[3] = signo[3];
        out[4] = errno[0];
        out[5] = errno[1];
        out[6] = errno[2];
        out[7] = errno[3];
        out[8] = code[0];
        out[9] = code[1];
        out[10] = code[2];
        out[11] = code[3];
        out[16] = addr[0];
        out[17] = addr[1];
        out[18] = addr[2];
        out[19] = addr[3];
        out[20] = addr[4];
        out[21] = addr[5];
        out[22] = addr[6];
        out[23] = addr[7];
        out[24] = syscall[0];
        out[25] = syscall[1];
        out[26] = syscall[2];
        out[27] = syscall[3];
        out[28] = arch[0];
        out[29] = arch[1];
        out[30] = arch[2];
        out[31] = arch[3];
        out
    }

    /// Decodes a `SIGSYS` payload from the first 32 bytes of an LP64 `siginfo_t`.
    ///
    /// Returns `None` if `si_signo != SIGSYS` or `si_code != SYS_USER_DISPATCH`.
    #[must_use]
    pub const fn decode_prefix(buf: &[u8; SIGSYS_PREFIX_BYTES]) -> Option<Self> {
        let si_signo = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let si_errno = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let si_code = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if si_signo != SIGSYS_SIGNUM || si_code != SYS_USER_DISPATCH {
            return None;
        }
        let si_call_addr = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let si_syscall = i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let si_arch = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        Some(Self {
            si_signo,
            si_errno,
            si_code,
            si_call_addr,
            si_syscall,
            si_arch,
        })
    }
}

/// Complete trap input evaluated on syscall entry under SUD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SudTrapContext {
    /// Target architecture (`X86_64` or `Aarch64`).
    pub arch: SudArch,
    /// Armed SUD policy, or `None` when disarmed.
    pub config: Option<SudConfig>,
    /// Syscall number (`orig_rax` on `x86_64`, `x8` on `aarch64`).
    pub syscall_nr: u64,
    /// Post-syscall return IP (`rip` on `x86_64`, `elr_el1` on `aarch64`).
    pub return_ip: u64,
    /// Observed state of the userspace selector memory byte.
    pub selector_mem: SelectorMemState,
    /// Whether `SIGSYS` is currently blocked in the task's `sig_mask`.
    pub sigsys_blocked: bool,
    /// Whether `SIGSYS` disposition is `SIG_IGN`.
    pub sigsys_ignored: bool,
}

/// Exact kernel verdict for a syscall entry evaluated against SUD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudTrapOutcome {
    /// Allow the syscall to proceed to ptrace/seccomp/dispatch.
    RunSyscall,
    /// Suppress syscall, roll back return register to `rollback_nr`, and deliver `SIGSYS`.
    DispatchSigsys {
        /// Encoded `SIGSYS` (`SYS_USER_DISPATCH`) payload.
        payload: SigsysPayload,
        /// Value left in `rax` (`x86_64`) / `x8` (`aarch64`) after rollback.
        rollback_nr: u64,
    },
    /// Suppress syscall and force-kill the task with `SIGSYS`.
    KillSigsys,
    /// Suppress syscall and force-kill the task with `SIGSEGV` (selector fault).
    KillSigsegv,
}

/// Returns `true` iff `(syscall_nr, return_ip)` matches the default kernel
/// `rt_sigreturn` trampoline exit for `arch`.
#[must_use]
pub const fn is_default_sigtramp_return(arch: SudArch, syscall_nr: u64, return_ip: u64) -> bool {
    syscall_nr == arch.rt_sigreturn_nr() && return_ip == arch.default_sigtramp_ret()
}

/// Evaluates a syscall entry against the exact kernel SUD decision order.
///
/// Mirrors `crates/kernel/src/arch/{x86_64,arm64}/exceptions/syscall.rs`:
/// 1. Disarmed -> `RunSyscall`.
/// 2. Inside bypass range -> `RunSyscall`.
/// 3. Default kernel `rt_sigreturn` trampoline -> `RunSyscall`.
/// 4. Selector memory check (`Unmapped`/`Unreadable` -> `KillSigsegv`,
///    `0` -> `RunSyscall`, `2..=255` -> `KillSigsys`).
/// 5. Blocked or ignored `SIGSYS` -> `KillSigsys`.
/// 6. Otherwise -> `DispatchSigsys` with rollback register set to `syscall_nr`.
#[must_use]
pub const fn evaluate_sud_trap(ctx: SudTrapContext) -> SudTrapOutcome {
    let Some(sud) = ctx.config else {
        return SudTrapOutcome::RunSyscall;
    };
    if sud.bypasses(ctx.return_ip) {
        return SudTrapOutcome::RunSyscall;
    }
    if is_default_sigtramp_return(ctx.arch, ctx.syscall_nr, ctx.return_ip) {
        return SudTrapOutcome::RunSyscall;
    }

    if sud.selector().is_some() {
        match ctx.selector_mem {
            SelectorMemState::Mapped(val) => match selector_verdict(val) {
                SelectorVerdict::Run => return SudTrapOutcome::RunSyscall,
                SelectorVerdict::Dispatch => {}
                SelectorVerdict::Kill => return SudTrapOutcome::KillSigsys,
            },
            SelectorMemState::Unmapped | SelectorMemState::Unreadable => {
                return SudTrapOutcome::KillSigsegv;
            }
            SelectorMemState::NoSelector => return SudTrapOutcome::KillSigsegv,
        }
    }

    if ctx.sigsys_blocked || ctx.sigsys_ignored {
        return SudTrapOutcome::KillSigsys;
    }

    SudTrapOutcome::DispatchSigsys {
        payload: SigsysPayload::for_dispatch(ctx.arch, ctx.return_ip, ctx.syscall_nr),
        rollback_nr: ctx.syscall_nr,
    }
}

/// Validates a restored user program counter on `rt_sigreturn`.
///
/// Rejects kernel-half and non-canonical addresses, allowing only canonical
/// user addresses (`< USER_VA_MAX`) or, on `aarch64`, Elysia's mapped vDSO
/// sigreturn page (`[ARM64_VDSO_BASE_VA, ARM64_VDSO_BASE_VA + 4096)`).
#[must_use]
pub const fn is_valid_return_pc(arch: SudArch, pc: u64) -> bool {
    if pc < USER_VA_MAX {
        return true;
    }
    matches!(arch, SudArch::Aarch64)
        && pc >= ARM64_VDSO_BASE_VA
        && pc < ARM64_VDSO_BASE_VA + ARM64_VDSO_PAGE_SIZE
}

/// Action taken by a Wine/Proton `SIGSYS` handler before invoking `rt_sigreturn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SudHandlerAction {
    /// Emulated syscall return value written into `uc_mcontext` (`rax` / `x0`).
    pub emulated_ret: u64,
    /// Optional updated selector byte (e.g., flipping back to `ALLOW`).
    pub next_selector: Option<u8>,
    /// Instruction pointer from which `rt_sigreturn` executes.
    pub restorer_ret_ip: u64,
    /// Saved pre-signal mask restored by `rt_sigreturn`.
    pub saved_sigmask: u64,
    /// Restored user program counter (`uc_mcontext.rip` / `pc`).
    pub target_pc: u64,
}

/// Resulting register/mask state after a `SIGSYS` handler returns via `rt_sigreturn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SudReturnFrame {
    /// Returned syscall register value (`rax` on `x86_64`, `x0` on `aarch64`).
    pub ret_reg: u64,
    /// Preserved syscall number (`orig_rax` / `x8`).
    pub syscall_nr: u64,
    /// Restored program counter.
    pub pc: u64,
    /// Restored signal mask with unmaskable signals cleared.
    pub sigmask: u64,
    /// Selector byte value active after handler return.
    pub selector_after: Option<u8>,
}

/// Error returned when a `SIGSYS` return trampoline fails validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudReturnError {
    /// The `rt_sigreturn` call itself was blocked/killed by SUD.
    TrampolineBlocked(SudTrapOutcome),
    /// The handler placed a kernel/non-canonical PC in `uc_mcontext`.
    InvalidReturnPc,
}

/// Applies a Wine/Proton `SIGSYS` handler's emulated return and verifies that
/// its `rt_sigreturn` trampoline call is allowed under the active SUD policy.
pub const fn apply_sigsys_return(
    arch: SudArch,
    config: Option<SudConfig>,
    syscall_nr: u64,
    action: SudHandlerAction,
    sigsys_ignored: bool,
) -> Result<SudReturnFrame, SudReturnError> {
    let selector_mem = match action.next_selector {
        Some(v) => SelectorMemState::Mapped(v),
        None => SelectorMemState::NoSelector,
    };
    // During handler execution (without SA_NODEFER), SIGSYS is masked.
    let tramp_outcome = evaluate_sud_trap(SudTrapContext {
        arch,
        config,
        syscall_nr: arch.rt_sigreturn_nr(),
        return_ip: action.restorer_ret_ip,
        selector_mem,
        sigsys_blocked: true,
        sigsys_ignored,
    });
    if !matches!(tramp_outcome, SudTrapOutcome::RunSyscall) {
        return Err(SudReturnError::TrampolineBlocked(tramp_outcome));
    }
    if !is_valid_return_pc(arch, action.target_pc) {
        return Err(SudReturnError::InvalidReturnPc);
    }
    Ok(SudReturnFrame {
        ret_reg: action.emulated_ret,
        syscall_nr,
        pc: action.target_pc,
        sigmask: action.saved_sigmask & !UNMASKABLE_SIGMASK_BITS,
        selector_after: action.next_selector,
    })
}

/// Lock-free atomic `(generation, armed)` latch mirroring `Task::sud_armed`.
///
/// Bit 0 stores the armed state; bits `1..64` store the monotonic generation
/// incremented on every `set_armed` / `clear_on_exec` transition so concurrent
/// readers never observe a stale pre-exec armed flag.
pub struct SudAtomicLatch {
    state: AtomicU64,
}

impl Default for SudAtomicLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl SudAtomicLatch {
    /// Creates a disarmed latch at generation `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a disarmed latch at generation `0`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Arms (`true`) or disarms (`false`) SUD using a CAS loop so concurrent
    /// writers never lose a generation bump, returning `(generation, armed)`.
    pub fn store_armed(&self, armed: bool) -> (u64, bool) {
        let mut prev = self.state.load(Ordering::Acquire);
        loop {
            let next_gen = (prev >> 1).wrapping_add(1);
            let packed = (next_gen << 1) | u64::from(armed);
            match self
                .state
                .compare_exchange(prev, packed, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return (next_gen, armed),
                Err(actual) => prev = actual,
            }
        }
    }

    /// Disarms SUD on `execve` / `fork` and advances the generation.
    pub fn clear_on_exec(&self) -> u64 {
        self.store_armed(false).0
    }

    /// Loads the current `(generation, armed)` snapshot with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> (u64, bool) {
        let raw = self.state.load(Ordering::Acquire);
        (raw >> 1, (raw & 1) != 0)
    }
}

/// Summary produced by [`run_sud_integration_oracle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SudOracleReport {
    /// Target architecture exercised.
    pub arch: SudArch,
    /// Total oracle checks executed and passed.
    pub checks_passed: u32,
}

/// Runs the full 12-check Wine/Proton SUD integration oracle for `arch`.
pub fn run_sud_integration_oracle(arch: SudArch) -> Result<SudOracleReport, &'static str> {
    let sel_va = 0x0000_0000_0040_1000u64;
    let call_ip = 0x0000_0000_0040_2000u64;
    let bypass_base = 0x0000_0000_0040_8000u64;
    let bypass_len = 0x1000u64;
    let syscall_nr = 110u64; // getppid on x86_64 (173 on aarch64); arbitrary non-sigreturn nr.
    let mut checks = 0u32;

    // 1. Reject invalid prctl arguments.
    if SudConfig::configure(PR_SYS_DISPATCH_OFF, 1, 0, 0) != Err(SecurityError::Einval)
        || SudConfig::configure(3, 0, 0, sel_va) != Err(SecurityError::Einval)
        || SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, u64::MAX, 2, sel_va)
            != Err(SecurityError::Einval)
        || SudConfig::configure(PR_SYS_DISPATCH_INCLUSIVE_ON, 0x1000, 0, sel_va)
            != Err(SecurityError::Einval)
        || SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0xffff_8000_0000_0000)
            != Err(SecurityError::Efault)
    {
        return Err("bad_args_not_rejected");
    }
    checks += 1;

    let excl = SudConfig::configure(
        PR_SYS_DISPATCH_EXCLUSIVE_ON,
        bypass_base,
        bypass_len,
        sel_va,
    )
    .ok()
    .flatten()
    .ok_or("excl_configure_failed")?;

    // 2. ALLOW selector passes syscall through.
    if evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_ALLOW),
        sigsys_blocked: false,
        sigsys_ignored: false,
    }) != SudTrapOutcome::RunSyscall
    {
        return Err("allow_selector_did_not_run");
    }
    checks += 1;

    // 3. BLOCK selector traps with exact 32-byte SIGSYS payload and rollback register.
    let trap = evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
        sigsys_blocked: false,
        sigsys_ignored: false,
    });
    let SudTrapOutcome::DispatchSigsys {
        payload,
        rollback_nr,
    } = trap
    else {
        return Err("block_selector_did_not_dispatch");
    };
    let encoded = payload.encode_prefix();
    let decoded = SigsysPayload::decode_prefix(&encoded).ok_or("sigsys_decode_failed")?;
    if rollback_nr != syscall_nr
        || decoded != payload
        || decoded.si_code != SYS_USER_DISPATCH
        || decoded.si_call_addr != call_ip
        || decoded.si_syscall != syscall_nr as i32
        || decoded.si_arch != arch.audit_arch()
    {
        return Err("sigsys_payload_mismatch");
    }
    checks += 1;

    // 4. Wine-style handler flips selector ALLOW, emulates return value, exits via bypass range.
    let frame = apply_sigsys_return(
        arch,
        Some(excl),
        syscall_nr,
        SudHandlerAction {
            emulated_ret: 0x4242,
            next_selector: Some(SYSCALL_DISPATCH_FILTER_ALLOW),
            restorer_ret_ip: bypass_base + arch.syscall_insn_len(),
            saved_sigmask: (1u64 << 3) | UNMASKABLE_SIGMASK_BITS,
            target_pc: call_ip,
        },
        false,
    )
    .map_err(|_| "custom_restorer_return_failed")?;
    if frame.ret_reg != 0x4242
        || frame.syscall_nr != syscall_nr
        || frame.sigmask != (1u64 << 3)
        || frame.selector_after != Some(SYSCALL_DISPATCH_FILTER_ALLOW)
    {
        return Err("custom_restorer_frame_mismatch");
    }
    checks += 1;

    // 5. Default kernel sigreturn trampoline returns even with selector kept BLOCK.
    let tramp_frame = apply_sigsys_return(
        arch,
        Some(excl),
        syscall_nr,
        SudHandlerAction {
            emulated_ret: 0x5151,
            next_selector: Some(SYSCALL_DISPATCH_FILTER_BLOCK),
            restorer_ret_ip: arch.default_sigtramp_ret(),
            saved_sigmask: 0,
            target_pc: call_ip,
        },
        false,
    )
    .map_err(|_| "default_sigtramp_return_failed")?;
    if tramp_frame.ret_reg != 0x5151
        || tramp_frame.selector_after != Some(SYSCALL_DISPATCH_FILTER_BLOCK)
    {
        return Err("default_sigtramp_frame_mismatch");
    }
    checks += 1;

    // 6. Exclusive bypass range runs directly while selector is BLOCK.
    if evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: bypass_base + 16,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
        sigsys_blocked: true,
        sigsys_ignored: true,
    }) != SudTrapOutcome::RunSyscall
    {
        return Err("exclusive_bypass_failed");
    }
    checks += 1;

    // 7. Inclusive mode dispatches inside range and bypasses outside.
    let incl = SudConfig::configure(
        PR_SYS_DISPATCH_INCLUSIVE_ON,
        bypass_base,
        bypass_len,
        sel_va,
    )
    .ok()
    .flatten()
    .ok_or("incl_configure_failed")?;
    let incl_in = evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(incl),
        syscall_nr,
        return_ip: bypass_base + 8,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
        sigsys_blocked: false,
        sigsys_ignored: false,
    });
    let incl_out = evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(incl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
        sigsys_blocked: false,
        sigsys_ignored: false,
    });
    if !matches!(incl_in, SudTrapOutcome::DispatchSigsys { .. })
        || incl_out != SudTrapOutcome::RunSyscall
    {
        return Err("inclusive_mode_mismatch");
    }
    checks += 1;

    // 8. Invalid selector byte force-kills with SIGSYS.
    if evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Mapped(0x7f),
        sigsys_blocked: false,
        sigsys_ignored: false,
    }) != SudTrapOutcome::KillSigsys
    {
        return Err("invalid_selector_did_not_kill_sigsys");
    }
    checks += 1;

    // 9. Unmapped or unreadable selector force-kills with SIGSEGV.
    if evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Unmapped,
        sigsys_blocked: false,
        sigsys_ignored: false,
    }) != SudTrapOutcome::KillSigsegv
        || evaluate_sud_trap(SudTrapContext {
            arch,
            config: Some(excl),
            syscall_nr,
            return_ip: call_ip,
            selector_mem: SelectorMemState::Unreadable,
            sigsys_blocked: false,
            sigsys_ignored: false,
        }) != SudTrapOutcome::KillSigsegv
    {
        return Err("faulting_selector_did_not_kill_sigsegv");
    }
    checks += 1;

    // 10. Blocked or ignored SIGSYS force-kills with SIGSYS.
    if evaluate_sud_trap(SudTrapContext {
        arch,
        config: Some(excl),
        syscall_nr,
        return_ip: call_ip,
        selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
        sigsys_blocked: true,
        sigsys_ignored: false,
    }) != SudTrapOutcome::KillSigsys
        || evaluate_sud_trap(SudTrapContext {
            arch,
            config: Some(excl),
            syscall_nr,
            return_ip: call_ip,
            selector_mem: SelectorMemState::Mapped(SYSCALL_DISPATCH_FILTER_BLOCK),
            sigsys_blocked: false,
            sigsys_ignored: true,
        }) != SudTrapOutcome::KillSigsys
    {
        return Err("blocked_or_ignored_sigsys_did_not_kill");
    }
    checks += 1;

    // 11. ptrace_sud_config round-trips un-inverted inclusive range verbatim.
    let expected = PtraceSudConfig {
        mode: PR_SYS_DISPATCH_INCLUSIVE_ON,
        selector: sel_va,
        offset: bypass_base,
        len: bypass_len,
    };
    if incl.to_ptrace_config() != expected
        || SudConfig::from_ptrace_config(expected) != Ok(Some(incl))
    {
        return Err("ptrace_round_trip_mismatch");
    }
    checks += 1;

    // 12. exec/fork clears atomic latch and advances generation.
    let latch = SudAtomicLatch::new();
    let (g1, a1) = latch.store_armed(true);
    let g2 = latch.clear_on_exec();
    let (g3, a3) = latch.load();
    if !a1 || a3 || g2 <= g1 || g3 != g2 {
        return Err("latch_clear_failed");
    }
    checks += 1;

    Ok(SudOracleReport {
        arch,
        checks_passed: checks,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn sud_integration_oracle_passes_x86_64_and_aarch64() {
        let x86 = run_sud_integration_oracle(SudArch::X86_64).unwrap();
        assert_eq!(x86.checks_passed, 12);
        let arm = run_sud_integration_oracle(SudArch::Aarch64).unwrap();
        assert_eq!(arm.checks_passed, 12);
    }

    #[test]
    fn sud_return_pc_rejects_kernel_and_allows_arm64_vdso() {
        assert!(is_valid_return_pc(SudArch::X86_64, 0x40_1000));
        assert!(!is_valid_return_pc(SudArch::X86_64, 0xffff_8000_0000_0000));
        assert!(!is_valid_return_pc(SudArch::X86_64, ARM64_VDSO_BASE_VA));
        assert!(is_valid_return_pc(SudArch::Aarch64, ARM64_VDSO_RET_VA));
        assert!(!is_valid_return_pc(
            SudArch::Aarch64,
            ARM64_VDSO_BASE_VA + ARM64_VDSO_PAGE_SIZE
        ));
    }

    #[test]
    fn sud_return_rejects_non_trampoline_blocked_sigreturn() {
        let cfg = SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0x40_1000)
            .unwrap()
            .unwrap();
        let res = apply_sigsys_return(
            SudArch::X86_64,
            Some(cfg),
            110,
            SudHandlerAction {
                emulated_ret: 7,
                next_selector: Some(SYSCALL_DISPATCH_FILTER_BLOCK),
                restorer_ret_ip: 0x40_9999,
                saved_sigmask: 0,
                target_pc: 0x40_2000,
            },
            false,
        );
        assert_eq!(
            res,
            Err(SudReturnError::TrampolineBlocked(
                SudTrapOutcome::KillSigsys
            ))
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::SudAtomicLatch;

    #[test]
    fn loom_sud_latch_arm_and_exec_clear_monotonic_gen() {
        loom::model(|| {
            let latch = Arc::new(SudAtomicLatch::new());
            let writer = {
                let latch = Arc::clone(&latch);
                thread::spawn(move || {
                    latch.store_armed(true);
                    latch.clear_on_exec();
                })
            };
            let obs1 = latch.load();
            let obs2 = latch.load();
            writer.join().unwrap();
            let final_state = latch.load();
            assert!(obs2.0 >= obs1.0);
            assert!(final_state.0 >= obs2.0);
            assert!(!final_state.1);
        });
    }
}

#[cfg(kani)]
mod sud_oracle_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sud_sigsys_prefix_round_trip() {
        let is_arm64: bool = kani::any();
        let arch = if is_arm64 {
            SudArch::Aarch64
        } else {
            SudArch::X86_64
        };
        let call_addr: u64 = kani::any();
        let syscall_nr: u64 = kani::any();
        let payload = SigsysPayload::for_dispatch(arch, call_addr, syscall_nr);
        let bytes = payload.encode_prefix();
        let decoded = SigsysPayload::decode_prefix(&bytes).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(decoded.si_signo, SIGSYS_SIGNUM);
        assert_eq!(decoded.si_code, SYS_USER_DISPATCH);
        assert_eq!(decoded.si_call_addr, call_addr);
        assert_eq!(decoded.si_syscall, syscall_nr as i32);
        assert_eq!(decoded.si_arch, arch.audit_arch());
    }

    #[kani::proof]
    fn kani_sud_selector_mem_fails_closed() {
        let is_arm64: bool = kani::any();
        let arch = if is_arm64 {
            SudArch::Aarch64
        } else {
            SudArch::X86_64
        };
        let selector_tag: u8 = kani::any();
        let selector_byte: u8 = kani::any();
        let blocked: bool = kani::any();
        let ignored: bool = kani::any();
        let cfg = SudConfig::configure(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0x40_1000)
            .unwrap()
            .unwrap();
        let selector_mem = match selector_tag % 4 {
            0 => SelectorMemState::Mapped(selector_byte),
            1 => SelectorMemState::Unmapped,
            2 => SelectorMemState::Unreadable,
            _ => SelectorMemState::NoSelector,
        };
        let outcome = evaluate_sud_trap(SudTrapContext {
            arch,
            config: Some(cfg),
            syscall_nr: 110,
            return_ip: 0x40_2000,
            selector_mem,
            sigsys_blocked: blocked,
            sigsys_ignored: ignored,
        });
        match selector_mem {
            SelectorMemState::Unmapped
            | SelectorMemState::Unreadable
            | SelectorMemState::NoSelector => {
                assert_eq!(outcome, SudTrapOutcome::KillSigsegv);
            }
            SelectorMemState::Mapped(0) => {
                assert_eq!(outcome, SudTrapOutcome::RunSyscall);
            }
            SelectorMemState::Mapped(1) => {
                if blocked || ignored {
                    assert_eq!(outcome, SudTrapOutcome::KillSigsys);
                } else {
                    assert!(matches!(outcome, SudTrapOutcome::DispatchSigsys { .. }));
                }
            }
            SelectorMemState::Mapped(_) => {
                assert_eq!(outcome, SudTrapOutcome::KillSigsys);
            }
        }
    }

    #[kani::proof]
    fn kani_sud_default_sigtramp_exact() {
        let is_arm64: bool = kani::any();
        let arch = if is_arm64 {
            SudArch::Aarch64
        } else {
            SudArch::X86_64
        };
        let nr: u64 = kani::any();
        let ip: u64 = kani::any();
        let matched = is_default_sigtramp_return(arch, nr, ip);
        assert_eq!(
            matched,
            nr == arch.rt_sigreturn_nr() && ip == arch.default_sigtramp_ret()
        );
    }

    #[kani::proof]
    fn kani_sud_return_pc_rejects_kernel_va() {
        let is_arm64: bool = kani::any();
        let arch = if is_arm64 {
            SudArch::Aarch64
        } else {
            SudArch::X86_64
        };
        let pc: u64 = kani::any();
        let ok = is_valid_return_pc(arch, pc);
        if pc >= USER_VA_MAX {
            match arch {
                SudArch::X86_64 => {
                    assert!(!ok);
                }
                SudArch::Aarch64 => {
                    assert_eq!(
                        ok,
                        pc >= ARM64_VDSO_BASE_VA && pc < ARM64_VDSO_BASE_VA + ARM64_VDSO_PAGE_SIZE
                    );
                }
            }
        } else {
            assert!(ok);
        }
    }
}
