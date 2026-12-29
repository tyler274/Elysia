//! Thin S-mode trap, `sstatus`, PLIC/CLINT, and RVV context-state facade
//! backed by pure-safe `riscv64::{trap, irq, rvv}`.

use crate::arch::UserContextOps;
use crate::memory::uaccess::UserCopyable;
use riscv64::rvv::ExtContextState;
pub use riscv64::trap::SSTATUS_SIE;
use riscv64::trap::{SException, SInterrupt, Sstatus, TrapCause};

/// Saved userspace register frame on `riscv64` S-mode traps.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Riscv64UserContext {
    /// General-purpose registers `x0..=x31` (`x2 = sp`, `x4 = tp`, `x10 = a0`, `x17 = a7`).
    pub regs: [u64; 32],
    /// Saved program counter (`sepc`).
    pub sepc: u64,
    /// Saved `sstatus` register value.
    pub sstatus: u64,
    /// Tracked `RVV 1.0` `VS` extension context state.
    pub vs_state: ExtContextState,
}

impl Default for Riscv64UserContext {
    fn default() -> Self {
        Self {
            regs: [0; 32],
            sepc: 0,
            sstatus: Sstatus::from_raw(0).prepare_user_return().raw(),
            vs_state: ExtContextState::Off,
        }
    }
}

impl UserContextOps for Riscv64UserContext {
    fn set_return_value(&mut self, val: usize) {
        self.regs[10] = val as u64;
    }

    fn set_tls(&mut self, tls: usize) {
        self.regs[4] = tls as u64;
    }

    fn set_stack_pointer(&mut self, sp: usize) {
        self.regs[2] = sp as u64;
    }
}

/// `PTRACE_GETREGSET` register layout for `riscv64` (`pc` + `x1..=x31`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Riscv64PtraceGPRegs {
    /// Program counter (`sepc`).
    pub pc: u64,
    /// General-purpose registers `x1..=x31`.
    pub regs: [u64; 31],
}

// SAFETY: `Riscv64PtraceGPRegs` is `#[repr(C)]` POD containing only `u64` fields with no padding.
unsafe impl UserCopyable for Riscv64PtraceGPRegs {}

impl From<&Riscv64UserContext> for Riscv64PtraceGPRegs {
    fn from(ctx: &Riscv64UserContext) -> Self {
        let mut regs = [0u64; 31];
        regs.copy_from_slice(&ctx.regs[1..32]);
        Self { pc: ctx.sepc, regs }
    }
}

/// High-level action produced by decoding S-mode `scause` via `riscv64::trap::TrapCause`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapAction {
    /// Timer interrupt (`SupervisorTimer`).
    TimerTick,
    /// External PLIC interrupt (`SupervisorExternal`).
    ExternalIrq,
    /// Software interrupt / IPI (`SupervisorSoftware`).
    SoftwareIpi,
    /// U-mode `ecall` system call (`sepc += 4`).
    Syscall,
    /// Page fault requiring VMA fault dispatch or signal delivery.
    PageFault { store: bool },
    /// Fatal or unhandled trap cause.
    Unhandled,
}

/// Classifies a raw `scause` CSR value using `riscv64::trap::TrapCause`.
#[inline]
pub const fn classify_scause(scause: u64) -> TrapAction {
    match TrapCause::from_scause(scause) {
        TrapCause::Interrupt(SInterrupt::SupervisorTimer) => TrapAction::TimerTick,
        TrapCause::Interrupt(SInterrupt::SupervisorExternal) => TrapAction::ExternalIrq,
        TrapCause::Interrupt(SInterrupt::SupervisorSoftware) => TrapAction::SoftwareIpi,
        TrapCause::Exception(SException::UserEcall) => TrapAction::Syscall,
        TrapCause::Exception(SException::StorePageFault) => TrapAction::PageFault { store: true },
        TrapCause::Exception(SException::InstructionPageFault | SException::LoadPageFault) => {
            TrapAction::PageFault { store: false }
        }
        _ => TrapAction::Unhandled,
    }
}

/// Validates and prepares `ctx.sstatus` for a non-escalating `sret` into U-mode.
#[inline]
pub fn prepare_user_sret(ctx: &mut Riscv64UserContext) -> bool {
    let next = Sstatus::from_raw(ctx.sstatus)
        .with_vs(ctx.vs_state as u64)
        .prepare_user_return();
    ctx.sstatus = next.raw();
    next.is_valid_user_return()
}
