//! Thin `riscv64` `Arch` / `CpuOps` kernel facade over pure-safe `crates/core/riscv64`.

use crate::{
    arch::Arch,
    process::{
        Task,
        owned::OwnedTask,
        thread_group::signal::{SigId, ksigaction::UserspaceSigAction},
    },
    sched::syscall_ctx::ProcessCtx,
};
use alloc::string::String;
use alloc::sync::Arc;
use elysia_lib::{
    CpuOps,
    error::{KernelError, Result},
    memory::address::{UA, VA},
};
use riscv64::sbi::{
    AtomicHsmLatch, HsmState, SbiExtensionId, Sbiret, SrstReason, SrstType, fid,
    validate_hart_start_addr,
};

pub mod mmu;
pub mod trap;

pub use cpufreq_rv::{
    CpuRawCapacity, RpmiError, SCHED_CAPACITY_SCALE, effective_capacity, fallback_uniform,
    normalize_capacities,
};
pub use mmu::PAGE_OFFSET;
pub use trap::{Riscv64PtraceGPRegs, Riscv64UserContext, SSTATUS_SIE};

/// Initializes uniform `SCHED_CAPACITY_SCALE` DT capacity entries for RISC-V
/// harts using [`cpufreq_rv::fallback_uniform`].
pub fn init_uniform_hart_capacities(out: &mut [u64]) {
    fallback_uniform(out);
}

/// Kernel architecture marker implementing `CpuOps`, `VirtualMemory`, and `Arch` for `riscv64`.
pub struct Riscv64 {}

/// Performs a raw `SBI v2.0` `ecall` into M-mode firmware (OpenSBI).
#[inline]
pub fn sbi_ecall(eid: SbiExtensionId, fid: u32, a0: u64, a1: u64, a2: u64) -> Sbiret {
    let error: i64;
    let value: i64;
    // SAFETY: `ecall` invokes the SBI supervisor binary interface calling convention
    // using register-only arguments (`a0..a2`, `a6=fid`, `a7=eid`).
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 as i64 => error,
            inlateout("a1") a1 as i64 => value,
            in("a2") a2,
            in("a6") fid,
            in("a7") eid.raw(),
            options(nostack),
        );
    }
    Sbiret { error, value }
}

/// Validates and starts a secondary hart via `SBI v2.0` HSM (`sbi_hart_start`).
pub fn start_secondary_hart(
    hart_id: u64,
    entry_pa: u64,
    opaque: u64,
    latch: &AtomicHsmLatch,
) -> Result<()> {
    let raw_status = sbi_ecall(SbiExtensionId::Hsm, fid::HSM_HART_GET_STATUS, hart_id, 0, 0)
        .into_result()
        .map_err(|_| KernelError::InvalidValue)?;
    let state = HsmState::from_raw(raw_status).map_err(|_| KernelError::InvalidValue)?;
    if !state.can_start() || !latch.try_claim_start() {
        return Err(KernelError::TryAgain);
    }
    validate_hart_start_addr(entry_pa).map_err(|_| KernelError::InvalidValue)?;
    sbi_ecall(
        SbiExtensionId::Hsm,
        fid::HSM_HART_START,
        hart_id,
        entry_pa,
        opaque,
    )
    .into_result()
    .map(|_| ())
    .map_err(|_| KernelError::InvalidValue)
}

#[inline]
fn sbi_system_reset(reset_type: SrstType, reason: SrstReason) -> ! {
    let _ = sbi_ecall(
        SbiExtensionId::Srst,
        fid::SRST_SYSTEM_RESET,
        reset_type as u64,
        reason as u64,
        0,
    );
    Riscv64::halt()
}

#[inline]
fn wait_for_interrupt() {
    // SAFETY: `wfi` safely parks the hart until an interrupt arrives.
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack));
    }
}

impl CpuOps for Riscv64 {
    type InterruptFlags = u64;

    fn id() -> usize {
        let tp: usize;
        // SAFETY: `tp` holds the logical hart ID installed at S-mode entry.
        unsafe {
            core::arch::asm!("mv {0}, tp", out(reg) tp, options(nomem, nostack));
        }
        tp
    }

    fn halt() -> ! {
        loop {
            wait_for_interrupt();
        }
    }

    fn disable_interrupts() -> Self::InterruptFlags {
        let prev: u64;
        // SAFETY: Atomically clears `sstatus.SIE` and returns the prior `sstatus` value.
        unsafe {
            core::arch::asm!("csrrc {0}, sstatus, {1}", out(reg) prev, in(reg) SSTATUS_SIE, options(nomem, nostack));
        }
        prev
    }

    fn restore_interrupt_state(flags: Self::InterruptFlags) {
        if (flags & SSTATUS_SIE) != 0 {
            Self::enable_interrupts();
        }
    }

    fn enable_interrupts() {
        // SAFETY: Sets `sstatus.SIE` to re-enable maskable supervisor interrupts.
        unsafe {
            core::arch::asm!("csrrs zero, sstatus, {0}", in(reg) SSTATUS_SIE, options(nomem, nostack));
        }
    }
}

impl Arch for Riscv64 {
    type UserContext = Riscv64UserContext;
    type UserContextRef<'a>
        = &'a Self::UserContext
    where
        Self: 'a;
    type PTraceGpRegs = Riscv64PtraceGPRegs;

    const PAGE_OFFSET: usize = PAGE_OFFSET;

    fn name() -> &'static str {
        "riscv64"
    }

    fn cpu_count() -> usize {
        1
    }

    fn new_user_context(entry_point: VA, stack_top: VA) -> Self::UserContext {
        let mut ctx = Riscv64UserContext {
            sepc: entry_point.value() as u64,
            ..Default::default()
        };
        ctx.regs[2] = stack_top.value() as u64;
        let _ = trap::prepare_user_sret(&mut ctx);
        ctx
    }

    fn context_switch(_new: Arc<Task>) {
        // Context switching wires into the scheduler once M51.1d boots the full kernel.
    }

    fn create_idle_task() -> OwnedTask {
        unimplemented!("riscv64 idle task construction tracks full kernel boot")
    }

    fn idle_wait_for_irq() {
        let flags = Self::disable_interrupts();
        if !crate::sched::has_pending_runnable_work() {
            wait_for_interrupt();
        }
        Self::restore_interrupt_state(flags);
    }

    fn power_off() -> ! {
        sbi_system_reset(SrstType::Shutdown, SrstReason::NoReason)
    }

    fn restart() -> ! {
        sbi_system_reset(SrstType::ColdReboot, SrstReason::NoReason)
    }

    fn get_cmdline() -> Option<String> {
        None
    }

    fn do_signal(
        _ctx: ProcessCtx,
        _sig: SigId,
        _action: UserspaceSigAction,
    ) -> impl Future<Output = Result<Self::UserContext>> {
        core::future::ready(Err(KernelError::NotSupported))
    }

    fn do_signal_return(_ctx: ProcessCtx) -> impl Future<Output = Result<Self::UserContext>> {
        core::future::ready(Err(KernelError::NotSupported))
    }

    /// # Safety
    /// Stub returns `Err(KernelError::NotSupported)` without dereferencing pointers.
    unsafe fn copy_from_user(
        _src: UA,
        _dst: *mut (),
        _len: usize,
    ) -> impl Future<Output = Result<()>> {
        core::future::ready(Err(KernelError::NotSupported))
    }

    /// # Safety
    /// Stub returns `Err(KernelError::NotSupported)` without dereferencing pointers.
    unsafe fn try_copy_from_user(_src: UA, _dst: *mut (), _len: usize) -> Result<()> {
        Err(KernelError::NotSupported)
    }

    /// # Safety
    /// Stub returns `Err(KernelError::NotSupported)` without dereferencing pointers.
    unsafe fn copy_to_user(
        _src: *const (),
        _dst: UA,
        _len: usize,
    ) -> impl Future<Output = Result<()>> {
        core::future::ready(Err(KernelError::NotSupported))
    }

    /// # Safety
    /// Stub returns `Err(KernelError::NotSupported)` without dereferencing pointers.
    unsafe fn copy_strn_from_user(
        _src: UA,
        _dst: *mut u8,
        _len: usize,
    ) -> impl Future<Output = Result<usize>> {
        core::future::ready(Err(KernelError::NotSupported))
    }
}
