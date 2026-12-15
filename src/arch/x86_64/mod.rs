//! x86_64 implementation of Moss's `CpuOps`, `VirtualMemory`, and `Arch` traits.

use alloc::{string::String, sync::Arc};
use core::arch::asm;

use libkernel::{
    CpuOps,
    arch::x86_64::memory::pg_tables::PML4Table,
    error::{KernelError, Result},
    memory::{
        address::{UA, VA},
        address_space::VirtualMemory,
        paging::PgTableArray,
    },
    sync::spinlock::SpinLockIrqGuard,
};

use crate::{
    process::{
        Task,
        owned::OwnedTask,
        thread_group::signal::{SigId, ksigaction::UserspaceSigAction},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

use super::Arch;

mod boot;
mod cpu_ops;
mod exceptions;
mod gdt;
mod idt;
mod memory;
pub mod ptrace;
pub mod serial;

use exceptions::X86_64ExceptionState;
use memory::{
    PAGE_OFFSET,
    address_space::X86_64ProcessAddressSpace,
    mmu::{KERN_ADDR_SPC, X86_64KernelAddressSpace},
};
use ptrace::X86_64PtraceGpRegs;

/// Concrete `Arch` implementation for `x86_64`.
pub struct X86_64;

impl CpuOps for X86_64 {
    type InterruptFlags = u64;

    fn id() -> usize {
        cpu_ops::initial_apic_id()
    }

    fn halt() -> ! {
        loop {
            cpu_ops::halt_once();
        }
    }

    fn disable_interrupts() -> Self::InterruptFlags {
        cpu_ops::local_irq_save()
    }

    fn restore_interrupt_state(flags: Self::InterruptFlags) {
        cpu_ops::local_irq_restore(flags);
    }

    fn enable_interrupts() {
        cpu_ops::enable_interrupts();
    }
}

impl VirtualMemory for X86_64 {
    type PageTableRoot = PgTableArray<PML4Table>;
    type ProcessAddressSpace = X86_64ProcessAddressSpace;
    type KernelAddressSpace = X86_64KernelAddressSpace;
    type KernelAddressSpaceGuard<'a>
        = SpinLockIrqGuard<'a, Self::KernelAddressSpace, Self>
    where
        Self: 'a;

    fn kern_address_space() -> &'static SpinLock<Self::KernelAddressSpace> {
        KERN_ADDR_SPC.get().unwrap()
    }

    fn lock_kern_address_space<'a>() -> Self::KernelAddressSpaceGuard<'a>
    where
        Self: 'a,
    {
        Self::kern_address_space().lock_save_irq()
    }
}

impl Arch for X86_64 {
    type UserContext = X86_64ExceptionState;
    type UserContextRef<'a>
        = &'a Self::UserContext
    where
        Self: 'a;
    type PTraceGpRegs = X86_64PtraceGpRegs;

    const PAGE_OFFSET: usize = PAGE_OFFSET;

    fn name() -> &'static str {
        "x86_64"
    }

    fn cpu_count() -> usize {
        // Single BSP until ACPI MADT / SMP bring-up in TYL-160.
        1
    }

    fn new_user_context(entry_point: VA, stack_top: VA) -> Self::UserContext {
        // User code/data selectors and IF=1 + reserved bit 1 in RFLAGS.
        X86_64ExceptionState {
            rip: entry_point.value() as u64,
            rsp: stack_top.value() as u64,
            rflags: cpu_ops::RFLAGS_IF | 0x2,
            ..Default::default()
        }
    }

    fn context_switch(_new: Arc<Task>) {
        // Implemented in TYL-158 (x86_64 syscall, task switching, and signal delivery).
        todo!("x86_64 context_switch (TYL-158)")
    }

    fn create_idle_task() -> OwnedTask {
        use crate::memory::{PageOffsetTranslator, page::ClaimedPage};
        use libkernel::memory::{
            address_space::UserAddressSpace,
            paging::permissions::PtePermissions,
            proc_vm::vmarea::{VMAPermissions, VMArea, VMAreaKind},
            region::VirtMemoryRegion,
        };

        // Minimal x86_64 idle loop: `pause; jmp .-2` (F3 90 EB FC) so userspace
        // CPL=3 never executes privileged `hlt`.
        const IDLE_CODE: [u8; 4] = [0xF3, 0x90, 0xEB, 0xFC];

        let code_page = ClaimedPage::alloc_zeroed().unwrap().leak();
        let code_addr = VA::from_value(0xd00d_0000);

        unsafe {
            let dst = code_page
                .pa()
                .to_va::<PageOffsetTranslator>()
                .cast::<u8>()
                .as_ptr_mut();
            core::ptr::copy_nonoverlapping(IDLE_CODE.as_ptr(), dst, IDLE_CODE.len());
        }

        let mut addr_space = <Self as VirtualMemory>::ProcessAddressSpace::new().unwrap();
        addr_space
            .map_page(code_page, code_addr, PtePermissions::rx(true))
            .unwrap();

        let ctx = Self::new_user_context(code_addr, VA::null());
        let code_map = VMArea::new(
            VirtMemoryRegion::new(code_addr, IDLE_CODE.len()),
            VMAreaKind::Anon,
            VMAPermissions::rx(),
        );

        OwnedTask::create_idle_task(addr_space, ctx, code_map)
    }

    fn power_off() -> ! {
        Self::disable_interrupts();
        // Firecracker / QEMU i8042 keyboard-controller reset/shutdown pulse,
        // followed by QEMU isa-debug-exit / ACPI S5 fallback, then halt loop.
        unsafe {
            // QEMU PIIX4 / Firecracker i8042 reset port 0x64 <- 0xFE.
            asm!("out 0x64, al", in("al") 0xfe_u8, options(nomem, nostack));
        }
        Self::halt()
    }

    fn restart() -> ! {
        Self::power_off()
    }

    fn get_cmdline() -> Option<String> {
        boot::pvh::get_cmdline().map(String::from)
    }

    fn do_signal(
        _ctx: ProcessCtx,
        _sig: SigId,
        _action: UserspaceSigAction,
    ) -> impl Future<Output = Result<<Self as Arch>::UserContext>> {
        // Implemented in TYL-158.
        core::future::ready(Err(KernelError::NotSupported))
    }

    fn do_signal_return(
        _ctx: ProcessCtx,
    ) -> impl Future<Output = Result<<Self as Arch>::UserContext>> {
        // Implemented in TYL-158.
        core::future::ready(Err(KernelError::NotSupported))
    }

    unsafe fn copy_from_user(
        _src: UA,
        _dst: *mut (),
        _len: usize,
    ) -> impl Future<Output = Result<()>> {
        // Implemented in TYL-158 (exception-table uaccess with SMAP/STAC/CLAC).
        core::future::ready(Err(KernelError::NotSupported))
    }

    unsafe fn try_copy_from_user(_src: UA, _dst: *mut (), _len: usize) -> Result<()> {
        Err(KernelError::NotSupported)
    }

    unsafe fn copy_to_user(
        _src: *const (),
        _dst: UA,
        _len: usize,
    ) -> impl Future<Output = Result<()>> {
        core::future::ready(Err(KernelError::NotSupported))
    }

    unsafe fn copy_strn_from_user(
        _src: UA,
        _dst: *mut u8,
        _len: usize,
    ) -> impl Future<Output = Result<usize>> {
        core::future::ready(Err(KernelError::NotSupported))
    }
}
