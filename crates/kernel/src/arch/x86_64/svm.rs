//! AMD Zen 5 `SVM` (`VMLOAD` / `VMRUN` / `VMSAVE`) hardware backend.

use core::{arch::asm, mem::offset_of};

use elysia_lib::{
    error::{KernelError, Result},
    memory::PAGE_SIZE,
};
use vmm::vmcb::EFER_SVME;

use crate::{
    arch::x86_64::{
        cpu_ops::{self, IA32_EFER},
        percpu::{self, MAX_CPUS},
    },
    drivers::dma::DmaBuffer,
    sync::SpinLock,
};

const MSR_VM_CR: u32 = 0xC001_0114;
const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;
const VM_CR_SVMDIS: u64 = 1 << 4;

/// Discovered AMD SVM hardware capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvmCapabilities {
    /// SVM architecture revision (`CPUID 0x8000_000A EAX[7:0]`).
    pub rev: u8,
    /// Number of hardware ASIDs (`CPUID 0x8000_000A EBX`).
    pub nasid: u32,
    /// Nested paging (`NPT`) supported (`EDX[0]`).
    pub np_supported: bool,
    /// NextRIP saved on `#VMEXIT` (`EDX[3]`).
    pub nrips_supported: bool,
}

/// Guest general-purpose registers not stored inside the 4 KiB `VMCB`.
///
/// `RAX`, `RSP`, `RIP`, and `RFLAGS` live inside `VmcbSaveStateArea`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SvmGuestGprs {
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

static SVM_CPU_STATE: [SpinLock<Option<(DmaBuffer, DmaBuffer)>>; MAX_CPUS] =
    [const { SpinLock::new(None) }; MAX_CPUS];

/// Probes CPUID and `MSR_VM_CR` for usable AMD SVM + NPT support.
pub fn probe_svm() -> Option<SvmCapabilities> {
    let max_ext = cpu_ops::cpuid(0x8000_0000, 0).eax;
    if max_ext < 0x8000_000A {
        return None;
    }
    let ext1 = cpu_ops::cpuid(0x8000_0001, 0);
    if (ext1.ecx & (1 << 2)) == 0 {
        return None;
    }
    // SAFETY: `CPUID 0x8000_0001 ECX[2]` (`SVM`) is set, so `MSR_VM_CR` exists.
    let vm_cr = unsafe { cpu_ops::rdmsr(MSR_VM_CR) };
    if (vm_cr & VM_CR_SVMDIS) != 0 {
        return None;
    }
    let ext_a = cpu_ops::cpuid(0x8000_000A, 0);
    if ext_a.ebx < 2 || (ext_a.edx & 1) == 0 {
        return None;
    }
    Some(SvmCapabilities {
        rev: (ext_a.eax & 0xFF) as u8,
        nasid: ext_a.ebx,
        np_supported: true,
        nrips_supported: (ext_a.edx & (1 << 3)) != 0,
    })
}

/// Pure-safe AMD SVM implementation of [`vbs::VsmBackend`].
///
/// Enforces fail-closed semantics until an L0 `VTL1` world-switch and mapped
/// frame-wipe primitive are activated: `enter_vtl(Vtl1)` and `zero_frame`
/// reject with [`vbs::VbsError::UnsupportedArch`] rather than faking isolation
/// or wiping.
pub struct SvmVsmBackend {
    caps: Option<SvmCapabilities>,
    current_vtl: vbs::VtlId,
    pinned: vbs::PinnedRegGuard,
    tlb_flush_requests: u64,
    pending_tlb_flush_vtl: Option<vbs::VtlId>,
    trap_count: u64,
    last_trap: Option<vbs::TrapReason>,
}

impl SvmVsmBackend {
    /// Probes AMD SVM hardware capabilities and constructs a `VTL0` backend.
    pub fn probe() -> Self {
        Self {
            caps: probe_svm(),
            current_vtl: vbs::VtlId::Vtl0,
            pinned: vbs::PinnedRegGuard::new(),
            tlb_flush_requests: 0,
            pending_tlb_flush_vtl: None,
            trap_count: 0,
            last_trap: None,
        }
    }

    /// Returns the probed AMD SVM hardware capabilities, if usable.
    pub const fn capabilities(&self) -> Option<SvmCapabilities> {
        self.caps
    }

    /// Returns the maximum supported nested virtualization depth (`MAX_DISPATCH_DEPTH`)
    /// when AMD SVM hardware is usable, or `0` otherwise.
    pub const fn nested_depth_supported(&self) -> u8 {
        if self.caps.is_some() {
            crate::drivers::vmm::nested_multi::MAX_DISPATCH_DEPTH
        } else {
            0
        }
    }

    /// Locks the pinned `CR0`/`CR4`/`EFER`/`LSTAR`/`CSTAR` baseline from L0.
    #[allow(dead_code)]
    pub fn lock_pinned_regs(
        &mut self,
        cr0: u64,
        cr4: u64,
        efer: u64,
        lstar: u64,
        cstar: u64,
    ) -> core::result::Result<(), vbs::VbsError> {
        self.pinned.lock_from_l0(cr0, cr4, efer, lstar, cstar)
    }

    /// Returns the number of queued NPT TLB invalidation requests.
    #[allow(dead_code)]
    pub const fn tlb_flush_requests(&self) -> u64 {
        self.tlb_flush_requests
    }

    /// Returns the last VTL targeted by a queued NPT TLB invalidation request.
    #[allow(dead_code)]
    pub const fn pending_tlb_flush_vtl(&self) -> Option<vbs::VtlId> {
        self.pending_tlb_flush_vtl
    }

    /// Returns the total number of synchronous isolation traps recorded.
    #[allow(dead_code)]
    pub const fn trap_count(&self) -> u64 {
        self.trap_count
    }

    /// Returns the most recently recorded synchronous isolation trap, if any.
    #[allow(dead_code)]
    pub const fn last_trap(&self) -> Option<vbs::TrapReason> {
        self.last_trap
    }
}

/// Probes AMD SVM hardware and returns a fail-closed [`SvmVsmBackend`].
pub fn probe_vsm_backend() -> SvmVsmBackend {
    SvmVsmBackend::probe()
}

impl vbs::VsmBackend for SvmVsmBackend {
    fn arch(&self) -> vbs::VsmArch {
        vbs::VsmArch::AmdSvm
    }

    fn current_vtl(&self) -> vbs::VtlId {
        self.current_vtl
    }

    fn enter_vtl(&mut self, target: vbs::VtlId) -> core::result::Result<(), vbs::VbsError> {
        if self.caps.is_none() {
            return Err(vbs::VbsError::UnsupportedArch);
        }
        if target == self.current_vtl {
            return Ok(());
        }
        // Fail closed until an active L0 VTL1 VMRUN world switch is wired.
        Err(vbs::VbsError::UnsupportedArch)
    }

    fn invalidate_tlb(&mut self, vtl: vbs::VtlId) -> core::result::Result<(), vbs::VbsError> {
        if self.caps.is_none() {
            return Err(vbs::VbsError::UnsupportedArch);
        }
        self.pending_tlb_flush_vtl = Some(vtl);
        self.tlb_flush_requests = self.tlb_flush_requests.saturating_add(1);
        Ok(())
    }

    fn zero_frame(&mut self, pfn: u64) -> core::result::Result<(), vbs::VbsError> {
        if pfn == 0 {
            return Err(vbs::VbsError::UnalignedOrEmpty);
        }
        if pfn.checked_shl(12).is_none() {
            return Err(vbs::VbsError::AddressOverflow);
        }
        // Fail closed until an explicit mapped L0 frame-wipe primitive exists
        // so reclaim_and_free can never mark an unwiped frame as Free.
        Err(vbs::VbsError::UnsupportedArch)
    }

    fn read_pinned_cr(&self, reg: vbs::PinnedCr) -> u64 {
        self.pinned.read_cr(reg)
    }

    fn read_pinned_msr(&self, msr: vbs::PinnedMsr) -> u64 {
        self.pinned.read_msr(msr)
    }

    fn raise_trap(&mut self, reason: vbs::TrapReason) {
        self.last_trap = Some(reason);
        self.trap_count = self.trap_count.saturating_add(1);
        log::warn!("svm-vsm trap: {reason}");
    }
}

/// Ensures the current CPU has `EFER.SVME` enabled, a 4 KiB `HSAVE` buffer in
/// `MSR_VM_HSAVE_PA`, and a 4 KiB host `VMCB` for `VMSAVE`/`VMLOAD`, then
/// executes one guest entry via `VMLOAD` -> `VMRUN` -> `VMSAVE`.
///
/// # Safety
/// `guest_vmcb_pa` must be the physical address of a valid, 4 KiB-aligned
/// [`vmm::vmcb::Vmcb`] whose `ncr3`, `iopm_base_pa`, `msrpm_base_pa`,
/// and `guest_asid` satisfy AMD APM Vol. 2 §15.5.1 consistency checks.
pub unsafe fn run_vcpu(guest_vmcb_pa: u64, gprs: &mut SvmGuestGprs) -> Result<()> {
    if (guest_vmcb_pa & 0xFFF) != 0 || probe_svm().is_none() {
        return Err(KernelError::InvalidValue);
    }

    let (hsave_pa, host_vmcb_pa, irq_flags) = {
        let flags = cpu_ops::local_irq_save();
        let cpu = percpu::current_cpu_id();
        if cpu >= MAX_CPUS {
            cpu_ops::local_irq_restore(flags);
            return Err(KernelError::NotSupported);
        }
        let cached = {
            let guard = SVM_CPU_STATE[cpu].lock_save_irq();
            guard.as_ref().map(|(h, v)| (h.phys_addr(), v.phys_addr()))
        };
        if let Some((h_pa, v_pa)) = cached {
            (h_pa, v_pa, flags)
        } else {
            cpu_ops::local_irq_restore(flags);
            let h = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
            let v = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
            let flags2 = cpu_ops::local_irq_save();
            let cpu2 = percpu::current_cpu_id();
            if cpu2 >= MAX_CPUS {
                cpu_ops::local_irq_restore(flags2);
                return Err(KernelError::NotSupported);
            }
            let mut guard = SVM_CPU_STATE[cpu2].lock_save_irq();
            if guard.is_none() {
                *guard = Some((h, v));
            }
            let (h_ref, v_ref) = guard.as_ref().expect("just populated");
            (h_ref.phys_addr(), v_ref.phys_addr(), flags2)
        }
    };

    // SAFETY: Caller verified SVM support (`probe_svm`), IRQs are disabled for
    // the current CPU's `HSAVE`/`VMCB` lifetime, and `guest_vmcb_pa` satisfies VMCB invariants.
    unsafe {
        let efer = cpu_ops::rdmsr(IA32_EFER);
        if (efer & EFER_SVME) == 0 {
            cpu_ops::wrmsr(IA32_EFER, efer | EFER_SVME);
        }
        cpu_ops::wrmsr(MSR_VM_HSAVE_PA, hsave_pa);
        svm_trampoline(guest_vmcb_pa, host_vmcb_pa, gprs as *mut SvmGuestGprs);
    }

    cpu_ops::local_irq_restore(irq_flags);
    Ok(())
}

#[inline(never)]
unsafe fn svm_trampoline(guest_vmcb_pa: u64, host_vmcb_pa: u64, gprs: *mut SvmGuestGprs) {
    // SAFETY: Executes SVM VMRUN/VMSAVE/VMLOAD world switch with IRQs cleared
    // via CLGI/STGI; callee-saved registers and host VMCB/GSBASE are preserved across VMRUN.
    unsafe {
        asm!(
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "push rdi", // [rsp + 16] = host_vmcb_pa
            "push rsi", // [rsp + 8]  = gprs ptr
            "push rax", // [rsp + 0]  = guest_vmcb_pa
            "clgi",
            "mov rax, [rsp + 16]",
            "vmsave rax",
            "mov rbp, [rsp + 8]",
            "mov rbx, [rbp + {off_rbx}]",
            "mov rcx, [rbp + {off_rcx}]",
            "mov rdx, [rbp + {off_rdx}]",
            "mov rsi, [rbp + {off_rsi}]",
            "mov rdi, [rbp + {off_rdi}]",
            "mov r8,  [rbp + {off_r8}]",
            "mov r9,  [rbp + {off_r9}]",
            "mov r10, [rbp + {off_r10}]",
            "mov r11, [rbp + {off_r11}]",
            "mov r12, [rbp + {off_r12}]",
            "mov r13, [rbp + {off_r13}]",
            "mov r14, [rbp + {off_r14}]",
            "mov r15, [rbp + {off_r15}]",
            "mov rbp, [rbp + {off_rbp}]",
            "mov rax, [rsp + 0]",
            "vmload rax",
            "vmrun rax",
            "mov rax, [rsp + 0]",
            "vmsave rax",
            "push rbp", // [rsp + 0]=guest_rbp, [rsp + 8]=guest_vmcb, [rsp + 16]=gprs, [rsp + 24]=host_vmcb
            "mov rbp, [rsp + 16]",
            "mov [rbp + {off_rbx}], rbx",
            "mov [rbp + {off_rcx}], rcx",
            "mov [rbp + {off_rdx}], rdx",
            "mov [rbp + {off_rsi}], rsi",
            "mov [rbp + {off_rdi}], rdi",
            "mov [rbp + {off_r8}],  r8",
            "mov [rbp + {off_r9}],  r9",
            "mov [rbp + {off_r10}], r10",
            "mov [rbp + {off_r11}], r11",
            "mov [rbp + {off_r12}], r12",
            "mov [rbp + {off_r13}], r13",
            "mov [rbp + {off_r14}], r14",
            "mov [rbp + {off_r15}], r15",
            "pop rax",
            "mov [rbp + {off_rbp}], rax",
            "add rsp, 16",
            "pop rax", // host_vmcb_pa
            "vmload rax",
            "stgi",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            inout("rax") guest_vmcb_pa => _,
            inout("rdi") host_vmcb_pa => _,
            inout("rsi") gprs => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r10") _,
            lateout("r11") _,
            off_rbx = const offset_of!(SvmGuestGprs, rbx),
            off_rcx = const offset_of!(SvmGuestGprs, rcx),
            off_rdx = const offset_of!(SvmGuestGprs, rdx),
            off_rsi = const offset_of!(SvmGuestGprs, rsi),
            off_rdi = const offset_of!(SvmGuestGprs, rdi),
            off_rbp = const offset_of!(SvmGuestGprs, rbp),
            off_r8  = const offset_of!(SvmGuestGprs, r8),
            off_r9  = const offset_of!(SvmGuestGprs, r9),
            off_r10 = const offset_of!(SvmGuestGprs, r10),
            off_r11 = const offset_of!(SvmGuestGprs, r11),
            off_r12 = const offset_of!(SvmGuestGprs, r12),
            off_r13 = const offset_of!(SvmGuestGprs, r13),
            off_r14 = const offset_of!(SvmGuestGprs, r14),
            off_r15 = const offset_of!(SvmGuestGprs, r15),
        );
    }
}
