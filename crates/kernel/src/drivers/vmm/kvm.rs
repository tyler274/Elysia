//! `/dev/kvm` Linux-compatible VMM character device driver backed by Zen 5
//! `AMD SVM` (`src/arch/x86_64/svm.rs`), `crates/virt/vmm`, and optional
//! `AMD-Vi` strict-domain DMA containment.

#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    mem::{align_of, size_of},
    pin::Pin,
};

use elysia_lib::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::{
        PAGE_SIZE,
        address::{TUA, UA},
        address_space::AccessKind,
        allocators::phys::PageAllocation,
    },
    pci::PciBdf,
    sync::condvar::WakeupType,
};
use log::info;
use vmm::{
    eventfd::{
        EVENT_INJ_VALID, GsiPendingBitmap, RFLAGS_IF, can_inject_extint, decode_x86_mov_read_dest,
        decode_x86_mov_write_operand, encode_extint_event_inj, ioeventfd_width_mask,
        matches_ioeventfd, matches_mmio_ioeventfd,
    },
    ioapic::{
        IOAPIC_DEFAULT_BASE, IOAPIC_MMIO_REGSEL, IOAPIC_MMIO_WINDOW, IoApicDeliveryMode,
        IoApicRedirTable, KVM_IRQCHIP_IOAPIC,
    },
    irq_routing::{
        GsiRouteKind, GsiRoutingTable, KVM_CLOCK_DATA_SIZE, KVM_DEBUGREGS_SIZE,
        KVM_IRQ_ROUTING_HDR_SIZE, KVM_MSI_SIZE, KVM_VCPU_EVENTS_SIZE, KVM_XSAVE_SIZE, KvmClockData,
        KvmDebugRegs, KvmMsi, KvmVcpuEvents, MAX_GSI_ROUTES, decode_msi_to_ipi, default_xsave_page,
        validate_routing_header,
    },
    kvm_abi::{
        KVM_API_VERSION, KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_GET_API_VERSION, KVM_GET_REGS,
        KVM_GET_SREGS, KVM_RUN, KVM_SET_REGS, KVM_SET_SREGS, KVM_SET_USER_MEMORY_REGION, KvmRegs,
        KvmRun, KvmUserspaceMemoryRegion, exit_reason,
    },
    kvm_state::{
        GuestMsrState, KVM_CHECK_EXTENSION, KVM_CPUID_ENTRY2_SIZE, KVM_CPUID_HEADER_SIZE,
        KVM_CREATE_IRQCHIP, KVM_CREATE_PIT2, KVM_GET_CLOCK, KVM_GET_CPUID2, KVM_GET_DEBUGREGS,
        KVM_GET_IRQCHIP, KVM_GET_LAPIC, KVM_GET_MP_STATE, KVM_GET_MSR_INDEX_LIST, KVM_GET_MSRS,
        KVM_GET_NESTED_STATE, KVM_GET_PIT2, KVM_GET_SUPPORTED_CPUID, KVM_GET_VCPU_EVENTS,
        KVM_GET_VCPU_MMAP_SIZE, KVM_GET_XSAVE, KVM_IO_DATA_OFFSET, KVM_IOEVENTFD,
        KVM_IOEVENTFD_FLAG_DEASSIGN, KVM_IOEVENTFD_FLAG_PIO, KVM_IOEVENTFD_SIZE, KVM_IRQ_LINE,
        KVM_IRQCHIP_SIZE, KVM_IRQFD, KVM_IRQFD_FLAG_DEASSIGN, KVM_IRQFD_FLAG_RESAMPLE,
        KVM_IRQFD_SIZE, KVM_LAPIC_SIZE, KVM_MAX_VCPUS_SUPPORTED, KVM_MEM_READONLY, KVM_MISC_MINOR,
        KVM_MSR_ENTRY_SIZE, KVM_MSRS_HEADER_SIZE, KVM_NMI, KVM_PIT_CONFIG_SIZE, KVM_PIT2_SIZE,
        KVM_SET_CLOCK, KVM_SET_CPUID2, KVM_SET_DEBUGREGS, KVM_SET_GSI_ROUTING,
        KVM_SET_IDENTITY_MAP_ADDR, KVM_SET_IRQCHIP, KVM_SET_LAPIC, KVM_SET_MP_STATE, KVM_SET_MSRS,
        KVM_SET_NESTED_STATE, KVM_SET_PIT2, KVM_SET_TSS_ADDR, KVM_SET_VCPU_EVENTS, KVM_SET_XSAVE,
        KVM_SIGNAL_MSI, KVM_STATE_NESTED_FORMAT_SVM, KVM_STATE_NESTED_GIF_SET,
        KVM_STATE_NESTED_GUEST_MODE, KVM_STATE_NESTED_HEADER_SIZE, KVM_STATE_NESTED_RUN_PENDING,
        KVM_STATE_NESTED_SVM_MAX_SIZE, KvmCpuidEntry2, MAX_CPUID_ENTRIES, MAX_IOEVENTFDS,
        MAX_IRQCHIP_GSI, MAX_IRQFDS, MAX_KERNEL_EXITS_PER_RUN, MAX_MSR_ENTRIES,
        SUPPORTED_CPUID_LEAVES, SUPPORTED_MSRS, advance_hlt_rip, advance_ioio_rip,
        apply_pending_io_in, arm_vintr_ctl, build_nested_state_flags, check_kvm_extension,
        decode_cpuid2_entries, encode_cpuid2_entries, encode_io_exit_payload, encode_kvm_run,
        encode_mmio_exit_payload, encode_msr_index_list, encode_nmi_event_inj, fields_to_vmcb_seg,
        get_msrs_batch, init_real_mode_vmcb, is_valid_mem_region_bounds,
        is_valid_nested_set_header, pack_kvm_regs, parse_ioeventfd_req, parse_irq_line_req_max,
        parse_irqchip_id, parse_irqfd_req_max, parse_pit2_flags, set_msrs_batch,
        vmcb_seg_to_fields,
    },
    lapic::{
        IpiDeliveryMode, IpiRequest, KvmMpState, LAPIC_STATE_SIZE, LapicRouteEntry,
        LapicWriteAction, LocalApic, MAX_ROUTE_TARGETS, apply_init_reset, apply_sipi_startup,
        can_deliver_vector, is_x2apic_enabled, is_x2apic_msr, route_ipi, xapic_mmio_offset,
    },
    nested::{CPUID_AMD_SVM, NestedSvmState, SvmFeatures, Vmcb12},
    vcpu_sync::{VcpuIrqMailbox, VcpuRunCoordinator, VcpuState},
    vmcb::{
        EFER_SVME, INTERCEPT_VINTR, TLB_CONTROL_FLUSH_ALL_ASID, V_INTR_VECTOR_MASK, V_IRQ_MASK,
        Vmcb, VmcbSeg,
    },
    vmexit::VmExitReason,
};

use crate::{
    arch::x86_64::{
        X86_64, acpi, cpu_ops,
        memory::uaccess::USER_VA_LIMIT,
        svm::{self, SvmGuestGprs},
    },
    drivers::{
        CharDriver, DriverManager, OpenableDevice, ReservedMajors,
        dma::{DmaBuffer, TypedFrame},
        fs::dev::devfs,
        iommu::amd_vi,
    },
    fs::{
        eventfd::EventFdHandle,
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel::cpu_id::CpuId,
    kernel_driver,
    memory::{
        shared_anon::SharedAnon,
        uaccess::{copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice},
    },
    process::{
        fd_table::{Fd, FdFlags},
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::current_work,
    sync::{CondVar, SpinLock},
};
use elysia_lib::pod::{Pod, as_bytes, from_bytes};
use security::{
    SecurityError,
    toctou::{CopyOnceSlice, SingleFetchGuard},
    uaccess::validate_user_slice,
};

use super::{
    nested,
    npt::{KvmMemorySlot, NptPageTable},
};

struct IoeventFdEntry {
    addr: u64,
    len: u32,
    datamatch: u64,
    flags: u32,
    handle: EventFdHandle,
    _file: Arc<OpenFile>,
}

struct IrqFdEntry {
    gsi: u32,
    handle: EventFdHandle,
    hook_id: u64,
    _file: Arc<OpenFile>,
    _resample: Option<Arc<OpenFile>>,
}

impl Drop for IrqFdEntry {
    fn drop(&mut self) {
        self.handle.remove_hook(self.hook_id);
    }
}

fn supported_cpuid_entries() -> Vec<KvmCpuidEntry2> {
    SUPPORTED_CPUID_LEAVES
        .iter()
        .map(|&(function, index, flags)| {
            let r = cpu_ops::cpuid(function, index);
            KvmCpuidEntry2 {
                function,
                index,
                flags,
                eax: r.eax,
                ebx: r.ebx,
                ecx: r.ecx,
                edx: r.edx,
            }
        })
        .collect()
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct UserKvmNestedStateHeader {
    flags: u16,
    format: u16,
    size: u32,
    vmcb_pa: u64,
    gpat: u64,
    pad: [u8; 104],
}

const _: () = {
    assert!(size_of::<UserKvmNestedStateHeader>() == KVM_STATE_NESTED_HEADER_SIZE);
};

crate::impl_user_copyable_pod!(UserKvmNestedStateHeader);

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = elysia_lib)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = elysia_lib)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = elysia_lib)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

const _: () = {
    assert!(size_of::<KvmSegment>() == 24);
    assert!(size_of::<KvmDtable>() == 16);
    assert!(size_of::<KvmSregs>() == 312);
    assert!(size_of::<KvmRun>() <= KVM_IO_DATA_OFFSET);
    assert!(LAPIC_STATE_SIZE == KVM_LAPIC_SIZE);
};

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = elysia_lib)]
struct UserKvmRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

impl From<KvmRegs> for UserKvmRegs {
    fn from(r: KvmRegs) -> Self {
        Self {
            rax: r.rax,
            rbx: r.rbx,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            rsp: r.rsp,
            rbp: r.rbp,
            r8: r.r8,
            r9: r.r9,
            r10: r.r10,
            r11: r.r11,
            r12: r.r12,
            r13: r.r13,
            r14: r.r14,
            r15: r.r15,
            rip: r.rip,
            rflags: r.rflags,
        }
    }
}

impl From<UserKvmRegs> for KvmRegs {
    fn from(r: UserKvmRegs) -> Self {
        Self {
            rax: r.rax,
            rbx: r.rbx,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            rsp: r.rsp,
            rbp: r.rbp,
            r8: r.r8,
            r9: r.r9,
            r10: r.r10,
            r11: r.r11,
            r12: r.r12,
            r13: r.r13,
            r14: r.r14,
            r15: r.r15,
            rip: r.rip,
            rflags: r.rflags,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = elysia_lib)]
struct UserKvmMemRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

impl From<UserKvmMemRegion> for KvmUserspaceMemoryRegion {
    fn from(m: UserKvmMemRegion) -> Self {
        Self {
            slot: m.slot,
            flags: m.flags,
            guest_phys_addr: m.guest_phys_addr,
            memory_size: m.memory_size,
            userspace_addr: m.userspace_addr,
        }
    }
}

const _: () = {
    assert!(size_of::<UserKvmRegs>() == size_of::<KvmRegs>());
    assert!(align_of::<UserKvmRegs>() == align_of::<KvmRegs>());
    assert!(size_of::<UserKvmMemRegion>() == size_of::<KvmUserspaceMemoryRegion>());
    assert!(align_of::<UserKvmMemRegion>() == align_of::<KvmUserspaceMemoryRegion>());
};

crate::impl_user_copyable_pod!(KvmSregs, UserKvmRegs, UserKvmMemRegion);

fn vmcb_seg_to_kvm(seg: VmcbSeg) -> KvmSegment {
    let f = vmcb_seg_to_fields(seg);
    KvmSegment {
        base: f.base,
        limit: f.limit,
        selector: f.selector,
        type_: f.type_,
        present: f.present,
        dpl: f.dpl,
        db: f.db,
        s: f.s,
        l: f.l,
        g: f.g,
        avl: f.avl,
        unusable: f.unusable,
        padding: 0,
    }
}

fn kvm_seg_to_vmcb(s: KvmSegment) -> VmcbSeg {
    fields_to_vmcb_seg(vmm::kvm_state::KvmSegFields {
        base: s.base,
        limit: s.limit,
        selector: s.selector,
        type_: s.type_,
        present: s.present,
        dpl: s.dpl,
        db: s.db,
        s: s.s,
        l: s.l,
        g: s.g,
        avl: s.avl,
        unusable: s.unusable,
    })
}

/// A KVM Virtual Machine owning a 4-level AMD NPT page table and optional
/// strict-isolation `AMD-Vi` IOMMU domain.
pub struct KvmVm {
    vm_id: u32,
    npt: SpinLock<NptPageTable>,
    next_vcpu_id: SpinLock<u32>,
    vcpus: SpinLock<Vec<Weak<KvmVcpu>>>,
    irqchip: SpinLock<Option<Vec<u8>>>,
    ioapic: SpinLock<IoApicRedirTable>,
    gsi_routing: SpinLock<GsiRoutingTable>,
    pit2: SpinLock<Option<Vec<u8>>>,
    clock_data: SpinLock<KvmClockData>,
    tss_addr: SpinLock<Option<u64>>,
    identity_map_addr: SpinLock<Option<u64>>,
    gsi_levels: Arc<SpinLock<[u8; MAX_IRQCHIP_GSI]>>,
    gsi_pending: Arc<GsiPendingBitmap>,
    ioeventfds: SpinLock<Vec<IoeventFdEntry>>,
    irqfds: SpinLock<Vec<IrqFdEntry>>,
}

impl Drop for KvmVm {
    fn drop(&mut self) {
        super::vfio_mdev::detach_vm_devices(self.vm_id);
    }
}

fn raise_host_kick_ipi(cpu: u32) {
    #[cfg(feature = "smp")]
    if (cpu as usize) != CpuId::this().value()
        && let Some(mgr) = crate::interrupts::get_interrupt_root()
    {
        mgr.raise_ipi(cpu as usize);
    }
    #[cfg(not(feature = "smp"))]
    let _ = cpu;
}

impl KvmVm {
    fn new() -> Result<Self> {
        let iommu_domain = if acpi::ivrs_bytes().is_some() {
            amd_vi::AmdViDomain::new().ok()
        } else {
            None
        };
        Ok(Self {
            vm_id: super::vfio_mdev::alloc_vm_id(),
            npt: SpinLock::new(NptPageTable::new(iommu_domain)?),
            next_vcpu_id: SpinLock::new(0),
            vcpus: SpinLock::new(Vec::new()),
            irqchip: SpinLock::new(None),
            ioapic: SpinLock::new(IoApicRedirTable::new()),
            gsi_routing: SpinLock::new(GsiRoutingTable::new()),
            pit2: SpinLock::new(None),
            clock_data: SpinLock::new(KvmClockData::default()),
            tss_addr: SpinLock::new(None),
            identity_map_addr: SpinLock::new(None),
            gsi_levels: Arc::new(SpinLock::new([0; MAX_IRQCHIP_GSI])),
            gsi_pending: Arc::new(GsiPendingBitmap::new()),
            ioeventfds: SpinLock::new(Vec::new()),
            irqfds: SpinLock::new(Vec::new()),
        })
    }

    fn irqchip_enabled(&self) -> bool {
        self.irqchip.lock_save_irq().is_some()
    }

    fn snapshot_vcpus(&self) -> Vec<Arc<KvmVcpu>> {
        let mut vcpus = self.vcpus.lock_save_irq();
        let mut out = Vec::with_capacity(vcpus.len());
        vcpus.retain(|w| {
            if let Some(v) = w.upgrade() {
                out.push(v);
                true
            } else {
                false
            }
        });
        out
    }

    fn route_gsi(&self, gsi: u32) {
        if (gsi as usize) < MAX_IRQCHIP_GSI {
            self.gsi_levels.lock_save_irq()[gsi as usize] = 1;
        }
        let mut ioapic_pin = gsi;
        if let Some(entry) = self.gsi_routing.lock_save_irq().lookup(gsi) {
            match entry.kind {
                GsiRouteKind::Msi {
                    address_lo,
                    address_hi,
                    data,
                    ..
                } => {
                    if let Some(ipi) = decode_msi_to_ipi(address_lo, address_hi, data) {
                        let _ = self.deliver_ipi(u32::MAX, ipi);
                    }
                    return;
                }
                GsiRouteKind::Irqchip { irqchip, pin } => {
                    if irqchip == KVM_IRQCHIP_IOAPIC {
                        ioapic_pin = pin;
                    } else {
                        let vcpus = self.snapshot_vcpus();
                        self.gsi_pending.assert_gsi(gsi);
                        if let Some(bsp) = vcpus
                            .iter()
                            .find(|v| v.vcpu_id == 0)
                            .or_else(|| vcpus.first())
                        {
                            bsp.wake();
                        }
                        return;
                    }
                }
            }
        }
        let vcpus = self.snapshot_vcpus();
        let mut apic_ids = Vec::with_capacity(vcpus.len());
        let mut ldrs = Vec::with_capacity(vcpus.len());
        for v in &vcpus {
            let entry = *v.route.lock_save_irq();
            apic_ids.push(entry.apic_id as u8);
            ldrs.push((entry.ldr >> 24) as u8);
        }
        let route = {
            let mut ioapic = self.ioapic.lock_save_irq();
            ioapic.assert_gsi_irr(ioapic_pin as usize);
            ioapic.route_gsi(ioapic_pin as usize, &apic_ids, &ldrs)
        };
        if let Some(r) = route
            && r.target_vcpu_mask != 0
        {
            match r.delivery_mode {
                IoApicDeliveryMode::Fixed | IoApicDeliveryMode::LowestPriority => {
                    let single = matches!(r.delivery_mode, IoApicDeliveryMode::LowestPriority);
                    for (idx, target) in vcpus.iter().take(64).enumerate() {
                        if (r.target_vcpu_mask & (1u64 << idx)) != 0 {
                            target.mailbox.post_vector(r.vector);
                            target.wake();
                            if single {
                                break;
                            }
                        }
                    }
                    return;
                }
                IoApicDeliveryMode::Nmi => {
                    for (idx, target) in vcpus.iter().take(64).enumerate() {
                        if (r.target_vcpu_mask & (1u64 << idx)) != 0 {
                            target.mailbox.post_nmi();
                            target.wake();
                        }
                    }
                    return;
                }
                IoApicDeliveryMode::Init => {
                    for (idx, target) in vcpus.iter().take(64).enumerate() {
                        if (r.target_vcpu_mask & (1u64 << idx)) != 0 {
                            target.mailbox.post_init();
                            target.wake();
                        }
                    }
                    return;
                }
                IoApicDeliveryMode::ExtInt => {}
                IoApicDeliveryMode::Smi
                | IoApicDeliveryMode::Reserved3
                | IoApicDeliveryMode::Reserved6 => return,
            }
        }
        self.gsi_pending.assert_gsi(gsi);
        if let Some(bsp) = vcpus
            .iter()
            .find(|v| v.vcpu_id == 0)
            .or_else(|| vcpus.first())
        {
            bsp.wake();
        }
    }

    fn deassert_gsi(&self, gsi: u32) {
        if (gsi as usize) < MAX_IRQCHIP_GSI {
            self.gsi_levels.lock_save_irq()[gsi as usize] = 0;
        }
        let mut ioapic_pin = gsi;
        if let Some(entry) = self.gsi_routing.lock_save_irq().lookup(gsi) {
            match entry.kind {
                GsiRouteKind::Msi { .. } => return,
                GsiRouteKind::Irqchip { irqchip, pin } if irqchip == KVM_IRQCHIP_IOAPIC => {
                    ioapic_pin = pin;
                }
                GsiRouteKind::Irqchip { .. } => {
                    self.gsi_pending.deassert_gsi(gsi);
                    return;
                }
            }
        }
        self.ioapic
            .lock_save_irq()
            .clear_gsi_irr(ioapic_pin as usize);
        self.gsi_pending.deassert_gsi(gsi);
    }

    fn eoi_ioapic(&self, vector: u8) {
        self.ioapic.lock_save_irq().eoi(vector);
    }

    fn deliver_ipi(&self, src_vcpu_id: u32, req: IpiRequest) -> usize {
        let vcpus = self.snapshot_vcpus();
        let mut entries = Vec::with_capacity(vcpus.len());
        for v in &vcpus {
            entries.push(*v.route.lock_save_irq());
        }
        let mut targets = [0u32; MAX_ROUTE_TARGETS];
        let count = route_ipi(src_vcpu_id, req, &entries, &mut targets);
        let mut delivered = 0usize;
        for &target_id in &targets[..count] {
            let Some(target) = vcpus.iter().find(|v| v.vcpu_id == target_id) else {
                continue;
            };
            match req.delivery_mode {
                IpiDeliveryMode::Fixed | IpiDeliveryMode::LowestPriority => {
                    target.mailbox.post_vector(req.vector);
                }
                IpiDeliveryMode::Nmi => target.mailbox.post_nmi(),
                IpiDeliveryMode::Init => target.mailbox.post_init(),
                IpiDeliveryMode::StartUp => target.mailbox.post_sipi(req.vector),
                IpiDeliveryMode::Smi => continue,
            }
            target.wake();
            delivered += 1;
        }
        delivered
    }

    fn dispatch_ioeventfd(&self, addr: u64, len: u32, val: u64, is_pio: bool) -> bool {
        let matched: Vec<EventFdHandle> = {
            let table = self.ioeventfds.lock_save_irq();
            table
                .iter()
                .filter(|e| {
                    matches_ioeventfd(e.addr, e.len, e.datamatch, e.flags, addr, len, val, is_pio)
                })
                .map(|e| e.handle.clone())
                .collect()
        };
        if matched.is_empty() {
            return false;
        }
        for handle in matched {
            handle.signal(1);
        }
        true
    }

    fn dispatch_mmio_ioeventfd(&self, gpa: u64, decoded: Option<(u32, u64)>) -> bool {
        let matched: Vec<EventFdHandle> = {
            let table = self.ioeventfds.lock_save_irq();
            table
                .iter()
                .filter(|e| {
                    matches_mmio_ioeventfd(e.addr, e.len, e.datamatch, e.flags, gpa, decoded)
                })
                .map(|e| e.handle.clone())
                .collect()
        };
        if matched.is_empty() {
            return false;
        }
        for handle in matched {
            handle.signal(1);
        }
        true
    }

    fn register_vcpu(&self, vcpu: &Arc<KvmVcpu>) -> Result<()> {
        let mut vcpus = self.vcpus.lock_save_irq();
        let mut dup = false;
        vcpus.retain(|w| {
            if let Some(existing) = w.upgrade() {
                if existing.vcpu_id == vcpu.vcpu_id {
                    dup = true;
                }
                true
            } else {
                false
            }
        });
        if dup {
            return Err(FsError::AlreadyExists.into());
        }
        vcpus.push(Arc::downgrade(vcpu));
        Ok(())
    }

    fn notify_npt_update(&self) {
        let vcpus = self.snapshot_vcpus();
        for v in vcpus {
            v.coord.bump_npt_and_kick();
            v.wake();
        }
    }

    /// Attaches a PCIe endpoint to this VM's strict-isolation `AMD-Vi` domain
    /// when ACPI `IVRS` and an `AMD-Vi` unit are active.
    #[allow(dead_code)]
    pub fn attach_iommu_device(&self, bdf: PciBdf) -> Result<()> {
        let npt = self.npt.lock_save_irq();
        let Some(dom) = npt.iommu_domain() else {
            return Err(KernelError::NotSupported);
        };
        amd_vi::attach_domain(bdf, dom, true, true)
    }

    async fn set_user_memory_region(&self, reg: KvmUserspaceMemoryRegion) -> Result<()> {
        if reg.memory_size == 0 {
            let res = {
                let mut npt = self.npt.lock_save_irq();
                if self
                    .vcpus
                    .lock_save_irq()
                    .iter()
                    .filter_map(Weak::upgrade)
                    .any(|v| v.coord.state() == VcpuState::Running)
                {
                    return Err(KernelError::InUse);
                }
                npt.remove_slot(reg.slot)
            };
            self.notify_npt_update();
            return res;
        }
        if (reg.guest_phys_addr & 0xFFF) != 0
            || (reg.memory_size & 0xFFF) != 0
            || (reg.userspace_addr & 0xFFF) != 0
            || reg.memory_size > 256 * 1024 * 1024
        {
            return Err(KernelError::InvalidValue);
        }
        let Some(ua_end) = reg.userspace_addr.checked_add(reg.memory_size) else {
            return Err(KernelError::InvalidValue);
        };
        if reg.userspace_addr == 0 || ua_end > USER_VA_LIMIT as u64 {
            return Err(KernelError::InvalidValue);
        }

        let caller = current_work();
        let page_count = (reg.memory_size as usize) / PAGE_SIZE;
        let readonly = (reg.flags & KVM_MEM_READONLY) != 0;
        let access = if readonly {
            AccessKind::Read
        } else {
            AccessKind::Write
        };

        let mut pages: Vec<PageAllocation<'static, X86_64>> = Vec::with_capacity(page_count);
        for i in 0..page_count {
            let ua = UA::from_value(
                (reg.userspace_addr as usize)
                    .checked_add(i * PAGE_SIZE)
                    .ok_or(KernelError::Fault)?,
            );
            // SAFETY: `ua` is 4 KiB-aligned within the caller's address space and
            // `get_page` resolves demand/CoW faults and returns a refcounted page handle.
            let pg = unsafe { caller.get_page(ua, access).await? };
            pages.push(pg);
        }

        let slot = KvmMemorySlot {
            slot_id: reg.slot,
            readonly,
            guest_phys_addr: reg.guest_phys_addr,
            memory_size: reg.memory_size,
            pages,
        };
        // Every RUN publishes Running before acquiring npt. Don't release
        // backing pages while hardware can still walk an old L0 or L2 root.
        let res = {
            let mut npt = self.npt.lock_save_irq();
            if self
                .vcpus
                .lock_save_irq()
                .iter()
                .filter_map(Weak::upgrade)
                .any(|v| v.coord.state() == VcpuState::Running)
            {
                return Err(KernelError::InUse);
            }
            npt.set_slot(slot)
        };
        self.notify_npt_update();
        res
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct VmcbPage(Vmcb);

// SAFETY: `Vmcb` is a `#[repr(C, align(4096))]` 4096-byte struct whose fields
// (`VmcbControlArea` 1024 B + `VmcbSaveStateArea` 3072 B) are all plain
// integers/byte arrays with explicit `_reserved_*` fields covering every byte
// and zero implicit padding.
unsafe impl Pod for VmcbPage {}

struct KvmVcpuInner {
    vmcb_page: TypedFrame<VmcbPage>,
    vmcb02_page: TypedFrame<VmcbPage>,
    iopm_page: DmaBuffer,
    msrpm_page: DmaBuffer,
    gprs: SvmGuestGprs,
    guest_efer: u64,
    apic_base: u64,
    last_npt_gen: u64,
    pending_io_in: Option<(u8, usize)>,
    nested_enabled: bool,
    nested_run_pending: bool,
    nested_gpat: u64,
    nested: NestedSvmState,
    shadow_npt_hw: NptPageTable,
    cached_vmcb12: Option<Vmcb>,
    cpuid_entries: Vec<KvmCpuidEntry2>,
    lapic: LocalApic,
    mp_state: KvmMpState,
    pending_nmi: bool,
    msrs: GuestMsrState,
    debugregs: KvmDebugRegs,
    xsave: Box<[u8; KVM_XSAVE_SIZE]>,
}

impl KvmVcpuInner {
    fn new(ncr3: u64, vcpu_id: u32, initial_mp_state: KvmMpState) -> Result<Self> {
        const {
            assert!(size_of::<Vmcb>() == PAGE_SIZE);
            assert!(align_of::<Vmcb>() == PAGE_SIZE);
        }
        let mut vmcb_page = TypedFrame::<VmcbPage>::alloc_zeroed()?;
        let vmcb02_page = TypedFrame::<VmcbPage>::alloc_zeroed()?;
        let mut iopm_page = DmaBuffer::alloc_zeroed(3 * PAGE_SIZE)?;
        let mut msrpm_page = DmaBuffer::alloc_zeroed(2 * PAGE_SIZE)?;
        let shadow_npt_hw = NptPageTable::new(None)?;
        iopm_page.as_mut_slice().fill(0xFF);
        msrpm_page.as_mut_slice().fill(0xFF);

        init_real_mode_vmcb(
            &mut vmcb_page.as_mut().0,
            ncr3,
            iopm_page.phys_addr(),
            msrpm_page.phys_addr(),
        );

        let svm_leaf = cpu_ops::cpuid(CPUID_AMD_SVM, 0);
        let svm_features =
            SvmFeatures::from_cpuid(svm_leaf.eax, svm_leaf.ebx, svm_leaf.ecx, svm_leaf.edx);

        Ok(Self {
            vmcb_page,
            vmcb02_page,
            iopm_page,
            msrpm_page,
            gprs: SvmGuestGprs::default(),
            guest_efer: 0,
            apic_base: 0xFEE0_0900,
            last_npt_gen: 0,
            pending_io_in: None,
            nested_enabled: false,
            nested_run_pending: false,
            nested_gpat: 0,
            nested: NestedSvmState::new(svm_features),
            shadow_npt_hw,
            cached_vmcb12: None,
            cpuid_entries: Vec::new(),
            lapic: LocalApic::new(vcpu_id),
            mp_state: initial_mp_state,
            pending_nmi: false,
            msrs: GuestMsrState::default(),
            debugregs: KvmDebugRegs::default(),
            xsave: Box::new(default_xsave_page()),
        })
    }

    #[inline]
    fn vmcb(&self) -> &Vmcb {
        &self.vmcb_page.as_ref().0
    }

    #[inline]
    fn vmcb_mut(&mut self) -> &mut Vmcb {
        &mut self.vmcb_page.as_mut().0
    }

    #[inline]
    fn vmcb02(&self) -> &Vmcb {
        &self.vmcb02_page.as_ref().0
    }

    #[inline]
    fn vmcb02_mut(&mut self) -> &mut Vmcb {
        &mut self.vmcb02_page.as_mut().0
    }

    #[inline]
    fn active_vmcb(&self) -> &Vmcb {
        if self.nested.in_guest_mode {
            self.vmcb02()
        } else {
            self.vmcb()
        }
    }

    #[inline]
    fn active_vmcb_mut(&mut self) -> &mut Vmcb {
        if self.nested.in_guest_mode {
            self.vmcb02_mut()
        } else {
            self.vmcb_mut()
        }
    }

    #[inline]
    fn active_vmcb_pa(&self) -> u64 {
        if self.nested.in_guest_mode {
            self.vmcb02_page.paddr()
        } else {
            self.vmcb_page.paddr()
        }
    }

    fn enter_nested(&mut self, vmcb12: Vmcb12, from_vmrun: bool) -> Result<()> {
        // Build the replacement off to the side. A rejected SET must not
        // consume a previous guest's L1 state, pending I/O, or shadow root.
        let mut nested = NestedSvmState::new(self.nested.features);
        let vmcb02 = nested
            .enter_l2(
                self.vmcb(),
                &vmcb12,
                self.shadow_npt_hw.root_pa(),
                self.vmcb().control.guest_asid,
                TLB_CONTROL_FLUSH_ALL_ASID,
            )
            .map_err(|_| KernelError::InvalidValue)?;
        let saved = nested.vmcb01_saved.as_mut().ok_or(KernelError::Fault)?;
        if from_vmrun {
            let next = saved.control.next_rip;
            saved.save.rip = if nested.features.nrips && next > saved.save.rip {
                next
            } else {
                saved.save.rip.wrapping_add(3)
            };
        }
        // The saved RIP already represents the L1 continuation, including
        // when restoring userspace state rather than emulating a VMRUN.
        saved.control.next_rip = 0;
        *self.vmcb_mut() = *saved;
        self.shadow_npt_hw.clear_shadow();
        *self.vmcb02_mut() = vmcb02;
        self.nested = nested;
        self.cached_vmcb12 = Some(vmcb12.raw);
        Ok(())
    }

    fn reflect_nested(&mut self, npt: &NptPageTable) -> Result<()> {
        let vmcb12 = self.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
        let active = *self.vmcb02();
        let l1 = nested::reflect(
            &mut self.nested,
            vmcb12,
            &active,
            KernelError::Fault,
            |gpa, guest| npt.write_guest_page(gpa, &vmcb_to_bytes(guest)),
        )?;
        *self.vmcb_mut() = l1;
        self.cached_vmcb12 = None;
        self.nested_run_pending = false;
        Ok(())
    }

    fn keep_backing_pages_alive(&self) -> (u64, u64) {
        (self.iopm_page.phys_addr(), self.msrpm_page.phys_addr())
    }
}

struct KvmVcpu {
    vm: Arc<KvmVm>,
    vcpu_id: u32,
    coord: VcpuRunCoordinator,
    mailbox: VcpuIrqMailbox,
    route: SpinLock<LapicRouteEntry>,
    wake_cv: CondVar<u64>,
    state: SpinLock<KvmVcpuInner>,
    run_page: Arc<SharedAnon>,
}

impl KvmVcpu {
    fn new(vm: Arc<KvmVm>, vcpu_id: u32, initial_mp_state: KvmMpState) -> Result<Self> {
        let ncr3 = vm.npt.lock_save_irq().root_pa();
        let run_page = Arc::new(SharedAnon::new());
        run_page.truncate(PAGE_SIZE);
        let init_run = KvmRun::default();
        let run_bytes = encode_kvm_run(&init_run, &[]);
        run_page.write_at(0, &run_bytes)?;
        let inner = KvmVcpuInner::new(ncr3, vcpu_id, initial_mp_state)?;
        let initial_route = inner.lapic.route_entry(vcpu_id);

        Ok(Self {
            vm,
            vcpu_id,
            coord: VcpuRunCoordinator::new(),
            mailbox: VcpuIrqMailbox::new(),
            route: SpinLock::new(initial_route),
            wake_cv: CondVar::new(0),
            state: SpinLock::new(inner),
            run_page,
        })
    }

    fn wake(&self) {
        self.wake_cv.update(|seq| {
            *seq = seq.wrapping_add(1);
            WakeupType::All
        });
        if let Some(cpu) = self.coord.kick_for_irq() {
            raise_host_kick_ipi(cpu);
        }
    }

    fn sync_route(&self, st: &KvmVcpuInner) {
        *self.route.lock_save_irq() = st.lapic.route_entry(self.vcpu_id);
    }

    fn drain_mailbox_into(&self, st: &mut KvmVcpuInner) {
        let ctrl = self.mailbox.drain_ctrl();
        if ctrl.init {
            apply_init_reset(&mut st.vmcb_mut().save);
            st.mp_state = KvmMpState::InitReceived;
            self.mailbox.clear_irr();
            st.lapic = LocalApic::new(self.vcpu_id);
            self.sync_route(st);
        }
        if let Some(vec) = ctrl.sipi_vector {
            let mut mp = st.mp_state;
            let _ = apply_sipi_startup(&mut mp, &mut st.vmcb_mut().save, vec);
            st.mp_state = mp;
        }
        if ctrl.nmi {
            st.pending_nmi = true;
        }
        while let Some(vec) = self.mailbox.take_highest_vector() {
            st.lapic.accept_vector(vec);
        }
    }

    fn dispatch_lapic_action(&self, action: LapicWriteAction) {
        match action {
            LapicWriteAction::None => {}
            LapicWriteAction::SendIpi(req) => {
                let _ = self.vm.deliver_ipi(self.vcpu_id, req);
            }
            LapicWriteAction::Eoi { vector } => self.vm.eoi_ioapic(vector),
            LapicWriteAction::SelfIpi { vector } => {
                self.mailbox.post_vector(vector);
                self.wake();
            }
        }
    }

    fn read_guest_gprs(st: &KvmVcpuInner) -> [u64; 16] {
        let s = &st.active_vmcb().save;
        let g = &st.gprs;
        [
            s.rax, g.rcx, g.rdx, g.rbx, s.rsp, g.rbp, g.rsi, g.rdi, g.r8, g.r9, g.r10, g.r11,
            g.r12, g.r13, g.r14, g.r15,
        ]
    }

    fn write_guest_gpr(st: &mut KvmVcpuInner, idx: usize, width: u32, val: u64) {
        let mask = ioeventfd_width_mask(width);
        let masked = val & mask;
        let slot = match idx {
            0 => {
                st.active_vmcb_mut().save.rax = masked;
                return;
            }
            1 => &mut st.gprs.rcx,
            2 => &mut st.gprs.rdx,
            3 => &mut st.gprs.rbx,
            4 => {
                st.active_vmcb_mut().save.rsp = masked;
                return;
            }
            5 => &mut st.gprs.rbp,
            6 => &mut st.gprs.rsi,
            7 => &mut st.gprs.rdi,
            8 => &mut st.gprs.r8,
            9 => &mut st.gprs.r9,
            10 => &mut st.gprs.r10,
            11 => &mut st.gprs.r11,
            12 => &mut st.gprs.r12,
            13 => &mut st.gprs.r13,
            14 => &mut st.gprs.r14,
            15 => &mut st.gprs.r15,
            _ => return,
        };
        *slot = masked;
    }

    fn write_kvm_run(&self, run: &KvmRun, payload: &[u8]) -> Result<()> {
        let bytes = encode_kvm_run(run, payload);
        self.run_page.write_at(0, &bytes)
    }

    fn get_regs(&self) -> KvmRegs {
        let st = self.state.lock_save_irq();
        let s = &st.active_vmcb().save;
        let g = &st.gprs;
        pack_kvm_regs(
            s.rax,
            s.rsp,
            s.rip,
            s.rflags,
            [
                g.rbx, g.rcx, g.rdx, g.rsi, g.rdi, g.rbp, g.r8, g.r9, g.r10, g.r11, g.r12, g.r13,
                g.r14, g.r15,
            ],
        )
    }

    fn set_regs(&self, regs: KvmRegs) {
        let mut st = self.state.lock_save_irq();
        st.gprs = SvmGuestGprs {
            rbx: regs.rbx,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rsi: regs.rsi,
            rdi: regs.rdi,
            rbp: regs.rbp,
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
        };
        let save = &mut st.active_vmcb_mut().save;
        save.rax = regs.rax;
        save.rsp = regs.rsp;
        save.rip = regs.rip;
        save.rflags = regs.rflags | 0x2;
    }

    fn get_sregs(&self) -> KvmSregs {
        let st = self.state.lock_save_irq();
        let s = &st.active_vmcb().save;
        KvmSregs {
            cs: vmcb_seg_to_kvm(s.cs),
            ds: vmcb_seg_to_kvm(s.ds),
            es: vmcb_seg_to_kvm(s.es),
            fs: vmcb_seg_to_kvm(s.fs),
            gs: vmcb_seg_to_kvm(s.gs),
            ss: vmcb_seg_to_kvm(s.ss),
            tr: vmcb_seg_to_kvm(s.tr),
            ldt: vmcb_seg_to_kvm(s.ldtr),
            gdt: KvmDtable {
                base: s.gdtr.base,
                limit: s.gdtr.limit as u16,
                padding: [0; 3],
            },
            idt: KvmDtable {
                base: s.idtr.base,
                limit: s.idtr.limit as u16,
                padding: [0; 3],
            },
            cr0: s.cr0,
            cr2: s.cr2,
            cr3: s.cr3,
            cr4: s.cr4,
            cr8: 0,
            efer: if st.nested.in_guest_mode {
                s.efer
            } else {
                st.guest_efer
            },
            apic_base: st.apic_base,
            interrupt_bitmap: [0; 4],
        }
    }

    fn set_sregs(&self, sr: KvmSregs) -> Result<()> {
        let mut st = self.state.lock_save_irq();
        if !st.nested.in_guest_mode {
            st.guest_efer = sr.efer;
            st.apic_base = sr.apic_base;
        }
        let save = &mut st.active_vmcb_mut().save;
        save.cs = kvm_seg_to_vmcb(sr.cs);
        save.ds = kvm_seg_to_vmcb(sr.ds);
        save.es = kvm_seg_to_vmcb(sr.es);
        save.fs = kvm_seg_to_vmcb(sr.fs);
        save.gs = kvm_seg_to_vmcb(sr.gs);
        save.ss = kvm_seg_to_vmcb(sr.ss);
        save.tr = kvm_seg_to_vmcb(sr.tr);
        save.ldtr = kvm_seg_to_vmcb(sr.ldt);
        save.gdtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: sr.gdt.limit as u32,
            base: sr.gdt.base,
        };
        save.idtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: sr.idt.limit as u32,
            base: sr.idt.base,
        };
        save.cr0 = sr.cr0;
        save.cr2 = sr.cr2;
        save.cr3 = sr.cr3;
        save.cr4 = sr.cr4;
        // Hardware VMRUN always requires `EFER.SVME` in `vmcb.save.efer`.
        save.efer = sr.efer | EFER_SVME;
        Ok(())
    }

    async fn run_loop(&self) -> Result<usize> {
        struct GuestRunGuard<'a> {
            coord: &'a VcpuRunCoordinator,
            observed_gen: u64,
        }
        impl Drop for GuestRunGuard<'_> {
            fn drop(&mut self) {
                // Return to `Idle` cleanly on exit or early `?` so neither a fault
                // nor `KVM_EXIT_HLT` leaves the vCPU coordinator stranded in `Running`/`Halted`.
                self.coord.exit_guest(false, self.observed_gen);
            }
        }

        let mut remaining_exits = MAX_KERNEL_EXITS_PER_RUN;
        let mut out_run = KvmRun::default();
        let mut out_payload = [0u8; 256];

        'outer: loop {
            loop {
                let mut seen_seq = 0u64;
                self.wake_cv.update(|seq| {
                    seen_seq = *seq;
                    WakeupType::None
                });
                {
                    let mut st = self.state.lock_save_irq();
                    if self.mailbox.has_pending() {
                        self.drain_mailbox_into(&mut st);
                    }
                    let wake_halted = st.mp_state == KvmMpState::Halted
                        && (!self.vm.irqchip_enabled()
                            || st.pending_nmi
                            || st.lapic.highest_irr().is_some()
                            || self.vm.gsi_pending.peek_mask() != 0);
                    if wake_halted {
                        st.mp_state = KvmMpState::Runnable;
                    }
                    if !matches!(
                        st.mp_state,
                        KvmMpState::Uninitialized | KvmMpState::InitReceived | KvmMpState::Halted
                    ) {
                        break;
                    }
                }
                if matches!(
                    self.wake_cv
                        .wait_until(|seq| (*seq != seen_seq).then_some(()))
                        .interruptable()
                        .await,
                    InterruptResult::Interrupted
                ) {
                    return Err(KernelError::Interrupted);
                }
            }

            let host_cpu = CpuId::this().value() as u32;
            let Some(observed_gen) = self.coord.try_enter_guest_on_cpu(host_cpu) else {
                return Err(KernelError::InUse);
            };
            let mut run_guard = GuestRunGuard {
                coord: &self.coord,
                observed_gen,
            };

            let mut st = self.state.lock_save_irq();
            let _ = st.keep_backing_pages_alive();
            if st.nested.in_guest_mode {
                // Userspace may have edited L1 page tables while L2 was stopped.
                st.shadow_npt_hw.clear_shadow();
            }

            // Complete any pending userspace `IN` port read from the prior `KVM_EXIT_IO`.
            if let Some((size, data_off)) = st.pending_io_in.take() {
                let mut buf = [0u8; 4];
                let sz = (size as usize).min(4);
                self.run_page.read_at(data_off, &mut buf[..sz]);
                apply_pending_io_in(st.active_vmcb_mut(), size, buf);
            }

            // Re-check mailbox and NPT generation after `running_cpu` is published
            // and before entering `svm::run_vcpu` so no concurrent kick is missed.
            while remaining_exits > 0 {
                remaining_exits -= 1;

                if self.mailbox.has_pending() {
                    self.drain_mailbox_into(&mut st);
                }
                if matches!(
                    st.mp_state,
                    KvmMpState::Uninitialized | KvmMpState::InitReceived
                ) {
                    drop(st);
                    drop(run_guard);
                    continue 'outer;
                }

                {
                    let coord_gen = self.coord.npt_generation();
                    let npt = self.vm.npt.lock_save_irq();
                    let ncr3 = npt.root_pa();
                    let npt_gen = npt.generation();
                    if coord_gen != run_guard.observed_gen
                        || st.last_npt_gen != npt_gen
                        || st.vmcb().control.ncr3 != ncr3
                    {
                        st.vmcb_mut().control.ncr3 = ncr3;
                        st.shadow_npt_hw.clear_shadow();
                        st.last_npt_gen = npt_gen;
                        run_guard.observed_gen = coord_gen;
                    }
                }

                if st.active_vmcb().validate().is_err() {
                    out_run.exit_reason = exit_reason::FAIL_ENTRY;
                    break 'outer;
                }

                if st.pending_nmi && (st.active_vmcb().control.event_inj & EVENT_INJ_VALID) == 0 {
                    st.pending_nmi = false;
                    st.active_vmcb_mut().control.event_inj = encode_nmi_event_inj();
                } else if self.vm.irqchip_enabled() {
                    if can_inject_extint(
                        st.active_vmcb().save.rflags,
                        st.active_vmcb().control.event_inj,
                    ) {
                        if let Some(vec) = st.lapic.pop_deliverable_vector() {
                            let active = st.active_vmcb_mut();
                            active.control.intercept_misc1 &= !INTERCEPT_VINTR;
                            active.control.v_tpr_int_ctl &= !(V_IRQ_MASK | V_INTR_VECTOR_MASK);
                            active.control.event_inj = EVENT_INJ_VALID | (vec as u64);
                        } else if let Some(gsi) = self.vm.gsi_pending.take_next_gsi()
                            && let Some(inj) = encode_extint_event_inj(gsi)
                        {
                            st.active_vmcb_mut().control.event_inj = inj;
                        }
                    } else if (st.active_vmcb().save.rflags & RFLAGS_IF) == 0
                        && let Some(vec) = st.lapic.highest_irr()
                        && can_deliver_vector(vec, st.lapic.ppr())
                    {
                        let ctrl = &mut st.active_vmcb_mut().control;
                        ctrl.intercept_misc1 |= INTERCEPT_VINTR;
                        ctrl.v_tpr_int_ctl = arm_vintr_ctl(ctrl.v_tpr_int_ctl, vec);
                    }
                }

                // ASIDs are not allocated uniquely per physical CPU. Flush on
                // every hardware entry, also covering migration and root changes.
                st.active_vmcb_mut().control.tlb_control = TLB_CONTROL_FLUSH_ALL_ASID;
                let vmcb_pa = st.active_vmcb_pa();
                let gprs_ptr: *mut SvmGuestGprs = &raw mut st.gprs;
                // SAFETY: `st` holds unique access to active VMCB and `gprs` while running.
                if unsafe { svm::run_vcpu(vmcb_pa, &mut *gprs_ptr) }.is_err() {
                    out_run.exit_reason = exit_reason::FAIL_ENTRY;
                    break 'outer;
                }
                st.nested_run_pending = false;

                let reason = {
                    let ctrl = &st.active_vmcb().control;
                    VmExitReason::decode(
                        ctrl.exit_code,
                        ctrl.exit_info1,
                        ctrl.exit_info2,
                        ctrl.next_rip,
                    )
                };

                if st.nested.in_guest_mode {
                    let vmcb12 = st.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
                    if let VmExitReason::NestedPageFault {
                        gpa, error_code, ..
                    } = reason
                    {
                        let npt = self.vm.npt.lock_save_irq();
                        match nested::walk(
                            vmcb12,
                            gpa,
                            error_code,
                            |addr| npt.read_guest_entry(addr),
                            |addr, old, new| npt.mark_guest_entry(addr, old, new),
                        ) {
                            Ok(l1_gpa) => {
                                // A missing L0 slot is not an L1 permission fault.
                                // Don't fabricate an MMIO width or completion for L2.
                                let (hpa, readonly) =
                                    npt.translate_gpa(l1_gpa).ok_or(KernelError::Fault)?;
                                let (page, perm) = nested::shadow_leaf(gpa, readonly, error_code)
                                    .ok_or(KernelError::NotPermitted)?;
                                st.shadow_npt_hw.map_4k(page, hpa, perm)?;
                            }
                            Err(nested::WalkError::Reflect(code)) => {
                                st.vmcb02_mut().control.exit_info1 = code;
                                st.reflect_nested(&npt)?;
                            }
                            Err(nested::WalkError::Backing) => return Err(KernelError::Fault),
                        }
                        continue;
                    }
                    if nested::intercepted(
                        vmcb12,
                        reason,
                        st.vmcb02().control.exit_code,
                        st.gprs.rcx as u32,
                        |addr| self.vm.npt.lock_save_irq().read_guest_entry(addr),
                    )
                    .ok_or(KernelError::Fault)?
                    {
                        st.reflect_nested(&self.vm.npt.lock_save_irq())?;
                        continue;
                    }
                }

                match reason {
                    VmExitReason::Intr | VmExitReason::Nmi => {
                        // Drop the IRQ-saving spinlock briefly so pending host interrupts
                        // can run in the host IDT before re-entering VMRUN.
                        drop(st);
                        core::hint::spin_loop();
                        st = self.state.lock_save_irq();
                        continue;
                    }
                    VmExitReason::Vintr => {
                        let ctrl = &mut st.active_vmcb_mut().control;
                        ctrl.intercept_misc1 &= !INTERCEPT_VINTR;
                        ctrl.v_tpr_int_ctl &= !(V_IRQ_MASK | V_INTR_VECTOR_MASK);
                        continue;
                    }
                    VmExitReason::Msr { is_write }
                        if self.vm.irqchip_enabled()
                            && is_x2apic_enabled(st.apic_base)
                            && is_x2apic_msr(st.gprs.rcx as u32) =>
                    {
                        let msr = st.gprs.rcx as u32;
                        let next = st.active_vmcb().control.next_rip;
                        let rip = st.active_vmcb().save.rip;
                        let new_rip = if next > rip {
                            next
                        } else {
                            rip.wrapping_add(2)
                        };
                        if is_write {
                            let val =
                                (st.gprs.rdx << 32) | (st.active_vmcb().save.rax & 0xFFFF_FFFF);
                            if let Some(action) = st.lapic.write_x2apic_msr(msr, val) {
                                st.active_vmcb_mut().save.rip = new_rip;
                                self.sync_route(&st);
                                if !matches!(action, LapicWriteAction::None) {
                                    drop(st);
                                    self.dispatch_lapic_action(action);
                                    st = self.state.lock_save_irq();
                                }
                                continue;
                            }
                        } else if let Some(val) = st.lapic.read_x2apic_msr(msr) {
                            st.active_vmcb_mut().save.rax = val & 0xFFFF_FFFF;
                            st.gprs.rdx = val >> 32;
                            st.active_vmcb_mut().save.rip = new_rip;
                            continue;
                        }
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break 'outer;
                    }
                    VmExitReason::NestedPageFault {
                        gpa,
                        is_write,
                        is_exec,
                        ..
                    } => {
                        let resolved = self
                            .vm
                            .npt
                            .lock_save_irq()
                            .handle_npf(gpa, is_write, is_exec);
                        match resolved {
                            Ok(true) => {
                                st.vmcb_mut().control.tlb_control = 1;
                                continue;
                            }
                            Ok(false) => {
                                let xapic_off = (self.vm.irqchip_enabled()
                                    && !is_x2apic_enabled(st.apic_base))
                                .then(|| xapic_mmio_offset(gpa))
                                .flatten();
                                let ioapic_off = (self.vm.irqchip_enabled()
                                    && (IOAPIC_DEFAULT_BASE..IOAPIC_DEFAULT_BASE + 0x1000)
                                        .contains(&gpa))
                                .then(|| (gpa - IOAPIC_DEFAULT_BASE) as u32);
                                if xapic_off.is_some() || ioapic_off.is_some() {
                                    let next = st.active_vmcb().control.next_rip;
                                    let rip = st.active_vmcb().save.rip;
                                    let page_off = (rip as usize) & (PAGE_SIZE - 1);
                                    let mut page_buf = [0u8; PAGE_SIZE];
                                    if self
                                        .vm
                                        .npt
                                        .lock_save_irq()
                                        .read_guest_page(
                                            rip & !(PAGE_SIZE as u64 - 1),
                                            &mut page_buf,
                                        )
                                        .is_ok()
                                    {
                                        let end = (page_off + 15).min(PAGE_SIZE);
                                        if is_write {
                                            let gprs = Self::read_guest_gprs(&st);
                                            if let Some((_, val, insn_len)) =
                                                decode_x86_mov_write_operand(
                                                    &page_buf[page_off..end],
                                                    &gprs,
                                                )
                                            {
                                                let new_rip = if next > rip {
                                                    next
                                                } else {
                                                    rip.wrapping_add(insn_len as u64)
                                                };
                                                st.active_vmcb_mut().save.rip = new_rip;
                                                if let Some(off) = xapic_off {
                                                    let action =
                                                        st.lapic.write_mmio(off, val as u32);
                                                    self.sync_route(&st);
                                                    if !matches!(action, LapicWriteAction::None) {
                                                        drop(st);
                                                        self.dispatch_lapic_action(action);
                                                        st = self.state.lock_save_irq();
                                                    }
                                                } else if let Some(off) = ioapic_off
                                                    && matches!(
                                                        off,
                                                        IOAPIC_MMIO_REGSEL | IOAPIC_MMIO_WINDOW
                                                    )
                                                {
                                                    self.vm
                                                        .ioapic
                                                        .lock_save_irq()
                                                        .write_mmio(off, val as u32);
                                                }
                                                continue;
                                            }
                                        } else if let Some((width, dst_idx, insn_len)) =
                                            decode_x86_mov_read_dest(&page_buf[page_off..end])
                                        {
                                            let new_rip = if next > rip {
                                                next
                                            } else {
                                                rip.wrapping_add(insn_len as u64)
                                            };
                                            let val = if let Some(off) = xapic_off {
                                                u64::from(st.lapic.read_mmio(off))
                                            } else if let Some(off) = ioapic_off {
                                                u64::from(
                                                    self.vm.ioapic.lock_save_irq().read_mmio(off),
                                                )
                                            } else {
                                                0
                                            };
                                            Self::write_guest_gpr(&mut st, dst_idx, width, val);
                                            st.active_vmcb_mut().save.rip = new_rip;
                                            continue;
                                        }
                                    }
                                }
                                if is_write {
                                    let next = st.active_vmcb().control.next_rip;
                                    let rip = st.active_vmcb().save.rip;
                                    // Gate on `next > rip` BEFORE signaling so an unadvanced
                                    // instruction never double-signals on fallback to KVM_EXIT_MMIO.
                                    if next > rip {
                                        let page_off = (rip as usize) & (PAGE_SIZE - 1);
                                        let mut page_buf = [0u8; PAGE_SIZE];
                                        let decoded = if self
                                            .vm
                                            .npt
                                            .lock_save_irq()
                                            .read_guest_page(
                                                rip & !(PAGE_SIZE as u64 - 1),
                                                &mut page_buf,
                                            )
                                            .is_ok()
                                        {
                                            let end = (page_off + 15).min(PAGE_SIZE);
                                            let gprs = Self::read_guest_gprs(&st);
                                            decode_x86_mov_write_operand(
                                                &page_buf[page_off..end],
                                                &gprs,
                                            )
                                            .map(|(w, v, _)| (w, v))
                                        } else {
                                            None
                                        };
                                        if self.vm.dispatch_mmio_ioeventfd(gpa, decoded) {
                                            st.active_vmcb_mut().save.rip = next;
                                            continue;
                                        }
                                    }
                                }
                                out_run.exit_reason = exit_reason::MMIO;
                                out_payload = encode_mmio_exit_payload(gpa, is_write);
                                break 'outer;
                            }
                            Err(_) => {
                                out_run.exit_reason = exit_reason::SHUTDOWN;
                                break 'outer;
                            }
                        }
                    }
                    VmExitReason::Cpuid => {
                        let leaf = st.active_vmcb().save.rax as u32;
                        let subleaf = st.gprs.rcx as u32;
                        let (mut eax, mut ebx, mut ecx, mut edx) = if !st.cpuid_entries.is_empty() {
                            if let Some(e) = st.cpuid_entries.iter().find(|e| {
                                e.function == leaf && ((e.flags & 1) == 0 || e.index == subleaf)
                            }) {
                                (e.eax, e.ebx, e.ecx, e.edx)
                            } else {
                                (0, 0, 0, 0)
                            }
                        } else {
                            let r = cpu_ops::cpuid(leaf, subleaf);
                            (r.eax, r.ebx, r.ecx, r.edx)
                        };
                        if leaf == 0x8000_0001 && (!st.nested_enabled || st.nested.in_guest_mode) {
                            // Hide CPUID SVM capability bit (ECX[2]) unless nested SVM is enabled.
                            ecx &= !(1 << 2);
                        }
                        let _ = (&mut eax, &mut ebx, &mut edx);
                        st.active_vmcb_mut().save.rax = eax as u64;
                        st.gprs.rbx = ebx as u64;
                        st.gprs.rcx = ecx as u64;
                        st.gprs.rdx = edx as u64;
                        let next = st.active_vmcb().control.next_rip;
                        let rip = st.active_vmcb().save.rip;
                        st.active_vmcb_mut().save.rip = if next > rip { next } else { rip + 2 };
                        continue;
                    }
                    VmExitReason::Vmrun => {
                        if !st.nested_enabled
                            || st.nested.in_guest_mode
                            || st.guest_efer & EFER_SVME == 0
                            || st.vmcb().save.cr0 & 1 == 0
                            || st.vmcb().save.cpl != 0
                        {
                            out_run.exit_reason = exit_reason::FAIL_ENTRY;
                            break 'outer;
                        }
                        let vmcb12_gpa = st.vmcb().save.rax;
                        let mut raw_buf = [0u8; PAGE_SIZE];
                        if self
                            .vm
                            .npt
                            .lock_save_irq()
                            .read_guest_page(vmcb12_gpa, &mut raw_buf)
                            .is_err()
                        {
                            out_run.exit_reason = exit_reason::FAIL_ENTRY;
                            break 'outer;
                        }
                        let raw_vmcb12 = bytes_to_vmcb(&raw_buf);
                        let Ok(vmcb12) = Vmcb12::new(vmcb12_gpa, raw_vmcb12, st.nested.features)
                        else {
                            out_run.exit_reason = exit_reason::FAIL_ENTRY;
                            break 'outer;
                        };
                        if st.enter_nested(vmcb12, true).is_err() {
                            out_run.exit_reason = exit_reason::FAIL_ENTRY;
                            break 'outer;
                        }
                        continue;
                    }
                    VmExitReason::Ioio { str_op: true, .. } if st.nested.in_guest_mode => {
                        return Err(KernelError::NotSupported);
                    }
                    VmExitReason::Ioio {
                        port,
                        is_out,
                        size,
                        next_rip,
                        ..
                    } => {
                        let active = st.active_vmcb_mut();
                        advance_ioio_rip(active, next_rip);
                        let sz = (size as usize).clamp(1, 4);
                        if is_out {
                            let mask = ioeventfd_width_mask(sz as u32);
                            let val = active.save.rax & mask;
                            if self
                                .vm
                                .dispatch_ioeventfd(port as u64, sz as u32, val, true)
                            {
                                continue;
                            }
                            let bytes = (active.save.rax as u32).to_le_bytes();
                            self.run_page.write_at(KVM_IO_DATA_OFFSET, &bytes[..sz])?;
                        } else {
                            st.pending_io_in = Some((size, KVM_IO_DATA_OFFSET));
                        }
                        out_run.exit_reason = exit_reason::IO;
                        out_payload = encode_io_exit_payload(is_out, size, port);
                        break 'outer;
                    }
                    VmExitReason::Hlt => {
                        advance_hlt_rip(st.active_vmcb_mut());
                        if self.mailbox.has_pending() {
                            self.drain_mailbox_into(&mut st);
                        }
                        if self.mailbox.has_pending()
                            || st.pending_nmi
                            || st.lapic.highest_irr().is_some()
                            || (self.vm.irqchip_enabled() && self.vm.gsi_pending.peek_mask() != 0)
                        {
                            continue;
                        }
                        st.mp_state = KvmMpState::Halted;
                        out_run.exit_reason = exit_reason::HLT;
                        break 'outer;
                    }
                    VmExitReason::Shutdown => {
                        out_run.exit_reason = exit_reason::SHUTDOWN;
                        break 'outer;
                    }
                    _ => {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break 'outer;
                    }
                }
            }
            break 'outer;
        }

        self.write_kvm_run(&out_run, &out_payload)?;
        Ok(0)
    }

    fn set_nested_state(
        &self,
        hdr: UserKvmNestedStateHeader,
        vmcb12_bytes: Option<Vec<u8>>,
    ) -> Result<()> {
        if !is_valid_nested_set_header(hdr.format, hdr.flags, hdr.size) {
            return Err(KernelError::InvalidValue);
        }

        let mut st = self.state.lock_save_irq();
        if st.pending_io_in.is_some() || self.coord.state() == VcpuState::Running {
            return Err(KernelError::InUse);
        }
        if (hdr.flags & KVM_STATE_NESTED_GUEST_MODE) != 0 {
            let Some(bytes) = vmcb12_bytes else {
                return Err(KernelError::InvalidValue);
            };
            if bytes.len() != PAGE_SIZE {
                return Err(KernelError::InvalidValue);
            }
            let raw_vmcb12 = bytes_to_vmcb(&bytes);
            let vmcb12 = Vmcb12::new(hdr.vmcb_pa, raw_vmcb12, st.nested.features)
                .map_err(|_| KernelError::InvalidValue)?;

            st.enter_nested(vmcb12, false)?;
        } else if st.nested.in_guest_mode {
            let saved = st.nested.vmcb01_saved.take().ok_or(KernelError::Fault)?;
            *st.vmcb_mut() = saved;
            st.nested = NestedSvmState::new(st.nested.features);
            st.cached_vmcb12 = None;
            st.shadow_npt_hw.clear_shadow();
        }

        st.nested_enabled = true;
        st.nested.l1_gif = (hdr.flags & KVM_STATE_NESTED_GIF_SET) != 0;
        st.nested_run_pending = (hdr.flags & KVM_STATE_NESTED_RUN_PENDING) != 0;
        st.nested_gpat = hdr.gpat;
        Ok(())
    }

    fn get_nested_state(
        &self,
        buf_size: u32,
    ) -> Result<(UserKvmNestedStateHeader, Option<Vec<u8>>)> {
        if (buf_size as usize) < KVM_STATE_NESTED_HEADER_SIZE {
            return Err(KernelError::InvalidValue);
        }
        let st = self.state.lock_save_irq();
        let flags = build_nested_state_flags(
            st.nested.l1_gif,
            st.nested.in_guest_mode,
            st.nested_run_pending,
        );

        let need_vmcb = st.nested.in_guest_mode;
        let reported_size = if need_vmcb {
            KVM_STATE_NESTED_SVM_MAX_SIZE as u32
        } else {
            KVM_STATE_NESTED_HEADER_SIZE as u32
        };

        let hdr = UserKvmNestedStateHeader {
            flags,
            format: KVM_STATE_NESTED_FORMAT_SVM,
            size: reported_size,
            vmcb_pa: st.nested.vmcb12_gpa.unwrap_or(0),
            gpat: st.nested_gpat,
            pad: [0; 104],
        };

        let data = if need_vmcb && buf_size >= reported_size {
            let vmcb12 = st.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
            let guest = nested::snapshot(vmcb12, st.vmcb02());
            Some(vmcb_to_bytes(&guest).to_vec())
        } else {
            None
        };

        Ok((hdr, data))
    }
}

#[inline]
fn bytes_to_vmcb(bytes: &[u8]) -> Vmcb {
    from_bytes::<VmcbPage>(&bytes[..PAGE_SIZE])
        .expect("vmcb snapshot buffer must be PAGE_SIZE bytes")
        .0
}

#[inline]
fn vmcb_to_bytes(vmcb: &Vmcb) -> [u8; PAGE_SIZE] {
    let mut out = [0u8; PAGE_SIZE];
    out.copy_from_slice(as_bytes(&VmcbPage(*vmcb)));
    out
}

struct KvmSystemFileOps;

#[async_trait]
impl FileOps for KvmSystemFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_GET_API_VERSION as usize => Ok(KVM_API_VERSION as usize),
            KVM_GET_VCPU_MMAP_SIZE => Ok(PAGE_SIZE),
            KVM_CHECK_EXTENSION => Ok(check_kvm_extension(argp)),
            KVM_GET_SUPPORTED_CPUID => {
                let mut hdr = [0u8; KVM_CPUID_HEADER_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let caller_nent = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                if caller_nent > MAX_CPUID_ENTRIES {
                    return Err(KernelError::InvalidValue);
                }
                let entries = supported_cpuid_entries();
                let need = entries.len();
                hdr[0..4].copy_from_slice(&(need as u32).to_le_bytes());
                hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
                copy_to_user_slice(&hdr, UA::from_value(argp)).await?;
                if caller_nent < need {
                    return Err(KernelError::TooLarge);
                }
                let buf = encode_cpuid2_entries(&entries);
                let data_ua = argp
                    .checked_add(KVM_CPUID_HEADER_SIZE)
                    .ok_or(KernelError::Fault)?;
                copy_to_user_slice(&buf, UA::from_value(data_ua)).await?;
                Ok(0)
            }
            KVM_GET_MSR_INDEX_LIST => {
                let mut hdr = [0u8; 4];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let caller_n = u32::from_le_bytes(hdr) as usize;
                if caller_n > MAX_MSR_ENTRIES {
                    return Err(KernelError::InvalidValue);
                }
                let need = SUPPORTED_MSRS.len();
                copy_to_user_slice(&(need as u32).to_le_bytes(), UA::from_value(argp)).await?;
                if caller_n < need {
                    return Err(KernelError::TooLarge);
                }
                let buf = encode_msr_index_list();
                let data_ua = argp.checked_add(4).ok_or(KernelError::Fault)?;
                copy_to_user_slice(&buf, UA::from_value(data_ua)).await?;
                Ok(0)
            }
            x if x == KVM_CREATE_VM as usize => {
                let vm = Arc::new(KvmVm::new()?);
                let file = Arc::new(OpenFile::new(
                    Box::new(KvmVmFileOps { vm }),
                    OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
                ));
                let fd = current_work().alloc_fd(file, FdFlags::CLOEXEC)?;
                Ok(fd.as_raw() as usize)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmVmFileOps {
    vm: Arc<KvmVm>,
}

#[async_trait]
impl FileOps for KvmVmFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_SET_USER_MEMORY_REGION as usize => {
                let raw = copy_from_user(TUA::<UserKvmMemRegion>::from_value(argp)).await?;
                let reg = SingleFetchGuard::from_single_copy(raw)
                    .validate(|r| {
                        if r.memory_size == 0 {
                            return Ok(());
                        }
                        if !is_valid_mem_region_bounds(
                            r.guest_phys_addr,
                            r.memory_size,
                            r.userspace_addr,
                        ) {
                            return Err(SecurityError::Einval);
                        }
                        validate_user_slice(r.userspace_addr, r.memory_size as usize).map(|_| ())
                    })
                    .map_err(|_| KernelError::InvalidValue)?
                    .consume();
                self.vm.set_user_memory_region(reg.into()).await?;
                Ok(0)
            }
            KVM_CREATE_IRQCHIP => {
                let mut chip = self.vm.irqchip.lock_save_irq();
                if chip.is_some() {
                    return Err(KernelError::InUse);
                }
                *chip = Some(vec![0u8; KVM_IRQCHIP_SIZE]);
                Ok(0)
            }
            KVM_GET_IRQCHIP => {
                let mut buf = vec![0u8; KVM_IRQCHIP_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut buf[..4]).await?;
                let chip_id = parse_irqchip_id(buf[..4].try_into().unwrap())
                    .map_err(|_| KernelError::InvalidValue)?;
                if !self.vm.irqchip_enabled() {
                    return Err(FsError::NoDevice.into());
                }
                if chip_id == KVM_IRQCHIP_IOAPIC {
                    let ioapic_bytes = self.vm.ioapic.lock_save_irq().to_kvm_irqchip_bytes();
                    buf.copy_from_slice(&ioapic_bytes);
                } else {
                    let chip = self.vm.irqchip.lock_save_irq();
                    let Some(state) = chip.as_ref() else {
                        return Err(FsError::NoDevice.into());
                    };
                    buf.copy_from_slice(state);
                }
                buf[0..4].copy_from_slice(&chip_id.to_le_bytes());
                copy_to_user_slice(&buf, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_IRQCHIP => {
                let mut buf = vec![0u8; KVM_IRQCHIP_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut buf).await?;
                let chip_id = parse_irqchip_id(buf[..4].try_into().unwrap())
                    .map_err(|_| KernelError::InvalidValue)?;
                if !self.vm.irqchip_enabled() {
                    return Err(FsError::NoDevice.into());
                }
                if chip_id == KVM_IRQCHIP_IOAPIC {
                    let arr: &[u8; KVM_IRQCHIP_SIZE] = buf
                        .as_slice()
                        .try_into()
                        .map_err(|_| KernelError::InvalidValue)?;
                    let table = IoApicRedirTable::from_kvm_irqchip_bytes(arr)
                        .ok_or(KernelError::InvalidValue)?;
                    *self.vm.ioapic.lock_save_irq() = table;
                    return Ok(0);
                }
                let mut chip = self.vm.irqchip.lock_save_irq();
                let Some(state) = chip.as_mut() else {
                    return Err(FsError::NoDevice.into());
                };
                state.copy_from_slice(&buf);
                Ok(0)
            }
            KVM_SET_TSS_ADDR => {
                let addr = argp as u64;
                if (addr & 0xFFF) != 0 || addr.checked_add(3 * PAGE_SIZE as u64).is_none() {
                    return Err(KernelError::InvalidValue);
                }
                *self.vm.tss_addr.lock_save_irq() = Some(addr);
                Ok(0)
            }
            KVM_SET_IDENTITY_MAP_ADDR => {
                let mut raw = [0u8; 8];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let addr = u64::from_le_bytes(raw);
                if (addr & 0xFFF) != 0 || addr.checked_add(PAGE_SIZE as u64).is_none() {
                    return Err(KernelError::InvalidValue);
                }
                *self.vm.identity_map_addr.lock_save_irq() = Some(addr);
                Ok(0)
            }
            KVM_SET_GSI_ROUTING => {
                let mut hdr = [0u8; KVM_IRQ_ROUTING_HDR_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let nr = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let flags = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let total =
                    validate_routing_header(nr, flags).map_err(|_| KernelError::InvalidValue)?;
                let mut raw = vec![0u8; total];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let table =
                    GsiRoutingTable::from_bytes(&raw).map_err(|_| KernelError::InvalidValue)?;
                *self.vm.gsi_routing.lock_save_irq() = table;
                Ok(0)
            }
            KVM_SIGNAL_MSI => {
                let mut raw = [0u8; KVM_MSI_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let msi = KvmMsi::from_bytes(&raw).map_err(|_| KernelError::InvalidValue)?;
                let Some(ipi) = msi.to_ipi() else {
                    return Ok(0);
                };
                let delivered = self.vm.deliver_ipi(u32::MAX, ipi);
                Ok(usize::from(delivered > 0))
            }
            KVM_GET_CLOCK => {
                let bytes = self.vm.clock_data.lock_save_irq().to_bytes();
                copy_to_user_slice(&bytes, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_CLOCK => {
                let mut raw = [0u8; KVM_CLOCK_DATA_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let clock =
                    KvmClockData::from_bytes(&raw).map_err(|_| KernelError::InvalidValue)?;
                *self.vm.clock_data.lock_save_irq() = clock;
                Ok(0)
            }
            KVM_IRQ_LINE => {
                let mut buf = [0u8; 8];
                copy_from_user_slice(UA::from_value(argp), &mut buf).await?;
                let (irq, asserted) = parse_irq_line_req_max(&buf, MAX_GSI_ROUTES)
                    .map_err(|_| KernelError::InvalidValue)?;
                if irq >= MAX_IRQCHIP_GSI
                    && self
                        .vm
                        .gsi_routing
                        .lock_save_irq()
                        .lookup(irq as u32)
                        .is_none()
                {
                    return Err(KernelError::InvalidValue);
                }
                if !self.vm.irqchip_enabled() {
                    return Err(FsError::NoDevice.into());
                }
                if asserted {
                    self.vm.route_gsi(irq as u32);
                } else {
                    self.vm.deassert_gsi(irq as u32);
                }
                Ok(0)
            }
            KVM_CREATE_PIT2 => {
                let mut cfg = [0u8; KVM_PIT_CONFIG_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut cfg).await?;
                let flags = parse_pit2_flags(cfg[..4].try_into().unwrap())
                    .map_err(|_| KernelError::InvalidValue)?;
                if self.vm.irqchip.lock_save_irq().is_none() {
                    return Err(FsError::NoDevice.into());
                }
                let mut pit = self.vm.pit2.lock_save_irq();
                if pit.is_some() {
                    return Err(KernelError::InUse);
                }
                let mut state = vec![0u8; KVM_PIT2_SIZE];
                state[72..76].copy_from_slice(&flags.to_le_bytes());
                *pit = Some(state);
                Ok(0)
            }
            KVM_GET_PIT2 => {
                let copy = {
                    let pit = self.vm.pit2.lock_save_irq();
                    let Some(state) = pit.as_ref() else {
                        return Err(FsError::NoDevice.into());
                    };
                    state.clone()
                };
                copy_to_user_slice(&copy, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_PIT2 => {
                let mut buf = vec![0u8; KVM_PIT2_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut buf).await?;
                let _ = parse_pit2_flags(buf[72..76].try_into().unwrap())
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut pit = self.vm.pit2.lock_save_irq();
                let Some(state) = pit.as_mut() else {
                    return Err(FsError::NoDevice.into());
                };
                state.copy_from_slice(&buf);
                Ok(0)
            }
            KVM_IOEVENTFD => {
                let mut buf = [0u8; KVM_IOEVENTFD_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut buf).await?;
                let parsed = parse_ioeventfd_req(&buf).map_err(|_| KernelError::InvalidValue)?;
                let (datamatch, addr, len, raw_fd, flags) = (
                    parsed.datamatch,
                    parsed.addr,
                    parsed.len,
                    parsed.raw_fd,
                    parsed.flags,
                );
                {
                    let mut table = self.vm.ioeventfds.lock_save_irq();
                    if (flags & KVM_IOEVENTFD_FLAG_DEASSIGN) != 0 {
                        let before = table.len();
                        table.retain(|e| {
                            !(e.addr == addr
                                && e.len == len
                                && e.datamatch == datamatch
                                && (e.flags & KVM_IOEVENTFD_FLAG_PIO)
                                    == (flags & KVM_IOEVENTFD_FLAG_PIO))
                        });
                        if table.len() == before {
                            return Err(FsError::NotFound.into());
                        }
                        return Ok(0);
                    }
                    if table.len() >= MAX_IOEVENTFDS {
                        return Err(KernelError::TooLarge);
                    }
                }
                let file = current_work()
                    .fd_table
                    .shared()
                    .lock_save_irq()
                    .get(Fd(raw_fd))
                    .ok_or(KernelError::BadFd)?;
                let handle = file
                    .lock()
                    .await
                    .0
                    .as_eventfd_handle()
                    .ok_or(KernelError::InvalidValue)?;
                let mut table = self.vm.ioeventfds.lock_save_irq();
                if table.len() >= MAX_IOEVENTFDS {
                    return Err(KernelError::TooLarge);
                }
                table.push(IoeventFdEntry {
                    addr,
                    len,
                    datamatch,
                    flags,
                    handle,
                    _file: file,
                });
                Ok(0)
            }
            KVM_IRQFD => {
                let mut buf = [0u8; KVM_IRQFD_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut buf).await?;
                let parsed = parse_irqfd_req_max(&buf, MAX_GSI_ROUTES)
                    .map_err(|_| KernelError::InvalidValue)?;
                let (raw_fd, gsi, flags, resample_raw) =
                    (parsed.raw_fd, parsed.gsi, parsed.flags, parsed.resample_fd);
                if (flags & KVM_IRQFD_FLAG_DEASSIGN) == 0
                    && gsi as usize >= MAX_IRQCHIP_GSI
                    && self.vm.gsi_routing.lock_save_irq().lookup(gsi).is_none()
                {
                    return Err(KernelError::InvalidValue);
                }
                {
                    let mut table = self.vm.irqfds.lock_save_irq();
                    if (flags & KVM_IRQFD_FLAG_DEASSIGN) != 0 {
                        let before = table.len();
                        table.retain(|e| e.gsi != gsi);
                        if table.len() == before {
                            return Err(FsError::NotFound.into());
                        }
                        return Ok(0);
                    }
                    if table.len() >= MAX_IRQFDS {
                        return Err(KernelError::TooLarge);
                    }
                }
                let (file, resample) = {
                    let cur = current_work();
                    let _fd_tbl_arc = cur.fd_table.shared();
                    let fd_tbl = _fd_tbl_arc.lock_save_irq();
                    let file = fd_tbl.get(Fd(raw_fd)).ok_or(KernelError::BadFd)?;
                    let resample = if (flags & KVM_IRQFD_FLAG_RESAMPLE) != 0 {
                        if resample_raw < 0 {
                            return Err(KernelError::InvalidValue);
                        }
                        Some(fd_tbl.get(Fd(resample_raw)).ok_or(KernelError::BadFd)?)
                    } else {
                        None
                    };
                    (file, resample)
                };
                let handle = file
                    .lock()
                    .await
                    .0
                    .as_eventfd_handle()
                    .ok_or(KernelError::InvalidValue)?;
                let weak_vm = Arc::downgrade(&self.vm);
                let hook_id = handle.add_hook(Arc::new(move || {
                    if let Some(vm) = weak_vm.upgrade() {
                        vm.route_gsi(gsi);
                    }
                }));
                let mut table = self.vm.irqfds.lock_save_irq();
                if table.len() >= MAX_IRQFDS {
                    handle.remove_hook(hook_id);
                    return Err(KernelError::TooLarge);
                }
                table.push(IrqFdEntry {
                    gsi,
                    handle,
                    hook_id,
                    _file: file,
                    _resample: resample,
                });
                Ok(0)
            }
            x if x == KVM_CREATE_VCPU as usize => {
                let vcpu_id = if argp == 0 {
                    let mut next = self.vm.next_vcpu_id.lock_save_irq();
                    let id = *next;
                    *next = next.saturating_add(1);
                    id
                } else {
                    if argp >= KVM_MAX_VCPUS_SUPPORTED {
                        return Err(KernelError::InvalidValue);
                    }
                    argp as u32
                };
                if vcpu_id >= KVM_MAX_VCPUS_SUPPORTED as u32 {
                    return Err(KernelError::InvalidValue);
                }
                let initial_mp_state = if vcpu_id == 0 || !self.vm.irqchip_enabled() {
                    KvmMpState::Runnable
                } else {
                    KvmMpState::Uninitialized
                };
                let vcpu = Arc::new(KvmVcpu::new(self.vm.clone(), vcpu_id, initial_mp_state)?);
                self.vm.register_vcpu(&vcpu)?;
                let file = Arc::new(OpenFile::new(
                    Box::new(KvmVcpuFileOps { vcpu }),
                    OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
                ));
                let fd = current_work().alloc_fd(file, FdFlags::CLOEXEC)?;
                Ok(fd.as_raw() as usize)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmVcpuFileOps {
    vcpu: Arc<KvmVcpu>,
}

#[async_trait]
impl FileOps for KvmVcpuFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        if offset != 0 || len == 0 || len > PAGE_SIZE {
            return Some(Err(KernelError::InvalidValue));
        }
        Some(Ok((self.vcpu.run_page.clone(), 0)))
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_GET_REGS as usize => {
                let regs = UserKvmRegs::from(self.vcpu.get_regs());
                copy_to_user(TUA::<UserKvmRegs>::from_value(argp), regs).await?;
                Ok(0)
            }
            x if x == KVM_SET_REGS as usize => {
                let regs = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmRegs>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                self.vcpu.set_regs(regs.into());
                Ok(0)
            }
            x if x == KVM_GET_SREGS as usize => {
                let sregs = self.vcpu.get_sregs();
                copy_to_user(TUA::<KvmSregs>::from_value(argp), sregs).await?;
                Ok(0)
            }
            x if x == KVM_SET_SREGS as usize => {
                let sregs = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<KvmSregs>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                self.vcpu.set_sregs(sregs)?;
                Ok(0)
            }
            KVM_SET_CPUID2 => {
                let mut hdr = [0u8; KVM_CPUID_HEADER_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let nent = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let pad = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                if nent > MAX_CPUID_ENTRIES || pad != 0 {
                    return Err(KernelError::InvalidValue);
                }
                let entries = if nent == 0 {
                    Vec::new()
                } else {
                    let data_ua = argp
                        .checked_add(KVM_CPUID_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    let mut raw = vec![0u8; nent * KVM_CPUID_ENTRY2_SIZE];
                    copy_from_user_slice(UA::from_value(data_ua), &mut raw).await?;
                    decode_cpuid2_entries(&raw)
                };
                self.vcpu.state.lock_save_irq().cpuid_entries = entries;
                Ok(0)
            }
            KVM_GET_CPUID2 => {
                let mut hdr = [0u8; KVM_CPUID_HEADER_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let caller_nent = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                if caller_nent > MAX_CPUID_ENTRIES {
                    return Err(KernelError::InvalidValue);
                }
                let entries = self.vcpu.state.lock_save_irq().cpuid_entries.clone();
                let need = entries.len();
                hdr[0..4].copy_from_slice(&(need as u32).to_le_bytes());
                hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
                copy_to_user_slice(&hdr, UA::from_value(argp)).await?;
                if caller_nent < need {
                    return Err(KernelError::TooLarge);
                }
                if need > 0 {
                    let raw = encode_cpuid2_entries(&entries);
                    let data_ua = argp
                        .checked_add(KVM_CPUID_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    copy_to_user_slice(&raw, UA::from_value(data_ua)).await?;
                }
                Ok(0)
            }
            KVM_GET_MSRS => {
                let mut hdr = [0u8; KVM_MSRS_HEADER_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let nmsrs = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                if nmsrs > MAX_MSR_ENTRIES {
                    return Err(KernelError::InvalidValue);
                }
                if nmsrs == 0 {
                    return Ok(0);
                }
                let data_ua = argp
                    .checked_add(KVM_MSRS_HEADER_SIZE)
                    .ok_or(KernelError::Fault)?;
                let mut raw = vec![0u8; nmsrs * KVM_MSR_ENTRY_SIZE];
                copy_from_user_slice(UA::from_value(data_ua), &mut raw).await?;
                let handled = {
                    let st = self.vcpu.state.lock_save_irq();
                    get_msrs_batch(
                        &mut raw,
                        &st.msrs,
                        st.apic_base,
                        st.nested_gpat,
                        st.guest_efer,
                    )
                    .map_err(|_| KernelError::InvalidValue)?
                };
                copy_to_user_slice(&raw, UA::from_value(data_ua)).await?;
                Ok(handled)
            }
            KVM_SET_MSRS => {
                let mut hdr = [0u8; KVM_MSRS_HEADER_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut hdr).await?;
                let nmsrs = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                if nmsrs > MAX_MSR_ENTRIES {
                    return Err(KernelError::InvalidValue);
                }
                if nmsrs == 0 {
                    return Ok(0);
                }
                let data_ua = argp
                    .checked_add(KVM_MSRS_HEADER_SIZE)
                    .ok_or(KernelError::Fault)?;
                let mut raw = vec![0u8; nmsrs * KVM_MSR_ENTRY_SIZE];
                copy_from_user_slice(UA::from_value(data_ua), &mut raw).await?;
                let mut st = self.vcpu.state.lock_save_irq();
                let mut msrs = st.msrs;
                let mut apic_base = st.apic_base;
                let mut nested_gpat = st.nested_gpat;
                let mut guest_efer = st.guest_efer;
                let mut vmcb_efer = st.vmcb().save.efer;
                let handled = set_msrs_batch(
                    &raw,
                    &mut msrs,
                    &mut apic_base,
                    &mut nested_gpat,
                    &mut guest_efer,
                    &mut vmcb_efer,
                )
                .map_err(|_| KernelError::InvalidValue)?;
                st.msrs = msrs;
                st.apic_base = apic_base;
                st.nested_gpat = nested_gpat;
                st.guest_efer = guest_efer;
                st.vmcb_mut().save.efer = vmcb_efer;
                Ok(handled)
            }
            KVM_GET_LAPIC => {
                let bytes = {
                    let mut st = self.vcpu.state.lock_save_irq();
                    if self.vcpu.mailbox.has_pending() {
                        self.vcpu.drain_mailbox_into(&mut st);
                    }
                    st.lapic.to_kvm_lapic_bytes()
                };
                copy_to_user_slice(&bytes, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_LAPIC => {
                let mut raw = [0u8; LAPIC_STATE_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                {
                    let mut st = self.vcpu.state.lock_save_irq();
                    let apic_id = st.lapic.apic_id();
                    st.lapic = LocalApic::from_kvm_lapic_bytes_with_id(&raw, apic_id);
                    self.vcpu.sync_route(&st);
                }
                self.vcpu.wake();
                Ok(0)
            }
            KVM_GET_MP_STATE => {
                let raw = (self.vcpu.state.lock_save_irq().mp_state as u32).to_le_bytes();
                copy_to_user_slice(&raw, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_MP_STATE => {
                let mut raw = [0u8; 4];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let next = KvmMpState::from_u32(u32::from_le_bytes(raw))
                    .ok_or(KernelError::InvalidValue)?;
                self.vcpu.state.lock_save_irq().mp_state = next;
                self.vcpu.wake();
                Ok(0)
            }
            KVM_NMI => {
                self.vcpu.mailbox.post_nmi();
                self.vcpu.wake();
                Ok(0)
            }
            KVM_GET_VCPU_EVENTS => {
                let bytes = {
                    let mut st = self.vcpu.state.lock_save_irq();
                    if self.vcpu.mailbox.has_pending() {
                        self.vcpu.drain_mailbox_into(&mut st);
                    }
                    let mut ev = KvmVcpuEvents::new();
                    ev.set_nmi_pending(st.pending_nmi);
                    ev.to_bytes()
                };
                copy_to_user_slice(&bytes, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_VCPU_EVENTS => {
                const KVM_VCPUEVENT_VALID_NMI_PENDING: u32 = 1 << 0;
                let mut raw = [0u8; KVM_VCPU_EVENTS_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let ev = KvmVcpuEvents::from_bytes(&raw).map_err(|_| KernelError::InvalidValue)?;
                let mut should_wake = false;
                if (ev.flags() & KVM_VCPUEVENT_VALID_NMI_PENDING) != 0 {
                    let pending = ev.nmi_pending();
                    self.vcpu.state.lock_save_irq().pending_nmi = pending;
                    should_wake = pending;
                }
                if should_wake {
                    self.vcpu.wake();
                }
                Ok(0)
            }
            KVM_GET_DEBUGREGS => {
                let bytes = {
                    let st = self.vcpu.state.lock_save_irq();
                    let mut dr = st.debugregs;
                    dr.dr6 = st.active_vmcb().save.dr6;
                    dr.dr7 = st.active_vmcb().save.dr7;
                    dr.to_bytes()
                };
                copy_to_user_slice(&bytes, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_DEBUGREGS => {
                let mut raw = [0u8; KVM_DEBUGREGS_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                let dr = KvmDebugRegs::from_bytes(&raw).map_err(|_| KernelError::InvalidValue)?;
                {
                    let mut st = self.vcpu.state.lock_save_irq();
                    st.debugregs = dr;
                    let save = &mut st.active_vmcb_mut().save;
                    save.dr6 = dr.dr6;
                    save.dr7 = dr.dr7;
                }
                Ok(0)
            }
            KVM_GET_XSAVE => {
                let copy = self.vcpu.state.lock_save_irq().xsave.to_vec();
                copy_to_user_slice(&copy, UA::from_value(argp)).await?;
                Ok(0)
            }
            KVM_SET_XSAVE => {
                let mut raw = vec![0u8; KVM_XSAVE_SIZE];
                copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
                self.vcpu.state.lock_save_irq().xsave.copy_from_slice(&raw);
                Ok(0)
            }
            x if x == KVM_RUN as usize => self.vcpu.run_loop().await,
            KVM_GET_NESTED_STATE => {
                let hdr_in = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmNestedStateHeader>::from_value(argp)).await?,
                )
                .validate(|h| {
                    if (h.size as usize) < KVM_STATE_NESTED_HEADER_SIZE {
                        return Err(SecurityError::Einval);
                    }
                    Ok(())
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let (hdr_out, data) = self.vcpu.get_nested_state(hdr_in.size)?;
                copy_to_user(TUA::<UserKvmNestedStateHeader>::from_value(argp), hdr_out).await?;
                if hdr_in.size < hdr_out.size {
                    return Err(KernelError::TooLarge);
                }
                if let Some(bytes) = data {
                    let data_ua = argp
                        .checked_add(KVM_STATE_NESTED_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    copy_to_user_slice(&bytes, UA::from_value(data_ua)).await?;
                }
                Ok(0)
            }
            KVM_SET_NESTED_STATE => {
                let hdr = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmNestedStateHeader>::from_value(argp)).await?,
                )
                .validate(|h| {
                    if !is_valid_nested_set_header(h.format, h.flags, h.size) {
                        return Err(SecurityError::Einval);
                    }
                    Ok(())
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let vmcb12_bytes = if (hdr.flags & KVM_STATE_NESTED_GUEST_MODE) != 0 {
                    if (hdr.size as usize) < KVM_STATE_NESTED_SVM_MAX_SIZE {
                        return Err(KernelError::InvalidValue);
                    }
                    let data_ua = argp
                        .checked_add(KVM_STATE_NESTED_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    let mut raw = vec![0u8; PAGE_SIZE];
                    copy_from_user_slice(UA::from_value(data_ua), &mut raw).await?;
                    let mut snap = CopyOnceSlice::from_kernel_snapshot(&raw);
                    let slice = snap
                        .take_bytes(PAGE_SIZE)
                        .map_err(|_| KernelError::InvalidValue)?;
                    Some(slice.to_vec())
                } else {
                    None
                };
                self.vcpu.set_nested_state(hdr, vmcb12_bytes)?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmDevice;

impl OpenableDevice for KvmDevice {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if svm::probe_svm().is_none() {
            return Err(FsError::NoDevice.into());
        }
        Ok(Arc::new(OpenFile::new(Box::new(KvmSystemFileOps), flags)))
    }
}

struct KvmCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for KvmCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == KVM_MISC_MINOR).then(|| self.dev.clone())
    }
}

pub fn kvm_chardev_init(
    _bus: &mut crate::drivers::init::PlatformBus,
    dm: &mut DriverManager,
) -> Result<()> {
    let drv = Arc::new(KvmCharDriver {
        dev: Arc::new(KvmDevice),
    });
    dm.register_char_driver(ReservedMajors::Kvm as _, drv)?;
    let _ = devfs().mknod(
        alloc::string::String::from("kvm"),
        CharDevDescriptor {
            major: ReservedMajors::Kvm as _,
            minor: KVM_MISC_MINOR,
        },
        FilePermissions::from_bits_retain(0o660),
    );
    if let Some(caps) = svm::probe_svm() {
        info!(
            "kvm: Zen5/AMD SVM online on /dev/kvm (rev={}, nasid={}, np={}, nrips={})",
            caps.rev, caps.nasid, caps.np_supported, caps.nrips_supported
        );
    }
    Ok(())
}

kernel_driver!(kvm_chardev_init);
