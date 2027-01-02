//! Pure-safe `#![no_std]` Linux KVM ioctl constants, register/segment codecs,
//! CPUID/MSR batch validators, and `kvm_run` page serializers shared between
//! the Elysia `/dev/kvm` character driver and host tests.

use alloc::vec::Vec;

use crate::{
    kvm_abi::{KvmRegs, KvmRun, KvmRunIo, KvmRunMmio},
    vmcb::VmcbSeg,
};

/// Error returned by KVM ioctl state/request validators in [`kvm_state`](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmStateError {
    /// Request header, reserved bits, alignment, or flag mask was invalid.
    InvalidArg,
}

/// `/dev/kvm` misc character device minor number.
pub const KVM_MISC_MINOR: u64 = 232;
/// `INTERCEPT_INTR` bit in VMCB control intercept word 0.
pub const INTERCEPT_INTR: u32 = 1 << 0;
/// `INTERCEPT_INVLPGA` bit in VMCB control intercept word 0.
pub const INTERCEPT_INVLPGA: u32 = 1 << 26;
/// `INTERCEPT_XSETBV` bit in VMCB control intercept word 1.
pub const INTERCEPT_XSETBV: u32 = 1 << 13;

/// `KVM_CHECK_EXTENSION` ioctl number.
pub const KVM_CHECK_EXTENSION: usize = 0xAE03;
/// `KVM_GET_VCPU_MMAP_SIZE` ioctl number.
pub const KVM_GET_VCPU_MMAP_SIZE: usize = 0xAE04;
/// `KVM_CAP_IRQCHIP` capability ID.
pub const KVM_CAP_IRQCHIP: usize = 0;
/// `KVM_CAP_HLT` capability ID.
pub const KVM_CAP_HLT: usize = 1;
/// `KVM_CAP_USER_MEMORY` capability ID.
pub const KVM_CAP_USER_MEMORY: usize = 3;
/// `KVM_CAP_SET_TSS_ADDR` capability ID.
pub const KVM_CAP_SET_TSS_ADDR: usize = 4;
/// `KVM_CAP_EXT_CPUID` capability ID.
pub const KVM_CAP_EXT_CPUID: usize = 7;
/// `KVM_CAP_NR_VCPUS` capability ID (recommended vCPU count).
pub const KVM_CAP_NR_VCPUS: usize = 9;
/// `KVM_CAP_NR_MEMSLOTS` capability ID.
pub const KVM_CAP_NR_MEMSLOTS: usize = 10;
/// `KVM_CAP_PIT` capability ID.
pub const KVM_CAP_PIT: usize = 11;
/// `KVM_CAP_NOP_IO_DELAY` capability ID.
pub const KVM_CAP_NOP_IO_DELAY: usize = 12;
/// `KVM_CAP_MP_STATE` capability ID.
pub const KVM_CAP_MP_STATE: usize = 14;
/// `KVM_CAP_SYNC_MMU` capability ID.
pub const KVM_CAP_SYNC_MMU: usize = 16;
/// `KVM_CAP_DESTROY_MEMORY_REGION_WORKS` capability ID.
pub const KVM_CAP_DESTROY_MEMORY_REGION_WORKS: usize = 21;
/// `KVM_CAP_USER_NMI` capability ID.
pub const KVM_CAP_USER_NMI: usize = 22;
/// `KVM_CAP_REINJECT_CONTROL` capability ID.
pub const KVM_CAP_REINJECT_CONTROL: usize = 24;
/// `KVM_CAP_IRQ_ROUTING` capability ID.
pub const KVM_CAP_IRQ_ROUTING: usize = 25;
/// `KVM_CAP_IRQ_INJECT_STATUS` capability ID.
pub const KVM_CAP_IRQ_INJECT_STATUS: usize = 26;
/// `KVM_CAP_JOIN_MEMORY_REGIONS_WORKS` capability ID.
pub const KVM_CAP_JOIN_MEMORY_REGIONS_WORKS: usize = 30;
/// `KVM_CAP_IRQFD` capability ID.
pub const KVM_CAP_IRQFD: usize = 32;
/// `KVM_CAP_PIT2` capability ID.
pub const KVM_CAP_PIT2: usize = 33;
/// `KVM_CAP_IOEVENTFD` capability ID.
pub const KVM_CAP_IOEVENTFD: usize = 36;
/// `KVM_CAP_SET_IDENTITY_MAP_ADDR` capability ID.
pub const KVM_CAP_SET_IDENTITY_MAP_ADDR: usize = 37;
/// `KVM_CAP_ADJUST_CLOCK` capability ID.
pub const KVM_CAP_ADJUST_CLOCK: usize = 39;
/// `KVM_CAP_INTERNAL_ERROR_DATA` capability ID (`include/uapi/linux/kvm.h`).
pub const KVM_CAP_INTERNAL_ERROR_DATA: usize = 40;
/// `KVM_CAP_VCPU_EVENTS` capability ID.
pub const KVM_CAP_VCPU_EVENTS: usize = 41;
/// `KVM_CAP_DEBUGREGS` capability ID.
pub const KVM_CAP_DEBUGREGS: usize = 50;
/// `KVM_CAP_XSAVE` capability ID.
pub const KVM_CAP_XSAVE: usize = 55;
/// `KVM_CAP_MAX_VCPUS` capability ID (maximum vCPU count per VM).
pub const KVM_CAP_MAX_VCPUS: usize = 66;
/// `KVM_CAP_SIGNAL_MSI` capability ID.
pub const KVM_CAP_SIGNAL_MSI: usize = 77;
/// `KVM_CAP_READONLY_MEM` capability ID.
pub const KVM_CAP_READONLY_MEM: usize = 81;
/// `KVM_CAP_IRQFD_RESAMPLE` capability ID.
pub const KVM_CAP_IRQFD_RESAMPLE: usize = 82;
/// `KVM_CAP_EXT_EMUL_CPUID` capability ID.
pub const KVM_CAP_EXT_EMUL_CPUID: usize = 95;
/// `KVM_CAP_IOEVENTFD_ANY_LENGTH` capability ID.
pub const KVM_CAP_IOEVENTFD_ANY_LENGTH: usize = 122;
/// `KVM_CAP_MAX_VCPU_ID` capability ID.
pub const KVM_CAP_MAX_VCPU_ID: usize = 128;
/// `KVM_CAP_IMMEDIATE_EXIT` capability ID.
pub const KVM_CAP_IMMEDIATE_EXIT: usize = 136;
/// `KVM_CAP_NESTED_STATE` capability ID.
pub const KVM_CAP_NESTED_STATE: usize = 157;

/// `KVM_GET_MSR_INDEX_LIST` ioctl number.
pub const KVM_GET_MSR_INDEX_LIST: usize = 0xC004_AE02;
/// `KVM_GET_SUPPORTED_CPUID` ioctl number.
pub const KVM_GET_SUPPORTED_CPUID: usize = 0xC008_AE05;
/// `KVM_SET_TSS_ADDR` ioctl number (`_IO(0xAE, 0x47)`).
pub const KVM_SET_TSS_ADDR: usize = 0xAE47;
/// `KVM_SET_IDENTITY_MAP_ADDR` ioctl number (`_IOW(0xAE, 0x48, u64)`).
pub const KVM_SET_IDENTITY_MAP_ADDR: usize = 0x4008_AE48;
/// `KVM_CREATE_IRQCHIP` ioctl number.
pub const KVM_CREATE_IRQCHIP: usize = 0xAE60;
/// `KVM_IRQ_LINE` ioctl number.
pub const KVM_IRQ_LINE: usize = 0x4008_AE61;
/// `KVM_GET_IRQCHIP` ioctl number.
pub const KVM_GET_IRQCHIP: usize = 0xC208_AE62;
/// `KVM_SET_IRQCHIP` ioctl number.
pub const KVM_SET_IRQCHIP: usize = 0x8208_AE63;
/// `KVM_SET_GSI_ROUTING` ioctl number (`_IOW(0xAE, 0x6A, struct kvm_irq_routing)`).
pub const KVM_SET_GSI_ROUTING: usize = 0x4008_AE6A;
/// `KVM_IRQFD` ioctl number.
pub const KVM_IRQFD: usize = 0x4020_AE76;
/// `KVM_CREATE_PIT2` ioctl number.
pub const KVM_CREATE_PIT2: usize = 0x4040_AE77;
/// `KVM_IOEVENTFD` ioctl number.
pub const KVM_IOEVENTFD: usize = 0x4040_AE79;
/// `KVM_SET_CLOCK` ioctl number (`_IOW(0xAE, 0x7B, struct kvm_clock_data)`).
pub const KVM_SET_CLOCK: usize = 0x4030_AE7B;
/// `KVM_GET_CLOCK` ioctl number (`_IOR(0xAE, 0x7C, struct kvm_clock_data)`).
pub const KVM_GET_CLOCK: usize = 0x8030_AE7C;
/// `KVM_GET_MSRS` ioctl number.
pub const KVM_GET_MSRS: usize = 0xC008_AE88;
/// `KVM_SET_MSRS` ioctl number.
pub const KVM_SET_MSRS: usize = 0x4008_AE89;
/// `KVM_GET_LAPIC` ioctl number.
pub const KVM_GET_LAPIC: usize = 0x8400_AE8E;
/// `KVM_SET_LAPIC` ioctl number.
pub const KVM_SET_LAPIC: usize = 0x4400_AE8F;
/// `KVM_SET_CPUID2` ioctl number.
pub const KVM_SET_CPUID2: usize = 0x4008_AE90;
/// `KVM_GET_CPUID2` ioctl number.
pub const KVM_GET_CPUID2: usize = 0xC008_AE91;
/// `KVM_GET_MP_STATE` ioctl number.
pub const KVM_GET_MP_STATE: usize = 0x8004_AE98;
/// `KVM_SET_MP_STATE` ioctl number.
pub const KVM_SET_MP_STATE: usize = 0x4004_AE99;
/// `KVM_NMI` ioctl number.
pub const KVM_NMI: usize = 0xAE9A;
/// `KVM_GET_PIT2` ioctl number.
pub const KVM_GET_PIT2: usize = 0x8070_AE9F;
/// `KVM_GET_VCPU_EVENTS` ioctl number (`_IOR(0xAE, 0x9F, struct kvm_vcpu_events)`).
pub const KVM_GET_VCPU_EVENTS: usize = 0x8040_AE9F;
/// `KVM_SET_PIT2` ioctl number.
pub const KVM_SET_PIT2: usize = 0x4070_AEA0;
/// `KVM_SET_VCPU_EVENTS` ioctl number (`_IOW(0xAE, 0xA0, struct kvm_vcpu_events)`).
pub const KVM_SET_VCPU_EVENTS: usize = 0x4040_AEA0;
/// `KVM_GET_DEBUGREGS` ioctl number (`_IOR(0xAE, 0xA1, struct kvm_debugregs)`).
pub const KVM_GET_DEBUGREGS: usize = 0x8080_AEA1;
/// `KVM_SET_DEBUGREGS` ioctl number (`_IOW(0xAE, 0xA2, struct kvm_debugregs)`).
pub const KVM_SET_DEBUGREGS: usize = 0x4080_AEA2;
/// `KVM_GET_XSAVE` ioctl number (`_IOR(0xAE, 0xA4, struct kvm_xsave)`).
pub const KVM_GET_XSAVE: usize = 0x9000_AEA4;
/// `KVM_SET_XSAVE` ioctl number (`_IOW(0xAE, 0xA5, struct kvm_xsave)`, vCPU fd).
pub const KVM_SET_XSAVE: usize = 0x5000_AEA5;
/// `KVM_SIGNAL_MSI` ioctl number (`_IOW(0xAE, 0xA5, struct kvm_msi)`, VM fd).
pub const KVM_SIGNAL_MSI: usize = 0x4020_AEA5;
/// `KVM_GET_NESTED_STATE` ioctl number.
pub const KVM_GET_NESTED_STATE: usize = 0xC080_AEBE;
/// `KVM_SET_NESTED_STATE` ioctl number.
pub const KVM_SET_NESTED_STATE: usize = 0x4080_AEBF;

/// Size of `struct kvm_irqchip` in bytes.
pub const KVM_IRQCHIP_SIZE: usize = 520;
/// Size of `struct kvm_pit_state2` in bytes.
pub const KVM_PIT2_SIZE: usize = 112;
/// Size of `struct kvm_pit_config` in bytes.
pub const KVM_PIT_CONFIG_SIZE: usize = 64;
/// `KVM_PIT_SPEAKER_DUMMY` flag bit.
pub const KVM_PIT_SPEAKER_DUMMY: u32 = 1 << 0;
/// Size of `struct kvm_ioeventfd` in bytes.
pub const KVM_IOEVENTFD_SIZE: usize = 64;
/// `KVM_IOEVENTFD_FLAG_DATAMATCH`.
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
/// `KVM_IOEVENTFD_FLAG_PIO`.
pub const KVM_IOEVENTFD_FLAG_PIO: u32 = 1 << 1;
/// `KVM_IOEVENTFD_FLAG_DEASSIGN`.
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;
/// Allowed `KVM_IOEVENTFD` flag mask.
pub const KVM_IOEVENTFD_ALLOWED_FLAGS: u32 =
    KVM_IOEVENTFD_FLAG_DATAMATCH | KVM_IOEVENTFD_FLAG_PIO | KVM_IOEVENTFD_FLAG_DEASSIGN;
/// Size of `struct kvm_irqfd` in bytes.
pub const KVM_IRQFD_SIZE: usize = 32;
/// `KVM_IRQFD_FLAG_DEASSIGN`.
pub const KVM_IRQFD_FLAG_DEASSIGN: u32 = 1 << 0;
/// `KVM_IRQFD_FLAG_RESAMPLE`.
pub const KVM_IRQFD_FLAG_RESAMPLE: u32 = 1 << 1;
/// Allowed `KVM_IRQFD` flag mask.
pub const KVM_IRQFD_ALLOWED_FLAGS: u32 = KVM_IRQFD_FLAG_DEASSIGN | KVM_IRQFD_FLAG_RESAMPLE;
/// Size of `struct kvm_lapic_state` in bytes.
pub const KVM_LAPIC_SIZE: usize = 1024;
/// Size of `struct kvm_cpuid2` header in bytes.
pub const KVM_CPUID_HEADER_SIZE: usize = 8;
/// Size of one `struct kvm_cpuid_entry2` record in bytes.
pub const KVM_CPUID_ENTRY2_SIZE: usize = 40;
/// Size of `struct kvm_msrs` header in bytes.
pub const KVM_MSRS_HEADER_SIZE: usize = 8;
/// Size of one `struct kvm_msr_entry` record in bytes.
pub const KVM_MSR_ENTRY_SIZE: usize = 16;
/// Maximum CPUID entries accepted per ioctl.
pub const MAX_CPUID_ENTRIES: usize = 128;
/// Maximum MSR entries accepted per ioctl.
pub const MAX_MSR_ENTRIES: usize = 128;
/// Maximum registered ioeventfds per VM.
pub const MAX_IOEVENTFDS: usize = 64;
/// Maximum registered irqfds per VM.
pub const MAX_IRQFDS: usize = 64;
/// Maximum irqchip GSI lines.
pub const MAX_IRQCHIP_GSI: usize = 24;
/// Maximum memory slots advertised by `KVM_CAP_NR_MEMSLOTS` and enforced by `NptPageTable`.
pub const KVM_MAX_MEMSLOTS: usize = 128;
/// Recommended multi-vCPU count to advertise once SMP wiring lands in Track 28C.
pub const KVM_DEFAULT_NR_VCPUS: usize = 8;
/// Maximum supported multi-vCPU count per VM once SMP wiring lands in Track 28C.
pub const KVM_MAX_VCPUS_SUPPORTED: usize = 64;
/// Maximum memory slot size accepted in `KVM_SET_USER_MEMORY_REGION` (256 MiB).
pub const MAX_KVM_MEM_REGION_BYTES: u64 = 256 * 1024 * 1024;

/// `KVM_STATE_NESTED_FORMAT_SVM`.
pub const KVM_STATE_NESTED_FORMAT_SVM: u16 = 1;
/// `KVM_STATE_NESTED_GUEST_MODE`.
pub const KVM_STATE_NESTED_GUEST_MODE: u16 = 0x0001;
/// `KVM_STATE_NESTED_RUN_PENDING`.
pub const KVM_STATE_NESTED_RUN_PENDING: u16 = 0x0002;
/// `KVM_STATE_NESTED_GIF_SET`.
pub const KVM_STATE_NESTED_GIF_SET: u16 = 0x0100;
/// Allowed `kvm_nested_state.flags` mask.
pub const KVM_STATE_NESTED_ALLOWED_FLAGS: u16 =
    KVM_STATE_NESTED_GUEST_MODE | KVM_STATE_NESTED_RUN_PENDING | KVM_STATE_NESTED_GIF_SET;
/// Size of `struct kvm_nested_state` header in bytes.
pub const KVM_STATE_NESTED_HEADER_SIZE: usize = 128;
/// Size of an SVM VMCB snapshot payload in bytes.
pub const KVM_STATE_NESTED_SVM_VMCB_SIZE: usize = 4096;
/// Maximum size of a nested SVM state buffer (header + VMCB).
pub const KVM_STATE_NESTED_SVM_MAX_SIZE: usize =
    KVM_STATE_NESTED_HEADER_SIZE + KVM_STATE_NESTED_SVM_VMCB_SIZE;
/// `KVM_MEM_READONLY` slot flag.
pub const KVM_MEM_READONLY: u32 = 1 << 1;
/// Byte offset of PIO payload inside the `kvm_run` mmap page.
pub const KVM_IO_DATA_OFFSET: usize = 2048;
/// Maximum consecutive kernel-handled exits per `KVM_RUN`.
pub const MAX_KERNEL_EXITS_PER_RUN: usize = 4096;

/// `IA32_TSC` MSR index.
pub const MSR_IA32_TSC: u32 = 0x0000_0010;
/// `IA32_APIC_BASE` MSR index.
pub const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
/// `IA32_PAT` MSR index.
pub const MSR_IA32_PAT: u32 = 0x0000_0277;
/// `IA32_EFER` MSR index.
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
/// `IA32_STAR` MSR index.
pub const MSR_IA32_STAR: u32 = 0xC000_0081;
/// `IA32_LSTAR` MSR index.
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;
/// `IA32_CSTAR` MSR index.
pub const MSR_IA32_CSTAR: u32 = 0xC000_0083;
/// `IA32_SFMASK` MSR index.
pub const MSR_IA32_SFMASK: u32 = 0xC000_0084;
/// `IA32_FS_BASE` MSR index.
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
/// `IA32_GS_BASE` MSR index.
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
/// `IA32_KERNEL_GS_BASE` MSR index.
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
/// AMD `VM_CR` MSR index.
pub const MSR_VM_CR: u32 = 0xC001_0114;
/// AMD `VM_HSAVE_PA` MSR index.
pub const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;

/// Complete list of MSR indices reported by `KVM_GET_MSR_INDEX_LIST`.
pub const SUPPORTED_MSRS: &[u32] = &[
    MSR_IA32_TSC,
    MSR_IA32_APIC_BASE,
    MSR_IA32_PAT,
    MSR_IA32_EFER,
    MSR_IA32_STAR,
    MSR_IA32_LSTAR,
    MSR_IA32_CSTAR,
    MSR_IA32_SFMASK,
    MSR_IA32_FS_BASE,
    MSR_IA32_GS_BASE,
    MSR_IA32_KERNEL_GS_BASE,
    MSR_VM_CR,
    MSR_VM_HSAVE_PA,
];

/// Mask of legal guest `IA32_EFER` bits (`SCE | LME | LMA | NXE | SVME`).
pub const EFER_ALLOWED_MASK: u64 = 0x0000_0000_0000_1D01;

/// Standard CPUID leaves reported by `KVM_GET_SUPPORTED_CPUID`: `(function, index, flags)`.
pub const SUPPORTED_CPUID_LEAVES: &[(u32, u32, u32)] = &[
    (0x0000_0000, 0, 0),
    (0x0000_0001, 0, 0),
    (0x0000_0007, 0, 1),
    (0x8000_0000, 0, 0),
    (0x8000_0001, 0, 0),
    (0x8000_000A, 0, 0),
];

/// Decoded `struct kvm_cpuid_entry2` entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvmCpuidEntry2 {
    /// CPUID leaf (`EAX`).
    pub function: u32,
    /// CPUID subleaf (`ECX`).
    pub index: u32,
    /// Entry flags (`KVM_CPUID_FLAG_*`).
    pub flags: u32,
    /// Returned `EAX`.
    pub eax: u32,
    /// Returned `EBX`.
    pub ebx: u32,
    /// Returned `ECX`.
    pub ecx: u32,
    /// Returned `EDX`.
    pub edx: u32,
}

impl KvmCpuidEntry2 {
    /// Decodes a 40-byte little-endian `kvm_cpuid_entry2` buffer.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Self {
        Self {
            function: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            index: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            eax: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            ebx: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            ecx: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            edx: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
        }
    }

    /// Encodes this entry into a 40-byte little-endian `kvm_cpuid_entry2` buffer.
    #[must_use]
    pub fn to_bytes(self) -> [u8; KVM_CPUID_ENTRY2_SIZE] {
        let mut out = [0u8; KVM_CPUID_ENTRY2_SIZE];
        out[0..4].copy_from_slice(&self.function.to_le_bytes());
        out[4..8].copy_from_slice(&self.index.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.eax.to_le_bytes());
        out[16..20].copy_from_slice(&self.ebx.to_le_bytes());
        out[20..24].copy_from_slice(&self.ecx.to_le_bytes());
        out[24..28].copy_from_slice(&self.edx.to_le_bytes());
        out
    }
}

/// Guest MSR state persisted per vCPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestMsrState {
    /// Guest `IA32_TSC`.
    pub tsc: u64,
    /// Guest `IA32_STAR`.
    pub star: u64,
    /// Guest `IA32_LSTAR`.
    pub lstar: u64,
    /// Guest `IA32_CSTAR`.
    pub cstar: u64,
    /// Guest `IA32_SFMASK`.
    pub sfmask: u64,
    /// Guest `IA32_FS_BASE`.
    pub fs_base: u64,
    /// Guest `IA32_GS_BASE`.
    pub gs_base: u64,
    /// Guest `IA32_KERNEL_GS_BASE`.
    pub kernel_gs_base: u64,
    /// Guest AMD `VM_CR`.
    pub vm_cr: u64,
    /// Guest AMD `VM_HSAVE_PA`.
    pub vm_hsave_pa: u64,
}

/// Reads a batch of packed `kvm_msr_entry` records in place, returning how many matched.
pub fn get_msrs_batch(
    raw: &mut [u8],
    msrs: &GuestMsrState,
    apic_base: u64,
    nested_gpat: u64,
    guest_efer: u64,
) -> Result<usize, KvmStateError> {
    let mut count = 0usize;
    for chunk in raw.as_chunks_mut::<KVM_MSR_ENTRY_SIZE>().0 {
        let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let reserved = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        if reserved != 0 {
            return Err(KvmStateError::InvalidArg);
        }
        let val = match index {
            MSR_IA32_TSC => msrs.tsc,
            MSR_IA32_APIC_BASE => apic_base,
            MSR_IA32_PAT => nested_gpat,
            MSR_IA32_EFER => guest_efer,
            MSR_IA32_STAR => msrs.star,
            MSR_IA32_LSTAR => msrs.lstar,
            MSR_IA32_CSTAR => msrs.cstar,
            MSR_IA32_SFMASK => msrs.sfmask,
            MSR_IA32_FS_BASE => msrs.fs_base,
            MSR_IA32_GS_BASE => msrs.gs_base,
            MSR_IA32_KERNEL_GS_BASE => msrs.kernel_gs_base,
            MSR_VM_CR => msrs.vm_cr,
            MSR_VM_HSAVE_PA => msrs.vm_hsave_pa,
            _ => break,
        };
        chunk[8..16].copy_from_slice(&val.to_le_bytes());
        count += 1;
    }
    Ok(count)
}

/// Writes a batch of packed `kvm_msr_entry` records, validating `reserved == 0`,
/// `EFER_ALLOWED_MASK`, and 4 KiB alignment of `VM_HSAVE_PA`.
pub fn set_msrs_batch(
    raw: &[u8],
    msrs: &mut GuestMsrState,
    apic_base: &mut u64,
    nested_gpat: &mut u64,
    guest_efer: &mut u64,
    vmcb_efer: &mut u64,
) -> Result<usize, KvmStateError> {
    let mut handled = 0usize;
    for chunk in raw.as_chunks::<KVM_MSR_ENTRY_SIZE>().0 {
        let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let reserved = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let val = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        if reserved != 0 {
            return Err(KvmStateError::InvalidArg);
        }
        match index {
            MSR_IA32_TSC => msrs.tsc = val,
            MSR_IA32_APIC_BASE => *apic_base = val,
            MSR_IA32_PAT => *nested_gpat = val,
            MSR_IA32_EFER => {
                if (val & !EFER_ALLOWED_MASK) != 0 {
                    return Err(KvmStateError::InvalidArg);
                }
                *guest_efer = val;
                *vmcb_efer = val | crate::vmcb::EFER_SVME;
            }
            MSR_IA32_STAR => msrs.star = val,
            MSR_IA32_LSTAR => msrs.lstar = val,
            MSR_IA32_CSTAR => msrs.cstar = val,
            MSR_IA32_SFMASK => msrs.sfmask = val,
            MSR_IA32_FS_BASE => msrs.fs_base = val,
            MSR_IA32_GS_BASE => msrs.gs_base = val,
            MSR_IA32_KERNEL_GS_BASE => msrs.kernel_gs_base = val,
            MSR_VM_CR => msrs.vm_cr = val,
            MSR_VM_HSAVE_PA => {
                if (val & 0xFFF) != 0 {
                    return Err(KvmStateError::InvalidArg);
                }
                msrs.vm_hsave_pa = val;
            }
            _ => break,
        }
        handled += 1;
    }
    Ok(handled)
}

/// Encodes an AMD SVM `EVENTINJ` word for Non-Maskable Interrupt (`NMI`) delivery
/// (`valid = 1`, `type = 2`, `vector = 0`).
#[must_use]
pub const fn encode_nmi_event_inj() -> u64 {
    (1u64 << 31) | (2u64 << 8)
}

/// Returns the updated `v_tpr_int_ctl` word with virtual interrupt window armed
/// (`V_IRQ = 1`, `V_INTR_VECTOR = vector`).
#[must_use]
pub const fn arm_vintr_ctl(v_tpr_int_ctl: u64, vector: u8) -> u64 {
    const V_IRQ: u64 = 1u64 << 8;
    const V_VEC_MASK: u64 = 0xFFu64 << 32;
    (v_tpr_int_ctl & !V_VEC_MASK) | V_IRQ | ((vector as u64) << 32)
}

/// Evaluates `KVM_CHECK_EXTENSION` capability queries.
#[must_use]
pub const fn check_kvm_extension(cap: usize) -> usize {
    match cap {
        KVM_CAP_IRQCHIP
        | KVM_CAP_HLT
        | KVM_CAP_USER_MEMORY
        | KVM_CAP_SET_TSS_ADDR
        | KVM_CAP_EXT_CPUID
        | KVM_CAP_NOP_IO_DELAY
        | KVM_CAP_MP_STATE
        | KVM_CAP_DESTROY_MEMORY_REGION_WORKS
        | KVM_CAP_USER_NMI
        | KVM_CAP_JOIN_MEMORY_REGIONS_WORKS
        | KVM_CAP_IRQFD
        | KVM_CAP_PIT2
        | KVM_CAP_IOEVENTFD
        | KVM_CAP_SET_IDENTITY_MAP_ADDR
        | KVM_CAP_ADJUST_CLOCK
        | KVM_CAP_INTERNAL_ERROR_DATA
        | KVM_CAP_VCPU_EVENTS
        | KVM_CAP_DEBUGREGS
        | KVM_CAP_XSAVE
        | KVM_CAP_SIGNAL_MSI
        | KVM_CAP_READONLY_MEM
        | KVM_CAP_IOEVENTFD_ANY_LENGTH => 1,
        KVM_CAP_NR_VCPUS => KVM_DEFAULT_NR_VCPUS,
        KVM_CAP_NR_MEMSLOTS => KVM_MAX_MEMSLOTS,
        KVM_CAP_IRQ_ROUTING => crate::irq_routing::MAX_GSI_ROUTES,
        KVM_CAP_MAX_VCPUS | KVM_CAP_MAX_VCPU_ID => KVM_MAX_VCPUS_SUPPORTED,
        KVM_CAP_NESTED_STATE => KVM_STATE_NESTED_SVM_MAX_SIZE,
        _ => 0,
    }
}

/// Encodes `SUPPORTED_MSRS` indices as little-endian `u32` bytes.
#[must_use]
pub fn encode_msr_index_list() -> Vec<u8> {
    let mut buf = Vec::with_capacity(SUPPORTED_MSRS.len() * 4);
    for &idx in SUPPORTED_MSRS {
        buf.extend_from_slice(&idx.to_le_bytes());
    }
    buf
}

/// Encodes a slice of [`KvmCpuidEntry2`] records into packed wire bytes.
#[must_use]
pub fn encode_cpuid2_entries(entries: &[KvmCpuidEntry2]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(entries.len() * KVM_CPUID_ENTRY2_SIZE);
    for &e in entries {
        buf.extend_from_slice(&e.to_bytes());
    }
    buf
}

/// Decodes packed `kvm_cpuid_entry2` bytes into a vector.
#[must_use]
pub fn decode_cpuid2_entries(raw: &[u8]) -> Vec<KvmCpuidEntry2> {
    let mut entries = Vec::with_capacity(raw.len() / KVM_CPUID_ENTRY2_SIZE);
    for chunk in raw.as_chunks::<KVM_CPUID_ENTRY2_SIZE>().0 {
        entries.push(KvmCpuidEntry2::from_bytes(chunk));
    }
    entries
}

/// Validated `KVM_IOEVENTFD` request payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedIoeventFd {
    /// Datamatch value.
    pub datamatch: u64,
    /// Guest PIO port or MMIO GPA.
    pub addr: u64,
    /// Access width (`0`, `1`, `2`, `4`, or `8`).
    pub len: u32,
    /// Eventfd file descriptor.
    pub raw_fd: i32,
    /// Validated flags bitmask.
    pub flags: u32,
}

/// Parses and validates a 64-byte `struct kvm_ioeventfd` buffer.
pub fn parse_ioeventfd_req(
    buf: &[u8; KVM_IOEVENTFD_SIZE],
) -> Result<ParsedIoeventFd, KvmStateError> {
    let datamatch = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let addr = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let raw_fd = i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    let flags = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    if (flags & !KVM_IOEVENTFD_ALLOWED_FLAGS) != 0
        || !matches!(len, 0 | 1 | 2 | 4 | 8)
        || addr.checked_add(u64::from(len)).is_none()
        || raw_fd < 0
    {
        return Err(KvmStateError::InvalidArg);
    }
    Ok(ParsedIoeventFd {
        datamatch,
        addr,
        len,
        raw_fd,
        flags,
    })
}

/// Validated `KVM_IRQFD` request payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedIrqFd {
    /// Eventfd file descriptor.
    pub raw_fd: i32,
    /// Global System Interrupt number (`< MAX_IRQCHIP_GSI`).
    pub gsi: u32,
    /// Validated flags bitmask.
    pub flags: u32,
    /// Optional resample eventfd file descriptor.
    pub resample_fd: i32,
}

/// Parses and validates a 32-byte `struct kvm_irqfd` buffer allowing GSIs `< max_gsi`.
pub fn parse_irqfd_req_max(
    buf: &[u8; KVM_IRQFD_SIZE],
    max_gsi: usize,
) -> Result<ParsedIrqFd, KvmStateError> {
    let raw_fd = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let gsi = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let resample_fd = i32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if (flags & !KVM_IRQFD_ALLOWED_FLAGS) != 0 || gsi as usize >= max_gsi || raw_fd < 0 {
        return Err(KvmStateError::InvalidArg);
    }
    Ok(ParsedIrqFd {
        raw_fd,
        gsi,
        flags,
        resample_fd,
    })
}

/// Parses and validates a 32-byte `struct kvm_irqfd` buffer.
pub fn parse_irqfd_req(buf: &[u8; KVM_IRQFD_SIZE]) -> Result<ParsedIrqFd, KvmStateError> {
    parse_irqfd_req_max(buf, MAX_IRQCHIP_GSI)
}

/// Validates `KVM_SET_USER_MEMORY_REGION` alignment and size bounds.
#[must_use]
pub const fn is_valid_mem_region_bounds(
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
) -> bool {
    (guest_phys_addr & 0xFFF) == 0
        && (memory_size & 0xFFF) == 0
        && (userspace_addr & 0xFFF) == 0
        && memory_size != 0
        && memory_size <= MAX_KVM_MEM_REGION_BYTES
}

/// Validates a `kvm_nested_state` header for `KVM_SET_NESTED_STATE`.
#[must_use]
pub const fn is_valid_nested_set_header(format: u16, flags: u16, size: u32) -> bool {
    let sz = size as usize;
    format == KVM_STATE_NESTED_FORMAT_SVM
        && (flags & !KVM_STATE_NESTED_ALLOWED_FLAGS) == 0
        && sz >= KVM_STATE_NESTED_HEADER_SIZE
        && sz <= KVM_STATE_NESTED_SVM_MAX_SIZE
        && !((flags & KVM_STATE_NESTED_RUN_PENDING) != 0
            && (flags & KVM_STATE_NESTED_GUEST_MODE) == 0)
}

/// Builds the `kvm_nested_state.flags` bitmask for `KVM_GET_NESTED_STATE`.
#[must_use]
pub const fn build_nested_state_flags(l1_gif: bool, in_guest_mode: bool, run_pending: bool) -> u16 {
    let mut flags = 0u16;
    if l1_gif {
        flags |= KVM_STATE_NESTED_GIF_SET;
    }
    if in_guest_mode {
        flags |= KVM_STATE_NESTED_GUEST_MODE;
    }
    if run_pending {
        flags |= KVM_STATE_NESTED_RUN_PENDING;
    }
    flags
}

/// Unpacked segment attributes matching Linux `struct kvm_segment`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvmSegFields {
    /// Segment base address.
    pub base: u64,
    /// Segment limit.
    pub limit: u32,
    /// Segment selector.
    pub selector: u16,
    /// Descriptor type field.
    pub type_: u8,
    /// Present bit.
    pub present: u8,
    /// Descriptor privilege level.
    pub dpl: u8,
    /// Default operand size / big bit.
    pub db: u8,
    /// Descriptor system bit.
    pub s: u8,
    /// Long mode bit.
    pub l: u8,
    /// Granularity bit.
    pub g: u8,
    /// Available bit.
    pub avl: u8,
    /// Unusable flag.
    pub unusable: u8,
}

/// Converts an AMD VMCB segment descriptor into [`KvmSegFields`].
#[must_use]
pub const fn vmcb_seg_to_fields(seg: VmcbSeg) -> KvmSegFields {
    let a = seg.attrib;
    let present = ((a >> 7) & 1) as u8;
    KvmSegFields {
        base: seg.base,
        limit: seg.limit,
        selector: seg.selector,
        type_: (a & 0xF) as u8,
        present,
        dpl: ((a >> 5) & 0x3) as u8,
        db: ((a >> 10) & 1) as u8,
        s: ((a >> 4) & 1) as u8,
        l: ((a >> 9) & 1) as u8,
        g: ((a >> 11) & 1) as u8,
        avl: ((a >> 8) & 1) as u8,
        unusable: if present == 0 { 1 } else { 0 },
    }
}

/// Converts [`KvmSegFields`] into an AMD VMCB segment descriptor.
#[must_use]
pub const fn fields_to_vmcb_seg(s: KvmSegFields) -> VmcbSeg {
    let present = if s.unusable != 0 { 0 } else { s.present & 1 };
    let attrib = ((s.type_ as u16) & 0xF)
        | (((s.s as u16) & 1) << 4)
        | (((s.dpl as u16) & 0x3) << 5)
        | ((present as u16) << 7)
        | (((s.avl as u16) & 1) << 8)
        | (((s.l as u16) & 1) << 9)
        | (((s.db as u16) & 1) << 10)
        | (((s.g as u16) & 1) << 11);
    VmcbSeg {
        selector: s.selector,
        attrib,
        limit: s.limit,
        base: s.base,
    }
}

/// Encodes `struct kvm_run` and its 256-byte exit payload union into wire bytes.
#[must_use]
pub fn encode_kvm_run(run: &KvmRun, payload: &[u8]) -> [u8; 288] {
    const {
        assert!(core::mem::size_of::<KvmRun>() == 288);
    }
    let mut buf = [0u8; 288];
    buf[0] = run.request_interrupt_window;
    buf[1] = run.immediate_exit;
    buf[8..12].copy_from_slice(&run.exit_reason.to_le_bytes());
    buf[12] = run.ready_for_interrupt_injection;
    buf[13] = run.if_flag;
    buf[14..16].copy_from_slice(&run.flags.to_le_bytes());
    buf[16..24].copy_from_slice(&run.cr8.to_le_bytes());
    buf[24..32].copy_from_slice(&run.apic_base.to_le_bytes());
    let copy_len = payload.len().min(256);
    buf[32..32 + copy_len].copy_from_slice(&payload[..copy_len]);
    buf
}

/// Encodes `kvm_run.io` into a 16-byte little-endian buffer.
#[must_use]
pub fn encode_kvm_run_io(io: &KvmRunIo) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0] = io.direction;
    buf[1] = io.size;
    buf[2..4].copy_from_slice(&io.port.to_le_bytes());
    buf[4..8].copy_from_slice(&io.count.to_le_bytes());
    buf[8..16].copy_from_slice(&io.data_offset.to_le_bytes());
    buf
}

/// Encodes `kvm_run.mmio` into a 24-byte little-endian buffer.
#[must_use]
pub fn encode_kvm_run_mmio(mmio: &KvmRunMmio) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0..8].copy_from_slice(&mmio.phys_addr.to_le_bytes());
    buf[8..16].copy_from_slice(&mmio.data);
    buf[16..20].copy_from_slice(&mmio.len.to_le_bytes());
    buf[20] = mmio.is_write;
    buf
}

/// Copies GPR state from VMCB save area and register array into [`KvmRegs`].
#[must_use]
pub const fn pack_kvm_regs(rax: u64, rsp: u64, rip: u64, rflags: u64, gprs: [u64; 14]) -> KvmRegs {
    KvmRegs {
        rax,
        rbx: gprs[0],
        rcx: gprs[1],
        rdx: gprs[2],
        rsi: gprs[3],
        rdi: gprs[4],
        rsp,
        rbp: gprs[5],
        r8: gprs[6],
        r9: gprs[7],
        r10: gprs[8],
        r11: gprs[9],
        r12: gprs[10],
        r13: gprs[11],
        r14: gprs[12],
        r15: gprs[13],
        rip,
        rflags,
    }
}

/// Initializes a fresh AMD SVM VMCB to x86 real-mode reset state matching Linux KVM.
pub fn init_real_mode_vmcb(vmcb: &mut crate::vmcb::Vmcb, ncr3: u64, iopm_pa: u64, msrpm_pa: u64) {
    use crate::vmcb::{
        EFER_SVME, INTERCEPT_CLGI, INTERCEPT_CPUID, INTERCEPT_HLT, INTERCEPT_IOIO_PROT,
        INTERCEPT_MSR_PROT, INTERCEPT_SHUTDOWN, INTERCEPT_SKINIT, INTERCEPT_STGI, INTERCEPT_VMLOAD,
        INTERCEPT_VMMCALL, INTERCEPT_VMRUN, INTERCEPT_VMSAVE, NP_ENABLE_BIT,
    };
    *vmcb = crate::vmcb::Vmcb::default();
    vmcb.control.guest_asid = 1;
    vmcb.control.tlb_control = 1;
    vmcb.control.intercept_misc1 = INTERCEPT_CPUID
        | INTERCEPT_HLT
        | INTERCEPT_INVLPGA
        | INTERCEPT_SHUTDOWN
        | INTERCEPT_IOIO_PROT
        | INTERCEPT_MSR_PROT
        | INTERCEPT_INTR;
    vmcb.control.intercept_misc2 = INTERCEPT_VMRUN
        | INTERCEPT_VMMCALL
        | INTERCEPT_VMLOAD
        | INTERCEPT_VMSAVE
        | INTERCEPT_STGI
        | INTERCEPT_CLGI
        | INTERCEPT_SKINIT
        | INTERCEPT_XSETBV;
    vmcb.control.iopm_base_pa = iopm_pa;
    vmcb.control.msrpm_base_pa = msrpm_pa;
    vmcb.control.np_enable = NP_ENABLE_BIT;
    vmcb.control.ncr3 = ncr3;

    let data_seg = VmcbSeg {
        selector: 0,
        attrib: 0x0093,
        limit: 0xFFFF,
        base: 0,
    };
    vmcb.save.cs = VmcbSeg {
        selector: 0xF000,
        attrib: 0x009B,
        limit: 0xFFFF,
        base: 0xFFFF_0000,
    };
    vmcb.save.ds = data_seg;
    vmcb.save.es = data_seg;
    vmcb.save.fs = data_seg;
    vmcb.save.gs = data_seg;
    vmcb.save.ss = data_seg;
    vmcb.save.tr = VmcbSeg {
        selector: 0,
        attrib: 0x008B,
        limit: 0xFFFF,
        base: 0,
    };
    vmcb.save.ldtr = VmcbSeg {
        selector: 0,
        attrib: 0x0082,
        limit: 0xFFFF,
        base: 0,
    };
    let table_seg = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: 0xFFFF,
        base: 0,
    };
    vmcb.save.gdtr = table_seg;
    vmcb.save.idtr = table_seg;
    vmcb.save.cr0 = 0x0000_0010;
    vmcb.save.dr6 = 0xFFFF_0FF0;
    vmcb.save.dr7 = 0x0000_0400;
    vmcb.save.efer = EFER_SVME;
    vmcb.save.rflags = 0x2;
    vmcb.save.rip = 0xFFF0;
}

/// Applies the result of a completed userspace `IN` port read to `vmcb.save.rax`.
pub fn apply_pending_io_in(vmcb: &mut crate::vmcb::Vmcb, size: u8, bytes: [u8; 4]) {
    let sz = (size as usize).min(4);
    let val = u64::from(u32::from_le_bytes(bytes));
    let mask = match sz {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => u64::MAX,
    };
    vmcb.save.rax = (vmcb.save.rax & !mask) | (val & mask);
}

/// Advances `vmcb.save.rip` past an intercepted `IOIO` instruction.
pub fn advance_ioio_rip(vmcb: &mut crate::vmcb::Vmcb, next_rip: u64) {
    vmcb.save.rip = if vmcb.control.exit_info2 != 0 {
        vmcb.control.exit_info2
    } else if next_rip > vmcb.save.rip {
        next_rip
    } else {
        vmcb.save.rip.wrapping_add(1)
    };
}

/// Advances `vmcb.save.rip` past an intercepted `HLT` instruction.
pub fn advance_hlt_rip(vmcb: &mut crate::vmcb::Vmcb) {
    let rip = vmcb.save.rip;
    let next = vmcb.control.next_rip;
    vmcb.save.rip = if next > rip {
        next
    } else {
        rip.wrapping_add(1)
    };
}

/// Parses and validates an 8-byte `struct kvm_irq_level` buffer allowing GSIs `< max_gsi`.
pub fn parse_irq_line_req_max(
    buf: &[u8; 8],
    max_gsi: usize,
) -> Result<(usize, bool), KvmStateError> {
    let irq = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let level = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if irq >= max_gsi {
        return Err(KvmStateError::InvalidArg);
    }
    Ok((irq, level != 0))
}

/// Parses and validates an 8-byte `struct kvm_irq_level` buffer `(irq, asserted)`.
pub fn parse_irq_line_req(buf: &[u8; 8]) -> Result<(usize, bool), KvmStateError> {
    parse_irq_line_req_max(buf, MAX_IRQCHIP_GSI)
}

/// Parses and validates the `chip_id` header word of `struct kvm_irqchip`.
pub fn parse_irqchip_id(buf: &[u8; 4]) -> Result<u32, KvmStateError> {
    let chip_id = u32::from_le_bytes(*buf);
    if chip_id > 2 {
        return Err(KvmStateError::InvalidArg);
    }
    Ok(chip_id)
}

/// Validates `struct kvm_pit_config` flags word.
pub fn parse_pit2_flags(buf: &[u8; 4]) -> Result<u32, KvmStateError> {
    let flags = u32::from_le_bytes(*buf);
    if (flags & !KVM_PIT_SPEAKER_DUMMY) != 0 {
        return Err(KvmStateError::InvalidArg);
    }
    Ok(flags)
}

/// Encodes a `KVM_EXIT_IO` payload union into the 256-byte `kvm_run` buffer.
#[must_use]
pub fn encode_io_exit_payload(is_out: bool, size: u8, port: u16) -> [u8; 256] {
    let mut out = [0u8; 256];
    let enc = encode_kvm_run_io(&KvmRunIo {
        direction: if is_out {
            crate::kvm_abi::KVM_EXIT_IO_OUT
        } else {
            crate::kvm_abi::KVM_EXIT_IO_IN
        },
        size,
        port,
        count: 1,
        data_offset: KVM_IO_DATA_OFFSET as u64,
    });
    out[..enc.len()].copy_from_slice(&enc);
    out
}

/// Encodes a `KVM_EXIT_MMIO` payload union into the 256-byte `kvm_run` buffer.
#[must_use]
pub fn encode_mmio_exit_payload(gpa: u64, is_write: bool) -> [u8; 256] {
    let mut out = [0u8; 256];
    let mut mmio = KvmRunMmio::default();
    mmio.phys_addr = gpa;
    mmio.len = 4;
    mmio.is_write = u8::from(is_write);
    let enc = encode_kvm_run_mmio(&mmio);
    out[..enc.len()].copy_from_slice(&enc);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msr_batch_get_set_and_guards() {
        let mut msrs = GuestMsrState::default();
        let mut apic = 0xFEE0_0900;
        let mut gpat = 0x0007_0406_0007_0406;
        let mut efer = 0x500;
        let mut vmcb_efer = 0x1500;
        let mut raw = [0u8; KVM_MSR_ENTRY_SIZE * 2];
        raw[0..4].copy_from_slice(&MSR_IA32_EFER.to_le_bytes());
        raw[8..16].copy_from_slice(&0xD01u64.to_le_bytes());
        raw[16..20].copy_from_slice(&MSR_VM_HSAVE_PA.to_le_bytes());
        raw[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
        assert_eq!(
            set_msrs_batch(
                &raw,
                &mut msrs,
                &mut apic,
                &mut gpat,
                &mut efer,
                &mut vmcb_efer
            ),
            Ok(2)
        );
        assert_eq!(efer, 0xD01);
        assert_eq!(msrs.vm_hsave_pa, 0x2000);

        raw[24..32].copy_from_slice(&0x2001u64.to_le_bytes());
        assert!(
            set_msrs_batch(
                &raw,
                &mut msrs,
                &mut apic,
                &mut gpat,
                &mut efer,
                &mut vmcb_efer
            )
            .is_err()
        );

        let mut get_buf = [0u8; KVM_MSR_ENTRY_SIZE];
        get_buf[0..4].copy_from_slice(&MSR_IA32_EFER.to_le_bytes());
        assert_eq!(get_msrs_batch(&mut get_buf, &msrs, apic, gpat, efer), Ok(1));
        assert_eq!(
            u64::from_le_bytes(get_buf[8..16].try_into().unwrap()),
            0xD01
        );
    }

    #[test]
    fn seg_roundtrip_and_req_validators() {
        let seg = VmcbSeg {
            selector: 0x08,
            attrib: 0x029B,
            limit: 0xFFFF_FFFF,
            base: 0,
        };
        let fields = vmcb_seg_to_fields(seg);
        assert_eq!(fields_to_vmcb_seg(fields), seg);
        assert_eq!(check_kvm_extension(KVM_CAP_IRQCHIP), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_MP_STATE), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_NR_VCPUS), KVM_DEFAULT_NR_VCPUS);
        assert_eq!(
            check_kvm_extension(KVM_CAP_MAX_VCPUS),
            KVM_MAX_VCPUS_SUPPORTED
        );
        assert_eq!(
            check_kvm_extension(KVM_CAP_MAX_VCPU_ID),
            KVM_MAX_VCPUS_SUPPORTED
        );
        assert_eq!(check_kvm_extension(KVM_CAP_NR_MEMSLOTS), KVM_MAX_MEMSLOTS);
        assert_eq!(
            check_kvm_extension(KVM_CAP_IRQ_ROUTING),
            crate::irq_routing::MAX_GSI_ROUTES
        );
        assert_eq!(check_kvm_extension(KVM_CAP_DESTROY_MEMORY_REGION_WORKS), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_JOIN_MEMORY_REGIONS_WORKS), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_SET_TSS_ADDR), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_SET_IDENTITY_MAP_ADDR), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_ADJUST_CLOCK), 1);
        assert_eq!(KVM_CAP_INTERNAL_ERROR_DATA, 40);
        assert_eq!(check_kvm_extension(KVM_CAP_INTERNAL_ERROR_DATA), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_VCPU_EVENTS), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_DEBUGREGS), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_XSAVE), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_SIGNAL_MSI), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_READONLY_MEM), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_IOEVENTFD_ANY_LENGTH), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_HLT), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_USER_NMI), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_NOP_IO_DELAY), 1);
        assert_eq!(check_kvm_extension(KVM_CAP_IRQFD_RESAMPLE), 0);
        assert_eq!(check_kvm_extension(KVM_CAP_IMMEDIATE_EXIT), 0);
        assert_eq!(check_kvm_extension(KVM_CAP_SYNC_MMU), 0);
        let mut ioev = [0u8; KVM_IOEVENTFD_SIZE];
        ioev[8..16].copy_from_slice(&0xD000_0050u64.to_le_bytes());
        ioev[20..24].copy_from_slice(&3i32.to_le_bytes());
        assert_eq!(parse_ioeventfd_req(&ioev).unwrap().len, 0);
        let mut irqfd_msi = [0u8; KVM_IRQFD_SIZE];
        irqfd_msi[0..4].copy_from_slice(&4i32.to_le_bytes());
        irqfd_msi[4..8].copy_from_slice(&24u32.to_le_bytes());
        assert!(parse_irqfd_req(&irqfd_msi).is_err());
        assert_eq!(
            parse_irqfd_req_max(&irqfd_msi, crate::irq_routing::MAX_GSI_ROUTES)
                .unwrap()
                .gsi,
            24
        );
        let mut irql_msi = [0u8; 8];
        irql_msi[0..4].copy_from_slice(&24u32.to_le_bytes());
        irql_msi[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_irq_line_req(&irql_msi).is_err());
        assert_eq!(
            parse_irq_line_req_max(&irql_msi, crate::irq_routing::MAX_GSI_ROUTES),
            Ok((24, true))
        );
        assert_eq!(encode_nmi_event_inj(), (1u64 << 31) | (2u64 << 8));
        assert_eq!(arm_vintr_ctl(0x0000_0005, 0x42), 0x0000_0042_0000_0105);
        assert_eq!(KVM_CAP_MP_STATE, 14);
        assert_eq!(KVM_GET_MP_STATE, 0x8004_AE98);
        assert_eq!(KVM_SET_MP_STATE, 0x4004_AE99);
        assert_eq!(KVM_NMI, 0xAE9A);
        assert_eq!(KVM_DEFAULT_NR_VCPUS, 8);
        assert_eq!(KVM_MAX_VCPUS_SUPPORTED, 64);
        assert_eq!(
            check_kvm_extension(KVM_CAP_NESTED_STATE),
            KVM_STATE_NESTED_SVM_MAX_SIZE
        );
        assert!(is_valid_mem_region_bounds(0x1000, 0x2000, 0x4000));
        assert!(!is_valid_mem_region_bounds(0x1001, 0x2000, 0x4000));
        assert!(!is_valid_nested_set_header(
            KVM_STATE_NESTED_FORMAT_SVM,
            KVM_STATE_NESTED_RUN_PENDING,
            KVM_STATE_NESTED_HEADER_SIZE as u32
        ));
    }
}
