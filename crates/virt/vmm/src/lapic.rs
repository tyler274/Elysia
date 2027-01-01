//! Pure-safe `#![no_std]` Local APIC (`xAPIC` MMIO / `x2APIC` MSR) model,
//! 1024-byte `struct kvm_lapic_state` codec, 256-bit `IRR`/`ISR` priority
//! engine, `KvmMpState` (`INIT`/`SIPI` AMD SVM VMCB transitions), and IPI router.

#![forbid(unsafe_code)]

use crate::vmcb::{EFER_SVME, VmcbSaveStateArea, VmcbSeg};

/// Exact byte length of Linux `struct kvm_lapic_state`.
pub const LAPIC_STATE_SIZE: usize = 1024;
/// Default xAPIC MMIO base GPA (`0xFEE0_0000`).
pub const XAPIC_BASE_ADDR: u64 = 0xFEE0_0000;
/// Size of the xAPIC MMIO window (4 KiB).
pub const XAPIC_MMIO_SIZE: u64 = 0x1000;
/// First x2APIC architectural MSR (`IA32_X2APIC_APICID`).
pub const X2APIC_MSR_BASE: u32 = 0x800;
/// Last x2APIC architectural MSR (`IA32_X2APIC_SELF_IPI`).
pub const X2APIC_MSR_END: u32 = 0x83F;
/// x2APIC `ICR` MSR (`0x830`, 64-bit combined low/high write).
pub const X2APIC_MSR_ICR: u32 = 0x830;
/// x2APIC `SELF_IPI` MSR (`0x83F`).
pub const X2APIC_MSR_SELF_IPI: u32 = 0x83F;

/// `APIC_ID` register offset (`0x020`).
pub const APIC_REG_ID: usize = 0x020;
/// `APIC_LVR` (Local APIC Version) register offset (`0x030`).
pub const APIC_REG_LVR: usize = 0x030;
/// `APIC_TPR` (Task Priority) register offset (`0x080`).
pub const APIC_REG_TPR: usize = 0x080;
/// `APIC_PPR` (Processor Priority) register offset (`0x0A0`).
pub const APIC_REG_PPR: usize = 0x0A0;
/// `APIC_EOI` (End of Interrupt) register offset (`0x0B0`).
pub const APIC_REG_EOI: usize = 0x0B0;
/// `APIC_LDR` (Logical Destination) register offset (`0x0D0`).
pub const APIC_REG_LDR: usize = 0x0D0;
/// `APIC_DFR` (Destination Format) register offset (`0x0E0`).
pub const APIC_REG_DFR: usize = 0x0E0;
/// `APIC_SPIV` (Spurious Interrupt Vector) register offset (`0x0F0`).
pub const APIC_REG_SPIV: usize = 0x0F0;
/// First `APIC_ISR` word offset (`0x100..=0x170`, 16-byte stride).
pub const APIC_REG_ISR_BASE: usize = 0x100;
/// First `APIC_TMR` word offset (`0x180..=0x1F0`, 16-byte stride).
pub const APIC_REG_TMR_BASE: usize = 0x180;
/// First `APIC_IRR` word offset (`0x200..=0x270`, 16-byte stride).
pub const APIC_REG_IRR_BASE: usize = 0x200;
/// `APIC_ESR` (Error Status) register offset (`0x280`).
pub const APIC_REG_ESR: usize = 0x280;
/// `APIC_ICR` low register offset (`0x300`).
pub const APIC_REG_ICR: usize = 0x300;
/// `APIC_ICR2` high register offset (`0x310`).
pub const APIC_REG_ICR2: usize = 0x310;
/// `APIC_LVTT` (LVT Timer) register offset (`0x320`).
pub const APIC_REG_LVTT: usize = 0x320;
/// `APIC_LVTTHMR` (LVT Thermal Monitor) register offset (`0x330`).
pub const APIC_REG_LVTTHMR: usize = 0x330;
/// `APIC_LVTPC` (LVT Performance Counter) register offset (`0x340`).
pub const APIC_REG_LVTPC: usize = 0x340;
/// `APIC_LVT0` (LVT LINT0) register offset (`0x350`).
pub const APIC_REG_LVT0: usize = 0x350;
/// `APIC_LVT1` (LVT LINT1) register offset (`0x360`).
pub const APIC_REG_LVT1: usize = 0x360;
/// `APIC_LVTERR` (LVT Error) register offset (`0x370`).
pub const APIC_REG_LVTERR: usize = 0x370;
/// `APIC_TMICT` (Timer Initial Count) register offset (`0x380`).
pub const APIC_REG_TMICT: usize = 0x380;
/// `APIC_TMCCT` (Timer Current Count) register offset (`0x390`).
pub const APIC_REG_TMCCT: usize = 0x390;
/// `APIC_TDCR` (Timer Divide Configuration) register offset (`0x3E0`).
pub const APIC_REG_TDCR: usize = 0x3E0;

/// Default Local APIC version register value (integrated APIC `0x14`, 6 LVT entries).
pub const LAPIC_DEFAULT_LVR: u32 = 0x0005_0014;
/// Default `APIC_DFR` value (flat logical mode).
pub const LAPIC_DEFAULT_DFR: u32 = 0xFFFF_FFFF;
/// Default `APIC_SPIV` value (software-disabled, spurious vector `0xFF`).
pub const LAPIC_DEFAULT_SPIV: u32 = 0x0000_00FF;
/// Default masked LVT entry value.
pub const LAPIC_LVT_MASKED: u32 = 0x0001_0000;
/// Real-mode `CR0` value written on `INIT`/`SIPI` (`ET | NE`).
pub const SIPI_CR0_VALUE: u64 = 0x30;
/// Default `RFLAGS` value after `INIT`/`SIPI` (bit 1 reserved set).
pub const SIPI_RFLAGS_VALUE: u64 = 0x2;
/// Real-mode `CS` segment attributes (`P=1, S=1, Type=0xB` execute/read/accessed).
pub const REAL_MODE_CS_ATTRIB: u16 = 0x009B;
/// Real-mode `CS` segment limit (64 KiB).
pub const REAL_MODE_CS_LIMIT: u32 = 0xFFFF;
/// Real-mode data segment attributes (`P=1, S=1, Type=0x3` read/write/accessed).
pub const REAL_MODE_DS_ATTRIB: u16 = 0x0093;
/// `KVM_MP_STATE_RUNNABLE` (`0`).
pub const KVM_MP_STATE_RUNNABLE_VAL: u32 = 0;
/// `KVM_MP_STATE_UNINITIALIZED` (`1`).
pub const KVM_MP_STATE_UNINITIALIZED_VAL: u32 = 1;
/// `KVM_MP_STATE_INIT_RECEIVED` (`2`).
pub const KVM_MP_STATE_INIT_RECEIVED_VAL: u32 = 2;
/// `KVM_MP_STATE_HALTED` (`3`).
pub const KVM_MP_STATE_HALTED_VAL: u32 = 3;
/// `KVM_MP_STATE_SIPI_RECEIVED` (`4`).
pub const KVM_MP_STATE_SIPI_RECEIVED_VAL: u32 = 4;

/// Maximum number of target vCPUs supported by the bounded router helper.
pub const MAX_ROUTE_TARGETS: usize = 64;

/// Linux `KVM_MP_STATE_*` values for SMP vCPU lifecycle transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KvmMpState {
    /// vCPU is actively executing or eligible to run.
    Runnable = KVM_MP_STATE_RUNNABLE_VAL,
    /// AP is awaiting `INIT`/`SIPI` before first execution.
    Uninitialized = KVM_MP_STATE_UNINITIALIZED_VAL,
    /// AP received `INIT` and is awaiting `SIPI`.
    InitReceived = KVM_MP_STATE_INIT_RECEIVED_VAL,
    /// vCPU executed `HLT` and waits for an interrupt or `INIT`/`NMI`.
    Halted = KVM_MP_STATE_HALTED_VAL,
    /// AP received `SIPI` (transient state before `Runnable`).
    SipiReceived = KVM_MP_STATE_SIPI_RECEIVED_VAL,
}

impl KvmMpState {
    /// Decodes a raw `u32` `kvm_mp_state.mp_state` value.
    #[must_use]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            KVM_MP_STATE_RUNNABLE_VAL => Some(Self::Runnable),
            KVM_MP_STATE_UNINITIALIZED_VAL => Some(Self::Uninitialized),
            KVM_MP_STATE_INIT_RECEIVED_VAL => Some(Self::InitReceived),
            KVM_MP_STATE_HALTED_VAL => Some(Self::Halted),
            KVM_MP_STATE_SIPI_RECEIVED_VAL => Some(Self::SipiReceived),
            _ => None,
        }
    }
}

/// APIC IPI delivery mode (`ICR[10:8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IpiDeliveryMode {
    /// Fixed vector delivery (`0b000`).
    Fixed = 0,
    /// Lowest-priority single-target delivery (`0b001`).
    LowestPriority = 1,
    /// System Management Interrupt (`0b010`).
    Smi = 2,
    /// Non-Maskable Interrupt (`0b100`).
    Nmi = 4,
    /// `INIT` signal (`0b101`).
    Init = 5,
    /// Start-Up IPI (`0b110`).
    StartUp = 6,
}

impl IpiDeliveryMode {
    /// Decodes bits `[10:8]` of `ICR`.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        match (bits >> 8) & 0x7 {
            0 => Some(Self::Fixed),
            1 => Some(Self::LowestPriority),
            2 => Some(Self::Smi),
            4 => Some(Self::Nmi),
            5 => Some(Self::Init),
            6 => Some(Self::StartUp),
            _ => None,
        }
    }
}

/// APIC destination addressing mode (`ICR[11]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IpiDestMode {
    /// Physical APIC ID matching (`0`).
    Physical = 0,
    /// Logical destination matching via `LDR`/`DFR` (`1`).
    Logical = 1,
}

/// APIC destination shorthand (`ICR[19:18]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IpiDestShorthand {
    /// Use explicit destination field (`0b00`).
    NoShorthand = 0,
    /// Deliver to the sending vCPU only (`0b01`).
    Self_ = 1,
    /// Deliver to all vCPUs including sender (`0b10`).
    AllIncludingSelf = 2,
    /// Deliver to all vCPUs excluding sender (`0b11`).
    AllExcludingSelf = 3,
}

impl IpiDestShorthand {
    /// Decodes bits `[19:18]` of `ICR`.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        match (bits >> 18) & 0x3 {
            1 => Self::Self_,
            2 => Self::AllIncludingSelf,
            3 => Self::AllExcludingSelf,
            _ => Self::NoShorthand,
        }
    }
}

/// Decoded inter-processor interrupt command emitted on `ICR` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpiRequest {
    /// Interrupt vector (`ICR[7:0]`).
    pub vector: u8,
    /// Delivery mode (`ICR[10:8]`).
    pub delivery_mode: IpiDeliveryMode,
    /// Physical or logical destination mode (`ICR[11]`).
    pub dest_mode: IpiDestMode,
    /// Destination shorthand (`ICR[19:18]`).
    pub shorthand: IpiDestShorthand,
    /// Assert level bit (`ICR[14]`).
    pub level: bool,
    /// Level-triggered bit (`ICR[15]`).
    pub trigger_level: bool,
    /// Target APIC ID or logical mask (`ICR2[31:24]` in xAPIC, full 32-bit in x2APIC).
    pub dest: u32,
    /// Whether the request originated from an x2APIC MSR write.
    pub is_x2apic: bool,
}

impl IpiRequest {
    /// Decodes a 32-bit `ICR` low word paired with a destination value.
    #[must_use]
    pub const fn decode(icr_low: u32, dest: u32, is_x2apic: bool) -> Option<Self> {
        let delivery_mode = match IpiDeliveryMode::from_bits(icr_low) {
            Some(m) => m,
            None => return None,
        };
        let dest_mode = if (icr_low & (1 << 11)) != 0 {
            IpiDestMode::Logical
        } else {
            IpiDestMode::Physical
        };
        Some(Self {
            vector: (icr_low & 0xFF) as u8,
            delivery_mode,
            dest_mode,
            shorthand: IpiDestShorthand::from_bits(icr_low),
            level: (icr_low & (1 << 14)) != 0,
            trigger_level: (icr_low & (1 << 15)) != 0,
            dest,
            is_x2apic,
        })
    }
}

/// Side effect returned by Local APIC register/MSR writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LapicWriteAction {
    /// Register updated locally with no external side effect.
    None,
    /// Dispatch an IPI to the routed target vCPU(s).
    SendIpi(IpiRequest),
    /// Completed End-of-Interrupt for the highest in-service `vector`.
    Eoi {
        /// Cleared `ISR` vector.
        vector: u8,
    },
    /// Deliver a self-IPI (`IA32_X2APIC_SELF_IPI`).
    SelfIpi {
        /// Vector to inject into the sending vCPU's `IRR`.
        vector: u8,
    },
}

/// Per-vCPU routing descriptor consumed by [`route_ipi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LapicRouteEntry {
    /// Hypervisor vCPU index.
    pub vcpu_id: u32,
    /// Architectural APIC ID (full 32-bit for x2APIC, low byte for xAPIC).
    pub apic_id: u32,
    /// Current `APIC_LDR` register value.
    pub ldr: u32,
    /// Current `APIC_DFR` register value.
    pub dfr: u32,
}

/// Computes `PPR` from `TPR` and the highest in-service vector `ISRV` (`0` if none).
///
/// Per Intel SDM Vol. 3A section 10.8.3.1: if `TPR[7:4] >= ISRV[7:4]`,
/// `PPR = TPR[7:0]`; otherwise `PPR = ISRV[7:4] << 4`.
#[must_use]
pub const fn compute_ppr(tpr: u32, isrv: u8) -> u32 {
    let tpr_byte = tpr & 0xFF;
    let tpr_class = tpr_byte & 0xF0;
    let isr_class = (isrv as u32) & 0xF0;
    if tpr_class >= isr_class {
        tpr_byte
    } else {
        isr_class
    }
}

/// Returns the highest set vector (`0..=255`) in an 8-word APIC bitmap (`IRR`/`ISR`).
#[must_use]
pub const fn highest_vector(words: &[u32; 8]) -> Option<u8> {
    let mut idx = 8usize;
    while idx > 0 {
        idx -= 1;
        let w = words[idx];
        if w != 0 {
            let bit = 31 - w.leading_zeros();
            return Some(((idx as u32) * 32 + bit) as u8);
        }
    }
    None
}

/// Returns `true` if `vector` may be delivered given processor priority `ppr`.
#[must_use]
pub const fn can_deliver_vector(vector: u8, ppr: u32) -> bool {
    let vec_class = (vector as u32) & 0xF0;
    let ppr_class = ppr & 0xF0;
    vec_class > ppr_class
}

/// Applies architectural `INIT` reset state to an AMD SVM `VmcbSaveStateArea`,
/// preserving `EFER.SVME` so the `VMCB` stays valid for `VMRUN`.
pub fn apply_init_reset(save: &mut VmcbSaveStateArea) {
    save.cs = VmcbSeg {
        selector: 0xF000,
        attrib: REAL_MODE_CS_ATTRIB,
        limit: REAL_MODE_CS_LIMIT,
        base: 0xFFFF_0000,
    };
    let data_seg = VmcbSeg {
        selector: 0,
        attrib: REAL_MODE_DS_ATTRIB,
        limit: REAL_MODE_CS_LIMIT,
        base: 0,
    };
    save.ds = data_seg;
    save.es = data_seg;
    save.fs = data_seg;
    save.gs = data_seg;
    save.ss = data_seg;
    save.gdtr = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: REAL_MODE_CS_LIMIT,
        base: 0,
    };
    save.idtr = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: REAL_MODE_CS_LIMIT,
        base: 0,
    };
    save.ldtr = VmcbSeg {
        selector: 0,
        attrib: 0x0082,
        limit: REAL_MODE_CS_LIMIT,
        base: 0,
    };
    save.tr = VmcbSeg {
        selector: 0,
        attrib: 0x008B,
        limit: REAL_MODE_CS_LIMIT,
        base: 0,
    };
    save.cpl = 0;
    save.efer = EFER_SVME;
    save.cr0 = SIPI_CR0_VALUE;
    save.cr2 = 0;
    save.cr3 = 0;
    save.cr4 = 0;
    save.dr6 = 0xFFFF_0FF0;
    save.dr7 = 0x0000_0400;
    save.rflags = SIPI_RFLAGS_VALUE;
    save.rip = 0xFFF0;
    save.rsp = 0;
    save.rax = 0;
}

/// Applies `SIPI` startup state to an AP in [`KvmMpState::InitReceived`].
///
/// Ignores `SIPI` when `mp_state` is not `InitReceived`, returning `false`
/// without mutating either `mp_state` or `save`.
pub fn apply_sipi_startup(
    mp_state: &mut KvmMpState,
    save: &mut VmcbSaveStateArea,
    vector: u8,
) -> bool {
    if *mp_state != KvmMpState::InitReceived {
        return false;
    }
    save.cs.selector = (vector as u16) << 8;
    save.cs.base = (vector as u64) << 12;
    save.cs.limit = REAL_MODE_CS_LIMIT;
    save.cs.attrib = REAL_MODE_CS_ATTRIB;
    save.rip = 0;
    save.rflags = SIPI_RFLAGS_VALUE;
    save.cr0 = SIPI_CR0_VALUE;
    *mp_state = KvmMpState::Runnable;
    true
}

/// Returns `true` if `entry` matches a non-shorthand `req` destination.
#[must_use]
pub const fn matches_ipi_dest(req: IpiRequest, entry: LapicRouteEntry) -> bool {
    match req.dest_mode {
        IpiDestMode::Physical => {
            if req.is_x2apic {
                req.dest == u32::MAX || entry.apic_id == req.dest
            } else {
                let target = req.dest & 0xFF;
                target == 0xFF || (entry.apic_id & 0xFF) == target
            }
        }
        IpiDestMode::Logical => {
            if req.is_x2apic {
                let req_cluster = req.dest >> 16;
                let req_mask = req.dest & 0xFFFF;
                let ent_cluster = entry.ldr >> 16;
                let ent_mask = entry.ldr & 0xFFFF;
                req_cluster == ent_cluster && (req_mask & ent_mask) != 0
            } else {
                let format = entry.dfr >> 28;
                let ent_id = entry.ldr >> 24;
                let req_id = req.dest & 0xFF;
                if format == 0xF {
                    (ent_id & req_id) != 0
                } else if format == 0x0 {
                    (ent_id >> 4) == (req_id >> 4) && (ent_id & req_id & 0x0F) != 0
                } else {
                    false
                }
            }
        }
    }
}

/// Routes an [`IpiRequest`] to target vCPU IDs stored in `out`, returning the count.
///
/// Handles all four destination shorthands, physical and logical (flat/cluster)
/// addressing, and `INIT` level de-assert suppression. For `LowestPriority`,
/// emits at most one matching target deterministically.
pub fn route_ipi(
    sender_vcpu: u32,
    req: IpiRequest,
    targets: &[LapicRouteEntry],
    out: &mut [u32],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    // INIT level de-assert is a no-op on integrated xAPIC/x2APIC.
    if matches!(req.delivery_mode, IpiDeliveryMode::Init) && req.trigger_level && !req.level {
        return 0;
    }
    let single_target = matches!(req.delivery_mode, IpiDeliveryMode::LowestPriority);
    let mut count = 0usize;
    for entry in targets {
        let matched = match req.shorthand {
            IpiDestShorthand::Self_ => entry.vcpu_id == sender_vcpu,
            IpiDestShorthand::AllIncludingSelf => true,
            IpiDestShorthand::AllExcludingSelf => entry.vcpu_id != sender_vcpu,
            IpiDestShorthand::NoShorthand => matches_ipi_dest(req, *entry),
        };
        if !matched {
            continue;
        }
        if count >= out.len() {
            break;
        }
        out[count] = entry.vcpu_id;
        count += 1;
        if single_target {
            break;
        }
    }
    count
}

/// Returns `true` when `IA32_APIC_BASE` has both APIC enable (bit 11) and x2APIC
/// mode (bit 10) set.
#[must_use]
pub const fn is_x2apic_enabled(apic_base: u64) -> bool {
    const APIC_BASE_MASK: u64 = (1 << 11) | (1 << 10);
    (apic_base & APIC_BASE_MASK) == APIC_BASE_MASK
}

/// Returns the register offset inside the 4 KiB xAPIC MMIO page when `gpa` falls
/// within `[XAPIC_BASE_ADDR, XAPIC_BASE_ADDR + XAPIC_MMIO_SIZE)`.
#[must_use]
pub const fn xapic_mmio_offset(gpa: u64) -> Option<usize> {
    if gpa >= XAPIC_BASE_ADDR && gpa < XAPIC_BASE_ADDR + XAPIC_MMIO_SIZE {
        Some((gpa - XAPIC_BASE_ADDR) as usize)
    } else {
        None
    }
}

/// Returns `true` when `msr` lies in the architectural x2APIC MSR range
/// `0x800..=0x83F`.
#[must_use]
pub const fn is_x2apic_msr(msr: u32) -> bool {
    msr >= X2APIC_MSR_BASE && msr <= X2APIC_MSR_END
}

/// Software-emulated Local APIC backed directly by a 1024-byte `kvm_lapic_state` image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalApic {
    regs: [u8; LAPIC_STATE_SIZE],
    x2apic_id: u32,
}

impl Default for LocalApic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl LocalApic {
    /// Creates a reset Local APIC assigned to `apic_id`.
    #[must_use]
    pub const fn new(apic_id: u32) -> Self {
        let mut apic = Self {
            regs: [0u8; LAPIC_STATE_SIZE],
            x2apic_id: apic_id,
        };
        apic.write_raw_const(APIC_REG_ID, (apic_id & 0xFF) << 24);
        apic.write_raw_const(APIC_REG_LVR, LAPIC_DEFAULT_LVR);
        apic.write_raw_const(APIC_REG_DFR, LAPIC_DEFAULT_DFR);
        apic.write_raw_const(APIC_REG_SPIV, LAPIC_DEFAULT_SPIV);
        apic.write_raw_const(APIC_REG_LVTT, LAPIC_LVT_MASKED);
        apic.write_raw_const(APIC_REG_LVTTHMR, LAPIC_LVT_MASKED);
        apic.write_raw_const(APIC_REG_LVTPC, LAPIC_LVT_MASKED);
        apic.write_raw_const(APIC_REG_LVT0, LAPIC_LVT_MASKED);
        apic.write_raw_const(APIC_REG_LVT1, LAPIC_LVT_MASKED);
        apic.write_raw_const(APIC_REG_LVTERR, LAPIC_LVT_MASKED);
        apic
    }

    const fn write_raw_const(&mut self, offset: usize, val: u32) {
        let bytes = val.to_le_bytes();
        self.regs[offset] = bytes[0];
        self.regs[offset + 1] = bytes[1];
        self.regs[offset + 2] = bytes[2];
        self.regs[offset + 3] = bytes[3];
    }

    /// Reads a 32-bit little-endian register slot if `offset` is aligned in bounds.
    #[must_use]
    pub const fn read_reg(&self, offset: usize) -> u32 {
        if offset + 4 > LAPIC_STATE_SIZE || (offset & 0x3) != 0 {
            return 0;
        }
        u32::from_le_bytes([
            self.regs[offset],
            self.regs[offset + 1],
            self.regs[offset + 2],
            self.regs[offset + 3],
        ])
    }

    fn write_reg(&mut self, offset: usize, val: u32) {
        if offset + 4 > LAPIC_STATE_SIZE || (offset & 0x3) != 0 {
            return;
        }
        self.regs[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
    }

    /// Returns the full 32-bit APIC ID.
    #[must_use]
    pub const fn apic_id(&self) -> u32 {
        self.x2apic_id
    }

    /// Exports the exact 1024-byte `struct kvm_lapic_state` image (with refreshed `PPR`).
    #[must_use]
    pub fn to_kvm_lapic_bytes(&self) -> [u8; LAPIC_STATE_SIZE] {
        let mut out = self.regs;
        out[APIC_REG_PPR..APIC_REG_PPR + 4].copy_from_slice(&self.ppr().to_le_bytes());
        out
    }

    /// Restores a [`LocalApic`] losslessly from a 1024-byte `struct kvm_lapic_state`.
    #[must_use]
    pub fn from_kvm_lapic_bytes(bytes: &[u8; LAPIC_STATE_SIZE]) -> Self {
        let id = u32::from_le_bytes([
            bytes[APIC_REG_ID],
            bytes[APIC_REG_ID + 1],
            bytes[APIC_REG_ID + 2],
            bytes[APIC_REG_ID + 3],
        ]) >> 24;
        Self {
            regs: *bytes,
            x2apic_id: id,
        }
    }

    /// Restores a [`LocalApic`] losslessly from a 1024-byte `struct kvm_lapic_state`
    /// using an explicit full 32-bit x2APIC ID (preserving IDs `> 255` across restore).
    #[must_use]
    pub fn from_kvm_lapic_bytes_with_id(bytes: &[u8; LAPIC_STATE_SIZE], apic_id: u32) -> Self {
        Self {
            regs: *bytes,
            x2apic_id: apic_id,
        }
    }

    /// Reads the 8-word 256-bit `IRR` bitmap.
    #[must_use]
    pub fn irr_words(&self) -> [u32; 8] {
        let mut out = [0u32; 8];
        for (i, word) in out.iter_mut().enumerate() {
            *word = self.read_reg(APIC_REG_IRR_BASE + i * 16);
        }
        out
    }

    /// Reads the 8-word 256-bit `ISR` bitmap.
    #[must_use]
    pub fn isr_words(&self) -> [u32; 8] {
        let mut out = [0u32; 8];
        for (i, word) in out.iter_mut().enumerate() {
            *word = self.read_reg(APIC_REG_ISR_BASE + i * 16);
        }
        out
    }

    /// Returns the highest pending vector in `IRR`, if any.
    #[must_use]
    pub fn highest_irr(&self) -> Option<u8> {
        highest_vector(&self.irr_words())
    }

    /// Returns the highest in-service vector in `ISR`, if any.
    #[must_use]
    pub fn highest_isr(&self) -> Option<u8> {
        highest_vector(&self.isr_words())
    }

    /// Computes the current Processor Priority Register (`PPR`).
    #[must_use]
    pub fn ppr(&self) -> u32 {
        let tpr = self.read_reg(APIC_REG_TPR);
        let isrv = self.highest_isr().unwrap_or(0);
        compute_ppr(tpr, isrv)
    }

    fn refresh_ppr(&mut self) {
        let ppr = self.ppr();
        self.write_reg(APIC_REG_PPR, ppr);
    }

    /// Sets `vector` pending in `IRR`.
    pub fn accept_vector(&mut self, vector: u8) {
        let off = APIC_REG_IRR_BASE + ((vector as usize) / 32) * 16;
        let bit = 1u32 << (vector % 32);
        let next = self.read_reg(off) | bit;
        self.write_reg(off, next);
    }

    /// Pops the highest deliverable vector from `IRR` into `ISR` if above `PPR`.
    pub fn pop_deliverable_vector(&mut self) -> Option<u8> {
        let vec = self.highest_irr()?;
        if !can_deliver_vector(vec, self.ppr()) {
            return None;
        }
        let word_idx = (vec as usize) / 32;
        let bit = 1u32 << (vec % 32);
        let irr_off = APIC_REG_IRR_BASE + word_idx * 16;
        let isr_off = APIC_REG_ISR_BASE + word_idx * 16;
        self.write_reg(irr_off, self.read_reg(irr_off) & !bit);
        self.write_reg(isr_off, self.read_reg(isr_off) | bit);
        self.refresh_ppr();
        Some(vec)
    }

    /// Clears the highest in-service vector from `ISR` and refreshes `PPR`.
    pub fn eoi(&mut self) -> Option<u8> {
        let vec = self.highest_isr()?;
        let word_idx = (vec as usize) / 32;
        let bit = 1u32 << (vec % 32);
        let isr_off = APIC_REG_ISR_BASE + word_idx * 16;
        self.write_reg(isr_off, self.read_reg(isr_off) & !bit);
        self.refresh_ppr();
        Some(vec)
    }

    /// Reads a 32-bit xAPIC MMIO register at `offset` within `0x000..0x1000`.
    #[must_use]
    pub fn read_mmio(&self, offset: usize) -> u32 {
        match offset {
            APIC_REG_PPR => self.ppr(),
            APIC_REG_EOI => 0,
            _ => self.read_reg(offset),
        }
    }

    /// Writes a 32-bit xAPIC MMIO register at `offset` within `0x000..0x1000`.
    pub fn write_mmio(&mut self, offset: usize, val: u32) -> LapicWriteAction {
        match offset {
            APIC_REG_ID => {
                self.x2apic_id = val >> 24;
                self.write_reg(APIC_REG_ID, val & 0xFF00_0000);
                LapicWriteAction::None
            }
            APIC_REG_LVR | APIC_REG_PPR | APIC_REG_ISR_BASE..=0x270 | APIC_REG_TMCCT => {
                LapicWriteAction::None
            }
            APIC_REG_TPR => {
                self.write_reg(APIC_REG_TPR, val & 0xFF);
                self.refresh_ppr();
                LapicWriteAction::None
            }
            APIC_REG_EOI => match self.eoi() {
                Some(vector) => LapicWriteAction::Eoi { vector },
                None => LapicWriteAction::None,
            },
            APIC_REG_DFR => {
                self.write_reg(APIC_REG_DFR, val | 0x0FFF_FFFF);
                LapicWriteAction::None
            }
            APIC_REG_SPIV => {
                self.write_reg(APIC_REG_SPIV, val & 0x13FF);
                LapicWriteAction::None
            }
            APIC_REG_ESR => {
                self.write_reg(APIC_REG_ESR, 0);
                LapicWriteAction::None
            }
            APIC_REG_ICR => {
                // Delivery status bit (12) clears immediately in synchronous routing.
                let low = val & !(1 << 12);
                self.write_reg(APIC_REG_ICR, low);
                let dest = self.read_reg(APIC_REG_ICR2) >> 24;
                match IpiRequest::decode(low, dest, false) {
                    Some(req) => LapicWriteAction::SendIpi(req),
                    None => LapicWriteAction::None,
                }
            }
            _ => {
                if offset + 4 <= LAPIC_STATE_SIZE && (offset & 0xF) == 0 {
                    self.write_reg(offset, val);
                }
                LapicWriteAction::None
            }
        }
    }

    /// Reads an x2APIC MSR in `0x800..=0x83F`, returning `None` if invalid/write-only.
    #[must_use]
    pub fn read_x2apic_msr(&self, msr: u32) -> Option<u64> {
        if !(X2APIC_MSR_BASE..=X2APIC_MSR_END).contains(&msr) {
            return None;
        }
        let offset = ((msr - X2APIC_MSR_BASE) << 4) as usize;
        match offset {
            APIC_REG_EOI | APIC_REG_DFR => None,
            APIC_REG_ID => Some(u64::from(self.x2apic_id)),
            APIC_REG_ICR => {
                let lo = u64::from(self.read_reg(APIC_REG_ICR));
                let hi = u64::from(self.read_reg(APIC_REG_ICR2));
                Some((hi << 32) | lo)
            }
            _ if msr == X2APIC_MSR_SELF_IPI => None,
            _ => Some(u64::from(self.read_mmio(offset))),
        }
    }

    /// Writes an x2APIC MSR in `0x800..=0x83F`, returning `None` if invalid/read-only.
    pub fn write_x2apic_msr(&mut self, msr: u32, val: u64) -> Option<LapicWriteAction> {
        if !(X2APIC_MSR_BASE..=X2APIC_MSR_END).contains(&msr) {
            return None;
        }
        if msr == X2APIC_MSR_SELF_IPI {
            return Some(LapicWriteAction::SelfIpi {
                vector: (val & 0xFF) as u8,
            });
        }
        let offset = ((msr - X2APIC_MSR_BASE) << 4) as usize;
        match offset {
            APIC_REG_ID | APIC_REG_LVR | APIC_REG_PPR | APIC_REG_DFR | APIC_REG_TMCCT => None,
            APIC_REG_ISR_BASE..=0x270 => None,
            APIC_REG_ICR => {
                let low = (val as u32) & !(1 << 12);
                let dest = (val >> 32) as u32;
                self.write_reg(APIC_REG_ICR, low);
                self.write_reg(APIC_REG_ICR2, dest);
                Some(match IpiRequest::decode(low, dest, true) {
                    Some(req) => LapicWriteAction::SendIpi(req),
                    None => LapicWriteAction::None,
                })
            }
            _ => Some(self.write_mmio(offset, val as u32)),
        }
    }

    /// Builds a [`LapicRouteEntry`] snapshot for [`route_ipi`].
    #[must_use]
    pub const fn route_entry(&self, vcpu_id: u32) -> LapicRouteEntry {
        LapicRouteEntry {
            vcpu_id,
            apic_id: self.x2apic_id,
            ldr: self.read_reg(APIC_REG_LDR),
            dfr: self.read_reg(APIC_REG_DFR),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvm_lapic_state_lossless_roundtrip() {
        let mut apic = LocalApic::new(7);
        apic.write_mmio(APIC_REG_TPR, 0x40);
        apic.write_mmio(APIC_REG_LDR, 0x0400_0000);
        apic.write_mmio(APIC_REG_LVTT, 0x200EF);
        apic.write_mmio(APIC_REG_TMICT, 123_456);
        apic.accept_vector(0x52);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x52));
        let bytes = apic.to_kvm_lapic_bytes();
        assert_eq!(bytes.len(), LAPIC_STATE_SIZE);
        assert_eq!(
            u32::from_le_bytes(bytes[APIC_REG_ID..APIC_REG_ID + 4].try_into().unwrap()),
            7 << 24
        );
        assert_eq!(
            u32::from_le_bytes(bytes[APIC_REG_PPR..APIC_REG_PPR + 4].try_into().unwrap()),
            0x50
        );
        let restored = LocalApic::from_kvm_lapic_bytes(&bytes);
        assert_eq!(restored.to_kvm_lapic_bytes(), bytes);
        assert_eq!(restored.apic_id(), 7);
        assert_eq!(restored.highest_isr(), Some(0x52));
    }

    #[test]
    fn irr_isr_priority_and_eoi() {
        let mut apic = LocalApic::new(0);
        apic.write_mmio(APIC_REG_TPR, 0x30);
        apic.accept_vector(0x2F); // below TPR class 0x30
        assert_eq!(apic.pop_deliverable_vector(), None);
        apic.accept_vector(0x41);
        apic.accept_vector(0x4F);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x4F));
        assert_eq!(apic.ppr(), 0x40);
        assert_eq!(apic.pop_deliverable_vector(), None); // 0x41 same class as ISRV 0x4F
        assert_eq!(
            apic.write_mmio(APIC_REG_EOI, 0),
            LapicWriteAction::Eoi { vector: 0x4F }
        );
        assert_eq!(apic.ppr(), 0x30);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x41));
        assert_eq!(apic.eoi(), Some(0x41));
        assert_eq!(apic.eoi(), None);
    }

    #[test]
    fn xapic_and_x2apic_ipi_and_self_ipi() {
        let mut apic = LocalApic::new(3);
        assert_eq!(apic.read_x2apic_msr(0x802), Some(3));
        assert_eq!(apic.read_x2apic_msr(0x80E), None);
        assert_eq!(apic.write_x2apic_msr(0x802, 9), None);
        assert_eq!(
            apic.write_x2apic_msr(X2APIC_MSR_SELF_IPI, 0xE1),
            Some(LapicWriteAction::SelfIpi { vector: 0xE1 })
        );
        let action = apic.write_x2apic_msr(X2APIC_MSR_ICR, (0x123u64 << 32) | 0x0000_4041);
        assert_eq!(
            action,
            Some(LapicWriteAction::SendIpi(IpiRequest {
                vector: 0x41,
                delivery_mode: IpiDeliveryMode::Fixed,
                dest_mode: IpiDestMode::Physical,
                shorthand: IpiDestShorthand::NoShorthand,
                level: true,
                trigger_level: false,
                dest: 0x123,
                is_x2apic: true,
            }))
        );
        assert_eq!(
            apic.read_x2apic_msr(X2APIC_MSR_ICR),
            Some((0x123u64 << 32) | 0x0000_4041)
        );
    }

    #[test]
    fn init_and_sipi_mp_state_transitions() {
        let mut save = VmcbSaveStateArea::default();
        let mut mp = KvmMpState::Uninitialized;
        assert!(!apply_sipi_startup(&mut mp, &mut save, 0x08));
        assert_eq!(mp, KvmMpState::Uninitialized);

        apply_init_reset(&mut save);
        assert_eq!(save.cr0, 0x30);
        assert_eq!(save.rflags, 0x2);
        assert_eq!(save.efer, EFER_SVME);
        assert_eq!(save.rip, 0xFFF0);
        assert_eq!(save.cs.selector, 0xF000);
        assert_eq!(save.cs.base, 0xFFFF_0000);

        mp = KvmMpState::InitReceived;
        assert!(apply_sipi_startup(&mut mp, &mut save, 0x08));
        assert_eq!(mp, KvmMpState::Runnable);
        assert_eq!(save.cs.selector, 0x0800);
        assert_eq!(save.cs.base, 0x0000_8000);
        assert_eq!(save.cs.limit, 0xFFFF);
        assert_eq!(save.cs.attrib, 0x009B);
        assert_eq!(save.rip, 0);
        assert_eq!(save.rflags, 0x2);
        assert_eq!(save.cr0, 0x30);
        assert!(!apply_sipi_startup(&mut mp, &mut save, 0x09));
    }

    #[test]
    fn ipi_routing_shorthands_and_address_modes() {
        let entries = [
            LapicRouteEntry {
                vcpu_id: 0,
                apic_id: 0,
                ldr: 0x0100_0000,
                dfr: 0xFFFF_FFFF,
            },
            LapicRouteEntry {
                vcpu_id: 1,
                apic_id: 1,
                ldr: 0x0200_0000,
                dfr: 0xFFFF_FFFF,
            },
            LapicRouteEntry {
                vcpu_id: 2,
                apic_id: 2,
                ldr: 0x1400_0000,
                dfr: 0x0FFF_FFFF,
            },
        ];
        let mut out = [0u32; 8];

        let req_self = IpiRequest::decode((1 << 18) | 0x40, 0, false).unwrap();
        assert_eq!(route_ipi(1, req_self, &entries, &mut out), 1);
        assert_eq!(out[0], 1);

        let req_all = IpiRequest::decode((2 << 18) | 0x40, 0, false).unwrap();
        assert_eq!(route_ipi(1, req_all, &entries, &mut out), 3);

        let req_others = IpiRequest::decode((3 << 18) | 0x40, 0, false).unwrap();
        assert_eq!(route_ipi(1, req_others, &entries, &mut out), 2);
        assert_eq!(&out[..2], &[0, 2]);

        let req_phys = IpiRequest::decode(0x40, 2, false).unwrap();
        assert_eq!(route_ipi(0, req_phys, &entries, &mut out), 1);
        assert_eq!(out[0], 2);

        let req_flat = IpiRequest::decode((1 << 11) | 0x40, 0x03, false).unwrap();
        assert_eq!(route_ipi(0, req_flat, &entries, &mut out), 2);
        assert_eq!(&out[..2], &[0, 1]);

        let req_cluster = IpiRequest::decode((1 << 11) | 0x40, 0x14, false).unwrap();
        assert_eq!(route_ipi(0, req_cluster, &entries, &mut out), 1);
        assert_eq!(out[0], 2);

        let req_low = IpiRequest::decode((1 << 8) | 0x40, 0xFF, false).unwrap();
        assert_eq!(route_ipi(0, req_low, &entries, &mut out), 1);

        let req_deassert = IpiRequest::decode((5 << 8) | (1 << 15), 0xFF, false).unwrap();
        assert_eq!(route_ipi(0, req_deassert, &entries, &mut out), 0);

        let req_x2_cluster = IpiRequest::decode((1 << 11) | 0x40, 0x0002_0004, true).unwrap();
        let x2_entries = [LapicRouteEntry {
            vcpu_id: 5,
            apic_id: 0x22,
            ldr: 0x0002_0004,
            dfr: 0,
        }];
        assert_eq!(route_ipi(0, req_x2_cluster, &x2_entries, &mut out), 1);
        assert_eq!(out[0], 5);
    }

    #[test]
    fn xapic_helpers_and_restore_with_full_id() {
        let mut apic = LocalApic::new(0x0105);
        apic.accept_vector(0x42);
        let raw = apic.to_kvm_lapic_bytes();
        let restored = LocalApic::from_kvm_lapic_bytes_with_id(&raw, 0x0105);
        assert_eq!(restored.apic_id(), 0x0105);
        assert_eq!(restored.highest_irr(), Some(0x42));
        assert_eq!(xapic_mmio_offset(XAPIC_BASE_ADDR + 0x300), Some(0x300));
        assert_eq!(xapic_mmio_offset(XAPIC_BASE_ADDR + XAPIC_MMIO_SIZE), None);
        assert!(is_x2apic_msr(X2APIC_MSR_ICR));
        assert!(!is_x2apic_msr(0x7FF));
        assert!(is_x2apic_enabled(0xFEE0_0C00));
        assert!(!is_x2apic_enabled(0xFEE0_0900));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_compute_ppr_dominates_tpr_and_isrv() {
        let tpr: u32 = kani::any();
        let isrv: u8 = kani::any();
        let ppr = compute_ppr(tpr, isrv);
        assert!(ppr <= 0xFF);
        assert!((ppr & 0xF0) >= (tpr & 0xF0));
        assert!((ppr & 0xF0) >= ((isrv as u32) & 0xF0));
        if (tpr & 0xF0) >= ((isrv as u32) & 0xF0) {
            assert_eq!(ppr, tpr & 0xFF);
        } else {
            assert_eq!(ppr, (isrv as u32) & 0xF0);
        }
    }

    #[kani::proof]
    fn kani_can_deliver_vector_strict_priority() {
        let vector: u8 = kani::any();
        let ppr: u32 = kani::any();
        let allowed = can_deliver_vector(vector, ppr);
        assert_eq!(allowed, ((vector as u32) & 0xF0) > (ppr & 0xF0));
        if allowed {
            assert!(vector >= 16);
        }
    }

    #[kani::proof]
    fn kani_sipi_ignored_outside_init_received() {
        let raw_state: u32 = kani::any();
        let vector: u8 = kani::any();
        if let Some(mut mp) = KvmMpState::from_u32(raw_state) {
            let mut save = VmcbSaveStateArea::default();
            let orig_cs = save.cs;
            let orig_rip = save.rip;
            let applied = apply_sipi_startup(&mut mp, &mut save, vector);
            if raw_state == KVM_MP_STATE_INIT_RECEIVED_VAL {
                assert!(applied);
                assert_eq!(mp, KvmMpState::Runnable);
                assert_eq!(save.cs.selector, (vector as u16) << 8);
                assert_eq!(save.cs.base, (vector as u64) << 12);
                assert_eq!(save.cs.limit, REAL_MODE_CS_LIMIT);
                assert_eq!(save.cs.attrib, REAL_MODE_CS_ATTRIB);
                assert_eq!(save.rip, 0);
                assert_eq!(save.rflags, SIPI_RFLAGS_VALUE);
                assert_eq!(save.cr0, SIPI_CR0_VALUE);
            } else {
                assert!(!applied);
                assert_eq!(save.cs, orig_cs);
                assert_eq!(save.rip, orig_rip);
            }
        }
    }
}
