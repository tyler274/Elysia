//! RISC-V `H`-extension nested virtualization CSR decoding and trap reflection.
//!
//! Constants match Linux `v7.4` `arch/riscv/include/asm/csr.h:149-183`.

/// `hstatus.VTSR` (Virtual Trap SRET, `csr.h:149`).
pub const HSTATUS_VTSR: u64 = 0x0040_0000;
/// `hstatus.VTW` (Virtual Timeout Wait, `csr.h:150`).
pub const HSTATUS_VTW: u64 = 0x0020_0000;
/// `hstatus.SPVP` (Supervisor Previous Virtual Privilege, `csr.h:155`).
pub const HSTATUS_SPVP: u64 = 0x0000_0100;
/// `hstatus.SPV` (Supervisor Previous Virtualization Mode, `csr.h:156`).
pub const HSTATUS_SPV: u64 = 0x0000_0080;

/// RV64 `hgatp` MODE field shift (`csr.h:183`).
pub const HGATP64_MODE_SHIFT: u32 = 60;
/// RV64 `hgatp` PPN mask (44 bits).
pub const HGATP64_PPN_MASK: u64 = (1u64 << 44) - 1;
/// RV64 `hgatp` VMID shift (bits 57:44).
pub const HGATP64_VMID_SHIFT: u32 = 44;
/// RV64 `hgatp` VMID mask (14 bits).
pub const HGATP64_VMID_MASK: u64 = (1u64 << 14) - 1;

/// Supported `hgatp.MODE` encodings (`csr.h:161-165`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum HgatpMode {
    /// No G-stage translation (`Bare`).
    Bare = 0,
    /// RV32 `Sv32x4`.
    Sv32x4 = 1,
    /// RV64 `Sv39x4`.
    Sv39x4 = 8,
    /// RV64 `Sv48x4`.
    Sv48x4 = 9,
    /// RV64 `Sv57x4`.
    Sv57x4 = 10,
}

/// Decoded RV64 `hgatp` CSR fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedHgatp {
    /// G-stage translation mode.
    pub mode: HgatpMode,
    /// Virtual Machine Identifier (`0..=16383`).
    pub vmid: u16,
    /// 4 KiB-page root PPN (must be 4-page / 16 KiB aligned when translation is enabled).
    pub ppn: u64,
}

/// Errors returned by RISC-V `H`-extension validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiscvHError {
    /// Reserved or unsupported `hgatp.MODE` encoding.
    InvalidHgatpMode,
    /// G-stage root table PPN is not 16 KiB (4-page) aligned (`PPN[1:0] != 0`).
    MisalignedHgatpRoot,
    /// `htval << 2` overflowed 64-bit guest-physical address space.
    GpaOverflow,
    /// Entry attempted without `hstatus.SPV` set.
    MissingSpvBit,
}

/// Decode and validate an RV64 `hgatp` value per RISC-V Privileged Spec §18.5.1.
pub const fn decode_hgatp(raw: u64) -> Result<DecodedHgatp, RiscvHError> {
    let mode_bits = raw >> HGATP64_MODE_SHIFT;
    let mode = match mode_bits {
        0 => HgatpMode::Bare,
        1 => HgatpMode::Sv32x4,
        8 => HgatpMode::Sv39x4,
        9 => HgatpMode::Sv48x4,
        10 => HgatpMode::Sv57x4,
        _ => return Err(RiscvHError::InvalidHgatpMode),
    };
    let vmid = ((raw >> HGATP64_VMID_SHIFT) & HGATP64_VMID_MASK) as u16;
    let ppn = raw & HGATP64_PPN_MASK;
    if !matches!(mode, HgatpMode::Bare) && (ppn & 0x3) != 0 {
        return Err(RiscvHError::MisalignedHgatpRoot);
    }
    Ok(DecodedHgatp { mode, vmid, ppn })
}

/// Reconstruct the faulting guest-physical address from `(stval, htval)`.
///
/// Per RISC-V Privileged Spec §18.6.3, `htval` holds `GPA[63:2]`, while `stval[1:0]`
/// carries the low two bits of the faulting address.
#[inline]
pub const fn decode_guest_fault_gpa(stval: u64, htval: u64) -> Result<u64, RiscvHError> {
    if (htval >> 62) != 0 {
        return Err(RiscvHError::GpaOverflow);
    }
    Ok((htval << 2) | (stval & 0x3))
}

/// Minimal RISC-V `H`-extension nested vCPU state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiscvHState {
    /// `hstatus` CSR.
    pub hstatus: u64,
    /// `hgatp` CSR.
    pub hgatp: u64,
    /// `vsstatus` CSR.
    pub vsstatus: u64,
    /// `vsatp` CSR.
    pub vsatp: u64,
    /// Last trap cause reflected from VS-mode.
    pub last_cause: Option<u64>,
    /// Last faulting GPA decoded from `(stval, htval)`.
    pub last_fault_gpa: Option<u64>,
    /// Last `htinst` transformed instruction encoding.
    pub last_htinst: u64,
}

/// Validate `hstatus` and `hgatp` before entering VS/VU guest execution.
pub const fn validate_riscv_h_entry(state: &RiscvHState) -> Result<DecodedHgatp, RiscvHError> {
    if (state.hstatus & HSTATUS_SPV) == 0 {
        return Err(RiscvHError::MissingSpvBit);
    }
    decode_hgatp(state.hgatp)
}

/// Reflect a VS-mode / G-stage trap into HS-mode state.
pub fn reflect_vs_trap(
    state: &mut RiscvHState,
    cause: u64,
    stval: u64,
    htval: u64,
    htinst: u64,
) -> Result<u64, RiscvHError> {
    let gpa = decode_guest_fault_gpa(stval, htval)?;
    state.last_cause = Some(cause);
    state.last_fault_gpa = Some(gpa);
    state.last_htinst = htinst;
    state.hstatus |= HSTATUS_SPV;
    Ok(gpa)
}
