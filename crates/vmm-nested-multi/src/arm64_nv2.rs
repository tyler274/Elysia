//! ARM64 nested virtualization (`HCR_EL2.NV2` and `VNCR_EL2` trap-and-redirect).
//!
//! Models ARMv8.4-NV2 `HCR_EL2` control bits, 4 KiB-aligned `VNCR_EL2` backing
//! page validation, and register redirection offsets for EL1/EL2 guest hypervisors.

/// `HCR_EL2.VM` (bit 0): Stage-2 translation enable.
pub const HCR_EL2_VM: u64 = 1 << 0;
/// `HCR_EL2.RW` (bit 31): Lower exception level is AArch64.
pub const HCR_EL2_RW: u64 = 1 << 31;
/// `HCR_EL2.NV` (bit 42): Nested virtualization enable.
pub const HCR_EL2_NV: u64 = 1 << 42;
/// `HCR_EL2.NV1` (bit 43): Trap `ERET`/SPSR/ELR accesses in vEL2.
pub const HCR_EL2_NV1: u64 = 1 << 43;
/// `HCR_EL2.AT` (bit 44): Address translation instruction trapping.
pub const HCR_EL2_AT: u64 = 1 << 44;
/// `HCR_EL2.NV2` (bit 45): Redirect EL2 sysreg accesses to `VNCR_EL2` memory page.
pub const HCR_EL2_NV2: u64 = 1 << 45;

/// Required `VNCR_EL2` page alignment (4 KiB).
pub const VNCR_PAGE_SIZE: u64 = 4096;
/// Low-bit alignment mask for `VNCR_EL2` and `VTTBR_EL2` base checks.
pub const VNCR_ALIGN_MASK: u64 = VNCR_PAGE_SIZE - 1;

/// Subset of ARM64 system registers redirected through `VNCR_EL2` when `NV2 == 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nv2Sysreg {
    /// `SCTLR_EL1` / `SCTLR_EL2`.
    Sctlr,
    /// `TTBR0_EL1` / `TTBR0_EL2`.
    Ttbr0,
    /// `TTBR1_EL1` / `TTBR1_EL2`.
    Ttbr1,
    /// `TCR_EL1` / `TCR_EL2`.
    Tcr,
    /// `VBAR_EL1` / `VBAR_EL2`.
    Vbar,
    /// `ELR_EL1` / `ELR_EL2`.
    Elr,
    /// `SPSR_EL1` / `SPSR_EL2`.
    Spsr,
    /// `VTTBR_EL2` (Stage-2 table base of L1).
    VttbrEl2,
    /// `VTCR_EL2` (Stage-2 translation control of L1).
    VtcrEl2,
}

/// Disposition of an EL2 system-register access under `HCR_EL2.NV2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nv2AccessAction {
    /// Access is redirected to `VNCR_EL2 + offset` (8-byte slot, within 4 KiB page).
    VncrOffset(u16),
    /// Access traps directly to L0 host hypervisor.
    TrapToL0,
}

/// Validation errors for ARM64 `NV2` / `VNCR_EL2` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64Nv2Error {
    /// `NV1`, `NV2`, or `AT` set without `HCR_EL2.NV`.
    MissingNvBit,
    /// `VNCR_EL2` base address is zero or not 4 KiB aligned.
    InvalidVncrBase,
    /// `VTTBR_EL2` is zero or misaligned while `HCR_EL2.VM == 1`.
    InvalidVttbr,
    /// Unsupported guest exception level (must be `0..=2`).
    InvalidExceptionLevel,
    /// Access attempted to enter L2 without `HCR_EL2.RW` (AArch64).
    NonAArch64Rejected,
}

/// Shadowed ARM64 nested virtualization control state for one vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64Nv2State {
    /// Effective `HCR_EL2` configuration.
    pub hcr_el2: u64,
    /// Virtual Nested Control Register page base (must be 4 KiB aligned when `NV2 == 1`).
    pub vncr_el2: u64,
    /// Virtualization Translation Table Base Register (`VTTBR_EL2`).
    pub vttbr_el2: u64,
    /// Guest `ELR_EL2`.
    pub elr_el2: u64,
    /// Guest `SPSR_EL2`.
    pub spsr_el2: u64,
    /// Current guest exception level (`0` = vEL0, `1` = vEL1, `2` = vEL2).
    pub guest_el: u8,
}

/// Validate `HCR_EL2.NV2` and `VNCR_EL2` architectural invariants.
pub fn validate_nv2_state(state: &Arm64Nv2State) -> Result<(), Arm64Nv2Error> {
    if state.guest_el > 2 {
        return Err(Arm64Nv2Error::InvalidExceptionLevel);
    }
    let sub_nv = state.hcr_el2 & (HCR_EL2_NV1 | HCR_EL2_NV2 | HCR_EL2_AT);
    if sub_nv != 0 && (state.hcr_el2 & HCR_EL2_NV) == 0 {
        return Err(Arm64Nv2Error::MissingNvBit);
    }
    if (state.hcr_el2 & HCR_EL2_NV2) != 0
        && (state.vncr_el2 == 0 || (state.vncr_el2 & VNCR_ALIGN_MASK) != 0)
    {
        return Err(Arm64Nv2Error::InvalidVncrBase);
    }
    if (state.hcr_el2 & HCR_EL2_VM) != 0
        && (state.vttbr_el2 == 0 || (state.vttbr_el2 & VNCR_ALIGN_MASK) != 0)
    {
        return Err(Arm64Nv2Error::InvalidVttbr);
    }
    Ok(())
}

/// Classify a guest-hypervisor EL2 system-register access under `HCR_EL2`.
///
/// Offsets are guaranteed 8-byte aligned and strictly inside the 4 KiB `VNCR_EL2` page.
#[inline]
#[must_use]
pub const fn classify_vncr_redirect(hcr_el2: u64, reg: Nv2Sysreg) -> Nv2AccessAction {
    if (hcr_el2 & HCR_EL2_NV2) == 0 || (hcr_el2 & HCR_EL2_NV) == 0 {
        return Nv2AccessAction::TrapToL0;
    }
    match reg {
        Nv2Sysreg::Sctlr => Nv2AccessAction::VncrOffset(0x008),
        Nv2Sysreg::Ttbr0 => Nv2AccessAction::VncrOffset(0x010),
        Nv2Sysreg::Ttbr1 => Nv2AccessAction::VncrOffset(0x018),
        Nv2Sysreg::Tcr => Nv2AccessAction::VncrOffset(0x020),
        Nv2Sysreg::Vbar => Nv2AccessAction::VncrOffset(0x028),
        Nv2Sysreg::Elr => Nv2AccessAction::VncrOffset(0x030),
        Nv2Sysreg::Spsr => Nv2AccessAction::VncrOffset(0x038),
        Nv2Sysreg::VttbrEl2 => Nv2AccessAction::VncrOffset(0x040),
        Nv2Sysreg::VtcrEl2 => Nv2AccessAction::VncrOffset(0x048),
    }
}

/// Validate state and enter AArch64 nested L2 guest execution (`vEL1`).
pub fn enter_l2_nv2(state: &mut Arm64Nv2State) -> Result<(), Arm64Nv2Error> {
    if (state.hcr_el2 & HCR_EL2_RW) == 0 {
        return Err(Arm64Nv2Error::NonAArch64Rejected);
    }
    validate_nv2_state(state)?;
    state.guest_el = 1;
    Ok(())
}

/// Exit L2 back to L1 (`vEL2`), saving the faulting `ELR_EL2` and `SPSR_EL2`.
pub fn exit_l2_nv2(state: &mut Arm64Nv2State, elr: u64, spsr: u64) -> Result<(), Arm64Nv2Error> {
    if state.guest_el == 2 {
        return Err(Arm64Nv2Error::InvalidExceptionLevel);
    }
    state.elr_el2 = elr;
    state.spsr_el2 = spsr;
    state.guest_el = 2;
    Ok(())
}
