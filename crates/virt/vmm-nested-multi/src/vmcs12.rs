//! Intel `VMCS12` and Hyper-V enlightened VMCS (`eVMCS`) v1 validation and exit reflection.
//!
//! Aligned with Linux `v7.4` `arch/x86/kvm/vmx/vmcs12.h` (`VMCS12_REVISION = 0x11e57ed0`).

/// KVM `VMCS12_REVISION` (`arch/x86/kvm/vmx/vmcs12.h:205`).
pub const VMCS12_REVISION: u32 = 0x11e5_7ed0;

/// Standard 4 KiB size of a `vmcs12` / `hv_enlightened_vmcs` page.
pub const VMCS12_SIZE: usize = 4096;

/// Hyper-V enlightened VMCS version 1 identifier.
pub const EVMCS_VERSION_1: u32 = 1;

/// `CR0.PE` (Protection Enable).
pub const CR0_PE: u64 = 1 << 0;
/// `CR0.PG` (Paging Enable).
pub const CR0_PG: u64 = 1 << 31;
/// `CR4.VMXE` (VMX Enable).
pub const CR4_VMXE: u64 = 1 << 13;

/// `eVMCS` clean-field bit: I/O bitmaps.
pub const EVMCS_CLEAN_IO_BITMAP: u32 = 1 << 0;
/// `eVMCS` clean-field bit: MSR bitmaps.
pub const EVMCS_CLEAN_MSR_BITMAP: u32 = 1 << 1;
/// `eVMCS` clean-field bit: pin/exec/secondary control group 2.
pub const EVMCS_CLEAN_CONTROL_GRP2: u32 = 1 << 2;
/// `eVMCS` clean-field bit: control group 1.
pub const EVMCS_CLEAN_CONTROL_GRP1: u32 = 1 << 3;
/// `eVMCS` clean-field bit: EPT pointer & VPID controls.
pub const EVMCS_CLEAN_CONTROL_PROC: u32 = 1 << 4;
/// `eVMCS` clean-field bit: exit controls.
pub const EVMCS_CLEAN_CONTROL_EX: u32 = 1 << 5;
/// `eVMCS` clean-field bit: guest state group 1.
pub const EVMCS_CLEAN_GUEST_GRP1: u32 = 1 << 6;
/// `eVMCS` clean-field bit: guest state group 2.
pub const EVMCS_CLEAN_GUEST_GRP2: u32 = 1 << 7;
/// `eVMCS` clean-field bit: host state group 1.
pub const EVMCS_CLEAN_HOST_GRP1: u32 = 1 << 8;
/// `eVMCS` clean-field bit: CR/DR guest state.
pub const EVMCS_CLEAN_CRDR: u32 = 1 << 9;
/// Mask of all defined `eVMCS` v1 clean-field bits.
pub const EVMCS_CLEAN_ALL: u32 = (1 << 10) - 1;

/// Nested VMX execution mode for one vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmxMode {
    /// VMX operation disabled.
    Off,
    /// Executing L1 hypervisor in VMX root operation.
    VmxRoot,
    /// Executing L2 guest in VMX non-root operation.
    L2Running,
}

/// Subset of Intel SDM Vol. 3C Appendix C basic VM-exit reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum VmxExitReason {
    /// Exception or NMI (reason 0).
    ExceptionNmi = 0,
    /// External interrupt (reason 1).
    ExternalInterrupt = 1,
    /// `CPUID` instruction (reason 10).
    Cpuid = 10,
    /// `HLT` instruction (reason 12).
    Hlt = 12,
    /// `VMCALL` instruction (reason 18).
    Vmcall = 18,
    /// `VMLAUNCH` instruction (reason 20).
    Vmlaunch = 20,
    /// `VMRESUME` instruction (reason 23).
    Vmresume = 23,
    /// `VMXOFF` instruction (reason 26).
    Vmxoff = 26,
    /// Control register access (reason 28).
    CrAccess = 28,
    /// `RDMSR` instruction (reason 31).
    Rdmsr = 31,
    /// `WRMSR` instruction (reason 32).
    Wrmsr = 32,
    /// EPT violation (reason 48).
    EptViolation = 48,
    /// EPT misconfiguration (reason 49).
    EptMisconfig = 49,
    /// `XSETBV` instruction (reason 55).
    Xsetbv = 55,
}

impl VmxExitReason {
    /// Raw 32-bit VMX basic exit reason code.
    #[inline]
    #[must_use]
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Validation errors for `VMCS12` / `eVMCS` transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vmcs12Error {
    /// Buffer shorter than the 8-byte `eVMCS` header.
    Truncated,
    /// Unexpected `VMCS12` revision or `eVMCS` version.
    InvalidRevision,
    /// `VMCS12` transition attempted from an invalid [`VmxMode`].
    InvalidMode,
    /// `CR0` violates paging/protected-mode consistency or fixed bits.
    InvalidGuestCr0,
    /// `CR4` violates required fixed bits (e.g. missing `CR4.VMXE`).
    InvalidGuestCr4,
    /// EPT pointer is misaligned or sets unsupported reserved bits.
    InvalidEptPointer,
    /// Reserved bits set in `eVMCS` `clean_fields` mask.
    InvalidCleanFields,
}

/// Header prefix of a Hyper-V enlightened VMCS page (version + abort + clean mask).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmcsHeader {
    /// `eVMCS` revision/version (must match [`EVMCS_VERSION_1`]).
    pub revision_id: u32,
    /// Non-zero when a hardware abort occurred.
    pub abort_indicator: u32,
    /// Bitmask of unmodified `eVMCS` field categories.
    pub clean_fields: u32,
}

impl EvmcsHeader {
    /// Exact encoded byte length of [`EvmcsHeader`].
    pub const SIZE: usize = 12;

    /// Encode header into little-endian bytes.
    #[inline]
    #[must_use]
    pub const fn encode(self) -> [u8; Self::SIZE] {
        let r = self.revision_id.to_le_bytes();
        let a = self.abort_indicator.to_le_bytes();
        let c = self.clean_fields.to_le_bytes();
        [
            r[0], r[1], r[2], r[3], a[0], a[1], a[2], a[3], c[0], c[1], c[2], c[3],
        ]
    }

    /// Decode and validate an [`EvmcsHeader`] from `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Vmcs12Error> {
        if bytes.len() < Self::SIZE {
            return Err(Vmcs12Error::Truncated);
        }
        let revision_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let abort_indicator = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let clean_fields = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if revision_id != EVMCS_VERSION_1 {
            return Err(Vmcs12Error::InvalidRevision);
        }
        if (clean_fields & !EVMCS_CLEAN_ALL) != 0 {
            return Err(Vmcs12Error::InvalidCleanFields);
        }
        Ok(Self {
            revision_id,
            abort_indicator,
            clean_fields,
        })
    }
}

/// Shadowed nested Intel `VMCS12` / `eVMCS` control and state descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vmcs12State {
    /// `VMCS12_REVISION` (standard) or `EVMCS_VERSION_1` (enlightened).
    pub revision_id: u32,
    /// True when Hyper-V `eVMCS` enlightenment is active.
    pub enlightened: bool,
    /// Current VMX nesting mode.
    pub mode: VmxMode,
    /// Bitmask of clean `eVMCS` field categories.
    pub clean_fields: u32,
    /// L2 guest `CR0`.
    pub guest_cr0: u64,
    /// L2 guest `CR4`.
    pub guest_cr4: u64,
    /// L2 guest `RIP`.
    pub guest_rip: u64,
    /// L2 guest `RSP`.
    pub guest_rsp: u64,
    /// L1-configured EPT pointer (must be 4 KiB aligned).
    pub ept_pointer: u64,
    /// True when EPT is enabled in secondary processor-based controls.
    pub ept_enabled: bool,
    /// Last reflected VM-exit reason.
    pub exit_reason: Option<u32>,
    /// Last reflected VM-exit qualification.
    pub exit_qualification: u64,
}

/// Validate a `VMCS12` / `eVMCS` state before entering L2 non-root execution.
///
/// Mirrors core Intel SDM Vol. 3C §26.2 entry checks:
/// - Revision matches `VMCS12_REVISION` (or `EVMCS_VERSION_1` when enlightened).
/// - Clean-field mask contains no reserved bits when enlightened.
/// - `CR0.PG == 1` requires `CR0.PE == 1`.
/// - `CR4.VMXE == 1` required in host/root check; guest `CR0`/`CR4` honor fixed masks.
/// - Enabled EPT pointer is 4 KiB aligned (low 12 bits hold memory type/walk length,
///   upper bits beyond 51 must be zero).
pub fn validate_vmcs12_entry(
    state: &Vmcs12State,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) -> Result<(), Vmcs12Error> {
    let expected_rev = if state.enlightened {
        EVMCS_VERSION_1
    } else {
        VMCS12_REVISION
    };
    if state.revision_id != expected_rev {
        return Err(Vmcs12Error::InvalidRevision);
    }
    if state.enlightened && (state.clean_fields & !EVMCS_CLEAN_ALL) != 0 {
        return Err(Vmcs12Error::InvalidCleanFields);
    }
    if !matches!(state.mode, VmxMode::VmxRoot) {
        return Err(Vmcs12Error::InvalidMode);
    }
    if (state.guest_cr0 & CR0_PG) != 0 && (state.guest_cr0 & CR0_PE) == 0 {
        return Err(Vmcs12Error::InvalidGuestCr0);
    }
    if (state.guest_cr0 & cr0_fixed0) != cr0_fixed0 || (state.guest_cr0 & !cr0_fixed1) != 0 {
        return Err(Vmcs12Error::InvalidGuestCr0);
    }
    if (state.guest_cr4 & cr4_fixed0) != cr4_fixed0 || (state.guest_cr4 & !cr4_fixed1) != 0 {
        return Err(Vmcs12Error::InvalidGuestCr4);
    }
    if state.ept_enabled {
        let mem_type = state.ept_pointer & 0x7;
        let walk_len = (state.ept_pointer >> 3) & 0x7;
        let upper_reserved = state.ept_pointer >> 52;
        if (mem_type != 0 && mem_type != 6)
            || (walk_len != 3 && walk_len != 4)
            || upper_reserved != 0
        {
            return Err(Vmcs12Error::InvalidEptPointer);
        }
    }
    Ok(())
}

/// Transition L1 (`VmxRoot`) into L2 (`L2Running`) after full entry validation.
pub fn enter_l2(
    state: &mut Vmcs12State,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) -> Result<(), Vmcs12Error> {
    validate_vmcs12_entry(state, cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1)?;
    state.mode = VmxMode::L2Running;
    state.exit_reason = None;
    state.exit_qualification = 0;
    Ok(())
}

/// Reflect a VM-exit from L2 back to L1 (`L2Running -> VmxRoot`).
///
/// Marks modified `eVMCS` guest-state groups dirty so enlightened L1 hypervisors
/// never observe stale cached register values.
pub fn reflect_vmexit(
    state: &mut Vmcs12State,
    reason: VmxExitReason,
    qualification: u64,
    guest_rip: u64,
) -> Result<(), Vmcs12Error> {
    if !matches!(state.mode, VmxMode::L2Running) {
        return Err(Vmcs12Error::InvalidMode);
    }
    state.mode = VmxMode::VmxRoot;
    state.exit_reason = Some(reason.raw());
    state.exit_qualification = qualification;
    state.guest_rip = guest_rip;
    if state.enlightened {
        state.clean_fields &= !(EVMCS_CLEAN_GUEST_GRP1 | EVMCS_CLEAN_GUEST_GRP2);
    }
    Ok(())
}
