//! Pure-safe AArch64 `ESR_EL1` syndrome decoding.

/// Instruction or Data Fault Status Code (`IFSC`/`DFSC`, bits `[5:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ifsc(pub u8);

/// High-level classification of an AArch64 abort fault status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfscCategory {
    /// Translation or address-size fault.
    TranslationFault,
    /// Access permission fault.
    PermissionFault,
    /// Access flag fault.
    AccessFlagFault,
    /// Any other fault status code.
    Other,
}

impl Ifsc {
    /// Classifies this fault status code into a high-level category.
    #[must_use]
    pub const fn category(self) -> IfscCategory {
        match self.0 {
            // Translation faults (PTE not present) and address size faults (levels -2..=3).
            0b000100..=0b000111
            | 0b101010
            | 0b101011
            | 0b000000..=0b000011
            | 0b101001
            | 0b101100 => IfscCategory::TranslationFault,
            // Permission faults.
            0b001100..=0b001111 => IfscCategory::PermissionFault,
            // Access flag faults (PTE present but access tracking not enabled).
            0b001000..=0b001011 => IfscCategory::AccessFlagFault,
            // Everything else.
            _ => IfscCategory::Other,
        }
    }
}

impl From<u8> for Ifsc {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

/// Instruction-specific syndrome for Data/Instruction Aborts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AbortIss {
    /// Decoded fault status code (`IFSC`/`DFSC`).
    pub ifsc: Ifsc,
    /// `true` if the abort was caused by a write (`WnR` bit).
    pub write: bool,
    /// Fault address register value when valid (`FnV == 0`).
    pub far: Option<u64>,
}

impl AbortIss {
    /// Decodes an abort `ISS` field, invoking `read_far` only when `FnV == 0`.
    #[must_use]
    pub fn decode(iss: u64, read_far: impl FnOnce() -> u64) -> Self {
        let far = if (iss >> 10) & 1 == 0 {
            Some(read_far())
        } else {
            None
        };
        Self {
            ifsc: ((iss & 0b11_1111) as u8).into(),
            write: (iss >> 6) & 1 == 1,
            far,
        }
    }
}

/// Instruction-specific syndrome for `SVC`/`HVC`/`SMC` exceptions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SvcIss {
    /// 16-bit immediate operand encoded in the instruction.
    pub imm: u16,
}

impl From<u64> for SvcIss {
    fn from(iss: u64) -> Self {
        Self {
            imm: (iss & 0xFFFF) as u16,
        }
    }
}

/// Decoded AArch64 synchronous exception class and syndrome payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exception {
    /// Instruction Abort from a lower Exception Level.
    InstrAbortLowerEL(AbortIss),
    /// Instruction Abort from the current Exception Level.
    InstrAbortCurrentEL(AbortIss),
    /// Data Abort from a lower Exception Level.
    DataAbortLowerEL(AbortIss),
    /// Data Abort from the current Exception Level.
    DataAbortCurrentEL(AbortIss),
    /// `SVC` instruction execution in AArch64 state.
    SVC64(SvcIss),
    /// `SVC` instruction execution in AArch32 state.
    SVC32(SvcIss),
    /// Trapped `WFI` or `WFE` instruction.
    TrappedWFIorWFE(u64),
    /// Trapped AArch32 `MCR` or `MRC` instruction.
    TrappedMCRorMRC(u64),
    /// Trapped AArch32 `MCRR` or `MRRC` instruction.
    TrappedMCRRorMRRC(u64),
    /// Trapped AArch32 `MCR` or `MRC` instruction (coprocessor 14).
    TrappedMCRorMRC2(u64),
    /// Trapped AArch32 `LDC` or `STC` instruction.
    TrappedLDCorSTC(u64),
    /// Trapped FP/SIMD/SVE access.
    TrappedFP(u64),
    /// Trapped AArch32 `MRRC` instruction.
    TrappedMRRC(u64),
    /// Branch Target Exception (`BTI`).
    BranchTarget(u64),
    /// Illegal Execution State exception.
    IllegalExecutionState(u64),
    /// `HVC` instruction execution in AArch64 state.
    HVC64(u64),
    /// `SMC` instruction execution in AArch64 state.
    SMC64(u64),
    /// Trapped `MSR`, `MRS`, or System instruction.
    TrappedMsrMrs(u64),
    /// Trapped SVE access.
    TrappedSve(u64),
    /// Pointer Authentication instruction failure.
    PointerAuth(u64),
    /// PC alignment fault.
    PCAlignmentFault(u64),
    /// SP alignment fault.
    SPAlignmentFault(u64),
    /// Trapped floating-point exception in AArch32 state.
    TrappedFP32(u64),
    /// Trapped floating-point exception in AArch64 state.
    TrappedFP64(u64),
    /// System Error (`SError`) interrupt.
    SError(u64),
    /// Breakpoint exception from a lower Exception Level.
    BreakpointLowerEL(u64),
    /// Breakpoint exception from the current Exception Level.
    BreakpointCurrentEL(u64),
    /// Software Step exception from a lower Exception Level.
    SoftwareStepLowerEL(u64),
    /// Software Step exception from the current Exception Level.
    SoftwareStepCurrentEL(u64),
    /// Watchpoint exception from a lower Exception Level.
    WatchpointLowerEL(u64),
    /// Watchpoint exception from the current Exception Level.
    WatchpointCurrentEL(u64),
    /// `BKPT` instruction execution in AArch32 state.
    Bkpt32(u64),
    /// `BRK` instruction execution in AArch64 state.
    Brk64(u64),
    /// Unrecognized exception class (`EC`).
    Unknown(u64),
}

/// Decodes a raw `ESR_EL1` value, invoking `read_far` only for abort classes
/// whose `FnV` bit is clear.
#[must_use]
pub fn decode_esr(value: u64, read_far: impl FnOnce() -> u64) -> Exception {
    let ec = (value >> 26) & 0b11_1111;
    let iss = value & 0x1FFFFFF;

    match ec {
        0b10_0000 => Exception::InstrAbortLowerEL(AbortIss::decode(iss, read_far)),
        0b10_0001 => Exception::InstrAbortCurrentEL(AbortIss::decode(iss, read_far)),
        0b10_0100 => Exception::DataAbortLowerEL(AbortIss::decode(iss, read_far)),
        0b10_0101 => Exception::DataAbortCurrentEL(AbortIss::decode(iss, read_far)),
        0b01_0101 => Exception::SVC64(SvcIss::from(iss)),
        0b01_0001 => Exception::SVC32(SvcIss::from(iss)),
        0b00_0001 => Exception::TrappedWFIorWFE(iss),
        0b00_0011 => Exception::TrappedMCRorMRC(iss),
        0b00_0100 => Exception::TrappedMCRRorMRRC(iss),
        0b00_0101 => Exception::TrappedMCRorMRC2(iss),
        0b00_0110 => Exception::TrappedLDCorSTC(iss),
        0b00_0111 => Exception::TrappedFP(iss),
        0b00_1100 => Exception::TrappedMRRC(iss),
        0b00_1101 => Exception::BranchTarget(iss),
        0b00_1110 => Exception::IllegalExecutionState(iss),
        0b01_0110 => Exception::HVC64(iss),
        0b01_0111 => Exception::SMC64(iss),
        0b01_1000 => Exception::TrappedMsrMrs(iss),
        0b01_1001 => Exception::TrappedSve(iss),
        0b01_1100 => Exception::PointerAuth(iss),
        0b10_0010 => Exception::PCAlignmentFault(iss),
        0b10_0110 => Exception::SPAlignmentFault(iss),
        0b10_1000 => Exception::TrappedFP32(iss),
        0b10_1100 => Exception::TrappedFP64(iss),
        0b10_1111 => Exception::SError(iss),
        0b11_0000 => Exception::BreakpointLowerEL(iss),
        0b11_0001 => Exception::BreakpointCurrentEL(iss),
        0b11_0010 => Exception::SoftwareStepLowerEL(iss),
        0b11_0011 => Exception::SoftwareStepCurrentEL(iss),
        0b11_0100 => Exception::WatchpointLowerEL(iss),
        0b11_0101 => Exception::WatchpointCurrentEL(iss),
        0b11_1000 => Exception::Bkpt32(iss),
        0b11_1100 => Exception::Brk64(iss),
        unknown_ec => Exception::Unknown(unknown_ec),
    }
}

#[cfg(test)]
mod tests {
    use super::{AbortIss, Exception, Ifsc, IfscCategory, SvcIss, decode_esr};

    #[test]
    fn classifies_ifsc_categories() {
        assert_eq!(Ifsc(0b000100).category(), IfscCategory::TranslationFault);
        assert_eq!(Ifsc(0b101011).category(), IfscCategory::TranslationFault);
        assert_eq!(Ifsc(0b001100).category(), IfscCategory::PermissionFault);
        assert_eq!(Ifsc(0b001001).category(), IfscCategory::AccessFlagFault);
        assert_eq!(Ifsc(0b110000).category(), IfscCategory::Other);
    }

    #[test]
    fn decodes_aborts_and_respects_fnv() {
        let mut called = false;
        let esr_valid = (0b10_0100u64 << 26) | (1 << 6) | 0b000111;
        assert_eq!(
            decode_esr(esr_valid, || {
                called = true;
                0xdead_beef
            }),
            Exception::DataAbortLowerEL(AbortIss {
                ifsc: Ifsc(0b000111),
                write: true,
                far: Some(0xdead_beef),
            })
        );
        assert!(called);

        let mut called_fnv = false;
        let esr_fnv = (0b10_0000u64 << 26) | (1 << 10) | 0b001101;
        assert_eq!(
            decode_esr(esr_fnv, || {
                called_fnv = true;
                0
            }),
            Exception::InstrAbortLowerEL(AbortIss {
                ifsc: Ifsc(0b001101),
                write: false,
                far: None,
            })
        );
        assert!(!called_fnv);
    }

    #[test]
    fn decodes_svc_and_unknown_without_reading_far() {
        let mut read = false;
        assert_eq!(
            decode_esr((0b01_0101u64 << 26) | 0x42, || {
                read = true;
                0
            }),
            Exception::SVC64(SvcIss { imm: 0x42 })
        );
        assert_eq!(
            decode_esr(0b11_1111u64 << 26, || {
                read = true;
                0
            }),
            Exception::Unknown(0b11_1111)
        );
        assert!(!read);
    }
}
