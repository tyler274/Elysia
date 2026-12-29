//! Pure-safe RISC-V S-mode `scause` trap cause decoding and `sstatus` helpers
//! (Privileged Spec v1.12).

/// High bit of `scause` indicating an asynchronous interrupt rather than an exception.
pub const SCAUSE_INTERRUPT_BIT: u64 = 1u64 << 63;

/// S-mode interrupt cause codes (`scause & !(1 << 63)` when interrupt bit is set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SInterrupt {
    /// Supervisor software interrupt (`1`).
    SupervisorSoftware,
    /// Supervisor timer interrupt (`5`).
    SupervisorTimer,
    /// Supervisor external interrupt (`9`).
    SupervisorExternal,
    /// Local counter overflow interrupt (`13`, `Sscofpmf`).
    LocalCounterOverflow,
    /// Reserved, platform-defined, or unrecognized interrupt cause code.
    Unknown(u64),
}

impl SInterrupt {
    /// Decodes the exception-code portion of an interrupt `scause`.
    #[inline]
    pub const fn from_code(code: u64) -> Self {
        match code {
            1 => Self::SupervisorSoftware,
            5 => Self::SupervisorTimer,
            9 => Self::SupervisorExternal,
            13 => Self::LocalCounterOverflow,
            other => Self::Unknown(other),
        }
    }
}

/// S-mode synchronous exception cause codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SException {
    /// Instruction address misaligned (`0`).
    InstructionMisaligned,
    /// Instruction access fault (`1`).
    InstructionAccessFault,
    /// Illegal instruction (`2`).
    IllegalInstruction,
    /// Breakpoint (`3`).
    Breakpoint,
    /// Load address misaligned (`4`).
    LoadMisaligned,
    /// Load access fault (`5`).
    LoadAccessFault,
    /// Store/AMO address misaligned (`6`).
    StoreMisaligned,
    /// Store/AMO access fault (`7`).
    StoreAccessFault,
    /// Environment call from U-mode (`8`).
    UserEcall,
    /// Environment call from S-mode (`9`).
    SupervisorEcall,
    /// Instruction page fault (`12`).
    InstructionPageFault,
    /// Load page fault (`13`).
    LoadPageFault,
    /// Store/AMO page fault (`15`).
    StorePageFault,
    /// Software check fault (`18`, `Zicfiss`/`Zicfilp`).
    SoftwareCheck,
    /// Hardware error (`19`).
    HardwareError,
    /// Reserved or unrecognized synchronous exception code.
    Unknown(u64),
}

impl SException {
    /// Decodes the exception-code portion of a synchronous `scause`.
    #[inline]
    pub const fn from_code(code: u64) -> Self {
        match code {
            0 => Self::InstructionMisaligned,
            1 => Self::InstructionAccessFault,
            2 => Self::IllegalInstruction,
            3 => Self::Breakpoint,
            4 => Self::LoadMisaligned,
            5 => Self::LoadAccessFault,
            6 => Self::StoreMisaligned,
            7 => Self::StoreAccessFault,
            8 => Self::UserEcall,
            9 => Self::SupervisorEcall,
            12 => Self::InstructionPageFault,
            13 => Self::LoadPageFault,
            15 => Self::StorePageFault,
            18 => Self::SoftwareCheck,
            19 => Self::HardwareError,
            other => Self::Unknown(other),
        }
    }
}

/// Decoded RISC-V `scause` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapCause {
    /// Asynchronous interrupt.
    Interrupt(SInterrupt),
    /// Synchronous exception.
    Exception(SException),
}

impl TrapCause {
    /// Decodes a raw 64-bit `scause` CSR value.
    #[inline]
    pub const fn from_scause(scause: u64) -> Self {
        let code = scause & !SCAUSE_INTERRUPT_BIT;
        if (scause & SCAUSE_INTERRUPT_BIT) != 0 {
            Self::Interrupt(SInterrupt::from_code(code))
        } else {
            Self::Exception(SException::from_code(code))
        }
    }

    /// Returns `true` for asynchronous interrupts.
    #[inline]
    pub const fn is_interrupt(self) -> bool {
        matches!(self, Self::Interrupt(_))
    }

    /// Returns `true` for U-mode `ecall` (`scause == 8`).
    #[inline]
    pub const fn is_user_ecall(self) -> bool {
        matches!(self, Self::Exception(SException::UserEcall))
    }

    /// Returns `true` for instruction, load, or store/AMO page faults.
    #[inline]
    pub const fn is_page_fault(self) -> bool {
        matches!(
            self,
            Self::Exception(
                SException::InstructionPageFault
                    | SException::LoadPageFault
                    | SException::StorePageFault
            )
        )
    }

    /// Returns `true` for a store/AMO page fault (`scause == 15`).
    #[inline]
    pub const fn is_store_page_fault(self) -> bool {
        matches!(self, Self::Exception(SException::StorePageFault))
    }
}

/// `sstatus.SIE` (bit 1): S-mode interrupt enable.
pub const SSTATUS_SIE: u64 = 1 << 1;
/// `sstatus.SPIE` (bit 5): previous interrupt enable prior to trap.
pub const SSTATUS_SPIE: u64 = 1 << 5;
/// `sstatus.SPP` (bit 8): previous privilege mode (`0 = U`, `1 = S`).
pub const SSTATUS_SPP: u64 = 1 << 8;
/// `sstatus.VS` shift (bits `10:9`): vector extension context status.
pub const SSTATUS_VS_SHIFT: u64 = 9;
/// `sstatus.VS` mask (bits `10:9`).
pub const SSTATUS_VS_MASK: u64 = 0b11 << SSTATUS_VS_SHIFT;
/// `sstatus.FS` shift (bits `14:13`): floating-point extension context status.
pub const SSTATUS_FS_SHIFT: u64 = 13;
/// `sstatus.FS` mask (bits `14:13`).
pub const SSTATUS_FS_MASK: u64 = 0b11 << SSTATUS_FS_SHIFT;
/// `sstatus.SUM` (bit 18): permit supervisor user-memory access.
pub const SSTATUS_SUM: u64 = 1 << 18;
/// `sstatus.MXR` (bit 19): make executable pages readable.
pub const SSTATUS_MXR: u64 = 1 << 19;
/// `sstatus.SD` (bit 63): summary dirty bit (`FS == 3 || VS == 3`).
pub const SSTATUS_SD: u64 = 1u64 << 63;

/// Validated wrapper over the 64-bit `sstatus` CSR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sstatus(u64);

impl Sstatus {
    /// Wraps a raw 64-bit `sstatus` register value.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit `sstatus` value.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns the 2-bit `VS` field.
    #[inline]
    pub const fn vs_raw(self) -> u64 {
        (self.0 & SSTATUS_VS_MASK) >> SSTATUS_VS_SHIFT
    }

    /// Returns the 2-bit `FS` field.
    #[inline]
    pub const fn fs_raw(self) -> u64 {
        (self.0 & SSTATUS_FS_MASK) >> SSTATUS_FS_SHIFT
    }

    /// Recomputes `SD` so it equals `FS == Dirty || VS == Dirty`.
    #[inline]
    pub const fn sync_sd(self) -> Self {
        let dirty = self.fs_raw() == 3 || self.vs_raw() == 3;
        let cleared = self.0 & !SSTATUS_SD;
        Self(if dirty { cleared | SSTATUS_SD } else { cleared })
    }

    /// Updates `FS` (`0..=3`) and keeps `SD` consistent.
    #[inline]
    pub const fn with_fs(self, state: u64) -> Self {
        let raw = (self.0 & !SSTATUS_FS_MASK) | ((state & 0b11) << SSTATUS_FS_SHIFT);
        Self(raw).sync_sd()
    }

    /// Updates `VS` (`0..=3`) and keeps `SD` consistent.
    #[inline]
    pub const fn with_vs(self, state: u64) -> Self {
        let raw = (self.0 & !SSTATUS_VS_MASK) | ((state & 0b11) << SSTATUS_VS_SHIFT);
        Self(raw).sync_sd()
    }

    /// Prepares `sstatus` for a safe `sret` into U-mode (`SPP=0`, `SPIE=1`, `SIE=0`, `SUM=0`).
    #[inline]
    pub const fn prepare_user_return(self) -> Self {
        let raw = (self.0 & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM)) | SSTATUS_SPIE;
        Self(raw).sync_sd()
    }

    /// Verifies that `self` is safe for returning to U-mode via `sret`:
    /// `SPP == 0`, `SPIE == 1`, `SIE == 0`, `SUM == 0`, and `SD` matches `FS`/`VS`.
    #[inline]
    pub const fn is_valid_user_return(self) -> bool {
        let expected_sd = self.fs_raw() == 3 || self.vs_raw() == 3;
        let actual_sd = (self.0 & SSTATUS_SD) != 0;
        (self.0 & SSTATUS_SPP) == 0
            && (self.0 & SSTATUS_SPIE) != 0
            && (self.0 & SSTATUS_SIE) == 0
            && (self.0 & SSTATUS_SUM) == 0
            && actual_sd == expected_sd
    }
}
