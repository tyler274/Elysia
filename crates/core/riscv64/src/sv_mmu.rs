//! RISC-V Privileged Spec v1.12 `Sv39` / `Sv48` / `Sv57` `Satp`, `Pte64`,
//! `W^X`, hugepage alignment, and canonical virtual-address validation.

use crate::RiscvMmuError;

/// `satp.MODE` field values (RISC-V Privileged Spec v1.12 Table 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SatpMode {
    /// No translation or protection.
    Bare = 0,
    /// Page-based 39-bit virtual addressing (3 levels).
    Sv39 = 8,
    /// Page-based 48-bit virtual addressing (4 levels).
    Sv48 = 9,
    /// Page-based 57-bit virtual addressing (5 levels).
    Sv57 = 10,
}

impl SatpMode {
    /// Decodes the 4-bit `satp.MODE` field, rejecting reserved encodings.
    #[inline]
    pub const fn from_raw(raw: u8) -> Result<Self, RiscvMmuError> {
        match raw {
            0 => Ok(Self::Bare),
            8 => Ok(Self::Sv39),
            9 => Ok(Self::Sv48),
            10 => Ok(Self::Sv57),
            _ => Err(RiscvMmuError::InvalidSatpMode),
        }
    }

    /// Returns the number of virtual address bits for this paging mode (`64` for `Bare`).
    #[inline]
    pub const fn va_bits(self) -> u8 {
        match self {
            Self::Bare => 64,
            Self::Sv39 => 39,
            Self::Sv48 => 48,
            Self::Sv57 => 57,
        }
    }
}

const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;
const SATP_ASID_MASK: u64 = 0xFFFF;

/// Supervisor Address Translation and Protection (`satp`) register value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Satp(u64);

impl Satp {
    /// Encodes a `Satp` value from `mode`, 16-bit `asid`, and 44-bit root `ppn`.
    #[inline]
    pub const fn new(mode: SatpMode, asid: u16, ppn: u64) -> Result<Self, RiscvMmuError> {
        if ppn > SATP_PPN_MASK {
            return Err(RiscvMmuError::InvalidPte);
        }
        let raw = ((mode as u64) << 60) | ((asid as u64) << 44) | (ppn & SATP_PPN_MASK);
        Ok(Self(raw))
    }

    /// Wraps a raw 64-bit `satp` register value.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit `satp` register value.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Decodes `satp.MODE`, failing closed on reserved modes.
    #[inline]
    pub const fn mode(self) -> Result<SatpMode, RiscvMmuError> {
        SatpMode::from_raw((self.0 >> 60) as u8)
    }

    /// Returns the 16-bit `ASID` field (`satp[59:44]`).
    #[inline]
    pub const fn asid(self) -> u16 {
        ((self.0 >> 44) & SATP_ASID_MASK) as u16
    }

    /// Returns the 44-bit root page-table `PPN` (`satp[43:0]`).
    #[inline]
    pub const fn ppn(self) -> u64 {
        self.0 & SATP_PPN_MASK
    }
}

/// Valid bit (`PTE[0]`).
pub const PTE_V: u64 = 1 << 0;
/// Read permission (`PTE[1]`).
pub const PTE_R: u64 = 1 << 1;
/// Write permission (`PTE[2]`).
pub const PTE_W: u64 = 1 << 2;
/// Execute permission (`PTE[3]`).
pub const PTE_X: u64 = 1 << 3;
/// User-mode accessible (`PTE[4]`).
pub const PTE_U: u64 = 1 << 4;
/// Global mapping (`PTE[5]`).
pub const PTE_G: u64 = 1 << 5;
/// Accessed bit (`PTE[6]`).
pub const PTE_A: u64 = 1 << 6;
/// Dirty bit (`PTE[7]`).
pub const PTE_D: u64 = 1 << 7;
/// Non-valid software swap-entry marker (`PTE[1]`, valid only when `PTE_V == 0`).
pub const PTE_SWAP_MARKER: u64 = 1 << 1;
/// Maximum swap offset stored in `PTE[51:6]` (`46` bits).
pub const MAX_SWAP_OFFSET: u64 = (1u64 << 46) - 1;
/// Maximum swap area type stored in `PTE[5:2]` (`4` bits).
pub const MAX_SWAP_TYPES: u8 = 16;

const PTE_RESERVED_HIGH_MASK: u64 = 0x7Fu64 << 54;

/// Page-table level for hugepage alignment checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PageLevel {
    /// Level 0 (`4 KiB` page).
    L0_4K = 0,
    /// Level 1 (`2 MiB` megapage).
    L1_2M = 1,
    /// Level 2 (`1 GiB` gigapage).
    L2_1G = 2,
    /// Level 3 (`512 GiB` terapage in `Sv48`/`Sv57`).
    L3_512G = 3,
}

/// RISC-V 64-bit Page Table Entry (`Sv39` / `Sv48` / `Sv57`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pte64(u64);

impl Pte64 {
    /// Wraps a raw 64-bit PTE.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit PTE value.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns the 44-bit physical page number `PPN` (`PTE[53:10]`).
    #[inline]
    pub const fn ppn(self) -> u64 {
        (self.0 >> 10) & SATP_PPN_MASK
    }

    /// Returns `true` if `PTE.V` is set.
    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.0 & PTE_V) != 0
    }

    /// Returns `true` if this invalid PTE encodes a software swap entry (`V=0`, `bit 1 = 1`).
    #[inline]
    pub const fn is_swap_entry(self) -> bool {
        !self.is_valid() && (self.0 & PTE_SWAP_MARKER) != 0
    }

    /// Encodes a non-valid swap PTE `(swap_type, offset)` (`V=0`, `bit 1 = 1`).
    #[inline]
    pub const fn from_swap_entry(swap_type: u8, offset: u64) -> Result<Self, RiscvMmuError> {
        if swap_type >= MAX_SWAP_TYPES || offset > MAX_SWAP_OFFSET {
            return Err(RiscvMmuError::InvalidPte);
        }
        Ok(Self(
            PTE_SWAP_MARKER | ((swap_type as u64) << 2) | (offset << 6),
        ))
    }

    /// Decodes `(swap_type, offset)` when this PTE encodes a software swap entry.
    #[inline]
    pub const fn swap_entry(self) -> Option<(u8, u64)> {
        if !self.is_swap_entry() {
            return None;
        }
        let swap_type = ((self.0 >> 2) & 0xF) as u8;
        let offset = (self.0 >> 6) & MAX_SWAP_OFFSET;
        Some((swap_type, offset))
    }

    /// Returns `true` if any of `R`, `W`, `X` is set (leaf PTE).
    #[inline]
    pub const fn is_leaf(self) -> bool {
        (self.0 & (PTE_R | PTE_W | PTE_X)) != 0
    }

    /// Validates `self` at `level` against RISC-V Privileged Spec v1.12 and `W^X`:
    /// - `V == 1` and reserved bits `54..=60` must be `0`.
    /// - Rejects reserved `R == 0 && W == 1` encoding.
    /// - Enforces `W^X` (`!(W == 1 && X == 1)`).
    /// - Non-leaf PTEs (`R=W=X=0`) are rejected at `L0_4K` and must have `D=A=U=0`.
    /// - Leaf PTEs must have `PPN` aligned to `9 * level` low zero bits (`4K`/`2M`/`1G`/`512G`).
    pub const fn validate(self, level: PageLevel) -> Result<(), RiscvMmuError> {
        if !self.is_valid() || (self.0 & PTE_RESERVED_HIGH_MASK) != 0 {
            return Err(RiscvMmuError::InvalidPte);
        }

        let r = (self.0 & PTE_R) != 0;
        let w = (self.0 & PTE_W) != 0;
        let x = (self.0 & PTE_X) != 0;

        if !r && w {
            return Err(RiscvMmuError::ReservedRwEncoding);
        }
        if w && x {
            return Err(RiscvMmuError::WxViolation);
        }

        if !self.is_leaf() {
            if matches!(level, PageLevel::L0_4K) || (self.0 & (PTE_U | PTE_A | PTE_D)) != 0 {
                return Err(RiscvMmuError::InvalidPte);
            }
            return Ok(());
        }

        let shift = (level as u32) * 9;
        if shift > 0 {
            let align_mask = (1u64 << shift) - 1;
            if (self.ppn() & align_mask) != 0 {
                return Err(RiscvMmuError::MisalignedHugepage);
            }
        }
        Ok(())
    }
}

/// Checks whether `va` is canonically sign-extended for `mode`
/// (bits `va_bits..64` all equal bit `va_bits - 1`).
#[inline]
pub const fn is_canonical_va(mode: SatpMode, va: u64) -> bool {
    match mode {
        SatpMode::Bare => true,
        SatpMode::Sv39 => (((va as i64) << 25) >> 25) as u64 == va,
        SatpMode::Sv48 => (((va as i64) << 16) >> 16) as u64 == va,
        SatpMode::Sv57 => (((va as i64) << 7) >> 7) as u64 == va,
    }
}

/// Checked wrapper returning `Err(NonCanonicalVa)` when `!is_canonical_va(mode, va)`.
#[inline]
pub const fn validate_canonical_va(mode: SatpMode, va: u64) -> Result<u64, RiscvMmuError> {
    if is_canonical_va(mode, va) {
        Ok(va)
    } else {
        Err(RiscvMmuError::NonCanonicalVa)
    }
}
