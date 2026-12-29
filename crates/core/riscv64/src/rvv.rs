//! Pure-safe RISC-V Vector Extension (`RVV 1.0`) configuration, `vtype`, `vl`,
//! and extension context-state (`VS`/`FS`) validation helpers.

use crate::RiscvMmuError;

/// Minimum legal `VLEN` in bits under RVV 1.0 (`Zve64*` / `V`).
pub const RVV_MIN_VLEN: u32 = 64;
/// Maximum architectural `VLEN` in bits under RVV 1.0 (`2^16`).
pub const RVV_MAX_VLEN: u32 = 65_536;
/// Minimum legal `ELEN` in bits.
pub const RVV_MIN_ELEN: u32 = 8;
/// Maximum legal `ELEN` in bits for `RV64` (`V` profile).
pub const RVV_MAX_ELEN: u32 = 64;
/// Number of vector architectural registers (`v0..=v31`).
pub const RVV_NUM_REGS: usize = 32;

/// `vtype.vill` bit (XLEN-1 on RV64).
pub const VTYPE_VILL: u64 = 1u64 << 63;
/// `vtype.vma` mask-agnostic bit (`vtype[7]`).
pub const VTYPE_VMA: u64 = 1 << 7;
/// `vtype.vta` tail-agnostic bit (`vtype[6]`).
pub const VTYPE_VTA: u64 = 1 << 6;
/// `vtype.vsew` field shift (`vtype[5:3]`).
pub const VTYPE_VSEW_SHIFT: u64 = 3;
/// `vtype.vlmul` field mask (`vtype[2:0]`).
pub const VTYPE_VLMUL_MASK: u64 = 0b111;
/// Reserved bits `vtype[62:8]` that must be zero in valid encodings.
pub const VTYPE_RESERVED_MASK: u64 = ((1u64 << 55) - 1) << 8;

/// Validated `RVV 1.0` hardware configuration (`VLEN`, `ELEN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RvvConfig {
    /// Vector register length in bits (power of two, `64..=65536`).
    pub vlen: u32,
    /// Maximum element width in bits (power of two, `8..=64`, `<= vlen`).
    pub elen: u32,
}

impl RvvConfig {
    /// Validates and constructs an `RvvConfig`.
    pub const fn new(vlen: u32, elen: u32) -> Result<Self, RiscvMmuError> {
        if vlen < RVV_MIN_VLEN || vlen > RVV_MAX_VLEN || !vlen.is_power_of_two() {
            return Err(RiscvMmuError::InvalidRvvConfig);
        }
        if elen < RVV_MIN_ELEN || elen > RVV_MAX_ELEN || !elen.is_power_of_two() {
            return Err(RiscvMmuError::InvalidRvvConfig);
        }
        if elen > vlen {
            return Err(RiscvMmuError::InvalidRvvConfig);
        }
        Ok(Self { vlen, elen })
    }

    /// Returns `vlenb` (`VLEN / 8`).
    #[inline]
    pub const fn vlenb(self) -> u32 {
        self.vlen / 8
    }

    /// Returns total register-file save area size in bytes (`32 * vlenb`),
    /// overflow-checked.
    #[inline]
    pub const fn context_bytes(self) -> Option<usize> {
        (self.vlenb() as usize).checked_mul(RVV_NUM_REGS)
    }
}

/// Selected element width (`vtype.vsew`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Vsew {
    /// 8-bit elements (`vsew == 0`).
    E8 = 0,
    /// 16-bit elements (`vsew == 1`).
    E16 = 1,
    /// 32-bit elements (`vsew == 2`).
    E32 = 2,
    /// 64-bit elements (`vsew == 3`).
    E64 = 3,
}

impl Vsew {
    /// Decodes the 3-bit `vsew` field, rejecting reserved values `4..=7`.
    #[inline]
    pub const fn from_raw(raw: u8) -> Result<Self, RiscvMmuError> {
        match raw {
            0 => Ok(Self::E8),
            1 => Ok(Self::E16),
            2 => Ok(Self::E32),
            3 => Ok(Self::E64),
            _ => Err(RiscvMmuError::InvalidVtype),
        }
    }

    /// Element width in bits (`8`, `16`, `32`, or `64`).
    #[inline]
    pub const fn bits(self) -> u32 {
        8u32 << (self as u32)
    }
}

/// Vector register group multiplier (`vtype.vlmul`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Vlmul {
    /// `LMUL = 1` (`0`).
    M1 = 0,
    /// `LMUL = 2` (`1`).
    M2 = 1,
    /// `LMUL = 4` (`2`).
    M4 = 2,
    /// `LMUL = 8` (`3`).
    M8 = 3,
    /// `LMUL = 1/8` (`5`).
    Mf8 = 5,
    /// `LMUL = 1/4` (`6`).
    Mf4 = 6,
    /// `LMUL = 1/2` (`7`).
    Mf2 = 7,
}

impl Vlmul {
    /// Decodes the 3-bit `vlmul` field, rejecting reserved encoding `4`.
    #[inline]
    pub const fn from_raw(raw: u8) -> Result<Self, RiscvMmuError> {
        match raw {
            0 => Ok(Self::M1),
            1 => Ok(Self::M2),
            2 => Ok(Self::M4),
            3 => Ok(Self::M8),
            5 => Ok(Self::Mf8),
            6 => Ok(Self::Mf4),
            7 => Ok(Self::Mf2),
            _ => Err(RiscvMmuError::InvalidVtype),
        }
    }

    /// Returns `(num, den)` representing the rational multiplier `LMUL = num / den`.
    #[inline]
    pub const fn ratio(self) -> (u32, u32) {
        match self {
            Self::M1 => (1, 1),
            Self::M2 => (2, 1),
            Self::M4 => (4, 1),
            Self::M8 => (8, 1),
            Self::Mf8 => (1, 8),
            Self::Mf4 => (1, 4),
            Self::Mf2 => (1, 2),
        }
    }
}

/// Decoded `RVV 1.0` `vtype` CSR value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vtype {
    /// Illegal `vtype` flag (`vtype[XLEN-1]`).
    pub vill: bool,
    /// Mask-agnostic policy (`vtype[7]`).
    pub vma: bool,
    /// Tail-agnostic policy (`vtype[6]`).
    pub vta: bool,
    /// Selected element width (`vtype[5:3]`).
    pub vsew: Vsew,
    /// Register group multiplier (`vtype[2:0]`).
    pub vlmul: Vlmul,
}

impl Vtype {
    /// Decodes a raw 64-bit `vtype` CSR value.
    ///
    /// If `vill == 1`, all remaining bits must be `0` per RVV 1.0 Section 3.4.
    /// If `vill == 0`, reserved bits `62:8` must be `0` and `vsew`/`vlmul` valid.
    pub const fn from_raw(raw: u64) -> Result<Self, RiscvMmuError> {
        let vill = (raw & VTYPE_VILL) != 0;
        if vill {
            if (raw & !VTYPE_VILL) != 0 {
                return Err(RiscvMmuError::InvalidVtype);
            }
            return Ok(Self {
                vill: true,
                vma: false,
                vta: false,
                vsew: Vsew::E8,
                vlmul: Vlmul::M1,
            });
        }
        if (raw & VTYPE_RESERVED_MASK) != 0 {
            return Err(RiscvMmuError::InvalidVtype);
        }
        let vsew = match Vsew::from_raw(((raw >> VTYPE_VSEW_SHIFT) & 0b111) as u8) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let vlmul = match Vlmul::from_raw((raw & VTYPE_VLMUL_MASK) as u8) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(Self {
            vill: false,
            vma: (raw & VTYPE_VMA) != 0,
            vta: (raw & VTYPE_VTA) != 0,
            vsew,
            vlmul,
        })
    }

    /// Computes `VLMAX = VLEN * LMUL / SEW` for `cfg`, returning `None` if
    /// `vill` is set, `SEW > ELEN`, or `LMUL` is smaller than `SEW / ELEN`.
    pub const fn vlmax(self, cfg: RvvConfig) -> Option<u32> {
        if self.vill {
            return None;
        }
        let sew = self.vsew.bits();
        if sew > cfg.elen {
            return None;
        }
        let (num, den) = self.vlmul.ratio();
        // RVV 1.0 requires LMUL >= SEW / ELEN  <=>  num * ELEN >= den * SEW.
        if (num as u64) * (cfg.elen as u64) < (den as u64) * (sew as u64) {
            return None;
        }
        let numer = (cfg.vlen as u64) * (num as u64);
        let denom = (den as u64) * (sew as u64);
        if denom == 0 || !numer.is_multiple_of(denom) {
            return None;
        }
        Some((numer / denom) as u32)
    }
}

/// Returns `true` when `vl` is a legal vector length for `(cfg, vtype)`.
#[inline]
pub const fn validate_vl(cfg: RvvConfig, vtype: Vtype, vl: u32) -> bool {
    match vtype.vlmax(cfg) {
        Some(max) => vl <= max,
        None => false,
    }
}

/// Extension context state used by `sstatus.VS` and `sstatus.FS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtContextState {
    /// Disabled (`0`).
    Off = 0,
    /// Initial architectural state (`1`).
    Initial = 1,
    /// Clean copy matches memory backing (`2`).
    Clean = 2,
    /// Dirty state must be saved before switching tasks (`3`).
    Dirty = 3,
}

impl ExtContextState {
    /// Decodes a 2-bit `VS` / `FS` state field.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        match raw & 0b11 {
            0 => Self::Off,
            1 => Self::Initial,
            2 => Self::Clean,
            _ => Self::Dirty,
        }
    }

    /// Returns `true` when context switch must spill registers to the task frame.
    #[inline]
    pub const fn needs_save(self) -> bool {
        matches!(self, Self::Dirty)
    }

    /// Resulting state after spilling registers to memory.
    #[inline]
    pub const fn after_save(self) -> Self {
        match self {
            Self::Dirty => Self::Clean,
            other => other,
        }
    }

    /// Resulting state after loading registers from memory.
    #[inline]
    pub const fn after_restore(self) -> Self {
        match self {
            Self::Off => Self::Off,
            _ => Self::Clean,
        }
    }
}
