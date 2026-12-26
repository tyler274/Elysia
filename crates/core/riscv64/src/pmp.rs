//! RISC-V Physical Memory Protection (`pmpcfg` / `pmpaddr`) decoder and
//! lowest-index-wins access checker (`16` or `64` entries).

use crate::RiscvMmuError;

/// PMP address-matching mode (`pmpcfg.A`, bits `3..=4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PmpAddrMode {
    /// Entry disabled.
    Off = 0,
    /// Top-of-range `[prev_addr << 2, addr << 2)`.
    Tor = 1,
    /// Naturally aligned 4-byte region.
    Na4 = 2,
    /// Naturally aligned power-of-two region (`>= 8` bytes).
    Napot = 3,
}

impl PmpAddrMode {
    /// Decodes a 2-bit `A` field.
    #[inline]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x3 {
            0 => Self::Off,
            1 => Self::Tor,
            2 => Self::Na4,
            _ => Self::Napot,
        }
    }
}

/// PMP requested access type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmpAccess {
    /// Read access (`R`).
    Read,
    /// Write access (`W`).
    Write,
    /// Instruction fetch (`X`).
    Execute,
}

/// Single 8-bit `pmpcfg` entry (`R`, `W`, `X`, `A`, `L`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmpCfg(u8);

impl PmpCfg {
    /// Constructs a validated `PmpCfg` (rejecting reserved `R=0 && W=1`).
    #[inline]
    pub const fn new(
        read: bool,
        write: bool,
        exec: bool,
        mode: PmpAddrMode,
        locked: bool,
    ) -> Result<Self, RiscvMmuError> {
        if !read && write {
            return Err(RiscvMmuError::ReservedRwEncoding);
        }
        let raw = (read as u8)
            | ((write as u8) << 1)
            | ((exec as u8) << 2)
            | ((mode as u8) << 3)
            | ((locked as u8) << 7);
        Ok(Self(raw))
    }

    /// Wraps a raw `pmpcfg` byte, rejecting reserved `R=0 && W=1`.
    #[inline]
    pub const fn from_raw(raw: u8) -> Result<Self, RiscvMmuError> {
        if (raw & 0x01) == 0 && (raw & 0x02) != 0 {
            Err(RiscvMmuError::ReservedRwEncoding)
        } else {
            Ok(Self(raw))
        }
    }

    /// Disabled `OFF` entry.
    #[inline]
    pub const fn off() -> Self {
        Self(0)
    }

    /// Returns the raw `pmpcfg` byte.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns the address-matching mode (`A`).
    #[inline]
    pub const fn mode(self) -> PmpAddrMode {
        PmpAddrMode::from_raw((self.0 >> 3) & 0x3)
    }

    /// Returns `true` if `L` (lock / M-mode enforcement) bit is set.
    #[inline]
    pub const fn locked(self) -> bool {
        (self.0 & 0x80) != 0
    }

    /// Returns `true` if `access` is permitted by `R/W/X` bits.
    #[inline]
    pub const fn permits(self, access: PmpAccess) -> bool {
        match access {
            PmpAccess::Read => (self.0 & 0x01) != 0,
            PmpAccess::Write => (self.0 & 0x02) != 0,
            PmpAccess::Execute => (self.0 & 0x04) != 0,
        }
    }
}

/// Overflow-safe `NAPOT` decoder returning `(base_bytes, size_bytes)` in `u128`.
#[inline]
pub const fn decode_napot(pmpaddr: u64) -> (u128, u128) {
    let k = pmpaddr.trailing_ones();
    let size = 1u128 << (k + 3);
    let base = if k >= 64 {
        0u128
    } else {
        let mask = !((1u64 << k) - 1);
        ((pmpaddr & mask) as u128) << 2
    };
    (base, size)
}

/// Fixed-capacity PMP table (`N` entries, typically `16` or `64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmpTable<const N: usize> {
    cfgs: [PmpCfg; N],
    addrs: [u64; N],
}

impl<const N: usize> Default for PmpTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PmpTable<N> {
    /// Creates an empty PMP table with all entries `OFF`.
    pub const fn new() -> Self {
        Self {
            cfgs: [PmpCfg::off(); N],
            addrs: [0u64; N],
        }
    }

    /// Configures PMP entry `idx`, enforcing RISC-V Privileged Spec v1.12 §3.7.1
    /// PMP Lock (`L`) immutability for `idx` and `TOR`-paired `idx + 1`.
    pub fn set(&mut self, idx: usize, cfg: PmpCfg, pmpaddr: u64) -> Result<(), RiscvMmuError> {
        if idx >= N {
            return Err(RiscvMmuError::InvalidPmpConfig);
        }
        if self.cfgs[idx].locked() {
            return Err(RiscvMmuError::InvalidPmpConfig);
        }
        if idx + 1 < N
            && self.cfgs[idx + 1].locked()
            && matches!(self.cfgs[idx + 1].mode(), PmpAddrMode::Tor)
        {
            return Err(RiscvMmuError::InvalidPmpConfig);
        }
        self.cfgs[idx] = cfg;
        self.addrs[idx] = pmpaddr;
        Ok(())
    }

    /// Returns the `[start_bytes, end_bytes)` range of entry `idx`, or `None` if `OFF`/empty.
    pub const fn entry_range(&self, idx: usize) -> Option<(u128, u128)> {
        if idx >= N {
            return None;
        }
        let cfg = self.cfgs[idx];
        let addr = self.addrs[idx];
        match cfg.mode() {
            PmpAddrMode::Off => None,
            PmpAddrMode::Tor => {
                let prev = if idx == 0 {
                    0u128
                } else {
                    (self.addrs[idx - 1] as u128) << 2
                };
                let end = (addr as u128) << 2;
                if prev >= end { None } else { Some((prev, end)) }
            }
            PmpAddrMode::Na4 => {
                let base = (addr as u128) << 2;
                Some((base, base + 4))
            }
            PmpAddrMode::Napot => {
                let (base, size) = decode_napot(addr);
                Some((base, base + size))
            }
        }
    }

    /// Evaluates `[addr, addr + size)` against PMP entries using lowest-index-wins.
    /// Fails closed on zero-size/overflowing ranges, partial entry overlaps, or
    /// missing permissions.
    pub fn check_pmp_access(
        &self,
        addr: u64,
        size: u64,
        access: PmpAccess,
        is_machine_mode: bool,
    ) -> Result<(), RiscvMmuError> {
        if size == 0 || addr.checked_add(size).is_none() {
            return Err(RiscvMmuError::PmpDenied);
        }
        let acc_start = addr as u128;
        let acc_end = acc_start + (size as u128);

        let mut i = 0usize;
        while i < N {
            if let Some((r_start, r_end)) = self.entry_range(i) {
                let overlaps = acc_start < r_end && acc_end > r_start;
                if overlaps {
                    let fully_covered = acc_start >= r_start && acc_end <= r_end;
                    if !fully_covered {
                        return Err(RiscvMmuError::PmpDenied);
                    }
                    let cfg = self.cfgs[i];
                    if is_machine_mode && !cfg.locked() {
                        return Ok(());
                    }
                    return if cfg.permits(access) {
                        Ok(())
                    } else {
                        Err(RiscvMmuError::PmpDenied)
                    };
                }
            }
            i += 1;
        }

        if is_machine_mode {
            Ok(())
        } else {
            Err(RiscvMmuError::PmpDenied)
        }
    }

    /// Strict non-M-mode DMA range check rejecting null and all-ones poison
    /// physical addresses (`DAB-1213`) before evaluating PMP rules.
    pub fn check_pmp_dma_range(
        &self,
        addr: u64,
        size: u64,
        access: PmpAccess,
    ) -> Result<(), RiscvMmuError> {
        if addr == 0 || addr == 0xFFFF_FFFF || addr == u64::MAX {
            return Err(RiscvMmuError::PmpDenied);
        }
        self.check_pmp_access(addr, size, access, false)
    }
}
