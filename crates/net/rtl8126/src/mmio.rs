//! Isolated safe PCIe BAR MMIO register abstraction and aperture bounds checker
//! for the Realtek RTL8126 5GbE NIC (`10ec:8126`).
//!
//! No raw pointer dereferences live in this module. Platform code implements
//! [`MmioBus`] over mapped BAR memory (or [`FakeMmioBus`] for host, Miri, and
//! Kani verification).

use crate::{
    MAX_RESET_POLLS, Rtl8126Error, decode_phy_status, decode_phyar_read, encode_phyar_read,
    encode_phyar_write, phyar_write_complete, regs,
};

/// Default BAR2 MMIO register aperture size (64 KiB) for RTL8126.
pub const RTL8126_BAR_SIZE: usize = 0x10_000;

/// Maximum poll iterations for a single `PHYAR` MDIO transaction.
pub const MAX_MDIO_POLLS: u32 = 256;

/// Error returned when a BAR MMIO offset violates bounds or alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarError {
    OutOfBounds {
        offset: usize,
        width: usize,
        bar_len: usize,
    },
    Misaligned {
        offset: usize,
        width: usize,
    },
    /// All-ones MMIO poison read (`0xFF` / `0xFFFF_FFFF`) indicating hot-unplug or bus fault.
    BusPoisoned,
}

/// Checked PCIe BAR MMIO aperture enforcing alignment and non-overflowing bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarAperture {
    base: u64,
    len: usize,
}

impl BarAperture {
    /// Creates a new checked BAR aperture.
    #[must_use]
    pub const fn new(base: u64, len: usize) -> Self {
        Self { base, len }
    }

    /// Physical/virtual base address of the aperture.
    #[must_use]
    pub const fn base(self) -> u64 {
        self.base
    }

    /// Length in bytes of the aperture.
    #[must_use]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns `true` when the aperture has zero bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Validates that `[offset, offset + width)` fits inside the BAR and obeys
    /// natural alignment for `width` (`1`, `2`, or `4` bytes).
    pub const fn check_access(self, offset: usize, width: usize) -> Result<(), BarError> {
        if width == 0 || !width.is_power_of_two() || width > 4 {
            return Err(BarError::Misaligned { offset, width });
        }
        if (offset & (width - 1)) != 0 {
            return Err(BarError::Misaligned { offset, width });
        }
        let end = match offset.checked_add(width) {
            Some(v) => v,
            None => {
                return Err(BarError::OutOfBounds {
                    offset,
                    width,
                    bar_len: self.len,
                });
            }
        };
        if end > self.len {
            return Err(BarError::OutOfBounds {
                offset,
                width,
                bar_len: self.len,
            });
        }
        Ok(())
    }
}

/// Isolated safe MMIO register bus interface.
///
/// Implementations must enforce aperture bounds and alignment using
/// [`BarAperture::check_access`].
pub trait MmioBus {
    /// Total BAR length in bytes.
    fn bar_len(&self) -> usize;

    /// Reads an 8-bit register at `offset`.
    fn read_u8(&self, offset: usize) -> Result<u8, BarError>;

    /// Reads a naturally aligned 16-bit little-endian register at `offset`.
    fn read_u16(&self, offset: usize) -> Result<u16, BarError>;

    /// Reads a naturally aligned 32-bit little-endian register at `offset`.
    fn read_u32(&self, offset: usize) -> Result<u32, BarError>;

    /// Writes an 8-bit register at `offset`.
    fn write_u8(&mut self, offset: usize, val: u8) -> Result<(), BarError>;

    /// Writes a naturally aligned 16-bit little-endian register at `offset`.
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), BarError>;

    /// Writes a naturally aligned 32-bit little-endian register at `offset`.
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), BarError>;

    /// Writes a 64-bit DMA address split across consecutive low/high 32-bit
    /// registers (`lo_offset` then `hi_offset`).
    fn write_u64_split(
        &mut self,
        lo_offset: usize,
        hi_offset: usize,
        addr: u64,
    ) -> Result<(), BarError> {
        self.write_u32(lo_offset, addr as u32)?;
        self.write_u32(hi_offset, (addr >> 32) as u32)
    }
}

/// Deterministic in-memory BAR model for host, Miri, and Kani testing.
#[derive(Debug, Clone)]
pub struct FakeMmioBus<const LEN: usize> {
    bytes: [u8; LEN],
    write_count: u64,
    auto_clear_rst: bool,
    auto_complete_phyar: bool,
    phy_regs: [u16; 32],
    stick_rst_polls: u32,
}

impl<const LEN: usize> Default for FakeMmioBus<LEN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LEN: usize> FakeMmioBus<LEN> {
    /// Creates a zero-initialized fake BAR with reset and MDIO auto-completion enabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; LEN],
            write_count: 0,
            auto_clear_rst: true,
            auto_complete_phyar: true,
            phy_regs: [0u16; 32],
            stick_rst_polls: 0,
        }
    }

    /// Configures how many reads of `CHIP_CMD` still observe `CR_RST` set before clearing.
    pub fn set_stick_rst_polls(&mut self, polls: u32) {
        self.stick_rst_polls = polls;
    }

    /// Controls whether writes to `CHIP_CMD` with `CR_RST` automatically clear.
    pub fn set_auto_clear_rst(&mut self, enabled: bool) {
        self.auto_clear_rst = enabled;
    }

    /// Controls whether `PHYAR` read/write requests immediately flip `PHYAR_FLAG`.
    pub fn set_auto_complete_phyar(&mut self, enabled: bool) {
        self.auto_complete_phyar = enabled;
    }

    /// Sets the value of a simulated MDIO PHY register (`0..32`).
    pub fn seed_phy_reg(&mut self, reg: u8, val: u16) {
        if (reg as usize) < self.phy_regs.len() {
            self.phy_regs[reg as usize] = val;
        }
    }

    /// Returns the last value written to a simulated MDIO PHY register (`0..32`).
    #[must_use]
    pub const fn phy_reg(&self, reg: u8) -> u16 {
        if (reg as usize) < 32 {
            self.phy_regs[reg as usize]
        } else {
            0
        }
    }

    /// Total number of register writes performed.
    #[must_use]
    pub const fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Seeds a 6-byte MAC address into `MAC0..MAC4`.
    pub fn seed_mac(&mut self, mac: [u8; 6]) {
        for (i, b) in mac.iter().enumerate() {
            if regs::MAC0 + i < LEN {
                self.bytes[regs::MAC0 + i] = *b;
            }
        }
    }

    /// Seeds raw 32-bit `PHY_STATUS` value.
    pub fn seed_phy_status(&mut self, raw: u32) {
        let _ = self.write_u32(regs::PHY_STATUS, raw);
    }

    const fn aperture(&self) -> BarAperture {
        BarAperture::new(0, LEN)
    }
}

impl<const LEN: usize> MmioBus for FakeMmioBus<LEN> {
    fn bar_len(&self) -> usize {
        LEN
    }

    fn read_u8(&self, offset: usize) -> Result<u8, BarError> {
        self.aperture().check_access(offset, 1)?;
        Ok(self.bytes[offset])
    }

    fn read_u16(&self, offset: usize) -> Result<u16, BarError> {
        self.aperture().check_access(offset, 2)?;
        Ok(u16::from_le_bytes([
            self.bytes[offset],
            self.bytes[offset + 1],
        ]))
    }

    fn read_u32(&self, offset: usize) -> Result<u32, BarError> {
        self.aperture().check_access(offset, 4)?;
        Ok(u32::from_le_bytes([
            self.bytes[offset],
            self.bytes[offset + 1],
            self.bytes[offset + 2],
            self.bytes[offset + 3],
        ]))
    }

    fn write_u8(&mut self, offset: usize, val: u8) -> Result<(), BarError> {
        self.aperture().check_access(offset, 1)?;
        self.write_count = self.write_count.saturating_add(1);
        if offset == regs::CHIP_CMD && (val & regs::CR_RST) != 0 && self.auto_clear_rst {
            if self.stick_rst_polls == 0 {
                self.bytes[offset] = val & !regs::CR_RST;
                return Ok(());
            }
            self.stick_rst_polls -= 1;
        }
        self.bytes[offset] = val;
        Ok(())
    }

    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), BarError> {
        self.aperture().check_access(offset, 2)?;
        self.write_count = self.write_count.saturating_add(1);
        let b = val.to_le_bytes();
        self.bytes[offset] = b[0];
        self.bytes[offset + 1] = b[1];
        Ok(())
    }

    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), BarError> {
        self.aperture().check_access(offset, 4)?;
        self.write_count = self.write_count.saturating_add(1);
        let mut stored = val;
        if offset == regs::PHYAR && self.auto_complete_phyar {
            let reg = ((val >> regs::PHYAR_REG_SHIFT) & regs::PHYAR_REG_MASK) as usize;
            if (val & regs::PHYAR_FLAG) != 0 {
                // Write transaction: store data into fake PHY reg and clear FLAG.
                if reg < self.phy_regs.len() {
                    self.phy_regs[reg] = (val & regs::PHYAR_DATA_MASK) as u16;
                }
                stored = val & !regs::PHYAR_FLAG;
            } else {
                // Read transaction: populate data from fake PHY reg and set FLAG.
                let data = if reg < self.phy_regs.len() {
                    u32::from(self.phy_regs[reg])
                } else {
                    0
                };
                stored = regs::PHYAR_FLAG | ((reg as u32) << regs::PHYAR_REG_SHIFT) | data;
            }
        }
        let b = stored.to_le_bytes();
        self.bytes[offset] = b[0];
        self.bytes[offset + 1] = b[1];
        self.bytes[offset + 2] = b[2];
        self.bytes[offset + 3] = b[3];
        Ok(())
    }
}

/// Safe RTL8126 MMIO register helper operations over any [`MmioBus`].
pub struct Rtl8126Mmio;

impl Rtl8126Mmio {
    /// Issues `CR_RST` and polls `CHIP_CMD` up to `MAX_RESET_POLLS` iterations.
    pub fn soft_reset(bus: &mut impl MmioBus) -> Result<u32, Rtl8126Error> {
        bus.write_u8(regs::CHIP_CMD, regs::CR_RST)
            .map_err(|_| Rtl8126Error::InvalidDmaAddress)?;
        let mut polls = 0u32;
        while polls < MAX_RESET_POLLS {
            polls += 1;
            let cmd = bus
                .read_u8(regs::CHIP_CMD)
                .map_err(|_| Rtl8126Error::InvalidDmaAddress)?;
            if cmd == u8::MAX {
                return Err(Rtl8126Error::BusPoisoned);
            }
            if (cmd & regs::CR_RST) == 0 {
                return Ok(polls);
            }
        }
        Err(Rtl8126Error::ResetTimeout { polls })
    }

    /// Programs the 64-bit aligned TX normal-priority descriptor ring base (`TNPDS`).
    pub fn program_tx_ring(bus: &mut impl MmioBus, phys_addr: u64) -> Result<(), Rtl8126Error> {
        if phys_addr == 0 || (phys_addr & 0xFF) != 0 {
            return Err(Rtl8126Error::InvalidDmaAddress);
        }
        bus.write_u64_split(regs::TNPDS_LO, regs::TNPDS_HI, phys_addr)
            .map_err(|_| Rtl8126Error::InvalidDmaAddress)
    }

    /// Programs the 64-bit aligned RX descriptor ring base (`RDSAR`).
    pub fn program_rx_ring(bus: &mut impl MmioBus, phys_addr: u64) -> Result<(), Rtl8126Error> {
        if phys_addr == 0 || (phys_addr & 0xFF) != 0 {
            return Err(Rtl8126Error::InvalidDmaAddress);
        }
        bus.write_u64_split(regs::RDSAR_LO, regs::RDSAR_HI, phys_addr)
            .map_err(|_| Rtl8126Error::InvalidDmaAddress)
    }

    /// Rings the TX normal-priority queue doorbell (`TP_POLL_8125`).
    pub fn doorbell_tx(bus: &mut impl MmioBus) -> Result<(), BarError> {
        bus.write_u8(regs::TP_POLL_8125, regs::TP_POLL_NPQ)
    }

    /// Enables or disables `CHIP_CMD` TX/RX engines.
    pub fn set_engines(bus: &mut impl MmioBus, tx: bool, rx: bool) -> Result<(), BarError> {
        let mut cmd = 0u8;
        if tx {
            cmd |= regs::CR_TE;
        }
        if rx {
            cmd |= regs::CR_RE;
        }
        bus.write_u8(regs::CHIP_CMD, cmd)
    }

    /// Locks or unlocks EEPROM/config writes via `CFG9346`.
    pub fn set_cfg9346_unlocked(bus: &mut impl MmioBus, unlocked: bool) -> Result<(), BarError> {
        let val = if unlocked {
            regs::CFG9346_UNLOCK
        } else {
            regs::CFG9346_LOCK
        };
        bus.write_u8(regs::CFG9346, val)
    }

    /// Sets the `RX_MAX_SIZE` frame ceiling register.
    pub fn set_rx_max_size(bus: &mut impl MmioBus, max_bytes: u16) -> Result<(), BarError> {
        bus.write_u16(regs::RX_MAX_SIZE, max_bytes)
    }

    /// Writes the interrupt mask register (`IMR0_8125`).
    pub fn set_imr(bus: &mut impl MmioBus, mask: u32) -> Result<(), BarError> {
        bus.write_u32(regs::IMR0_8125, mask)
    }

    /// Reads and write-1-clears the interrupt status register (`ISR0_8125`).
    ///
    /// Fails closed on all-ones poison reads without writing back `0xFFFF_FFFF`.
    pub fn ack_isr(bus: &mut impl MmioBus) -> Result<u32, BarError> {
        let pending = bus.read_u32(regs::ISR0_8125)?;
        if pending == u32::MAX {
            return Err(BarError::BusPoisoned);
        }
        if pending != 0 {
            bus.write_u32(regs::ISR0_8125, pending)?;
        }
        Ok(pending)
    }

    /// Reads the 6-byte hardware MAC address from `MAC0..MAC4`.
    pub fn read_mac(bus: &impl MmioBus) -> Result<[u8; 6], BarError> {
        let mut mac = [0u8; 6];
        for (i, slot) in mac.iter_mut().enumerate() {
            *slot = bus.read_u8(regs::MAC0 + i)?;
        }
        Ok(mac)
    }

    /// Reads and decodes `PHY_STATUS`.
    pub fn read_phy_status(bus: &impl MmioBus) -> Result<crate::PhyStatus, BarError> {
        let raw = bus.read_u32(regs::PHY_STATUS)?;
        Ok(decode_phy_status(raw))
    }

    /// Performs a bounded-poll MDIO read through `PHYAR`.
    pub fn phy_read(bus: &mut impl MmioBus, reg: u8) -> Result<u16, Rtl8126Error> {
        let cmd = encode_phyar_read(reg)?;
        bus.write_u32(regs::PHYAR, cmd)
            .map_err(|_| Rtl8126Error::InvalidMdioRegister { reg })?;
        let mut polls = 0u32;
        while polls < MAX_MDIO_POLLS {
            polls += 1;
            let raw = bus
                .read_u32(regs::PHYAR)
                .map_err(|_| Rtl8126Error::InvalidMdioRegister { reg })?;
            if raw == u32::MAX {
                return Err(Rtl8126Error::BusPoisoned);
            }
            if let Some(val) = decode_phyar_read(raw) {
                return Ok(val);
            }
        }
        Err(Rtl8126Error::ResetTimeout { polls })
    }

    /// Performs a bounded-poll MDIO write through `PHYAR`.
    pub fn phy_write(bus: &mut impl MmioBus, reg: u8, data: u16) -> Result<(), Rtl8126Error> {
        let cmd = encode_phyar_write(reg, data)?;
        bus.write_u32(regs::PHYAR, cmd)
            .map_err(|_| Rtl8126Error::InvalidMdioRegister { reg })?;
        let mut polls = 0u32;
        while polls < MAX_MDIO_POLLS {
            polls += 1;
            let raw = bus
                .read_u32(regs::PHYAR)
                .map_err(|_| Rtl8126Error::InvalidMdioRegister { reg })?;
            if raw == u32::MAX {
                return Err(Rtl8126Error::BusPoisoned);
            }
            if phyar_write_complete(raw) {
                return Ok(());
            }
        }
        Err(Rtl8126Error::ResetTimeout { polls })
    }
}
