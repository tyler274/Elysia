// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Virtual PCIe Type-0 configuration space, BAR sizing/alignment, capability
//! chain header, and bounded MSI-X table/PBA virtualization.

use alloc::vec;
use alloc::vec::Vec;

use crate::MdevError;

/// Standard PCI Type-0 configuration space size (bytes).
pub const PCI_CFG_SPACE_LEN: usize = 256;
/// Number of standard Type-0 BAR registers.
pub const PCI_BAR_COUNT: usize = 6;
/// Minimum BAR aperture size (4 KiB page).
pub const PCI_BAR_MIN_SIZE: u64 = 4_096;
/// Command register bit: Memory Space Enable.
pub const PCI_CMD_MEMORY_SPACE: u16 = 1 << 1;
/// Command register bit: Bus Master Enable.
pub const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
/// Command register bit: Interrupt Disable.
pub const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
/// Writable Command register mask (IO/MEM/BME/INTx disable).
pub const PCI_CMD_WRITABLE_MASK: u16 = 0x0407;
/// Status register bit: Capabilities List present.
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
/// PCI Capability ID for MSI-X.
pub const PCI_CAP_ID_MSIX: u8 = 0x11;
/// Offset of the first capability header in virtual config space.
pub const PCI_CAP_PTR_START: u8 = 0x40;
/// Maximum virtual MSI-X vectors per mediated device.
pub const MAX_MSIX_VECTORS: u16 = 64;
/// MSI-X vector control register bit: vector masked.
pub const MSIX_CTRL_MASK_BIT: u32 = 1;

/// Virtual BAR aperture descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualBar {
    /// Aperture size in bytes (`0` if unused, else power-of-two `>= 4096`).
    pub size: u64,
    /// Guest-assigned base address (aligned to `size`).
    pub base: u64,
    /// True when the BAR is prefetchable MMIO.
    pub prefetchable: bool,
    /// True when the BAR is in sizing-probe mode (after `0xFFFF_FFFF` write).
    pub sizing_probe: bool,
}

impl VirtualBar {
    /// Validate power-of-two sizing, alignment, and overflow-free bounds.
    pub const fn validate(size: u64, base: u64) -> Result<(), MdevError> {
        if size == 0 {
            return if base == 0 {
                Ok(())
            } else {
                Err(MdevError::InvalidPciConfig)
            };
        }
        if size < PCI_BAR_MIN_SIZE || !size.is_power_of_two() {
            return Err(MdevError::InvalidPciConfig);
        }
        if !base.is_multiple_of(size) || base.checked_add(size).is_none() {
            return Err(MdevError::InvalidPciConfig);
        }
        Ok(())
    }

    /// Return the 32-bit BAR size mask for guest sizing probes.
    #[must_use]
    pub const fn size_mask_lo(&self) -> u32 {
        if self.size == 0 {
            0
        } else {
            let flags = if self.prefetchable { 0x8u32 } else { 0u32 };
            (!(self.size as u32).wrapping_sub(1) & !0xFu32) | flags
        }
    }
}

/// Single virtualized MSI-X vector table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixEntry {
    /// Guest message address (64-bit).
    pub msg_addr: u64,
    /// Guest message data payload.
    pub msg_data: u32,
    /// Control register (bit 0 = masked).
    pub vector_ctrl: u32,
    /// Pending Bit Array (PBA) state.
    pub pending: bool,
}

impl Default for MsixEntry {
    fn default() -> Self {
        Self {
            msg_addr: 0,
            msg_data: 0,
            vector_ctrl: MSIX_CTRL_MASK_BIT,
            pending: false,
        }
    }
}

/// Bounded virtual MSI-X vector table and PBA tracker.
#[derive(Clone, Debug)]
pub struct MsixTable {
    entries: Vec<MsixEntry>,
    enabled: bool,
}

/// Validate that a requested MSI-X vector count is in `1..=MAX_MSIX_VECTORS`.
pub const fn validate_msix_count(vector_count: u16) -> Result<(), MdevError> {
    if vector_count == 0 || vector_count > MAX_MSIX_VECTORS {
        Err(MdevError::InvalidMsixVector)
    } else {
        Ok(())
    }
}

impl MsixTable {
    /// Create a masked MSI-X table with `1..=MAX_MSIX_VECTORS` vectors.
    pub fn new(vector_count: u16) -> Result<Self, MdevError> {
        validate_msix_count(vector_count)?;
        Ok(Self {
            entries: vec![MsixEntry::default(); usize::from(vector_count)],
            enabled: false,
        })
    }

    /// Number of configured vectors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always `false` for a valid table created via `MsixTable::new`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Enable or disable global MSI-X delivery.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Write one vector table entry after bounds checking `idx`.
    pub fn write_entry(
        &mut self,
        idx: u16,
        msg_addr: u64,
        msg_data: u32,
        vector_ctrl: u32,
    ) -> Result<(), MdevError> {
        let entry = self
            .entries
            .get_mut(usize::from(idx))
            .ok_or(MdevError::InvalidMsixVector)?;
        entry.msg_addr = msg_addr;
        entry.msg_data = msg_data;
        entry.vector_ctrl = vector_ctrl & MSIX_CTRL_MASK_BIT;
        Ok(())
    }

    /// Record an interrupt raise on `idx`; returns `true` if deliverable immediately.
    pub fn raise(&mut self, idx: u16) -> Result<bool, MdevError> {
        let entry = self
            .entries
            .get_mut(usize::from(idx))
            .ok_or(MdevError::InvalidMsixVector)?;
        if !self.enabled || (entry.vector_ctrl & MSIX_CTRL_MASK_BIT) != 0 {
            entry.pending = true;
            Ok(false)
        } else {
            entry.pending = false;
            Ok(true)
        }
    }

    /// Read the PBA pending flag for `idx`.
    pub fn is_pending(&self, idx: u16) -> Result<bool, MdevError> {
        let entry = self
            .entries
            .get(usize::from(idx))
            .ok_or(MdevError::InvalidMsixVector)?;
        Ok(entry.pending)
    }
}

/// Virtual PCIe Type-0 configuration space with read-only identity fields and MSI-X cap.
#[derive(Clone, Debug)]
pub struct VirtualPciConfig {
    bytes: [u8; PCI_CFG_SPACE_LEN],
    bars: [VirtualBar; PCI_BAR_COUNT],
    msix: MsixTable,
}

impl VirtualPciConfig {
    /// Construct a Type-0 config header for one mediated device.
    pub fn new(
        vendor_id: u16,
        device_id: u16,
        base_class: u8,
        subclass: u8,
        bar_sizes: [u64; PCI_BAR_COUNT],
        msix_vectors: u16,
    ) -> Result<Self, MdevError> {
        let msix = MsixTable::new(msix_vectors)?;
        let mut bars = [VirtualBar {
            size: 0,
            base: 0,
            prefetchable: false,
            sizing_probe: false,
        }; PCI_BAR_COUNT];
        for (i, &sz) in bar_sizes.iter().enumerate() {
            VirtualBar::validate(sz, 0)?;
            bars[i].size = sz;
            bars[i].prefetchable = sz > 0 && i == 2;
        }
        let mut bytes = [0u8; PCI_CFG_SPACE_LEN];
        bytes[0..2].copy_from_slice(&vendor_id.to_le_bytes());
        bytes[2..4].copy_from_slice(&device_id.to_le_bytes());
        bytes[6..8].copy_from_slice(&PCI_STATUS_CAP_LIST.to_le_bytes());
        bytes[10] = subclass;
        bytes[11] = base_class;
        bytes[14] = 0x00; // Type-0 header
        bytes[0x34] = PCI_CAP_PTR_START;
        // MSI-X capability at 0x40: Cap ID, Next=0, Message Control (N-1 vectors).
        let cap = usize::from(PCI_CAP_PTR_START);
        bytes[cap] = PCI_CAP_ID_MSIX;
        bytes[cap + 1] = 0x00;
        bytes[cap + 2..cap + 4].copy_from_slice(&(msix_vectors - 1).to_le_bytes());
        Ok(Self { bytes, bars, msix })
    }

    /// Read a 32-bit dword aligned inside `0..PCI_CFG_SPACE_LEN`.
    pub fn read_u32(&self, offset: usize) -> Result<u32, MdevError> {
        if !offset.is_multiple_of(4) || offset + 4 > PCI_CFG_SPACE_LEN {
            return Err(MdevError::InvalidPciConfig);
        }
        if (0x10..0x28).contains(&offset) {
            let idx = (offset - 0x10) / 4;
            if self.bars[idx].sizing_probe {
                return Ok(self.bars[idx].size_mask_lo());
            }
            return Ok(self.bars[idx].base as u32);
        }
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&self.bytes[offset..offset + 4]);
        Ok(u32::from_le_bytes(buf))
    }

    /// Write a 32-bit dword respecting read-only identity fields and BAR sizing probes.
    pub fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), MdevError> {
        if !offset.is_multiple_of(4) || offset + 4 > PCI_CFG_SPACE_LEN {
            return Err(MdevError::InvalidPciConfig);
        }
        if offset == 0x04 {
            let cmd = (val as u16) & PCI_CMD_WRITABLE_MASK;
            self.bytes[4..6].copy_from_slice(&cmd.to_le_bytes());
            return Ok(());
        }
        if (0x10..0x28).contains(&offset) {
            let idx = (offset - 0x10) / 4;
            if val == u32::MAX {
                self.bars[idx].sizing_probe = true;
            } else {
                let masked = u64::from(val & !0xFu32);
                VirtualBar::validate(self.bars[idx].size, masked)?;
                self.bars[idx].sizing_probe = false;
                self.bars[idx].base = masked;
            }
            return Ok(());
        }
        // Ignore writes to read-only IDs, class code, header type, and cap chain.
        Ok(())
    }

    /// True when guest enabled Memory Space decoding in the Command register.
    #[must_use]
    pub fn mem_decode_enabled(&self) -> bool {
        let cmd = u16::from_le_bytes([self.bytes[4], self.bytes[5]]);
        (cmd & PCI_CMD_MEMORY_SPACE) != 0
    }

    /// True when guest enabled Bus Master DMA in the Command register.
    #[must_use]
    pub fn bus_master_enabled(&self) -> bool {
        let cmd = u16::from_le_bytes([self.bytes[4], self.bytes[5]]);
        (cmd & PCI_CMD_BUS_MASTER) != 0
    }

    /// Borrow the virtualized MSI-X table.
    #[must_use]
    pub fn msix(&self) -> &MsixTable {
        &self.msix
    }

    /// Mutably borrow the virtualized MSI-X table.
    pub fn msix_mut(&mut self) -> &mut MsixTable {
        &mut self.msix
    }
}
