//! Pure-safe `#![no_std]` 24-GSI IOAPIC redirection table, routing engine, and
//! Linux `KVM_GET_IRQCHIP`/`KVM_SET_IRQCHIP` (`KVM_IRQCHIP_IOAPIC`) codec.

/// `KVM_IRQCHIP_IOAPIC` chip identifier in `struct kvm_irqchip`.
pub const KVM_IRQCHIP_IOAPIC: u32 = 2;
/// Total byte length of `struct kvm_irqchip`.
pub const KVM_IRQCHIP_SIZE: usize = 520;
/// Offset of `union chip` inside `struct kvm_irqchip`.
pub const IOAPIC_CHIP_OFFSET: usize = 8;
/// Byte length of `struct kvm_ioapic_state` (`base + ioregsel + id + irr + pad + 24*u64`).
pub const IOAPIC_STATE_SIZE: usize = 216;
/// Number of redirection entries (GSIs `0..24`) in an 82093AA IOAPIC.
pub const IOAPIC_NUM_PINS: usize = 24;
/// Bitmask of valid pins in the 24-bit IOAPIC `IRR` register.
pub const IOAPIC_IRR_MASK: u32 = (1u32 << IOAPIC_NUM_PINS) - 1;
/// Architectural default IOAPIC MMIO base address.
pub const IOAPIC_DEFAULT_BASE: u64 = 0xFEC0_0000;
/// IOAPIC `IOREGSEL` MMIO offset.
pub const IOAPIC_MMIO_REGSEL: u32 = 0x00;
/// IOAPIC `IOWIN` MMIO offset.
pub const IOAPIC_MMIO_WINDOW: u32 = 0x10;
/// IOAPIC indirect register index for `IOAPICID`.
pub const IOAPIC_REG_ID: u32 = 0x00;
/// IOAPIC indirect register index for `IOAPICVER`.
pub const IOAPIC_REG_VER: u32 = 0x01;
/// IOAPIC indirect register index for `IOAPICARB`.
pub const IOAPIC_REG_ARB: u32 = 0x02;
/// First indirect register index for redirection table entries (`0x10..=0x3F`).
pub const IOAPIC_REG_REDIR_BASE: u32 = 0x10;
/// Exclusive upper bound for redirection table indirect register indices (`0x40`).
const IOAPIC_REG_REDIR_END: u32 = IOAPIC_REG_REDIR_BASE + (IOAPIC_NUM_PINS as u32) * 2;
/// Version register value: version `0x11`, max redirection entry `23`.
pub const IOAPIC_VERSION_VALUE: u32 = ((IOAPIC_NUM_PINS as u32 - 1) << 16) | 0x11;

/// Redirection entry bit: destination mode (`0` = physical, `1` = logical).
pub const IOAPIC_REDIR_DEST_MODE: u64 = 1 << 11;
/// Redirection entry bit: delivery status (read-only).
pub const IOAPIC_REDIR_DELIVERY_STATUS: u64 = 1 << 12;
/// Redirection entry bit: interrupt input pin polarity (`1` = active low).
pub const IOAPIC_REDIR_ACTIVE_LOW: u64 = 1 << 13;
/// Redirection entry bit: remote IRR (read-only, level-triggered).
pub const IOAPIC_REDIR_REMOTE_IRR: u64 = 1 << 14;
/// Redirection entry bit: trigger mode (`0` = edge, `1` = level).
pub const IOAPIC_REDIR_TRIGGER_LEVEL: u64 = 1 << 15;
/// Redirection entry bit: interrupt mask (`1` = masked).
pub const IOAPIC_REDIR_MASK: u64 = 1 << 16;
/// Writable bitmask of a redirection entry (preserves read-only status/remote-IRR bits).
const IOAPIC_REDIR_RW_MASK: u64 = !(IOAPIC_REDIR_DELIVERY_STATUS | IOAPIC_REDIR_REMOTE_IRR);

/// IOAPIC redirection entry delivery mode (bits `[10:8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IoApicDeliveryMode {
    /// Deliver to all selected APICs as a fixed vector.
    Fixed = 0,
    /// Deliver to the lowest-priority selected APIC.
    LowestPriority = 1,
    /// Deliver as System Management Interrupt (`SMI`).
    Smi = 2,
    /// Reserved encoding `0b011` (ignored on routing).
    Reserved3 = 3,
    /// Deliver as Non-Maskable Interrupt (`NMI`).
    Nmi = 4,
    /// Deliver as `INIT` signal.
    Init = 5,
    /// Reserved encoding `0b110` (ignored on routing).
    Reserved6 = 6,
    /// Deliver as external `ExtINT` interrupt.
    ExtInt = 7,
}

impl IoApicDeliveryMode {
    /// Decodes a 3-bit delivery mode value.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            0 => Self::Fixed,
            1 => Self::LowestPriority,
            2 => Self::Smi,
            3 => Self::Reserved3,
            4 => Self::Nmi,
            5 => Self::Init,
            6 => Self::Reserved6,
            _ => Self::ExtInt,
        }
    }

    /// Returns `true` for architecturally reserved delivery mode encodings.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        matches!(self, Self::Reserved3 | Self::Reserved6)
    }
}

/// Decoded 64-bit IOAPIC redirection table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicRedirEntry {
    raw: u64,
}

impl Default for IoApicRedirEntry {
    fn default() -> Self {
        // Hardware reset state: masked.
        Self {
            raw: IOAPIC_REDIR_MASK,
        }
    }
}

impl IoApicRedirEntry {
    /// Wraps a raw 64-bit redirection table register value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    /// Builds a redirection entry from explicit fields.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        vector: u8,
        delivery_mode: IoApicDeliveryMode,
        logical_dest: bool,
        active_low: bool,
        level_triggered: bool,
        masked: bool,
        destination: u8,
    ) -> Self {
        let mut raw = (vector as u64) | (((delivery_mode as u8) as u64) << 8);
        if logical_dest {
            raw |= IOAPIC_REDIR_DEST_MODE;
        }
        if active_low {
            raw |= IOAPIC_REDIR_ACTIVE_LOW;
        }
        if level_triggered {
            raw |= IOAPIC_REDIR_TRIGGER_LEVEL;
        }
        if masked {
            raw |= IOAPIC_REDIR_MASK;
        }
        raw |= (destination as u64) << 56;
        Self { raw }
    }

    /// Returns the raw 64-bit redirection table register value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    /// Returns the interrupt vector (`bits [7:0]`).
    #[must_use]
    pub const fn vector(self) -> u8 {
        (self.raw & 0xFF) as u8
    }

    /// Returns the delivery mode (`bits [10:8]`).
    #[must_use]
    pub const fn delivery_mode(self) -> IoApicDeliveryMode {
        IoApicDeliveryMode::from_bits(((self.raw >> 8) & 0x7) as u8)
    }

    /// Returns `true` for logical destination mode, `false` for physical mode.
    #[must_use]
    pub const fn is_logical_dest(self) -> bool {
        (self.raw & IOAPIC_REDIR_DEST_MODE) != 0
    }

    /// Returns the read-only delivery status bit.
    #[must_use]
    pub const fn delivery_status(self) -> bool {
        (self.raw & IOAPIC_REDIR_DELIVERY_STATUS) != 0
    }

    /// Returns `true` for active-low polarity, `false` for active-high.
    #[must_use]
    pub const fn is_active_low(self) -> bool {
        (self.raw & IOAPIC_REDIR_ACTIVE_LOW) != 0
    }

    /// Returns the read-only Remote IRR bit (used for level-triggered GSIs).
    #[must_use]
    pub const fn remote_irr(self) -> bool {
        (self.raw & IOAPIC_REDIR_REMOTE_IRR) != 0
    }

    /// Returns `true` for level-triggered mode, `false` for edge-triggered.
    #[must_use]
    pub const fn is_level_triggered(self) -> bool {
        (self.raw & IOAPIC_REDIR_TRIGGER_LEVEL) != 0
    }

    /// Returns `true` if this GSI entry is masked.
    #[must_use]
    pub const fn is_masked(self) -> bool {
        (self.raw & IOAPIC_REDIR_MASK) != 0
    }

    /// Returns the 8-bit destination field (`bits [63:56]`).
    #[must_use]
    pub const fn destination(self) -> u8 {
        ((self.raw >> 56) & 0xFF) as u8
    }

    /// Returns a copy with the mask bit updated.
    #[must_use]
    pub const fn with_masked(self, masked: bool) -> Self {
        let raw = if masked {
            self.raw | IOAPIC_REDIR_MASK
        } else {
            self.raw & !IOAPIC_REDIR_MASK
        };
        Self { raw }
    }

    /// Returns a copy with the Remote IRR bit updated.
    #[must_use]
    pub const fn with_remote_irr(self, active: bool) -> Self {
        let raw = if active {
            self.raw | IOAPIC_REDIR_REMOTE_IRR
        } else {
            self.raw & !IOAPIC_REDIR_REMOTE_IRR
        };
        Self { raw }
    }
}

/// Resolved delivery target for a single asserted IOAPIC GSI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicRoute {
    /// Interrupt vector (`0..=255`).
    pub vector: u8,
    /// Delivery mode requested by the redirection entry.
    pub delivery_mode: IoApicDeliveryMode,
    /// `true` if `destination` is a logical mask, `false` if a physical APIC ID.
    pub logical_dest: bool,
    /// Raw 8-bit destination field from the redirection entry.
    pub destination: u8,
    /// `true` for level-triggered GSIs, `false` for edge-triggered.
    pub level_triggered: bool,
    /// `true` for active-low polarity.
    pub active_low: bool,
    /// Bitmask of target vCPU indices (bits `0..min(vcpu_count, 64)`).
    pub target_vcpu_mask: u64,
}

/// Resolves a single redirection entry against per-vCPU physical APIC IDs and
/// logical destination registers (`LDR` upper byte).
///
/// Returns `None` if `entry` is masked or specifies a reserved delivery mode.
#[must_use]
pub fn route_redir_entry(
    entry: IoApicRedirEntry,
    apic_ids: &[u8],
    ldrs: &[u8],
) -> Option<IoApicRoute> {
    let delivery_mode = entry.delivery_mode();
    if entry.is_masked() || delivery_mode.is_reserved() {
        return None;
    }
    let destination = entry.destination();
    let logical_dest = entry.is_logical_dest();
    let count = apic_ids.len().min(64);
    let mut target_vcpu_mask = 0u64;

    if logical_dest {
        let ldr_count = count.min(ldrs.len());
        let mut i = 0usize;
        while i < ldr_count {
            if (ldrs[i] & destination) != 0 {
                target_vcpu_mask |= 1u64 << i;
            }
            i += 1;
        }
    } else if destination == 0xFF {
        if count == 64 {
            target_vcpu_mask = u64::MAX;
        } else {
            target_vcpu_mask = (1u64 << count) - 1;
        }
    } else {
        let mut i = 0usize;
        while i < count {
            if apic_ids[i] == destination {
                target_vcpu_mask |= 1u64 << i;
            }
            i += 1;
        }
    }

    Some(IoApicRoute {
        vector: entry.vector(),
        delivery_mode,
        logical_dest,
        destination,
        level_triggered: entry.is_level_triggered(),
        active_low: entry.is_active_low(),
        target_vcpu_mask,
    })
}

/// 24-GSI IOAPIC state and redirection table with lossless `KVM_IRQCHIP_IOAPIC`
/// serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicRedirTable {
    /// Guest physical MMIO base address (`struct kvm_ioapic_state.base_address`).
    pub base_address: u64,
    /// Currently selected indirect register (`IOREGSEL`).
    pub ioregsel: u32,
    /// IOAPIC identification register (`IOAPICID`).
    pub id: u32,
    /// 24-bit latched Interrupt Request Register (`IRR`).
    irr: u32,
    /// 24 redirection entries indexed by GSI (`0..24`).
    entries: [IoApicRedirEntry; IOAPIC_NUM_PINS],
}

impl Default for IoApicRedirTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IoApicRedirTable {
    /// Creates a reset IOAPIC table at [`IOAPIC_DEFAULT_BASE`] with all 24 pins masked.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base_address: IOAPIC_DEFAULT_BASE,
            ioregsel: 0,
            id: 0,
            irr: 0,
            entries: [IoApicRedirEntry {
                raw: IOAPIC_REDIR_MASK,
            }; IOAPIC_NUM_PINS],
        }
    }

    /// Returns the latched 24-bit `IRR`.
    #[must_use]
    pub const fn irr(&self) -> u32 {
        self.irr
    }

    /// Marks `gsi` asserted in `IRR` if `gsi < IOAPIC_NUM_PINS`.
    pub fn assert_gsi_irr(&mut self, gsi: usize) {
        if gsi < IOAPIC_NUM_PINS {
            self.irr |= 1u32 << gsi;
        }
    }

    /// Clears `gsi` in `IRR` if `gsi < IOAPIC_NUM_PINS`.
    pub fn clear_gsi_irr(&mut self, gsi: usize) {
        if gsi < IOAPIC_NUM_PINS {
            self.irr &= !(1u32 << gsi);
        }
    }

    /// Returns redirection entry `gsi`, or `None` if out of bounds.
    #[must_use]
    pub const fn entry(&self, gsi: usize) -> Option<IoApicRedirEntry> {
        if gsi < IOAPIC_NUM_PINS {
            Some(self.entries[gsi])
        } else {
            None
        }
    }

    /// Replaces redirection entry `gsi`; returns `false` if `gsi >= IOAPIC_NUM_PINS`.
    pub fn set_entry(&mut self, gsi: usize, entry: IoApicRedirEntry) -> bool {
        if gsi < IOAPIC_NUM_PINS {
            self.entries[gsi] = entry;
            true
        } else {
            false
        }
    }

    /// Replaces redirection entry `gsi` from a raw 64-bit value.
    pub fn set_entry_raw(&mut self, gsi: usize, raw: u64) -> bool {
        self.set_entry(gsi, IoApicRedirEntry::from_raw(raw))
    }

    /// Handles a 32-bit MMIO read relative to `base_address`.
    #[must_use]
    pub fn read_mmio(&self, offset: u32) -> u32 {
        match offset {
            IOAPIC_MMIO_REGSEL => self.ioregsel,
            IOAPIC_MMIO_WINDOW => match self.ioregsel {
                IOAPIC_REG_ID | IOAPIC_REG_ARB => self.id,
                IOAPIC_REG_VER => IOAPIC_VERSION_VALUE,
                reg @ IOAPIC_REG_REDIR_BASE..IOAPIC_REG_REDIR_END => {
                    let delta = reg - IOAPIC_REG_REDIR_BASE;
                    let pin = (delta / 2) as usize;
                    let raw = self.entries[pin].raw();
                    if (delta & 1) == 0 {
                        raw as u32
                    } else {
                        (raw >> 32) as u32
                    }
                }
                _ => 0,
            },
            _ => 0,
        }
    }

    /// Handles a 32-bit MMIO write relative to `base_address`.
    ///
    /// Guest writes to redirection entries preserve read-only delivery status
    /// and Remote IRR bits.
    pub fn write_mmio(&mut self, offset: u32, val: u32) {
        match offset {
            IOAPIC_MMIO_REGSEL => self.ioregsel = val,
            IOAPIC_MMIO_WINDOW => match self.ioregsel {
                IOAPIC_REG_ID => self.id = val & 0x0F00_0000,
                reg @ IOAPIC_REG_REDIR_BASE..IOAPIC_REG_REDIR_END => {
                    let delta = reg - IOAPIC_REG_REDIR_BASE;
                    let pin = (delta / 2) as usize;
                    let cur = self.entries[pin].raw();
                    let next = if (delta & 1) == 0 {
                        (cur & 0xFFFF_FFFF_0000_0000) | u64::from(val)
                    } else {
                        (cur & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32)
                    };
                    let ro = cur & !IOAPIC_REDIR_RW_MASK;
                    self.entries[pin] =
                        IoApicRedirEntry::from_raw((next & IOAPIC_REDIR_RW_MASK) | ro);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Routes `gsi` to target vCPU(s) using per-vCPU physical APIC IDs and
    /// logical destination registers.
    #[must_use]
    pub fn route_gsi(&self, gsi: usize, apic_ids: &[u8], ldrs: &[u8]) -> Option<IoApicRoute> {
        let entry = self.entry(gsi)?;
        route_redir_entry(entry, apic_ids, ldrs)
    }

    /// Clears Remote IRR for any level-triggered redirection entry matching `vector`.
    pub fn eoi(&mut self, vector: u8) {
        for entry in &mut self.entries {
            if entry.is_level_triggered() && entry.vector() == vector && entry.remote_irr() {
                *entry = entry.with_remote_irr(false);
            }
        }
    }

    /// Serializes `struct kvm_ioapic_state` into a 216-byte little-endian buffer.
    #[must_use]
    pub fn to_ioapic_state_bytes(&self) -> [u8; IOAPIC_STATE_SIZE] {
        let mut out = [0u8; IOAPIC_STATE_SIZE];
        out[0..8].copy_from_slice(&self.base_address.to_le_bytes());
        out[8..12].copy_from_slice(&self.ioregsel.to_le_bytes());
        out[12..16].copy_from_slice(&self.id.to_le_bytes());
        out[16..20].copy_from_slice(&(self.irr & IOAPIC_IRR_MASK).to_le_bytes());
        // Bytes 20..24 are struct padding (zero).
        let mut i = 0usize;
        while i < IOAPIC_NUM_PINS {
            let off = 24 + i * 8;
            out[off..off + 8].copy_from_slice(&self.entries[i].raw().to_le_bytes());
            i += 1;
        }
        out
    }

    /// Deserializes `struct kvm_ioapic_state` from a 216-byte little-endian buffer.
    #[must_use]
    pub fn from_ioapic_state_bytes(bytes: &[u8; IOAPIC_STATE_SIZE]) -> Self {
        let base_address = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let ioregsel = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let irr =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) & IOAPIC_IRR_MASK;
        let mut entries = [IoApicRedirEntry::default(); IOAPIC_NUM_PINS];
        let mut i = 0usize;
        while i < IOAPIC_NUM_PINS {
            let off = 24 + i * 8;
            let raw = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            entries[i] = IoApicRedirEntry::from_raw(raw);
            i += 1;
        }
        Self {
            base_address,
            ioregsel,
            id,
            irr,
            entries,
        }
    }

    /// Serializes a full 520-byte `struct kvm_irqchip` with `chip_id = KVM_IRQCHIP_IOAPIC`.
    #[must_use]
    pub fn to_kvm_irqchip_bytes(&self) -> [u8; KVM_IRQCHIP_SIZE] {
        let mut out = [0u8; KVM_IRQCHIP_SIZE];
        out[0..4].copy_from_slice(&KVM_IRQCHIP_IOAPIC.to_le_bytes());
        let state = self.to_ioapic_state_bytes();
        out[IOAPIC_CHIP_OFFSET..IOAPIC_CHIP_OFFSET + IOAPIC_STATE_SIZE].copy_from_slice(&state);
        out
    }

    /// Deserializes a 520-byte `struct kvm_irqchip` with `chip_id = KVM_IRQCHIP_IOAPIC`.
    ///
    /// Returns `None` if `chip_id != KVM_IRQCHIP_IOAPIC` or header padding is non-zero.
    #[must_use]
    pub fn from_kvm_irqchip_bytes(bytes: &[u8; KVM_IRQCHIP_SIZE]) -> Option<Self> {
        let chip_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let pad = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if chip_id != KVM_IRQCHIP_IOAPIC || pad != 0 {
            return None;
        }
        let mut state = [0u8; IOAPIC_STATE_SIZE];
        state.copy_from_slice(&bytes[IOAPIC_CHIP_OFFSET..IOAPIC_CHIP_OFFSET + IOAPIC_STATE_SIZE]);
        Some(Self::from_ioapic_state_bytes(&state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioapic_mmio_routing_eoi_and_irqchip_roundtrip() {
        let mut ioapic = IoApicRedirTable::new();
        assert_eq!(ioapic.read_mmio(IOAPIC_MMIO_WINDOW), 0);
        ioapic.write_mmio(IOAPIC_MMIO_REGSEL, IOAPIC_REG_VER);
        assert_eq!(ioapic.read_mmio(IOAPIC_MMIO_WINDOW), IOAPIC_VERSION_VALUE);

        // Configure GSI 4: vector 0x34, fixed, physical APIC ID 2, unmasked, edge.
        let e4 = IoApicRedirEntry::new(
            0x34,
            IoApicDeliveryMode::Fixed,
            false,
            false,
            false,
            false,
            2,
        );
        ioapic.write_mmio(IOAPIC_MMIO_REGSEL, IOAPIC_REG_REDIR_BASE + 8);
        ioapic.write_mmio(IOAPIC_MMIO_WINDOW, e4.raw() as u32);
        ioapic.write_mmio(IOAPIC_MMIO_REGSEL, IOAPIC_REG_REDIR_BASE + 9);
        ioapic.write_mmio(IOAPIC_MMIO_WINDOW, (e4.raw() >> 32) as u32);
        assert_eq!(ioapic.entry(4), Some(e4));

        let apic_ids = [0u8, 1, 2, 3];
        let ldrs = [0x01u8, 0x02, 0x04, 0x08];
        let r4 = ioapic.route_gsi(4, &apic_ids, &ldrs).unwrap();
        assert_eq!(r4.vector, 0x34);
        assert_eq!(r4.target_vcpu_mask, 1u64 << 2);
        assert!(!r4.logical_dest);

        // Configure GSI 11: logical mask 0b1010 -> vCPUs 1 and 3, level-triggered.
        let e11 = IoApicRedirEntry::new(
            0x3B,
            IoApicDeliveryMode::LowestPriority,
            true,
            true,
            true,
            false,
            0b1010,
        )
        .with_remote_irr(true);
        assert!(ioapic.set_entry(11, e11));
        let r11 = ioapic.route_gsi(11, &apic_ids, &ldrs).unwrap();
        assert_eq!(r11.target_vcpu_mask, (1u64 << 1) | (1u64 << 3));
        assert!(r11.level_triggered && r11.active_low);

        // Guest MMIO write must preserve read-only Remote IRR bit.
        ioapic.write_mmio(IOAPIC_MMIO_REGSEL, IOAPIC_REG_REDIR_BASE + 22);
        ioapic.write_mmio(
            IOAPIC_MMIO_WINDOW,
            e11.raw() as u32 & !(IOAPIC_REDIR_REMOTE_IRR as u32),
        );
        assert!(ioapic.entry(11).unwrap().remote_irr());

        // EOI clears Remote IRR for matching level-triggered vector.
        ioapic.eoi(0x3B);
        assert!(!ioapic.entry(11).unwrap().remote_irr());

        // Broadcast physical destination 0xFF targets all registered vCPUs.
        let e_bcast = IoApicRedirEntry::new(
            0x40,
            IoApicDeliveryMode::Nmi,
            false,
            false,
            false,
            false,
            0xFF,
        );
        assert!(ioapic.set_entry(12, e_bcast));
        let rb = ioapic.route_gsi(12, &apic_ids, &ldrs).unwrap();
        assert_eq!(rb.target_vcpu_mask, 0b1111);

        // Masked pin, reserved delivery mode, and out-of-range GSI return None.
        assert!(ioapic.route_gsi(0, &apic_ids, &ldrs).is_none());
        assert!(ioapic.route_gsi(24, &apic_ids, &ldrs).is_none());
        ioapic.set_entry(
            13,
            IoApicRedirEntry::new(
                0x50,
                IoApicDeliveryMode::Reserved3,
                false,
                false,
                false,
                false,
                0,
            ),
        );
        assert!(ioapic.route_gsi(13, &apic_ids, &ldrs).is_none());

        ioapic.assert_gsi_irr(4);
        ioapic.assert_gsi_irr(11);
        ioapic.assert_gsi_irr(24);
        assert_eq!(ioapic.irr(), (1u32 << 4) | (1u32 << 11));
        ioapic.clear_gsi_irr(4);
        assert_eq!(ioapic.irr(), 1u32 << 11);

        // Lossless KVM_IRQCHIP_IOAPIC roundtrip.
        let raw = ioapic.to_kvm_irqchip_bytes();
        let decoded = IoApicRedirTable::from_kvm_irqchip_bytes(&raw).unwrap();
        assert_eq!(decoded, ioapic);

        let mut bad_chip = raw;
        bad_chip[0] = 1;
        assert!(IoApicRedirTable::from_kvm_irqchip_bytes(&bad_chip).is_none());
        let mut bad_pad = raw;
        bad_pad[4] = 1;
        assert!(IoApicRedirTable::from_kvm_irqchip_bytes(&bad_pad).is_none());
    }
}
