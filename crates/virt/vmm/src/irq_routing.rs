//! Pure-safe `#![no_std]` Linux KVM GSI routing table (`KVM_SET_GSI_ROUTING`),
//! x86 MSI-to-IPI decoding, and exact LP64 wire codecs for `kvm_msi`,
//! `kvm_clock_data`, `kvm_vcpu_events`, `kvm_debugregs`, and `kvm_xsave`.
//!
//! All struct sizes, field offsets, and constants are verified directly against
//! Linux UAPI `include/uapi/linux/kvm.h` and `arch/x86/include/uapi/asm/kvm.h`
//! (`linux-headers-7.3`).

#![forbid(unsafe_code)]

use crate::lapic::{IpiDeliveryMode, IpiDestMode, IpiDestShorthand, IpiRequest};

/// Maximum number of GSI routing entries retained in [`GsiRoutingTable`].
pub const MAX_GSI_ROUTES: usize = 64;
/// Byte size of `struct kvm_irq_routing` header (`nr: u32`, `flags: u32`).
pub const KVM_IRQ_ROUTING_HDR_SIZE: usize = 8;
/// Exact Linux x86_64 byte size of `struct kvm_irq_routing_entry` (16B hdr + 32B union).
pub const KVM_IRQ_ROUTING_ENTRY_SIZE: usize = 48;
/// `KVM_IRQ_ROUTING_IRQCHIP` entry type (`1`).
pub const KVM_IRQ_ROUTING_IRQCHIP: u32 = 1;
/// `KVM_IRQ_ROUTING_MSI` entry type (`2`).
pub const KVM_IRQ_ROUTING_MSI: u32 = 2;

/// `KVM_MSI_VALID_DEVID` flag bit (`1 << 0`).
pub const KVM_MSI_VALID_DEVID: u32 = 1 << 0;
/// Exact Linux byte size of `struct kvm_msi`.
pub const KVM_MSI_SIZE: usize = 32;
/// Exact Linux byte size of `struct kvm_clock_data`.
pub const KVM_CLOCK_DATA_SIZE: usize = 48;
/// `KVM_CLOCK_TSC_STABLE` flag (`2`).
pub const KVM_CLOCK_TSC_STABLE: u32 = 2;
/// `KVM_CLOCK_REALTIME` flag (`1 << 2`).
pub const KVM_CLOCK_REALTIME: u32 = 1 << 2;
/// `KVM_CLOCK_HOST_TSC` flag (`1 << 3`).
pub const KVM_CLOCK_HOST_TSC: u32 = 1 << 3;

/// Exact Linux x86_64 byte size of `struct kvm_vcpu_events`.
pub const KVM_VCPU_EVENTS_SIZE: usize = 64;
/// Exact Linux x86_64 byte size of `struct kvm_debugregs`.
pub const KVM_DEBUGREGS_SIZE: usize = 128;
/// Exact Linux x86_64 base byte size of `struct kvm_xsave` (`__u32 region[1024]`).
pub const KVM_XSAVE_SIZE: usize = 4096;

/// Architectural x86 MSI address window prefix (`0xFEE0_0000`).
pub const MSI_ADDR_HEADER_MASK: u32 = 0xFFF0_0000;
/// Required x86 MSI address prefix (`0xFEE0_0000`).
pub const MSI_ADDR_HEADER_VAL: u32 = 0xFEE0_0000;
/// Default x87 FPU Control Word (`FCW = 0x037F`) inside `FXSAVE`/`XSAVE`.
pub const XSAVE_DEFAULT_FCW: u16 = 0x037F;
/// Default SSE `MXCSR` (`0x1F80`) inside `FXSAVE`/`XSAVE`.
pub const XSAVE_DEFAULT_MXCSR: u32 = 0x1F80;
/// Default `XSTATE_BV` header bitmap (x87 + SSE enabled).
pub const XSAVE_DEFAULT_XSTATE_BV: u64 = 0x03;

/// Errors returned by KVM IRQ routing and UAPI codec validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqRoutingError {
    /// Input buffer is shorter than required for the header or entry count.
    BufferTooShort,
    /// `nr` exceeds [`MAX_GSI_ROUTES`].
    TooManyEntries,
    /// Unsupported `kvm_irq_routing_entry.type` value.
    UnsupportedType(u32),
    /// Non-zero reserved flags field.
    InvalidFlags,
    /// Arithmetic overflow computing serialized table length.
    LengthOverflow,
}

/// Decoded payload of a single `struct kvm_irq_routing_entry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GsiRouteKind {
    /// Legacy PIC/IOAPIC pin routing (`KVM_IRQ_ROUTING_IRQCHIP = 1`).
    Irqchip {
        /// Chip selector (`0` = PIC master, `1` = PIC slave, `2` = IOAPIC).
        irqchip: u32,
        /// Input pin on the target irqchip.
        pin: u32,
    },
    /// Message-Signaled Interrupt routing (`KVM_IRQ_ROUTING_MSI = 2`).
    Msi {
        /// Low 32 bits of MSI doorbell address.
        address_lo: u32,
        /// High 32 bits of MSI doorbell address.
        address_hi: u32,
        /// 32-bit MSI message data word.
        data: u32,
        /// Optional device ID (valid when `flags & KVM_MSI_VALID_DEVID != 0`).
        devid: u32,
    },
}

/// Single parsed entry inside [`GsiRoutingTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsiRouteEntry {
    /// Global System Interrupt number.
    pub gsi: u32,
    /// Entry flags (`KVM_MSI_VALID_DEVID` allowed on MSI entries).
    pub flags: u32,
    /// Target routing destination.
    pub kind: GsiRouteKind,
}

impl GsiRouteEntry {
    /// Parses one 48-byte little-endian `struct kvm_irq_routing_entry`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_IRQ_ROUTING_ENTRY_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        let gsi = read_u32_le(bytes, 0);
        let entry_type = read_u32_le(bytes, 4);
        let flags = read_u32_le(bytes, 8);
        let kind = match entry_type {
            KVM_IRQ_ROUTING_IRQCHIP => {
                if flags != 0 {
                    return Err(IrqRoutingError::InvalidFlags);
                }
                GsiRouteKind::Irqchip {
                    irqchip: read_u32_le(bytes, 16),
                    pin: read_u32_le(bytes, 20),
                }
            }
            KVM_IRQ_ROUTING_MSI => {
                if (flags & !KVM_MSI_VALID_DEVID) != 0 {
                    return Err(IrqRoutingError::InvalidFlags);
                }
                GsiRouteKind::Msi {
                    address_lo: read_u32_le(bytes, 16),
                    address_hi: read_u32_le(bytes, 20),
                    data: read_u32_le(bytes, 24),
                    devid: read_u32_le(bytes, 28),
                }
            }
            other => return Err(IrqRoutingError::UnsupportedType(other)),
        };
        Ok(Self { gsi, flags, kind })
    }

    /// Encodes this entry into its exact 48-byte Linux x86_64 wire layout.
    #[must_use]
    pub fn to_bytes(self) -> [u8; KVM_IRQ_ROUTING_ENTRY_SIZE] {
        let mut out = [0u8; KVM_IRQ_ROUTING_ENTRY_SIZE];
        write_u32_le(&mut out, 0, self.gsi);
        write_u32_le(&mut out, 8, self.flags);
        match self.kind {
            GsiRouteKind::Irqchip { irqchip, pin } => {
                write_u32_le(&mut out, 4, KVM_IRQ_ROUTING_IRQCHIP);
                write_u32_le(&mut out, 16, irqchip);
                write_u32_le(&mut out, 20, pin);
            }
            GsiRouteKind::Msi {
                address_lo,
                address_hi,
                data,
                devid,
            } => {
                write_u32_le(&mut out, 4, KVM_IRQ_ROUTING_MSI);
                write_u32_le(&mut out, 16, address_lo);
                write_u32_le(&mut out, 20, address_hi);
                write_u32_le(&mut out, 24, data);
                write_u32_le(&mut out, 28, devid);
            }
        }
        out
    }
}

/// Validates a `struct kvm_irq_routing` header `(nr, flags)` and computes its
/// exact total wire byte length (`8 + nr * 48`).
pub const fn validate_routing_header(nr: u32, flags: u32) -> Result<usize, IrqRoutingError> {
    if flags != 0 {
        return Err(IrqRoutingError::InvalidFlags);
    }
    let count = nr as usize;
    if count > MAX_GSI_ROUTES {
        return Err(IrqRoutingError::TooManyEntries);
    }
    let Some(entries_bytes) = count.checked_mul(KVM_IRQ_ROUTING_ENTRY_SIZE) else {
        return Err(IrqRoutingError::LengthOverflow);
    };
    let Some(total) = KVM_IRQ_ROUTING_HDR_SIZE.checked_add(entries_bytes) else {
        return Err(IrqRoutingError::LengthOverflow);
    };
    Ok(total)
}

/// Bounded per-VM GSI routing table populated by `KVM_SET_GSI_ROUTING`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsiRoutingTable {
    entries: [Option<GsiRouteEntry>; MAX_GSI_ROUTES],
    len: usize,
}

impl Default for GsiRoutingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GsiRoutingTable {
    /// Creates an empty GSI routing table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_GSI_ROUTES],
            len: 0,
        }
    }

    /// Returns the number of installed routing entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no routing entries are installed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns an iterator over all installed routing entries.
    pub fn entries(&self) -> impl Iterator<Item = &GsiRouteEntry> {
        self.entries[..self.len].iter().flatten()
    }

    /// Finds the first routing entry matching `gsi`.
    #[must_use]
    pub fn lookup(&self, gsi: u32) -> Option<GsiRouteEntry> {
        for entry in self.entries[..self.len].iter().flatten() {
            if entry.gsi == gsi {
                return Some(*entry);
            }
        }
        None
    }

    /// Parses a complete `struct kvm_irq_routing` byte slice losslessly.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_IRQ_ROUTING_HDR_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        let nr = read_u32_le(bytes, 0);
        let flags = read_u32_le(bytes, 4);
        let total = validate_routing_header(nr, flags)?;
        if bytes.len() < total {
            return Err(IrqRoutingError::BufferTooShort);
        }
        let mut table = Self::new();
        let count = nr as usize;
        for (i, slot) in table.entries.iter_mut().enumerate().take(count) {
            let off = KVM_IRQ_ROUTING_HDR_SIZE + i * KVM_IRQ_ROUTING_ENTRY_SIZE;
            *slot = Some(GsiRouteEntry::from_bytes(&bytes[off..])?);
        }
        table.len = count;
        Ok(table)
    }

    /// Encodes the table into `out`, returning the exact total wire byte length.
    pub fn write_bytes(&self, out: &mut [u8]) -> Result<usize, IrqRoutingError> {
        let total = validate_routing_header(self.len as u32, 0)?;
        if out.len() < total {
            return Err(IrqRoutingError::BufferTooShort);
        }
        out[..total].fill(0);
        write_u32_le(out, 0, self.len as u32);
        write_u32_le(out, 4, 0);
        for (i, slot) in self.entries[..self.len].iter().enumerate() {
            if let Some(entry) = slot {
                let off = KVM_IRQ_ROUTING_HDR_SIZE + i * KVM_IRQ_ROUTING_ENTRY_SIZE;
                out[off..off + KVM_IRQ_ROUTING_ENTRY_SIZE].copy_from_slice(&entry.to_bytes());
            }
        }
        Ok(total)
    }
}

/// Decodes an x86 MSI `(address_lo, address_hi, data)` tuple into an [`IpiRequest`].
///
/// Rejects addresses outside `0xFEE0_0000..0xFEF0_0000`, non-zero `address_hi`,
/// and reserved delivery modes. When redirection hint (`RH = 1`) is paired with
/// `Fixed` delivery mode, promotes delivery mode to `LowestPriority`.
#[must_use]
pub const fn decode_msi_to_ipi(address_lo: u32, address_hi: u32, data: u32) -> Option<IpiRequest> {
    if address_hi != 0 || (address_lo & MSI_ADDR_HEADER_MASK) != MSI_ADDR_HEADER_VAL {
        return None;
    }
    let dest = (address_lo >> 12) & 0xFF;
    let rh = (address_lo & (1 << 3)) != 0;
    let dm_logical = (address_lo & (1 << 2)) != 0;
    let vector = (data & 0xFF) as u8;
    let raw_mode = match IpiDeliveryMode::from_bits(data) {
        Some(m) => m,
        None => return None,
    };
    let delivery_mode = if rh && matches!(raw_mode, IpiDeliveryMode::Fixed) {
        IpiDeliveryMode::LowestPriority
    } else {
        raw_mode
    };
    let dest_mode = if dm_logical {
        IpiDestMode::Logical
    } else {
        IpiDestMode::Physical
    };
    Some(IpiRequest {
        vector,
        delivery_mode,
        dest_mode,
        shorthand: IpiDestShorthand::NoShorthand,
        level: (data & (1 << 14)) != 0,
        trigger_level: (data & (1 << 15)) != 0,
        dest,
        is_x2apic: false,
    })
}

/// Decoded `struct kvm_msi` (32 bytes, `KVM_SIGNAL_MSI`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvmMsi {
    /// Low 32 bits of MSI doorbell address.
    pub address_lo: u32,
    /// High 32 bits of MSI doorbell address.
    pub address_hi: u32,
    /// 32-bit MSI message data word.
    pub data: u32,
    /// Flags (`KVM_MSI_VALID_DEVID` only).
    pub flags: u32,
    /// Optional PCI device ID.
    pub devid: u32,
}

impl KvmMsi {
    /// Decodes a 32-byte little-endian `struct kvm_msi`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_MSI_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        let flags = read_u32_le(bytes, 12);
        if (flags & !KVM_MSI_VALID_DEVID) != 0 {
            return Err(IrqRoutingError::InvalidFlags);
        }
        Ok(Self {
            address_lo: read_u32_le(bytes, 0),
            address_hi: read_u32_le(bytes, 4),
            data: read_u32_le(bytes, 8),
            flags,
            devid: read_u32_le(bytes, 16),
        })
    }

    /// Encodes this message into its exact 32-byte wire layout.
    #[must_use]
    pub fn to_bytes(self) -> [u8; KVM_MSI_SIZE] {
        let mut out = [0u8; KVM_MSI_SIZE];
        write_u32_le(&mut out, 0, self.address_lo);
        write_u32_le(&mut out, 4, self.address_hi);
        write_u32_le(&mut out, 8, self.data);
        write_u32_le(&mut out, 12, self.flags);
        write_u32_le(&mut out, 16, self.devid);
        out
    }

    /// Converts this MSI request into a routable [`IpiRequest`].
    #[must_use]
    pub const fn to_ipi(self) -> Option<IpiRequest> {
        decode_msi_to_ipi(self.address_lo, self.address_hi, self.data)
    }
}

/// Decoded `struct kvm_clock_data` (48 bytes, `KVM_GET_CLOCK` / `KVM_SET_CLOCK`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvmClockData {
    /// Guest `kvmclock` value in nanoseconds (`0`).
    pub clock: u64,
    /// Clock flags (`8`).
    pub flags: u32,
    /// Host realtime timestamp in nanoseconds (`16`).
    pub realtime: u64,
    /// Host TSC snapshot (`24`).
    pub host_tsc: u64,
}

impl KvmClockData {
    /// Decodes a 48-byte little-endian `struct kvm_clock_data`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_CLOCK_DATA_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        Ok(Self {
            clock: read_u64_le(bytes, 0),
            flags: read_u32_le(bytes, 8),
            realtime: read_u64_le(bytes, 16),
            host_tsc: read_u64_le(bytes, 24),
        })
    }

    /// Encodes this record into its exact 48-byte wire layout.
    #[must_use]
    pub fn to_bytes(self) -> [u8; KVM_CLOCK_DATA_SIZE] {
        let mut out = [0u8; KVM_CLOCK_DATA_SIZE];
        write_u64_le(&mut out, 0, self.clock);
        write_u32_le(&mut out, 8, self.flags);
        write_u64_le(&mut out, 16, self.realtime);
        write_u64_le(&mut out, 24, self.host_tsc);
        out
    }
}

/// Decoded `struct kvm_vcpu_events` (64 bytes, `KVM_GET/SET_VCPU_EVENTS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmVcpuEvents {
    raw: [u8; KVM_VCPU_EVENTS_SIZE],
}

impl Default for KvmVcpuEvents {
    fn default() -> Self {
        Self::new()
    }
}

impl KvmVcpuEvents {
    /// Creates a zeroed `kvm_vcpu_events` image.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            raw: [0u8; KVM_VCPU_EVENTS_SIZE],
        }
    }

    /// Decodes a 64-byte `struct kvm_vcpu_events` buffer losslessly.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_VCPU_EVENTS_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        let mut raw = [0u8; KVM_VCPU_EVENTS_SIZE];
        raw.copy_from_slice(&bytes[..KVM_VCPU_EVENTS_SIZE]);
        Ok(Self { raw })
    }

    /// Exports the exact 64-byte wire image.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; KVM_VCPU_EVENTS_SIZE] {
        self.raw
    }

    /// Returns whether an external interrupt is currently injected (`offset 8`).
    #[must_use]
    pub const fn interrupt_injected(&self) -> bool {
        self.raw[8] != 0
    }

    /// Returns the injected interrupt vector (`offset 9`).
    #[must_use]
    pub const fn interrupt_nr(&self) -> u8 {
        self.raw[9]
    }

    /// Returns whether an NMI is injected (`offset 12`).
    #[must_use]
    pub const fn nmi_injected(&self) -> bool {
        self.raw[12] != 0
    }

    /// Returns whether an NMI is pending (`offset 13`).
    #[must_use]
    pub const fn nmi_pending(&self) -> bool {
        self.raw[13] != 0
    }

    /// Returns the pending `SIPI` vector (`offset 16`).
    #[must_use]
    pub const fn sipi_vector(&self) -> u32 {
        read_u32_le_const(&self.raw, 16)
    }

    /// Returns the `flags` field (`offset 20`).
    #[must_use]
    pub const fn flags(&self) -> u32 {
        read_u32_le_const(&self.raw, 20)
    }

    /// Sets `nmi.pending` (`offset 13`).
    pub fn set_nmi_pending(&mut self, pending: bool) {
        self.raw[13] = u8::from(pending);
    }

    /// Sets `sipi_vector` (`offset 16`).
    pub fn set_sipi_vector(&mut self, vector: u32) {
        write_u32_le(&mut self.raw, 16, vector);
    }
}

/// Decoded `struct kvm_debugregs` (128 bytes, `KVM_GET/SET_DEBUGREGS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmDebugRegs {
    /// Hardware breakpoint registers `DR0..=DR3` (`0..32`).
    pub db: [u64; 4],
    /// Debug status register `DR6` (`32..40`).
    pub dr6: u64,
    /// Debug control register `DR7` (`40..48`).
    pub dr7: u64,
    /// Flags (`48..56`).
    pub flags: u64,
}

impl Default for KvmDebugRegs {
    fn default() -> Self {
        Self {
            db: [0; 4],
            dr6: 0xFFFF_0FF0,
            dr7: 0x0000_0400,
            flags: 0,
        }
    }
}

impl KvmDebugRegs {
    /// Decodes a 128-byte little-endian `struct kvm_debugregs`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IrqRoutingError> {
        if bytes.len() < KVM_DEBUGREGS_SIZE {
            return Err(IrqRoutingError::BufferTooShort);
        }
        Ok(Self {
            db: [
                read_u64_le(bytes, 0),
                read_u64_le(bytes, 8),
                read_u64_le(bytes, 16),
                read_u64_le(bytes, 24),
            ],
            dr6: read_u64_le(bytes, 32),
            dr7: read_u64_le(bytes, 40),
            flags: read_u64_le(bytes, 48),
        })
    }

    /// Encodes this register snapshot into its exact 128-byte wire layout.
    #[must_use]
    pub fn to_bytes(self) -> [u8; KVM_DEBUGREGS_SIZE] {
        let mut out = [0u8; KVM_DEBUGREGS_SIZE];
        for (i, val) in self.db.iter().enumerate() {
            write_u64_le(&mut out, i * 8, *val);
        }
        write_u64_le(&mut out, 32, self.dr6);
        write_u64_le(&mut out, 40, self.dr7);
        write_u64_le(&mut out, 48, self.flags);
        out
    }
}

/// Returns a clean default 4 KiB `struct kvm_xsave` page (`FCW=0x037F`,
/// `MXCSR=0x1F80`, `XSTATE_BV=0x03`).
#[must_use]
pub const fn default_xsave_page() -> [u8; KVM_XSAVE_SIZE] {
    let mut page = [0u8; KVM_XSAVE_SIZE];
    let fcw = XSAVE_DEFAULT_FCW.to_le_bytes();
    page[0] = fcw[0];
    page[1] = fcw[1];
    let mxcsr = XSAVE_DEFAULT_MXCSR.to_le_bytes();
    page[24] = mxcsr[0];
    page[25] = mxcsr[1];
    page[26] = mxcsr[2];
    page[27] = mxcsr[3];
    let bv = XSAVE_DEFAULT_XSTATE_BV.to_le_bytes();
    page[512] = bv[0];
    page[513] = bv[1];
    page[514] = bv[2];
    page[515] = bv[3];
    page[516] = bv[4];
    page[517] = bv[5];
    page[518] = bv[6];
    page[519] = bv[7];
    page
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

#[inline]
const fn read_u32_le_const(bytes: &[u8; KVM_VCPU_EVENTS_SIZE], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

#[inline]
fn write_u32_le(out: &mut [u8], off: usize, val: u32) {
    out[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u64_le(out: &mut [u8], off: usize, val: u64) {
    out[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsi_routing_table_roundtrip_and_validation() {
        let e0 = GsiRouteEntry {
            gsi: 4,
            flags: 0,
            kind: GsiRouteKind::Irqchip { irqchip: 2, pin: 4 },
        };
        let e1 = GsiRouteEntry {
            gsi: 24,
            flags: KVM_MSI_VALID_DEVID,
            kind: GsiRouteKind::Msi {
                address_lo: 0xFEE0_2000,
                address_hi: 0,
                data: 0x41,
                devid: 0x0018,
            },
        };
        let mut raw = [0u8; KVM_IRQ_ROUTING_HDR_SIZE + 2 * KVM_IRQ_ROUTING_ENTRY_SIZE];
        write_u32_le(&mut raw, 0, 2);
        raw[8..56].copy_from_slice(&e0.to_bytes());
        raw[56..104].copy_from_slice(&e1.to_bytes());

        let tbl = GsiRoutingTable::from_bytes(&raw).unwrap();
        assert_eq!(tbl.len(), 2);
        assert_eq!(tbl.lookup(4), Some(e0));
        assert_eq!(tbl.lookup(24), Some(e1));
        assert_eq!(tbl.lookup(99), None);

        let mut encoded = [0u8; 104];
        assert_eq!(tbl.write_bytes(&mut encoded), Ok(104));
        assert_eq!(encoded, raw);

        assert_eq!(
            GsiRoutingTable::from_bytes(&raw[..7]),
            Err(IrqRoutingError::BufferTooShort)
        );
        assert_eq!(
            GsiRoutingTable::from_bytes(&raw[..103]),
            Err(IrqRoutingError::BufferTooShort)
        );
        assert_eq!(
            validate_routing_header(MAX_GSI_ROUTES as u32 + 1, 0),
            Err(IrqRoutingError::TooManyEntries)
        );
        assert_eq!(
            validate_routing_header(0, 1),
            Err(IrqRoutingError::InvalidFlags)
        );

        let mut bad_type = e0.to_bytes();
        write_u32_le(&mut bad_type, 4, 99);
        assert_eq!(
            GsiRouteEntry::from_bytes(&bad_type),
            Err(IrqRoutingError::UnsupportedType(99))
        );
    }

    #[test]
    fn msi_decode_and_uapi_codecs_roundtrip() {
        let msi = KvmMsi {
            address_lo: 0xFEE0_300C,
            address_hi: 0,
            data: 0x4042,
            flags: KVM_MSI_VALID_DEVID,
            devid: 0x10,
        };
        let msi_bytes = msi.to_bytes();
        assert_eq!(KvmMsi::from_bytes(&msi_bytes), Ok(msi));
        assert_eq!(
            msi.to_ipi(),
            Some(IpiRequest {
                vector: 0x42,
                delivery_mode: IpiDeliveryMode::LowestPriority,
                dest_mode: IpiDestMode::Logical,
                shorthand: IpiDestShorthand::NoShorthand,
                level: true,
                trigger_level: false,
                dest: 3,
                is_x2apic: false,
            })
        );
        assert_eq!(decode_msi_to_ipi(0xFED0_0000, 0, 0x40), None);
        assert_eq!(decode_msi_to_ipi(0xFEE0_0000, 1, 0x40), None);
        assert_eq!(decode_msi_to_ipi(0xFEE0_0000, 0, 3 << 8), None);

        let clk = KvmClockData {
            clock: 123_456_789,
            flags: KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME,
            realtime: 987_654_321,
            host_tsc: 42_000,
        };
        assert_eq!(KvmClockData::from_bytes(&clk.to_bytes()), Ok(clk));

        let mut ev = KvmVcpuEvents::new();
        ev.set_nmi_pending(true);
        ev.set_sipi_vector(0x08);
        let ev2 = KvmVcpuEvents::from_bytes(&ev.to_bytes()).unwrap();
        assert!(ev2.nmi_pending());
        assert_eq!(ev2.sipi_vector(), 0x08);

        let dbg = KvmDebugRegs {
            db: [0x1000, 0x2000, 0x3000, 0x4000],
            dr6: 0xFFFF_0FF1,
            dr7: 0x0000_0401,
            flags: 0,
        };
        assert_eq!(KvmDebugRegs::from_bytes(&dbg.to_bytes()), Ok(dbg));

        let xsave = default_xsave_page();
        assert_eq!(u16::from_le_bytes([xsave[0], xsave[1]]), XSAVE_DEFAULT_FCW);
        assert_eq!(
            u32::from_le_bytes([xsave[24], xsave[25], xsave[26], xsave[27]]),
            XSAVE_DEFAULT_MXCSR
        );
        assert_eq!(
            u64::from_le_bytes(xsave[512..520].try_into().unwrap()),
            XSAVE_DEFAULT_XSTATE_BV
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_routing_header_bounds() {
        let nr: u32 = kani::any();
        let flags: u32 = kani::any();
        match validate_routing_header(nr, flags) {
            Ok(total) => {
                assert_eq!(flags, 0);
                assert!((nr as usize) <= MAX_GSI_ROUTES);
                assert_eq!(
                    total,
                    KVM_IRQ_ROUTING_HDR_SIZE + (nr as usize) * KVM_IRQ_ROUTING_ENTRY_SIZE
                );
            }
            Err(IrqRoutingError::InvalidFlags) => assert_ne!(flags, 0),
            Err(IrqRoutingError::TooManyEntries) => {
                assert_eq!(flags, 0);
                assert!((nr as usize) > MAX_GSI_ROUTES);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_decode_msi_to_ipi_bounds() {
        let addr_lo: u32 = kani::any();
        let addr_hi: u32 = kani::any();
        let data: u32 = kani::any();
        match decode_msi_to_ipi(addr_lo, addr_hi, data) {
            Some(req) => {
                assert_eq!(addr_hi, 0);
                assert_eq!(addr_lo & MSI_ADDR_HEADER_MASK, MSI_ADDR_HEADER_VAL);
                assert_eq!(req.dest, (addr_lo >> 12) & 0xFF);
                assert_eq!(req.vector, (data & 0xFF) as u8);
                assert!(!req.is_x2apic);
            }
            None => {
                let bad_addr =
                    addr_hi != 0 || (addr_lo & MSI_ADDR_HEADER_MASK) != MSI_ADDR_HEADER_VAL;
                let bad_mode = IpiDeliveryMode::from_bits(data).is_none();
                assert!(bad_addr || bad_mode);
            }
        }
    }

    #[kani::proof]
    fn kani_kvm_msi_roundtrip() {
        let address_lo: u32 = kani::any();
        let address_hi: u32 = kani::any();
        let data: u32 = kani::any();
        let flags: u32 = kani::any();
        let devid: u32 = kani::any();
        let msg = KvmMsi {
            address_lo,
            address_hi,
            data,
            flags,
            devid,
        };
        let raw = msg.to_bytes();
        match KvmMsi::from_bytes(&raw) {
            Ok(decoded) => {
                assert_eq!(flags & !KVM_MSI_VALID_DEVID, 0);
                assert_eq!(decoded, msg);
            }
            Err(IrqRoutingError::InvalidFlags) => {
                assert_ne!(flags & !KVM_MSI_VALID_DEVID, 0);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_kvm_clock_data_roundtrip() {
        let clk = KvmClockData {
            clock: kani::any(),
            flags: kani::any(),
            realtime: kani::any(),
            host_tsc: kani::any(),
        };
        assert_eq!(KvmClockData::from_bytes(&clk.to_bytes()), Ok(clk));
    }
}
