//! Discrete FPGA transport descriptors, boundary validators, and hardware
//! trait boundary (`PCIe BAR`, `CXL FlexBus`, `USB-JTAG`).

use elysia_fpga_mgr::manager::PR_REGION_PAGE_SIZE;
use elysia_hotplug_bus::pcie_slot::MMIO_POISON_32;

/// PCI class code for Processing Accelerators (`0x12`).
pub const PCI_CLASS_PROCESSING_ACCEL: u8 = 0x12;

/// PCI vendor ID for AMD/Xilinx discrete FPGA cards.
pub const PCI_VENDOR_XILINX: u16 = 0x10EE;

/// PCI vendor ID for Intel/Altera discrete FPGA cards.
pub const PCI_VENDOR_ALTERA: u16 = 0x1172;

/// PCI vendor ID for Lattice Semiconductor FPGA devices.
pub const PCI_VENDOR_LATTICE: u16 = 0x1204;

/// Maximum permitted MMIO BAR or CXL HDM window size (64 GiB).
pub const MAX_TRANSPORT_BAR_LEN: u64 = 64u64 * 1024 * 1024 * 1024;

/// Cacheline alignment required for CXL FlexBus HDM windows (64 bytes).
pub const CXL_CACHELINE_SIZE: u64 = 64;

/// Maximum permitted USB-JTAG bitstream chunk transfer (64 KiB).
pub const MAX_JTAG_CHUNK_BYTES: usize = 65_536;

/// All-ones 32-bit MMIO poison sentinel matching PCIe surprise-remove reads.
pub const TRANSPORT_MMIO_POISON_32: u32 = 0xFFFF_FFFF;

const _: () = assert!(TRANSPORT_MMIO_POISON_32 == MMIO_POISON_32);

/// All-ones 64-bit MMIO poison sentinel.
pub const TRANSPORT_MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Physical transport kind for a discrete FPGA fabric endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TransportKind {
    /// PCIe endpoint exposing MMIO BAR control/PR apertures.
    PcieBar = 0,
    /// CXL FlexBus endpoint (Type-2 accelerator or Type-3 memory-attached).
    CxlFlexBus = 1,
    /// USB-JTAG debug/configuration adapter for out-of-band bitstream loading.
    UsbJtag = 2,
}

/// CXL FlexBus coherence sub-protocol mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CxlMode {
    /// `CXL.io` only (PCIe-like control/DMA semantics).
    Io = 0,
    /// `CXL.io` + `CXL.cache` (device-coherent accelerator access).
    Cache = 1,
    /// `CXL.io` + `CXL.mem` (host-managed device memory window).
    Mem = 2,
    /// Full Type-2 accelerator (`CXL.io` + `CXL.cache` + `CXL.mem`).
    Type2Full = 3,
}

/// Errors produced by discrete FPGA transport validation or I/O operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Endpoint descriptor is malformed, unaligned, zero-sized, or overflows.
    InvalidConfig,
    /// MMIO read or aperture address returned an all-ones poison sentinel.
    MmioPoison,
    /// Physical link is down or surprise-removed.
    LinkDown,
    /// Bitstream transfer exceeded the bounded chunk or payload limit.
    TransferTooLarge,
    /// PR decoupler was not asserted before programming or reset.
    DecouplerNotAsserted,
    /// Programming CRC/DONE handshake timed out or failed.
    ProgramFailed,
    /// Hardware watchdog expired and forced rollback.
    WatchdogExpired,
    /// Operation not supported by the active transport kind.
    UnsupportedTransport,
}

/// Returns `true` if a 32-bit MMIO value indicates PCIe/fabric poison.
#[inline]
#[must_use]
pub const fn is_poisoned_mmio32(value: u32) -> bool {
    value == TRANSPORT_MMIO_POISON_32
}

/// Returns `true` if a 64-bit MMIO value indicates poison.
#[inline]
#[must_use]
pub const fn is_poisoned_mmio64(value: u64) -> bool {
    value == TRANSPORT_MMIO_POISON_64
}

/// PCIe discrete FPGA endpoint configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcieFpgaConfig {
    /// PCI vendor ID (`0x0000` and `0xFFFF` rejected).
    pub vendor_id: u16,
    /// PCI device ID (`0x0000` and `0xFFFF` rejected).
    pub device_id: u16,
    /// PCI bus/device/function packed as `(bus << 8) | (dev << 3) | func`.
    pub bdf: u16,
    /// PCIe control/PR aperture base physical address (4 KiB aligned).
    pub bar0_base: u64,
    /// PCIe control/PR aperture length in bytes (4 KiB aligned, bounded).
    pub bar0_len: u64,
    /// `true` when the PCIe link is currently trained and online.
    pub link_up: bool,
}

/// Validates a [`PcieFpgaConfig`] against poison, alignment, and overflow rules.
#[must_use]
pub const fn validate_pcie_config(cfg: &PcieFpgaConfig) -> bool {
    if cfg.vendor_id == 0 || cfg.vendor_id == u16::MAX {
        return false;
    }
    if cfg.device_id == 0 || cfg.device_id == u16::MAX {
        return false;
    }
    if cfg.bar0_base == 0
        || cfg.bar0_base == (TRANSPORT_MMIO_POISON_32 as u64)
        || cfg.bar0_base == TRANSPORT_MMIO_POISON_64
    {
        return false;
    }
    if cfg.bar0_len == 0 || cfg.bar0_len > MAX_TRANSPORT_BAR_LEN {
        return false;
    }
    if !cfg.bar0_base.is_multiple_of(PR_REGION_PAGE_SIZE)
        || !cfg.bar0_len.is_multiple_of(PR_REGION_PAGE_SIZE)
    {
        return false;
    }
    cfg.bar0_base.checked_add(cfg.bar0_len).is_some()
}

/// CXL FlexBus FPGA endpoint configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CxlFpgaConfig {
    /// PCIe/CXL vendor ID (`0x0000` and `0xFFFF` rejected).
    pub vendor_id: u16,
    /// PCIe/CXL device ID (`0x0000` and `0xFFFF` rejected).
    pub device_id: u16,
    /// Host-managed Device Memory (HDM) window base address.
    pub hdm_base: u64,
    /// HDM window length in bytes (4 KiB aligned, bounded).
    pub hdm_len: u64,
    /// Active CXL coherence mode.
    pub mode: CxlMode,
    /// `true` when CXL FlexBus link and HDM decoder are committed.
    pub decoder_committed: bool,
}

/// Validates a [`CxlFpgaConfig`] against poison, alignment, and overflow rules.
#[must_use]
pub const fn validate_cxl_config(cfg: &CxlFpgaConfig) -> bool {
    if cfg.vendor_id == 0 || cfg.vendor_id == u16::MAX {
        return false;
    }
    if cfg.device_id == 0 || cfg.device_id == u16::MAX {
        return false;
    }
    if cfg.hdm_base == 0
        || cfg.hdm_base == (TRANSPORT_MMIO_POISON_32 as u64)
        || cfg.hdm_base == TRANSPORT_MMIO_POISON_64
    {
        return false;
    }
    if cfg.hdm_len == 0 || cfg.hdm_len > MAX_TRANSPORT_BAR_LEN {
        return false;
    }
    if !cfg.hdm_base.is_multiple_of(CXL_CACHELINE_SIZE)
        || !cfg.hdm_len.is_multiple_of(PR_REGION_PAGE_SIZE)
    {
        return false;
    }
    if !cfg.hdm_base.is_multiple_of(PR_REGION_PAGE_SIZE) {
        return false;
    }
    cfg.hdm_base.checked_add(cfg.hdm_len).is_some()
}

/// USB-JTAG out-of-band FPGA programming adapter descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbJtagConfig {
    /// USB vendor ID (`0x0000` and `0xFFFF` rejected).
    pub vendor_id: u16,
    /// USB product ID (`0x0000` and `0xFFFF` rejected).
    pub product_id: u16,
    /// USB interface index hosting the JTAG bulk endpoints.
    pub interface_num: u8,
    /// Bulk endpoint maximum packet size (power of two in `8..=1024`).
    pub max_packet_size: u16,
    /// Maximum bitstream chunk bytes per USB transfer (`1..=MAX_JTAG_CHUNK_BYTES`).
    pub max_chunk_bytes: usize,
}

/// Validates a [`UsbJtagConfig`] against packet-size and chunk bounds.
#[must_use]
pub const fn validate_usb_jtag_config(cfg: &UsbJtagConfig) -> bool {
    if cfg.vendor_id == 0 || cfg.vendor_id == u16::MAX {
        return false;
    }
    if cfg.product_id == 0 || cfg.product_id == u16::MAX {
        return false;
    }
    if cfg.max_packet_size < 8
        || cfg.max_packet_size > 1024
        || !cfg.max_packet_size.is_power_of_two()
    {
        return false;
    }
    cfg.max_chunk_bytes >= 1 && cfg.max_chunk_bytes <= MAX_JTAG_CHUNK_BYTES
}

/// Tagged discrete FPGA endpoint descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportEndpoint {
    /// PCIe BAR transport.
    Pcie(PcieFpgaConfig),
    /// CXL FlexBus transport.
    Cxl(CxlFpgaConfig),
    /// USB-JTAG out-of-band transport.
    UsbJtag(UsbJtagConfig),
}

impl TransportEndpoint {
    /// Returns the [`TransportKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> TransportKind {
        match self {
            Self::Pcie(_) => TransportKind::PcieBar,
            Self::Cxl(_) => TransportKind::CxlFlexBus,
            Self::UsbJtag(_) => TransportKind::UsbJtag,
        }
    }

    /// Validates this endpoint descriptor according to its transport rules.
    pub const fn validate(&self) -> Result<(), TransportError> {
        let ok = match self {
            Self::Pcie(c) => validate_pcie_config(c),
            Self::Cxl(c) => validate_cxl_config(c),
            Self::UsbJtag(c) => validate_usb_jtag_config(c),
        };
        if ok {
            Ok(())
        } else {
            Err(TransportError::InvalidConfig)
        }
    }

    /// Returns `true` when the underlying endpoint link is currently usable.
    #[must_use]
    pub const fn is_online(&self) -> bool {
        match self {
            Self::Pcie(c) => c.link_up,
            Self::Cxl(c) => c.decoder_committed,
            Self::UsbJtag(_) => true,
        }
    }
}

/// Hardware boundary trait for discrete FPGA register, decoupler, and bitstream I/O.
pub trait TransportOps {
    /// Returns the transport kind implemented by this backend.
    fn kind(&self) -> TransportKind;

    /// Reads a 32-bit control register, rejecting poisoned values.
    fn read_reg32(&mut self, offset: u32) -> Result<u32, TransportError>;

    /// Writes a 32-bit control register.
    fn write_reg32(&mut self, offset: u32, value: u32) -> Result<(), TransportError>;

    /// Asserts (`true`) or releases (`false`) the PR/DFX bridge decoupler.
    fn assert_pr_decouple(&mut self, slot_id: u8, decouple: bool) -> Result<(), TransportError>;

    /// Streams a verified bitstream chunk for `slot_id`.
    fn write_bitstream_chunk(&mut self, slot_id: u8, chunk: &[u8]) -> Result<(), TransportError>;

    /// Polls CRC/DONE completion status after bitstream streaming completes.
    fn query_done(&mut self, slot_id: u8) -> Result<bool, TransportError>;
}
