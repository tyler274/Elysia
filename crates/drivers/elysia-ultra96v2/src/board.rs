//! Zynq UltraScale+ MPSoC ZU3EG / Avnet Ultra96-V2 physical memory map and
//! pure-safe Flattened Device Tree (FDT) board descriptor parser.
//!
//! Reuses [`elysia_fw_tables::fdt`] directly with zero duplicated DTB parsing.

use elysia_fw_tables::cursor::TableError;
use elysia_fw_tables::fdt::{Fdt, FdtToken};

/// Device tree compatible string for Avnet Ultra96-V2.
pub const COMPATIBLE_AVNET_ULTRA96V2: &[u8] = b"avnet,ultra96v2";
/// Device tree compatible string for Zynq UltraScale+ MPSoC.
pub const COMPATIBLE_XLNX_ZYNQMP: &[u8] = b"xlnx,zynqmp";
/// Device tree compatible string for the ZynqMP PCAP FPGA manager node.
pub const COMPATIBLE_XLNX_ZYNQMP_PCAP: &[u8] = b"xlnx,zynqmp-pcap-fpga";
/// Device tree compatible string for the ZynqMP UART controller node.
pub const COMPATIBLE_XLNX_ZYNQMP_UART: &[u8] = b"cdns,uart-r1p12";
/// Device tree compatible string for the ARM GIC-400 interrupt controller.
pub const COMPATIBLE_ARM_GIC400: &[u8] = b"arm,gic-400";

/// Number of Cortex-A53 APU cores on ZU3EG.
pub const ZU3EG_NUM_CORES: u32 = 4;
/// Base physical address of the 2 GiB LPDDR4 low memory aperture.
pub const ZU3EG_DDR_BASE: u64 = 0x0000_0000;
/// Size in bytes of the 2 GiB LPDDR4 aperture on Ultra96-V2.
pub const ZU3EG_DDR_SIZE: u64 = 0x8000_0000;
/// End (exclusive) of the LPDDR4 aperture (`0x8000_0000`).
pub const ZU3EG_DDR_END: u64 = 0x8000_0000;
const _: () = assert!(ZU3EG_DDR_END == ZU3EG_DDR_BASE + ZU3EG_DDR_SIZE);
/// Base physical address of the CSU (Configuration Security Unit) block.
pub const ZU3EG_CSU_BASE: u64 = 0xFFCA_0000;
/// Size in bytes of the CSU register window (`64 KiB`).
pub const ZU3EG_CSU_SIZE: u64 = 0x0001_0000;
/// Base physical address of the PCAP register slice inside CSU (`CSU + 0x3000`).
pub const ZU3EG_PCAP_BASE: u64 = 0xFFCA_3000;
/// Base physical address of the GIC-400 distributor (`GICD`).
pub const ZU3EG_GICD_BASE: u64 = 0xF901_0000;
/// Base physical address of the GIC-400 CPU interface (`GICC`).
pub const ZU3EG_GICC_BASE: u64 = 0xF902_F000;
/// Base physical address of `UART0`.
pub const ZU3EG_UART0_BASE: u64 = 0xFF00_0000;
/// Base physical address of `UART1`.
pub const ZU3EG_UART1_BASE: u64 = 0xFF01_0000;
/// Base physical address of the PL AXI-DMA aperture (`HPM0_FPD`).
pub const ZU3EG_AXI_DMA0_BASE: u64 = 0xA000_0000;
/// Size in bytes of the PL AXI-DMA register window (`64 KiB`).
pub const ZU3EG_AXI_DMA_SIZE: u64 = 0x0001_0000;
/// Hardware cache-line and AXI-DMA burst alignment in bytes.
pub const ZU3EG_DMA_ALIGN: u64 = 64;
/// Standard 4 KiB page alignment in bytes.
pub const ZU3EG_PAGE_SIZE: u64 = 4096;
/// Maximum number of reserved-memory entries recorded per board descriptor.
pub const MAX_RESERVED_RANGES: usize = 8;

/// Closed half-open physical address range `[base, base + size)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysRange {
    /// Physical start address.
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
}

impl PhysRange {
    /// Computes the exclusive end address, returning `None` on `u64` overflow.
    #[inline]
    #[must_use]
    pub const fn end(self) -> Option<u64> {
        self.base.checked_add(self.size)
    }

    /// Returns `true` if `self` overlaps `other` without arithmetic overflow.
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.size == 0 || other.size == 0 {
            return false;
        }
        let (Some(a_end), Some(b_end)) = (self.end(), other.end()) else {
            return true;
        };
        self.base < b_end && other.base < a_end
    }
}

/// Fail-closed error returned while parsing or validating a ZU3EG board descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardError {
    /// Underlying DTB header, structure, or strings block failed validation.
    InvalidFdt(TableError),
    /// Root `compatible` property does not identify Ultra96-V2 or ZynqMP.
    UnsupportedBoard,
    /// CPU count is zero or exceeds `ZU3EG_NUM_CORES`.
    InvalidCpuCount,
    /// Memory range is empty, unaligned, overflows, or escapes LPDDR4.
    InvalidMemoryRange,
    /// Reserved memory entry overflows or overlaps CSU/PCAP registers.
    InvalidReservedRange,
    /// Too many reserved memory entries exceeded [`MAX_RESERVED_RANGES`].
    TooManyReservedRanges,
    /// Required ZynqMP peripheral (`GIC-400`, `UART`, or `PCAP`) missing.
    MissingPeripheral,
}

/// Parsed, validated Avnet Ultra96-V2 (`ZU3EG`) board descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ultra96V2BoardDescriptor {
    /// Boot CPU physical MPIDR/ID from the DTB header.
    pub boot_cpuid_phys: u32,
    /// Number of enabled APU CPU nodes (`1..=ZU3EG_NUM_CORES`).
    pub cpu_count: u32,
    /// Validated LPDDR4 physical memory window.
    pub memory: PhysRange,
    /// Number of populated entries in `reserved`.
    pub reserved_count: usize,
    /// Reserved-memory intervals extracted from `mem_rsvmap`.
    pub reserved: [PhysRange; MAX_RESERVED_RANGES],
    /// `true` if `avnet,ultra96v2` matched (vs generic `xlnx,zynqmp`).
    pub is_ultra96v2: bool,
    /// `true` if `xlnx,zynqmp-pcap-fpga` was discovered.
    pub has_pcap_fpga: bool,
    /// `true` if `cdns,uart-r1p12` was discovered.
    pub has_uart: bool,
    /// `true` if `arm,gic-400` was discovered.
    pub has_gic400: bool,
}

/// Validates that `[addr, addr + len)` is non-empty, `ZU3EG_DMA_ALIGN`-aligned,
/// overflow-free, and strictly inside Ultra96-V2 LPDDR4 (`[0, 2 GiB)`).
#[inline]
#[must_use]
pub const fn is_valid_ddr_dma_range(addr: u64, len: u64) -> bool {
    if len == 0 || !addr.is_multiple_of(ZU3EG_DMA_ALIGN) {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    end <= ZU3EG_DDR_END
}

/// Validates that `[addr, addr + len)` is a valid LPDDR4 DMA buffer and does
/// not overlap any reserved memory range.
#[must_use]
pub fn is_dma_range_clear(addr: u64, len: u64, reserved: &[PhysRange]) -> bool {
    if !is_valid_ddr_dma_range(addr, len) {
        return false;
    }
    let req = PhysRange {
        base: addr,
        size: len,
    };
    let csu = PhysRange {
        base: ZU3EG_CSU_BASE,
        size: ZU3EG_CSU_SIZE,
    };
    if req.overlaps(csu) {
        return false;
    }
    !reserved.iter().any(|r| req.overlaps(*r))
}

/// Returns `true` if `haystack` (a NUL-separated FDT stringlist property)
/// contains `needle` as an exact element.
fn stringlist_contains(haystack: &[u8], needle: &[u8]) -> bool {
    let mut start = 0usize;
    while start < haystack.len() {
        let mut end = start;
        while end < haystack.len() && haystack[end] != 0 {
            end += 1;
        }
        if &haystack[start..end] == needle {
            return true;
        }
        start = end.saturating_add(1);
    }
    false
}

/// Parses a big-endian `u64` from an 8-byte slice without panicking.
fn read_be_u64(slice: &[u8]) -> Option<u64> {
    if slice.len() < 8 {
        return None;
    }
    let bytes: [u8; 8] = [
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ];
    Some(u64::from_be_bytes(bytes))
}

/// Parses and validates an Avnet Ultra96-V2 (`ZU3EG`) board descriptor from a
/// raw Devicetree Blob (DTB) slice using [`elysia_fw_tables::fdt`].
pub fn parse_ultra96v2_fdt(dtb: &[u8]) -> Result<Ultra96V2BoardDescriptor, BoardError> {
    let fdt = Fdt::parse(dtb).map_err(BoardError::InvalidFdt)?;
    let hdr = fdt.header();

    let csu_range = PhysRange {
        base: ZU3EG_CSU_BASE,
        size: ZU3EG_CSU_SIZE,
    };
    let mut reserved = [PhysRange::default(); MAX_RESERVED_RANGES];
    let mut reserved_count = 0usize;
    for entry in fdt.reserve_entries() {
        let entry = entry.map_err(BoardError::InvalidFdt)?;
        let pr = PhysRange {
            base: entry.address,
            size: entry.size,
        };
        if pr.end().is_none() || pr.overlaps(csu_range) {
            return Err(BoardError::InvalidReservedRange);
        }
        if reserved_count >= MAX_RESERVED_RANGES {
            return Err(BoardError::TooManyReservedRanges);
        }
        reserved[reserved_count] = pr;
        reserved_count += 1;
    }

    let iter = fdt.tokens();

    let mut depth = 0usize;
    let mut in_cpus = false;
    let mut in_memory = false;
    let mut root_compatible_ok = false;
    let mut is_ultra96v2 = false;
    let mut has_pcap_fpga = false;
    let mut has_uart = false;
    let mut has_gic400 = false;
    let mut cpu_count = 0u32;
    let mut memory: Option<PhysRange> = None;

    for tok in iter {
        let tok = tok.map_err(BoardError::InvalidFdt)?;
        match tok {
            FdtToken::BeginNode { name } => {
                depth = depth.saturating_add(1);
                if depth == 2 {
                    in_cpus = name == b"cpus";
                    in_memory = name == b"memory" || name.starts_with(b"memory@");
                } else if depth == 3 && in_cpus && name.starts_with(b"cpu@") {
                    cpu_count = cpu_count.saturating_add(1);
                }
            }
            FdtToken::EndNode => {
                if depth == 2 {
                    in_cpus = false;
                    in_memory = false;
                }
                depth = depth.saturating_sub(1);
            }
            FdtToken::Prop { name, value } => {
                if depth == 1 && name == b"compatible" {
                    if stringlist_contains(value, COMPATIBLE_AVNET_ULTRA96V2) {
                        is_ultra96v2 = true;
                        root_compatible_ok = true;
                    } else if stringlist_contains(value, COMPATIBLE_XLNX_ZYNQMP) {
                        root_compatible_ok = true;
                    }
                } else if name == b"compatible" {
                    if stringlist_contains(value, COMPATIBLE_XLNX_ZYNQMP_PCAP) {
                        has_pcap_fpga = true;
                    }
                    if stringlist_contains(value, COMPATIBLE_XLNX_ZYNQMP_UART) {
                        has_uart = true;
                    }
                    if stringlist_contains(value, COMPATIBLE_ARM_GIC400) {
                        has_gic400 = true;
                    }
                } else if in_memory && depth == 2 && name == b"reg" {
                    if value.len() != 16 {
                        return Err(BoardError::InvalidMemoryRange);
                    }
                    let base = read_be_u64(&value[0..8]).ok_or(BoardError::InvalidMemoryRange)?;
                    let size = read_be_u64(&value[8..16]).ok_or(BoardError::InvalidMemoryRange)?;
                    let pr = PhysRange { base, size };
                    let Some(end) = pr.end() else {
                        return Err(BoardError::InvalidMemoryRange);
                    };
                    if size == 0
                        || !base.is_multiple_of(ZU3EG_PAGE_SIZE)
                        || !size.is_multiple_of(ZU3EG_PAGE_SIZE)
                        || end > ZU3EG_DDR_END
                    {
                        return Err(BoardError::InvalidMemoryRange);
                    }
                    memory = Some(pr);
                }
            }
            FdtToken::Nop => {}
            FdtToken::End => break,
        }
    }

    if !root_compatible_ok {
        return Err(BoardError::UnsupportedBoard);
    }
    if cpu_count == 0 || cpu_count > ZU3EG_NUM_CORES {
        return Err(BoardError::InvalidCpuCount);
    }
    let memory = memory.ok_or(BoardError::InvalidMemoryRange)?;
    if !(has_pcap_fpga && has_uart && has_gic400) {
        return Err(BoardError::MissingPeripheral);
    }

    Ok(Ultra96V2BoardDescriptor {
        boot_cpuid_phys: hdr.boot_cpuid_phys,
        cpu_count,
        memory,
        reserved_count,
        reserved,
        is_ultra96v2,
        has_pcap_fpga,
        has_uart,
        has_gic400,
    })
}
