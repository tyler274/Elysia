//! RDNA 2 / GFX10.3.6 command ring, SDMA 5.2.6 copy packet, and DCN 3.1.5
//! plane-viewport bounds for the Cyrene Radeon 610M (`1002:13c0`).
//!
//! Pure-safe `#![no_std]` register/packet validators ready for kernel MMIO
//! ring submission without raw pointers or vendor firmware blobs.

use crate::AmdError;

/// PM4 packet type-3 identifier stored in header bits `[31:30]`.
pub const PM4_TYPE3: u32 = 3;
/// Maximum DWORD payload count encodable in a PM4 type-3 header (14-bit field).
pub const PM4_MAX_COUNT_DW: u32 = 0x4000;
/// Maximum single SDMA 5.2.6 linear copy size in bytes (4 MiB).
pub const SDMA_MAX_COPY_BYTES: u32 = 1 << 22;
/// SDMA 5.2.6 linear copy opcode (`SDMA_OP_COPY`).
pub const SDMA_OP_COPY: u8 = 0x01;
/// SDMA 5.2.6 linear sub-opcode.
pub const SDMA_COPY_SUB_LINEAR: u8 = 0x00;

/// Supported DCN 3.1.5 scanout pixel formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DcnPixelFormat {
    /// 32-bit packed `XRGB8888` (4 bytes per pixel).
    Xrgb8888,
    /// 32-bit packed `ARGB8888` (4 bytes per pixel).
    Argb8888,
    /// 32-bit packed `ABGR2101010` (4 bytes per pixel).
    Abgr2101010,
    /// Semi-planar `NV12` Y plane (1 byte per luma sample; requires even dimensions).
    Nv12,
}

impl DcnPixelFormat {
    /// Bytes per pixel for the primary plane.
    #[must_use]
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            Self::Xrgb8888 | Self::Argb8888 | Self::Abgr2101010 => 4,
            Self::Nv12 => 1,
        }
    }
}

/// Decoded PM4 Type-3 packet header used on GFX10.3 command rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gfx103Pm4Header {
    /// 8-bit PM4 IT opcode (`bits [15:8]`).
    pub opcode: u8,
    /// Payload length in DWORDs (`1..=PM4_MAX_COUNT_DW`).
    pub count_dw: u32,
    /// Predicate bit (`bit 0`).
    pub predicated: bool,
    /// Shader type hint (`bit 1`, `0` = GFX, `1` = compute).
    pub compute: bool,
}

impl Gfx103Pm4Header {
    /// Validates and encodes a PM4 Type-3 header DWORD.
    pub const fn encode(self) -> Result<u32, AmdError> {
        if self.count_dw == 0 || self.count_dw > PM4_MAX_COUNT_DW {
            return Err(AmdError::InvalidCsChunk);
        }
        let raw = (PM4_TYPE3 << 30)
            | ((self.count_dw - 1) << 16)
            | ((self.opcode as u32) << 8)
            | ((self.compute as u32) << 1)
            | (self.predicated as u32);
        Ok(raw)
    }

    /// Decodes a PM4 Type-3 header DWORD, rejecting non-Type-3 packets.
    pub const fn decode(raw: u32) -> Result<Self, AmdError> {
        if (raw >> 30) != PM4_TYPE3 {
            return Err(AmdError::InvalidCsChunk);
        }
        let count_dw = ((raw >> 16) & 0x3FFF) + 1;
        let opcode = ((raw >> 8) & 0xFF) as u8;
        let compute = (raw & 0x2) != 0;
        let predicated = (raw & 0x1) != 0;
        Ok(Self {
            opcode,
            count_dw,
            predicated,
            compute,
        })
    }
}

/// Bounded power-of-two GFX10.3 / SDMA command ring pointer tracker.
///
/// Enforces `total_pushed - total_retired == pending() <= capacity() - 1`
/// across arbitrary wrap-around sequences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdRingBuffer<const N: usize> {
    rptr: usize,
    wptr: usize,
    total_pushed: u64,
    total_retired: u64,
    doorbell_epoch: u64,
}

impl<const N: usize> AmdRingBuffer<N> {
    /// Creates an empty ring; `N` must be a power of two `>= 2`.
    pub const fn new() -> Result<Self, AmdError> {
        if N < 2 || !N.is_power_of_two() {
            return Err(AmdError::InvalidRingSize);
        }
        Ok(Self {
            rptr: 0,
            wptr: 0,
            total_pushed: 0,
            total_retired: 0,
            doorbell_epoch: 0,
        })
    }

    /// Total slot count (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Usable capacity (`N - 1`) distinguishing full from empty.
    #[must_use]
    pub const fn max_pending(&self) -> usize {
        N - 1
    }

    /// Current producer index (`< N`).
    #[must_use]
    pub const fn wptr(&self) -> usize {
        self.wptr
    }

    /// Current consumer index (`< N`).
    #[must_use]
    pub const fn rptr(&self) -> usize {
        self.rptr
    }

    /// In-flight DWORDs waiting for GPU retirement.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.wptr.wrapping_sub(self.rptr) & (N - 1)
    }

    /// Free DWORD slots remaining before the ring becomes full.
    #[must_use]
    pub const fn free(&self) -> usize {
        (N - 1) - self.pending()
    }

    /// Monotonic doorbell notification counter.
    #[must_use]
    pub const fn doorbell_epoch(&self) -> u64 {
        self.doorbell_epoch
    }

    /// Reserves `dwords` contiguous logical slots and advances `wptr` + doorbell epoch.
    pub fn push_dwords(&mut self, dwords: usize) -> Result<usize, AmdError> {
        if dwords == 0 || dwords > self.free() {
            return Err(AmdError::InvalidCsChunk);
        }
        let start = self.wptr;
        self.wptr = (self.wptr + dwords) & (N - 1);
        self.total_pushed = self.total_pushed.saturating_add(dwords as u64);
        self.doorbell_epoch = self.doorbell_epoch.saturating_add(1);
        Ok(start)
    }

    /// Retires up to `dwords` completed slots (never exceeds `pending()`).
    pub fn retire_dwords(&mut self, dwords: usize) -> Result<usize, AmdError> {
        if dwords > self.pending() {
            return Err(AmdError::InvalidCsChunk);
        }
        self.rptr = (self.rptr + dwords) & (N - 1);
        self.total_retired = self.total_retired.saturating_add(dwords as u64);
        Ok(dwords)
    }

    /// Returns `true` when pointer occupancy matches cumulative pushed/retired counts.
    #[must_use]
    pub const fn conservation_holds(&self) -> bool {
        self.wptr < N
            && self.rptr < N
            && self.total_pushed >= self.total_retired
            && (self.total_pushed - self.total_retired) == (self.pending() as u64)
    }
}

/// Validated SDMA 5.2.6 linear copy packet descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sdma52CopyPacket {
    /// Source GPU virtual address.
    pub src_va: u64,
    /// Destination GPU virtual address.
    pub dst_va: u64,
    /// Transfer length in bytes (`1..=SDMA_MAX_COPY_BYTES`).
    pub bytes: u32,
}

impl Sdma52CopyPacket {
    /// Validates non-zero length, upper bound, and non-overflowing src/dst ranges.
    pub const fn new(src_va: u64, dst_va: u64, bytes: u32) -> Result<Self, AmdError> {
        if bytes == 0 || bytes > SDMA_MAX_COPY_BYTES {
            return Err(AmdError::InvalidCsChunk);
        }
        if src_va == 0 || dst_va == 0 {
            return Err(AmdError::InvalidCsChunk);
        }
        if src_va.checked_add(bytes as u64).is_none() || dst_va.checked_add(bytes as u64).is_none()
        {
            return Err(AmdError::InvalidCsChunk);
        }
        Ok(Self {
            src_va,
            dst_va,
            bytes,
        })
    }

    /// Encodes the 7-DWORD SDMA 5.2.6 linear copy command packet.
    #[must_use]
    pub const fn encode_dwords(self) -> [u32; 7] {
        let header = (SDMA_OP_COPY as u32) | ((SDMA_COPY_SUB_LINEAR as u32) << 8);
        [
            header,
            self.bytes.wrapping_sub(1),
            0,
            self.src_va as u32,
            (self.src_va >> 32) as u32,
            self.dst_va as u32,
            (self.dst_va >> 32) as u32,
        ]
    }
}

/// Validated DCN 3.1.5 display plane viewport configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dcn315PlaneConfig {
    /// Source width in pixels.
    pub src_w: u32,
    /// Source height in pixels.
    pub src_h: u32,
    /// Row pitch in bytes.
    pub pitch_bytes: u32,
    /// Pixel format.
    pub format: DcnPixelFormat,
    /// Backing framebuffer size in bytes.
    pub fb_bytes: u64,
}

impl Dcn315PlaneConfig {
    /// Validates DCN 3.1.5 bounds, format alignment, row pitch, and framebuffer size.
    pub const fn validate(self) -> Result<u64, AmdError> {
        if self.src_w == 0 || self.src_h == 0 || self.src_w > 7680 || self.src_h > 4320 {
            return Err(AmdError::InvalidScanout);
        }
        if matches!(self.format, DcnPixelFormat::Nv12)
            && ((self.src_w & 1) != 0 || (self.src_h & 1) != 0)
        {
            return Err(AmdError::InvalidScanout);
        }
        let bpp = self.format.bytes_per_pixel();
        let Some(min_pitch) = self.src_w.checked_mul(bpp) else {
            return Err(AmdError::InvalidScanout);
        };
        if self.pitch_bytes < min_pitch {
            return Err(AmdError::InvalidScanout);
        }
        let primary_bytes = match (self.pitch_bytes as u64).checked_mul(self.src_h as u64) {
            Some(v) => v,
            None => return Err(AmdError::InvalidScanout),
        };
        let total = if matches!(self.format, DcnPixelFormat::Nv12) {
            match primary_bytes.checked_add(primary_bytes / 2) {
                Some(v) => v,
                None => return Err(AmdError::InvalidScanout),
            }
        } else {
            primary_bytes
        };
        if total > self.fb_bytes {
            return Err(AmdError::InvalidScanout);
        }
        Ok(total)
    }
}
