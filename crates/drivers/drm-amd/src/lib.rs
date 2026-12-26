//! Pure-safe `#![no_std]` Elysia AMDGPU DRM driver model.
//!
//! Aligned with Linux `v7.4` `include/uapi/drm/amdgpu_drm.h` and covers the
//! Cyrene Radeon 610M (`GC 10.3.6` / RDNA 2) plus RDNA 3/4 IP profiles,
//! `CS`/`BO`/`VA` validation on top of [`drm`], interrupt-handler (`IH`) ring
//! accounting, `DCN` scanout state, and a fail-closed `VCN` codec stub.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use drm::gem::{GemError, GemObject, GemTable};
use drm::gpuvm::{GpuVaMapping, GpuVm, GpuVmError, GpuVmFlags};
use drm::sched::{GpuScheduler, SchedError, SchedPriority};

pub mod igpu_guard;
pub mod rings;

/// `DRM_AMDGPU_GEM_CREATE` command ordinal.
pub const DRM_AMDGPU_GEM_CREATE: u32 = 0x00;
/// `DRM_AMDGPU_GEM_MMAP` command ordinal.
pub const DRM_AMDGPU_GEM_MMAP: u32 = 0x01;
/// `DRM_AMDGPU_CTX` command ordinal.
pub const DRM_AMDGPU_CTX: u32 = 0x02;
/// `DRM_AMDGPU_BO_LIST` command ordinal.
pub const DRM_AMDGPU_BO_LIST: u32 = 0x03;
/// `DRM_AMDGPU_CS` command ordinal.
pub const DRM_AMDGPU_CS: u32 = 0x04;
/// `DRM_AMDGPU_INFO` command ordinal.
pub const DRM_AMDGPU_INFO: u32 = 0x05;
/// `DRM_AMDGPU_GEM_METADATA` command ordinal.
pub const DRM_AMDGPU_GEM_METADATA: u32 = 0x06;
/// `DRM_AMDGPU_WAIT_CS` command ordinal.
pub const DRM_AMDGPU_WAIT_CS: u32 = 0x09;
/// `DRM_AMDGPU_GEM_OP` command ordinal.
pub const DRM_AMDGPU_GEM_OP: u32 = 0x10;
/// `DRM_AMDGPU_GEM_USERPTR` command ordinal.
pub const DRM_AMDGPU_GEM_USERPTR: u32 = 0x11;
/// `DRM_AMDGPU_VM` command ordinal.
pub const DRM_AMDGPU_VM: u32 = 0x13;
/// `DRM_AMDGPU_FENCE_TO_HANDLE` command ordinal.
pub const DRM_AMDGPU_FENCE_TO_HANDLE: u32 = 0x14;
/// `DRM_AMDGPU_SCHED` command ordinal.
pub const DRM_AMDGPU_SCHED: u32 = 0x15;

/// `AMDGPU_HW_IP_GFX`.
pub const AMDGPU_HW_IP_GFX: u32 = 0;
/// `AMDGPU_HW_IP_COMPUTE`.
pub const AMDGPU_HW_IP_COMPUTE: u32 = 1;
/// `AMDGPU_HW_IP_DMA` (`SDMA`).
pub const AMDGPU_HW_IP_DMA: u32 = 2;
/// `AMDGPU_HW_IP_VCN_DEC`.
pub const AMDGPU_HW_IP_VCN_DEC: u32 = 6;
/// `AMDGPU_HW_IP_VCN_ENC`.
pub const AMDGPU_HW_IP_VCN_ENC: u32 = 7;
/// `AMDGPU_HW_IP_VCN_JPEG`.
pub const AMDGPU_HW_IP_VCN_JPEG: u32 = 8;
/// `AMDGPU_HW_IP_VPE`.
pub const AMDGPU_HW_IP_VPE: u32 = 9;
/// `AMDGPU_HW_IP_NUM`.
pub const AMDGPU_HW_IP_NUM: u32 = 10;

/// AMD PCI vendor ID (`0x1002`).
pub const AMD_PCI_VENDOR_ID: u16 = 0x1002;
/// Granite Ridge / Raphael Radeon 610M integrated GPU PCI device ID (`0x13C0` / `0x164E`).
pub const CYRENE_RADEON_610M_DEVICE_ID: u16 = 0x13C0;

/// IP-block version triple `(major, minor, revision)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpVersion {
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
    /// Revision.
    pub rev: u8,
}

/// Hardware IP profile for an AMD GPU generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdGpuIpProfile {
    /// PCI device identifier.
    pub device_id: u16,
    /// Graphics core (`GC`) IP version.
    pub gc: IpVersion,
    /// Display Core Next (`DCN`) IP version.
    pub dcn: IpVersion,
    /// Video Core Next (`VCN`) IP version.
    pub vcn: IpVersion,
    /// System DMA (`SDMA`) IP version.
    pub sdma: IpVersion,
    /// Available hardware ring count.
    pub num_rings: u8,
    /// Dedicated/carve-out VRAM aperture size in bytes.
    pub vram_bytes: u64,
    /// Supported `AMDGPU_HW_IP_*` bitmask.
    pub hw_ip_mask: u32,
}

impl AmdGpuIpProfile {
    /// Cyrene Ryzen 9 9950X3D integrated Radeon 610M (`GC 10.3.6`, RDNA 2).
    #[must_use]
    pub const fn cyrene_radeon_610m() -> Self {
        Self {
            device_id: CYRENE_RADEON_610M_DEVICE_ID,
            gc: IpVersion {
                major: 10,
                minor: 3,
                rev: 6,
            },
            dcn: IpVersion {
                major: 3,
                minor: 1,
                rev: 5,
            },
            vcn: IpVersion {
                major: 3,
                minor: 1,
                rev: 2,
            },
            sdma: IpVersion {
                major: 5,
                minor: 2,
                rev: 6,
            },
            num_rings: 4,
            vram_bytes: 512 * 1024 * 1024,
            hw_ip_mask: (1 << AMDGPU_HW_IP_GFX)
                | (1 << AMDGPU_HW_IP_COMPUTE)
                | (1 << AMDGPU_HW_IP_DMA)
                | (1 << AMDGPU_HW_IP_VCN_DEC)
                | (1 << AMDGPU_HW_IP_VCN_ENC)
                | (1 << AMDGPU_HW_IP_VCN_JPEG),
        }
    }

    /// Returns `true` if `ip_type` is supported by this GPU profile.
    #[must_use]
    pub const fn supports_hw_ip(self, ip_type: u32) -> bool {
        ip_type < AMDGPU_HW_IP_NUM && (self.hw_ip_mask & (1 << ip_type)) != 0
    }
}

/// Errors produced by [`AmdGpuDevice`] and codec/ring helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdError {
    /// GEM layer error.
    Gem(GemError),
    /// GPU VM layer error.
    Vm(GpuVmError),
    /// Scheduler layer error.
    Sched(SchedError),
    /// Requested hardware IP is unsupported or dormant.
    UnsupportedIp,
    /// Invalid ring size (must be power of two >= 2).
    InvalidRingSize,
    /// Invalid scanout mode or plane dimensions.
    InvalidScanout,
    /// Invalid CS chunk metadata.
    InvalidCsChunk,
}

/// Validated `AMDGPU_IH` interrupt-handler ring pointer state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdIhRing {
    depth: u32,
    rptr: u32,
    wptr: u32,
}

impl AmdIhRing {
    /// Creates an IH ring with power-of-two `depth >= 2`.
    pub const fn new(depth: u32) -> Result<Self, AmdError> {
        if depth < 2 || !depth.is_power_of_two() {
            return Err(AmdError::InvalidRingSize);
        }
        Ok(Self {
            depth,
            rptr: 0,
            wptr: 0,
        })
    }

    /// Number of pending IV (interrupt vector) slots.
    #[must_use]
    pub const fn pending(self) -> u32 {
        self.wptr.wrapping_sub(self.rptr) & (self.depth - 1)
    }

    /// Advances write pointer by `count` IVs (mod `depth`).
    pub fn push_iv(&mut self, count: u32) {
        self.wptr = self.wptr.wrapping_add(count) & (self.depth - 1);
    }

    /// Consumes up to `max` IVs and returns how many were drained.
    pub fn pop_ivs(&mut self, max: u32) -> u32 {
        let avail = self.pending();
        let take = if avail < max { avail } else { max };
        self.rptr = self.rptr.wrapping_add(take) & (self.depth - 1);
        take
    }
}

/// Validated `DCN` scanout plane state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcnScanoutState {
    /// Active CRTC width in pixels (`0` when disabled).
    pub width: u32,
    /// Active CRTC height in pixels (`0` when disabled).
    pub height: u32,
    /// Row pitch in bytes.
    pub pitch: u32,
    /// Backing GEM handle (`0` when disabled).
    pub fb_gem_handle: u32,
}

impl DcnScanoutState {
    /// Disabled scanout pipe.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            width: 0,
            height: 0,
            pitch: 0,
            fb_gem_handle: 0,
        }
    }

    /// Validates and commits a scanout surface.
    pub const fn set_plane(
        &mut self,
        width: u32,
        height: u32,
        pitch: u32,
        fb_gem_handle: u32,
        fb_bytes: u64,
    ) -> Result<(), AmdError> {
        if width == 0 || height == 0 || width > 7680 || height > 4320 || fb_gem_handle == 0 {
            return Err(AmdError::InvalidScanout);
        }
        if pitch < width {
            return Err(AmdError::InvalidScanout);
        }
        match (pitch as u64).checked_mul(height as u64) {
            Some(total) if total <= fb_bytes => {
                self.width = width;
                self.height = height;
                self.pitch = pitch;
                self.fb_gem_handle = fb_gem_handle;
                Ok(())
            }
            _ => Err(AmdError::InvalidScanout),
        }
    }
}

/// Fail-closed `VCN` hardware video codec session stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcnCodecStub {
    /// Whether authenticated VCN firmware is online.
    pub firmware_ready: bool,
}

impl VcnCodecStub {
    /// Creates a dormant VCN codec stub.
    #[must_use]
    pub const fn dormant() -> Self {
        Self {
            firmware_ready: false,
        }
    }

    /// Opens a decode/encode session; fails closed with [`AmdError::UnsupportedIp`]
    /// until firmware is authenticated and running.
    pub const fn open_session(
        self,
        profile: AmdGpuIpProfile,
        ip_type: u32,
    ) -> Result<(), AmdError> {
        if !profile.supports_hw_ip(ip_type) || !self.firmware_ready {
            return Err(AmdError::UnsupportedIp);
        }
        Ok(())
    }
}

/// Pure-safe `amdgpu` device state wrapping [`drm`] core primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdGpuDevice<const BO_MAX: usize, const VM_MAX: usize, const JOB_MAX: usize> {
    /// Hardware IP profile.
    pub profile: AmdGpuIpProfile,
    /// Per-device GEM table.
    pub gem: GemTable<BO_MAX>,
    /// Disjoint GPU virtual address table.
    pub vm: GpuVm<VM_MAX>,
    /// Command submission scheduler.
    pub sched: GpuScheduler<JOB_MAX>,
    /// Interrupt handler ring state.
    pub ih_ring: AmdIhRing,
    /// `DCN` scanout state.
    pub dcn: DcnScanoutState,
    /// `VCN` codec stub.
    pub vcn: VcnCodecStub,
}

impl<const BO_MAX: usize, const VM_MAX: usize, const JOB_MAX: usize>
    AmdGpuDevice<BO_MAX, VM_MAX, JOB_MAX>
{
    /// Constructs a new AMD GPU device model with safe default VA range `[0x1_0000, 1 TiB)`.
    pub const fn new(profile: AmdGpuIpProfile) -> Result<Self, AmdError> {
        let vm = match GpuVm::new(0x1_0000, 1 << 40) {
            Ok(v) => v,
            Err(e) => return Err(AmdError::Vm(e)),
        };
        let sched = match GpuScheduler::new(16, 2_000_000_000) {
            Ok(s) => s,
            Err(e) => return Err(AmdError::Sched(e)),
        };
        let ih_ring = match AmdIhRing::new(256) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        Ok(Self {
            profile,
            gem: GemTable::new(profile.vram_bytes),
            vm,
            sched,
            ih_ring,
            dcn: DcnScanoutState::disabled(),
            vcn: VcnCodecStub::dormant(),
        })
    }

    /// Allocates a BO and maps it into GPU VA space atomically (rolls back BO on VM error).
    pub fn alloc_and_map_bo(&mut self, size: u64, va_start: u64) -> Result<GemObject, AmdError> {
        let obj = self.gem.create(size).map_err(AmdError::Gem)?;
        let mapping = GpuVaMapping {
            va_start,
            va_len: size,
            gem_handle: obj.handle,
            gem_offset: 0,
            flags: GpuVmFlags::RW,
        };
        if let Err(e) = self.vm.map(mapping) {
            let _ = self.gem.close_handle(obj.handle);
            return Err(AmdError::Vm(e));
        }
        Ok(obj)
    }

    /// Validates and submits a command-stream (`CS`) job targeting `ip_type`.
    pub fn submit_cs(
        &mut self,
        ip_type: u32,
        job_id: u64,
        ib_dwords: u32,
        dep_fence: u64,
        submit_ns: u64,
    ) -> Result<u64, AmdError> {
        if !self.profile.supports_hw_ip(ip_type) {
            return Err(AmdError::UnsupportedIp);
        }
        if ib_dwords == 0 {
            return Err(AmdError::InvalidCsChunk);
        }
        self.sched
            .submit(job_id, SchedPriority::Normal, 1, dep_fence, submit_ns)
            .map_err(AmdError::Sched)
    }
}

#[cfg(kani)]
mod kani_igpu_guard;
#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_610m_bo_cs_ih_dcn_vcn() {
        let mut dev: AmdGpuDevice<4, 4, 4> =
            AmdGpuDevice::new(AmdGpuIpProfile::cyrene_radeon_610m()).unwrap();
        let bo = dev.alloc_and_map_bo(16384, 0x10_0000).unwrap();
        assert_eq!(bo.size, 16384);
        assert!(dev.vm.is_disjoint());
        let fence = dev.submit_cs(AMDGPU_HW_IP_GFX, 1, 64, 0, 100).unwrap();
        assert_eq!(fence, 1);
        assert_eq!(
            dev.submit_cs(AMDGPU_HW_IP_VPE, 2, 16, 0, 101),
            Err(AmdError::UnsupportedIp)
        );
        dev.ih_ring.push_iv(3);
        assert_eq!(dev.ih_ring.pending(), 3);
        assert_eq!(dev.ih_ring.pop_ivs(2), 2);
        assert_eq!(dev.ih_ring.pending(), 1);
        assert_eq!(dev.dcn.set_plane(64, 64, 256, bo.handle, bo.size), Ok(()));
        assert_eq!(
            dev.vcn.open_session(dev.profile, AMDGPU_HW_IP_VCN_DEC),
            Err(AmdError::UnsupportedIp)
        );
    }

    #[test]
    fn gfx103_ring_sdma52_and_dcn315_bounds() {
        use rings::{
            AmdRingBuffer, Dcn315PlaneConfig, DcnPixelFormat, Gfx103Pm4Header, SDMA_MAX_COPY_BYTES,
            Sdma52CopyPacket,
        };

        let hdr = Gfx103Pm4Header {
            opcode: 0x3C,
            count_dw: 4,
            predicated: false,
            compute: true,
        };
        let raw = hdr.encode().unwrap();
        assert_eq!(Gfx103Pm4Header::decode(raw), Ok(hdr));
        assert!(Gfx103Pm4Header::decode(0).is_err());

        let mut ring: AmdRingBuffer<8> = AmdRingBuffer::new().unwrap();
        assert_eq!(ring.push_dwords(5), Ok(0));
        assert_eq!(ring.pending(), 5);
        assert!(ring.push_dwords(3).is_err());
        assert_eq!(ring.retire_dwords(4), Ok(4));
        assert_eq!(ring.push_dwords(5), Ok(5));
        assert!(ring.conservation_holds());
        assert_eq!(ring.doorbell_epoch(), 2);

        let pkt = Sdma52CopyPacket::new(0x10_0000, 0x20_0000, 4096).unwrap();
        assert_eq!(pkt.encode_dwords()[1], 4095);
        assert!(Sdma52CopyPacket::new(0x10_0000, 0x20_0000, 0).is_err());
        assert!(Sdma52CopyPacket::new(0x10_0000, 0x20_0000, SDMA_MAX_COPY_BYTES + 1).is_err());

        let plane = Dcn315PlaneConfig {
            src_w: 1920,
            src_h: 1080,
            pitch_bytes: 1920 * 4,
            format: DcnPixelFormat::Xrgb8888,
            fb_bytes: 1920 * 1080 * 4,
        };
        assert_eq!(plane.validate(), Ok(1920 * 1080 * 4));
        let bad_nv12 = Dcn315PlaneConfig {
            src_w: 1921,
            src_h: 1080,
            pitch_bytes: 1922,
            format: DcnPixelFormat::Nv12,
            fb_bytes: 4 * 1024 * 1024,
        };
        assert_eq!(bad_nv12.validate(), Err(AmdError::InvalidScanout));
    }
}
