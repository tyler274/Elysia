//! Pure-safe `#![no_std]` Elysia Intel `xe` DRM driver model (Gen12–Xe2).
//!
//! Aligned with Linux `v7.4` `include/uapi/drm/xe_drm.h`: GuC submission ring
//! state, `VM_BIND` driving [`drm::gpuvm::GpuVm`], `EXEC_QUEUE` scheduling,
//! `GGTT`/`PPGTT` PTE encoding, and display pipe scanout validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use drm::gem::{GemError, GemObject, GemTable};
use drm::gpuvm::{GpuVaMapping, GpuVm, GpuVmError, GpuVmFlags};
use drm::sched::{GpuScheduler, SchedError, SchedPriority};

pub mod hw_safeguards;

/// `DRM_XE_DEVICE_QUERY`.
pub const DRM_XE_DEVICE_QUERY: u32 = 0x00;
/// `DRM_XE_GEM_CREATE`.
pub const DRM_XE_GEM_CREATE: u32 = 0x01;
/// `DRM_XE_GEM_MMAP_OFFSET`.
pub const DRM_XE_GEM_MMAP_OFFSET: u32 = 0x02;
/// `DRM_XE_VM_CREATE`.
pub const DRM_XE_VM_CREATE: u32 = 0x03;
/// `DRM_XE_VM_DESTROY`.
pub const DRM_XE_VM_DESTROY: u32 = 0x04;
/// `DRM_XE_VM_BIND`.
pub const DRM_XE_VM_BIND: u32 = 0x05;
/// `DRM_XE_EXEC_QUEUE_CREATE`.
pub const DRM_XE_EXEC_QUEUE_CREATE: u32 = 0x06;
/// `DRM_XE_EXEC_QUEUE_DESTROY`.
pub const DRM_XE_EXEC_QUEUE_DESTROY: u32 = 0x07;
/// `DRM_XE_EXEC_QUEUE_GET_PROPERTY`.
pub const DRM_XE_EXEC_QUEUE_GET_PROPERTY: u32 = 0x08;
/// `DRM_XE_EXEC`.
pub const DRM_XE_EXEC: u32 = 0x09;
/// `DRM_XE_WAIT_USER_FENCE`.
pub const DRM_XE_WAIT_USER_FENCE: u32 = 0x0A;
/// `DRM_XE_EXEC_QUEUE_SET_PROPERTY`.
pub const DRM_XE_EXEC_QUEUE_SET_PROPERTY: u32 = 0x0E;

/// Intel PCI vendor ID (`0x8086`).
pub const INTEL_PCI_VENDOR_ID: u16 = 0x8086;

/// Xe engine classes matching Linux `DRM_XE_ENGINE_CLASS_*`.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XeEngineClass {
    /// 3D / Render engine.
    Render = 0,
    /// Blitter / Copy engine.
    Copy = 1,
    /// Video Decode (`VCS`).
    VideoDecode = 2,
    /// Video Enhance (`VECS`).
    VideoEnhance = 3,
    /// Dedicated Compute (`CCS`).
    Compute = 4,
}

/// `VM_BIND` operations matching `DRM_XE_VM_BIND_OP_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XeVmBindOp {
    /// Map a GEM BO slice into GPU VA space.
    Map {
        /// Page-aligned GPU VA start.
        addr: u64,
        /// Page-aligned byte length.
        range: u64,
        /// Backing GEM handle.
        bo_handle: u32,
        /// Byte offset inside the BO.
        bo_offset: u64,
    },
    /// Unmap an exact GPU VA range.
    Unmap {
        /// Page-aligned GPU VA start.
        addr: u64,
        /// Page-aligned byte length.
        range: u64,
    },
}

/// Errors produced by [`XeDevice`] and helper types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XeError {
    /// GEM layer error.
    Gem(GemError),
    /// VM layer error.
    Vm(GpuVmError),
    /// Scheduler layer error.
    Sched(SchedError),
    /// Invalid GuC ring configuration or full ring.
    GucRingError,
    /// Unaligned or invalid PTE physical address.
    InvalidPte,
    /// Invalid display pipe configuration.
    InvalidPipe,
}

/// Pure-safe `GGTT`/`PPGTT` page-table entry encoder/decoder (4 KiB pages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XePte(u64);

/// `PPGTT`/`GGTT` present bit (`BIT(0)`).
pub const XE_PTE_PRESENT: u64 = 1 << 0;
/// `PPGTT` read/write bit (`BIT(1)`).
pub const XE_PTE_RW: u64 = 1 << 1;
/// 4 KiB physical address mask (bits `12..=51`).
pub const XE_PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

impl XePte {
    /// Encodes a 4 KiB page-aligned physical address into a `PPGTT`/`GGTT` PTE.
    pub const fn encode(phys: u64, writable: bool) -> Result<Self, XeError> {
        if (phys & !XE_PTE_ADDR_MASK) != 0 {
            return Err(XeError::InvalidPte);
        }
        let mut bits = phys | XE_PTE_PRESENT;
        if writable {
            bits |= XE_PTE_RW;
        }
        Ok(Self(bits))
    }

    /// Raw 64-bit entry bits.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Physical address decoded from this PTE.
    #[must_use]
    pub const fn phys_addr(self) -> u64 {
        self.0 & XE_PTE_ADDR_MASK
    }

    /// Whether the present bit is asserted.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.0 & XE_PTE_PRESENT) != 0
    }

    /// Whether the writable bit is asserted.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        (self.0 & XE_PTE_RW) != 0
    }
}

/// Bounded GuC submission ring pointer state (`H2G` / `G2H` descriptor ring).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GucSubmissionRing {
    depth: u32,
    head: u32,
    tail: u32,
}

impl GucSubmissionRing {
    /// Creates a GuC submission ring with power-of-two `depth >= 2`.
    pub const fn new(depth: u32) -> Result<Self, XeError> {
        if depth < 2 || !depth.is_power_of_two() {
            return Err(XeError::GucRingError);
        }
        Ok(Self {
            depth,
            head: 0,
            tail: 0,
        })
    }

    /// Number of queued H2G descriptors.
    #[must_use]
    pub const fn queued(self) -> u32 {
        self.tail.wrapping_sub(self.head) & (self.depth - 1)
    }

    /// Current ring head index.
    #[must_use]
    pub const fn head(self) -> u32 {
        self.head
    }

    /// Current ring tail index.
    #[must_use]
    pub const fn tail(self) -> u32 {
        self.tail
    }

    /// Enqueues one descriptor if space remains (leaves 1 slot sentinel).
    pub fn enqueue(&mut self) -> Result<u32, XeError> {
        if self.queued() + 1 >= self.depth {
            return Err(XeError::GucRingError);
        }
        let slot = self.tail;
        self.tail = self.tail.wrapping_add(1) & (self.depth - 1);
        Ok(slot)
    }

    /// Rolls back the most recently enqueued tail descriptor without advancing `head`.
    pub fn rollback_last(&mut self) -> bool {
        if self.queued() == 0 {
            return false;
        }
        self.tail = self.tail.wrapping_sub(1) & (self.depth - 1);
        true
    }

    /// Retires `count` completed descriptors from the head.
    pub fn retire(&mut self, count: u32) -> u32 {
        let avail = self.queued();
        let take = if avail < count { avail } else { count };
        self.head = self.head.wrapping_add(take) & (self.depth - 1);
        take
    }
}

/// Validated Intel display pipe scanout state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntelDisplayPipe {
    /// Pipe index (`0..4`).
    pub pipe_id: u8,
    /// Active width (`0` when disabled).
    pub width: u32,
    /// Active height (`0` when disabled).
    pub height: u32,
    /// Row stride in bytes (must be 64-byte aligned on Gen12+).
    pub stride: u32,
}

impl IntelDisplayPipe {
    /// Creates a disabled pipe.
    #[must_use]
    pub const fn disabled(pipe_id: u8) -> Self {
        Self {
            pipe_id,
            width: 0,
            height: 0,
            stride: 0,
        }
    }

    /// Enables the pipe after validating dimensions and 64-byte stride alignment.
    pub const fn enable(&mut self, width: u32, height: u32, stride: u32) -> Result<(), XeError> {
        if self.pipe_id >= 4 || width == 0 || height == 0 || stride < width || (stride & 63) != 0 {
            return Err(XeError::InvalidPipe);
        }
        self.width = width;
        self.height = height;
        self.stride = stride;
        Ok(())
    }
}

/// Pure-safe Intel `xe` device model composing [`drm`] primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XeDevice<const BO_MAX: usize, const VM_MAX: usize, const JOB_MAX: usize> {
    /// Per-device GEM table.
    pub gem: GemTable<BO_MAX>,
    /// Per-VM GPU virtual address table.
    pub vm: GpuVm<VM_MAX>,
    /// `EXEC_QUEUE` scheduler.
    pub sched: GpuScheduler<JOB_MAX>,
    /// GuC H2G submission ring state.
    pub guc: GucSubmissionRing,
    /// Display pipe A state.
    pub pipe_a: IntelDisplayPipe,
}

impl<const BO_MAX: usize, const VM_MAX: usize, const JOB_MAX: usize>
    XeDevice<BO_MAX, VM_MAX, JOB_MAX>
{
    /// Creates a new Xe2 device model with a 48-bit PPGTT VA window.
    pub const fn new(max_bo_bytes: u64) -> Result<Self, XeError> {
        let vm = match GpuVm::new(0x1_0000, 1 << 47) {
            Ok(v) => v,
            Err(e) => return Err(XeError::Vm(e)),
        };
        let sched = match GpuScheduler::new(16, 2_000_000_000) {
            Ok(s) => s,
            Err(e) => return Err(XeError::Sched(e)),
        };
        let guc = match GucSubmissionRing::new(64) {
            Ok(g) => g,
            Err(e) => return Err(e),
        };
        Ok(Self {
            gem: GemTable::new(max_bo_bytes),
            vm,
            sched,
            guc,
            pipe_a: IntelDisplayPipe::disabled(0),
        })
    }

    /// Executes a `VM_BIND` operation on `self.vm`.
    pub fn vm_bind(&mut self, op: XeVmBindOp) -> Result<(), XeError> {
        match op {
            XeVmBindOp::Map {
                addr,
                range,
                bo_handle,
                bo_offset,
            } => {
                let bo = self
                    .gem
                    .get(bo_handle)
                    .ok_or(XeError::Gem(GemError::InvalidHandle))?;
                let bo_end = bo_offset
                    .checked_add(range)
                    .ok_or(XeError::Vm(GpuVmError::Overflow))?;
                if bo_end > bo.size {
                    return Err(XeError::Vm(GpuVmError::InvalidRange));
                }
                self.vm
                    .map(GpuVaMapping {
                        va_start: addr,
                        va_len: range,
                        gem_handle: bo_handle,
                        gem_offset: bo_offset,
                        flags: GpuVmFlags::RW,
                    })
                    .map_err(XeError::Vm)
            }
            XeVmBindOp::Unmap { addr, range } => {
                let _ = self.vm.unmap(addr, range).map_err(XeError::Vm)?;
                Ok(())
            }
        }
    }

    /// Submits a batch buffer onto the `EXEC_QUEUE` and enqueues a GuC doorbell slot.
    pub fn exec(&mut self, job_id: u64, dep_fence: u64, submit_ns: u64) -> Result<u64, XeError> {
        let _slot = self.guc.enqueue()?;
        match self
            .sched
            .submit(job_id, SchedPriority::Normal, 1, dep_fence, submit_ns)
        {
            Ok(seq) => Ok(seq),
            Err(e) => {
                let _ = self.guc.rollback_last();
                Err(XeError::Sched(e))
            }
        }
    }

    /// Allocates a GEM BO.
    pub fn create_bo(&mut self, size: u64) -> Result<GemObject, XeError> {
        self.gem.create(size).map_err(XeError::Gem)
    }
}

#[cfg(kani)]
mod kani_hw_safeguards;
#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xe_vm_bind_guc_pte_and_pipe() {
        let mut dev: XeDevice<4, 4, 4> = XeDevice::new(16 * 1024 * 1024).unwrap();
        let bo = dev.create_bo(8192).unwrap();
        dev.vm_bind(XeVmBindOp::Map {
            addr: 0x10_0000,
            range: 8192,
            bo_handle: bo.handle,
            bo_offset: 0,
        })
        .unwrap();
        let seq = dev.exec(1, 0, 50).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(dev.guc.queued(), 1);
        let (h_before, t_before) = (dev.guc.head(), dev.guc.tail());
        assert!(dev.exec(0, 0, 51).is_err());
        assert_eq!(dev.guc.queued(), 1);
        assert_eq!((dev.guc.head(), dev.guc.tail()), (h_before, t_before));
        assert_eq!(dev.guc.retire(1), 1);
        let pte = XePte::encode(0x20_0000, true).unwrap();
        assert_eq!(pte.phys_addr(), 0x20_0000);
        assert!(pte.is_present() && pte.is_writable());
        assert_eq!(dev.pipe_a.enable(1920, 1080, 1920), Ok(()));
        assert_eq!(
            dev.pipe_a.enable(1920, 1080, 1921),
            Err(XeError::InvalidPipe)
        );
    }
}
