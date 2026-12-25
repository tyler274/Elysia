//! Pure-safe `#![no_std]` Elysia Qualcomm Adreno `msm` DRM driver model.
//!
//! Aligned with Linux `v7.4` `include/uapi/drm/msm_drm.h`: Adreno A6xx/A7xx
//! `GET_PARAM`/`GEM_NEW`/`GEM_SUBMIT`, GMU Host-Firmware Interface (`HFI`)
//! queue ring, and `DPU` display pipeline validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use drm::gem::{GemError, GemObject, GemTable};
use drm::sched::{GpuScheduler, SchedError, SchedPriority};

pub mod hw_safeguards;

/// `DRM_MSM_GET_PARAM`.
pub const DRM_MSM_GET_PARAM: u32 = 0x00;
/// `DRM_MSM_GEM_NEW`.
pub const DRM_MSM_GEM_NEW: u32 = 0x02;
/// `DRM_MSM_GEM_INFO`.
pub const DRM_MSM_GEM_INFO: u32 = 0x03;
/// `DRM_MSM_GEM_CPU_PREP`.
pub const DRM_MSM_GEM_CPU_PREP: u32 = 0x04;
/// `DRM_MSM_GEM_CPU_FINI`.
pub const DRM_MSM_GEM_CPU_FINI: u32 = 0x05;
/// `DRM_MSM_GEM_SUBMIT`.
pub const DRM_MSM_GEM_SUBMIT: u32 = 0x06;
/// `DRM_MSM_WAIT_FENCE`.
pub const DRM_MSM_WAIT_FENCE: u32 = 0x07;

/// `MSM_PARAM_GPU_ID`.
pub const MSM_PARAM_GPU_ID: u32 = 0x01;
/// `MSM_PARAM_GMEM_SIZE`.
pub const MSM_PARAM_GMEM_SIZE: u32 = 0x02;
/// `MSM_PARAM_CHIP_ID`.
pub const MSM_PARAM_CHIP_ID: u32 = 0x03;
/// `MSM_PARAM_MAX_FREQ`.
pub const MSM_PARAM_MAX_FREQ: u32 = 0x04;
/// `MSM_PARAM_TIMESTAMP`.
pub const MSM_PARAM_TIMESTAMP: u32 = 0x05;
/// `MSM_PARAM_GMEM_BASE`.
pub const MSM_PARAM_GMEM_BASE: u32 = 0x06;
/// `MSM_PARAM_PRIORITIES`.
pub const MSM_PARAM_PRIORITIES: u32 = 0x07;
/// `MSM_PARAM_VA_START`.
pub const MSM_PARAM_VA_START: u32 = 0x0E;
/// `MSM_PARAM_VA_SIZE`.
pub const MSM_PARAM_VA_SIZE: u32 = 0x0F;
/// `MSM_PARAM_HIGHEST_BANK_BIT`.
pub const MSM_PARAM_HIGHEST_BANK_BIT: u32 = 0x10;
/// `MSM_PARAM_RAYTRACING`.
pub const MSM_PARAM_RAYTRACING: u32 = 0x11;
/// `MSM_PARAM_UBWC_SWIZZLE`.
pub const MSM_PARAM_UBWC_SWIZZLE: u32 = 0x12;
/// `MSM_PARAM_EN_VM_BIND`.
pub const MSM_PARAM_EN_VM_BIND: u32 = 0x16;
/// `MSM_PARAM_AQE`.
pub const MSM_PARAM_AQE: u32 = 0x17;

/// Errors produced by [`MsmDevice`] and queue/display helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsmError {
    /// GEM layer error.
    Gem(GemError),
    /// Scheduler layer error.
    Sched(SchedError),
    /// Unknown `MSM_PARAM_*` selector.
    UnknownParam,
    /// Invalid or full GMU HFI queue.
    HfiError,
    /// Invalid DPU display pipeline stage config.
    InvalidPipeline,
}

/// Hardware profile for an Adreno A6xx / A7xx GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsmGpuProfile {
    /// Numeric GPU ID (e.g. `650`, `740`).
    pub gpu_id: u32,
    /// Full 32-bit chip ID.
    pub chip_id: u32,
    /// On-chip GMEM size in bytes.
    pub gmem_size: u64,
    /// GMEM base address.
    pub gmem_base: u64,
    /// Peak shader clock in Hz.
    pub max_freq_hz: u64,
    /// Number of submitqueue priority levels.
    pub priorities: u32,
    /// `VA_START` of GPU IOVA space.
    pub va_start: u64,
    /// `VA_SIZE` of GPU IOVA space.
    pub va_size: u64,
}

impl MsmGpuProfile {
    /// Representative Adreno 740 profile.
    #[must_use]
    pub const fn adreno_740() -> Self {
        Self {
            gpu_id: 740,
            chip_id: 0x0704_0001,
            gmem_size: 4 * 1024 * 1024,
            gmem_base: 0x0010_0000,
            max_freq_hz: 680_000_000,
            priorities: 4,
            va_start: 0x1000_0000,
            va_size: 1 << 36,
        }
    }
}

/// Bounded GMU Host-Firmware Interface (`HFI`) message ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmuHfiQueue {
    depth: u32,
    read_idx: u32,
    write_idx: u32,
}

impl GmuHfiQueue {
    /// Creates an HFI ring with power-of-two `depth >= 2`.
    pub const fn new(depth: u32) -> Result<Self, MsmError> {
        if depth < 2 || !depth.is_power_of_two() {
            return Err(MsmError::HfiError);
        }
        Ok(Self {
            depth,
            read_idx: 0,
            write_idx: 0,
        })
    }

    /// Pending HFI messages.
    #[must_use]
    pub const fn pending(self) -> u32 {
        self.write_idx.wrapping_sub(self.read_idx) & (self.depth - 1)
    }

    /// Current ring read index.
    #[must_use]
    pub const fn read_idx(self) -> u32 {
        self.read_idx
    }

    /// Current ring write index.
    #[must_use]
    pub const fn write_idx(self) -> u32 {
        self.write_idx
    }

    /// Enqueues one HFI command message.
    pub fn send(&mut self) -> Result<u32, MsmError> {
        if self.pending() + 1 >= self.depth {
            return Err(MsmError::HfiError);
        }
        let slot = self.write_idx;
        self.write_idx = self.write_idx.wrapping_add(1) & (self.depth - 1);
        Ok(slot)
    }

    /// Rolls back the most recently enqueued write slot without advancing `read_idx`.
    pub fn rollback_last(&mut self) -> bool {
        if self.pending() == 0 {
            return false;
        }
        self.write_idx = self.write_idx.wrapping_sub(1) & (self.depth - 1);
        true
    }

    /// Acknowledges up to `count` processed HFI messages.
    pub fn ack(&mut self, count: u32) -> u32 {
        let avail = self.pending();
        let take = if avail < count { avail } else { count };
        self.read_idx = self.read_idx.wrapping_add(take) & (self.depth - 1);
        take
    }
}

/// Validated `DPU` display pipeline (SSPP -> LM -> CTL) state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DpuDisplayPipeline {
    /// Active SSPP plane width (`0` when disabled).
    pub width: u32,
    /// Active SSPP plane height (`0` when disabled).
    pub height: u32,
    /// CTL block index (`0..6`).
    pub ctl_idx: u8,
}

impl DpuDisplayPipeline {
    /// Disabled DPU pipeline.
    #[must_use]
    pub const fn disabled(ctl_idx: u8) -> Self {
        Self {
            width: 0,
            height: 0,
            ctl_idx,
        }
    }

    /// Configures the pipeline with validated bounds.
    pub const fn configure(&mut self, width: u32, height: u32) -> Result<(), MsmError> {
        if self.ctl_idx >= 6 || width == 0 || height == 0 || width > 4096 || height > 4096 {
            return Err(MsmError::InvalidPipeline);
        }
        self.width = width;
        self.height = height;
        Ok(())
    }
}

/// Pure-safe Qualcomm Adreno `msm` device model composing [`drm`] primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsmDevice<const BO_MAX: usize, const JOB_MAX: usize> {
    /// Hardware profile.
    pub profile: MsmGpuProfile,
    /// Per-device GEM table.
    pub gem: GemTable<BO_MAX>,
    /// Submitqueue scheduler.
    pub sched: GpuScheduler<JOB_MAX>,
    /// GMU HFI queue.
    pub hfi: GmuHfiQueue,
    /// Primary DPU pipeline.
    pub dpu: DpuDisplayPipeline,
    /// Monotonic timestamp counter.
    pub timestamp_ns: u64,
}

impl<const BO_MAX: usize, const JOB_MAX: usize> MsmDevice<BO_MAX, JOB_MAX> {
    /// Constructs a new `msm` device model.
    pub const fn new(profile: MsmGpuProfile, max_bo_bytes: u64) -> Result<Self, MsmError> {
        let sched = match GpuScheduler::new(16, 1_000_000_000) {
            Ok(s) => s,
            Err(e) => return Err(MsmError::Sched(e)),
        };
        let hfi = match GmuHfiQueue::new(32) {
            Ok(h) => h,
            Err(e) => return Err(e),
        };
        Ok(Self {
            profile,
            gem: GemTable::new(max_bo_bytes),
            sched,
            hfi,
            dpu: DpuDisplayPipeline::disabled(0),
            timestamp_ns: 0,
        })
    }

    /// Handles `DRM_MSM_GET_PARAM`.
    pub const fn get_param(&self, param: u32) -> Result<u64, MsmError> {
        match param {
            MSM_PARAM_GPU_ID => Ok(self.profile.gpu_id as u64),
            MSM_PARAM_GMEM_SIZE => Ok(self.profile.gmem_size),
            MSM_PARAM_CHIP_ID => Ok(self.profile.chip_id as u64),
            MSM_PARAM_MAX_FREQ => Ok(self.profile.max_freq_hz),
            MSM_PARAM_TIMESTAMP => Ok(self.timestamp_ns),
            MSM_PARAM_GMEM_BASE => Ok(self.profile.gmem_base),
            MSM_PARAM_PRIORITIES => Ok(self.profile.priorities as u64),
            MSM_PARAM_VA_START => Ok(self.profile.va_start),
            MSM_PARAM_VA_SIZE => Ok(self.profile.va_size),
            _ => Err(MsmError::UnknownParam),
        }
    }

    /// Handles `DRM_MSM_GEM_NEW`.
    pub fn gem_new(&mut self, size: u64) -> Result<GemObject, MsmError> {
        self.gem.create(size).map_err(MsmError::Gem)
    }

    /// Handles `DRM_MSM_GEM_SUBMIT`.
    pub fn submit(&mut self, job_id: u64, dep_fence: u64, submit_ns: u64) -> Result<u64, MsmError> {
        let _ = self.hfi.send()?;
        match self
            .sched
            .submit(job_id, SchedPriority::Normal, 1, dep_fence, submit_ns)
        {
            Ok(seq) => {
                self.timestamp_ns = self.timestamp_ns.max(submit_ns);
                Ok(seq)
            }
            Err(e) => {
                let _ = self.hfi.rollback_last();
                Err(MsmError::Sched(e))
            }
        }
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
    fn adreno_740_param_gem_submit_hfi_dpu() {
        let mut dev: MsmDevice<4, 4> =
            MsmDevice::new(MsmGpuProfile::adreno_740(), 8 * 1024 * 1024).unwrap();
        assert_eq!(dev.get_param(MSM_PARAM_GPU_ID), Ok(740));
        assert_eq!(dev.get_param(0xFF), Err(MsmError::UnknownParam));
        let bo = dev.gem_new(4096).unwrap();
        assert_eq!(bo.handle, 1);
        let fence = dev.submit(1, 0, 250).unwrap();
        assert_eq!(fence, 1);
        assert_eq!(dev.hfi.pending(), 1);
        let (r_before, w_before) = (dev.hfi.read_idx(), dev.hfi.write_idx());
        assert!(dev.submit(0, 0, 251).is_err());
        assert_eq!(dev.hfi.pending(), 1);
        assert_eq!(
            (dev.hfi.read_idx(), dev.hfi.write_idx()),
            (r_before, w_before)
        );
        assert_eq!(dev.hfi.ack(1), 1);
        assert_eq!(dev.dpu.configure(1080, 2400), Ok(()));
        assert_eq!(dev.dpu.configure(0, 100), Err(MsmError::InvalidPipeline));
    }
}
