//! Zero-`kani::assume` Kani verification harnesses for Elysia `drm-msm`.

use crate::{
    DpuDisplayPipeline, GmuHfiQueue, MSM_PARAM_GMEM_SIZE, MSM_PARAM_GPU_ID, MsmDevice,
    MsmGpuProfile,
};

#[kani::proof]
fn msm_hfi_queue_never_overflows() {
    let mut hfi = GmuHfiQueue::new(4).unwrap();
    let mut ok = 0u32;
    let mut i = 0;
    while i < 5 {
        if hfi.send().is_ok() {
            ok += 1;
        }
        i += 1;
    }
    assert_eq!(ok, 3);
    assert_eq!(hfi.ack(10), 3);
    assert_eq!(hfi.pending(), 0);
}

#[kani::proof]
fn msm_dpu_pipeline_bounds_checked() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let mut dpu = DpuDisplayPipeline::disabled(0);
    if dpu.configure(w, h).is_ok() {
        assert!(w > 0 && w <= 4096);
        assert!(h > 0 && h <= 4096);
    }
}

#[kani::proof]
fn msm_get_param_known_and_unknown() {
    let dev: MsmDevice<2, 2> = MsmDevice::new(MsmGpuProfile::adreno_740(), 1024 * 1024).unwrap();
    assert_eq!(dev.get_param(MSM_PARAM_GPU_ID), Ok(740));
    assert_eq!(dev.get_param(MSM_PARAM_GMEM_SIZE), Ok(4 * 1024 * 1024));
    let p: u32 = kani::any();
    if p > 0x20 {
        assert!(dev.get_param(p).is_err());
    }
}

#[kani::proof]
fn msm_submit_rolls_back_hfi_on_invalid_job() {
    let mut dev: MsmDevice<2, 2> =
        MsmDevice::new(MsmGpuProfile::adreno_740(), 1024 * 1024).unwrap();
    assert!(dev.submit(1, 0, 10).is_ok());
    let read_before = dev.hfi.read_idx();
    let write_before = dev.hfi.write_idx();
    assert_eq!(dev.hfi.pending(), 1);
    assert!(dev.submit(0, 0, 11).is_err());
    assert_eq!(dev.hfi.pending(), 1);
    assert_eq!(dev.hfi.read_idx(), read_before);
    assert_eq!(dev.hfi.write_idx(), write_before);
}

#[kani::proof]
fn msm_gem_new_rejects_unaligned() {
    let sz: u64 = kani::any();
    let mut dev: MsmDevice<2, 2> =
        MsmDevice::new(MsmGpuProfile::adreno_740(), 1024 * 1024).unwrap();
    if dev.gem_new(sz).is_ok() {
        assert!(sz > 0);
        assert_eq!(sz & 4095, 0);
        assert!(sz <= 1024 * 1024);
    }
}
