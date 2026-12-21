//! Live Elysia firmware-assisted asymmetric scheduler, `sched_ext` `cpuperf`,
//! lazy preemption, and proxy execution integration facade (`DAB-630`, `M9.5f.2`).
//!
//! Bridges the pure-safe `#![forbid(unsafe_code)]` crates `libkernel-asym-sched`
//! (`#325`) and `libkernel-rt::scx_cpuperf` (`#324`) to live kernel scheduling
//! state (`rt_isolated_cpu_mask`, `rt_maf` determinism lock). Zero `unsafe` blocks.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use libkernel::error::{KernelError, Result};
use libkernel_asym_sched::{
    ArbitrationCandidate, CoreDescriptor, TaskDemand, arbitrate_candidates, should_migrate_misfit,
};
use libkernel_rt::scx_cpuperf::{
    LazyPreemptState, MAX_SCX_CPUS, PreemptModel, ProxyExecState, ScxCpuPerfError, ScxCpuPerfTable,
};

use super::{rt_isolated_cpu_mask, rt_maf};

/// Map a [`ScxCpuPerfError`] to a kernel [`KernelError`].
#[inline]
pub const fn scx_cpuperf_err_to_kernel(err: ScxCpuPerfError) -> KernelError {
    match err {
        ScxCpuPerfError::PermissionDenied => KernelError::NotPermitted,
        ScxCpuPerfError::Unsupported => KernelError::NotSupported,
        ScxCpuPerfError::InvalidArg => KernelError::InvalidValue,
    }
}

/// Select the best candidate CPU using the 5-layer Elysia asymmetric arbitration
/// lattice while unconditionally marking every CPU in [`rt_isolated_cpu_mask`]
/// as RT-isolated so fair tasks never preempt hard-RT cores.
#[allow(dead_code)]
pub fn select_asym_cpu(candidates: &[ArbitrationCandidate], demand: &TaskDemand) -> Option<u32> {
    let rt_mask = rt_isolated_cpu_mask();
    let mut masked: Vec<ArbitrationCandidate> = Vec::with_capacity(candidates.len());
    for c in candidates {
        let mut copy = *c;
        if copy.core.cpu_id < 64 && (rt_mask & (1u64 << copy.core.cpu_id)) != 0 {
            copy.core = copy.core.with_rt_isolated(true);
        }
        masked.push(copy);
    }
    arbitrate_candidates(demand, &masked).map(|d| u32::from(d.cpu_id))
}

/// Validate a `scx_bpf_cpuperf_set(cpu, perf)` request against the live
/// `rt_isolated_cpu_mask` and optional caller-held runqueue lock.
#[allow(dead_code)]
pub fn check_scx_cpuperf_set(
    cpu: usize,
    perf: u32,
    num_cpus: u8,
    locked_rq_cpu: Option<usize>,
) -> Result<()> {
    let clamped_cpus = (num_cpus as usize).clamp(1, MAX_SCX_CPUS) as u8;
    let rt_mask = rt_isolated_cpu_mask();
    let mut table: ScxCpuPerfTable =
        ScxCpuPerfTable::new(clamped_cpus, rt_mask).map_err(scx_cpuperf_err_to_kernel)?;
    table
        .scx_bpf_cpuperf_set(cpu, perf, locked_rq_cpu)
        .map_err(scx_cpuperf_err_to_kernel)
}

/// Validate switching `cpu` to the requested Linux v7.4 preemption model (`PreemptModel`),
/// failing closed with [`KernelError::NotPermitted`] on RT-isolated cores.
#[allow(dead_code)]
pub fn check_lazy_preempt_transition(
    cpu: u32,
    model: PreemptModel,
    lazy_tick_limit: u8,
) -> Result<()> {
    let is_rt = cpu < 64 && (rt_isolated_cpu_mask() & (1u64 << cpu)) != 0;
    let mut state = LazyPreemptState::new(is_rt, lazy_tick_limit);
    state.set_model(model).map_err(scx_cpuperf_err_to_kernel)
}

/// Validate Linux v7.4 Proxy Execution donation onto `cpu` against `rt_isolated_cpu_mask`.
#[allow(dead_code)]
pub fn check_proxy_exec_donation(
    cpu: u32,
    owner_tid: u32,
    owner_prio: u8,
    donor_tid: u32,
    donor_prio: u8,
    donor_is_rt: bool,
    migrated: bool,
) -> Result<()> {
    let is_rt = cpu < 64 && (rt_isolated_cpu_mask() & (1u64 << cpu)) != 0;
    let mut state = ProxyExecState::new(owner_tid, owner_prio, is_rt);
    state
        .activate_proxy(
            owner_tid,
            owner_prio,
            donor_tid,
            donor_prio,
            donor_is_rt,
            migrated,
        )
        .map_err(scx_cpuperf_err_to_kernel)
}

/// Evaluate whether a misfit task on `src` should migrate to `dst`,
/// failing closed if `dst` is protected by `rt_isolated_cpu_mask` or the
/// active hard-RT determinism lock.
#[allow(dead_code)]
pub fn allow_misfit_migration(
    src: &CoreDescriptor,
    dst: &CoreDescriptor,
    dst_allowed: bool,
    task_util: u32,
    uclamp_min: u32,
    uclamp_max: u32,
    is_hard_rt_task: bool,
) -> bool {
    let dst_cpu = u32::from(dst.cpu_id);
    if rt_maf::check_rt_task_migration(dst_cpu, is_hard_rt_task).is_err() {
        return false;
    }
    let rt_mask = rt_isolated_cpu_mask();
    let dst_masked = if dst.cpu_id < 64 && (rt_mask & (1u64 << dst.cpu_id)) != 0 {
        dst.with_rt_isolated(true)
    } else {
        *dst
    };
    should_migrate_misfit(
        src,
        &dst_masked,
        dst_allowed,
        task_util,
        uclamp_min,
        uclamp_max,
    )
}
