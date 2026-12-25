//! Atomic `sched_ext` firmware-hint kfunc gate (`scx_bpf_cpuperf`, `CoreType`,
//! and HFI) with hard-RT isolation enforcement and lock-free generation
//! snapshotting (`DAB-535`).

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, Ordering};

use crate::scx_cpuperf::{
    MAX_HFI_CLASSES, MAX_SCX_CPUS, SCX_CPUPERF_ONE, ScxCoreType, ScxCpuPerfError,
};

/// Maximum valid performance capability hint value (`SCX_CPUPERF_ONE`).
pub const HINT_MAX_CPUPERF: u32 = 1024;
const _: () = {
    if HINT_MAX_CPUPERF != SCX_CPUPERF_ONE {
        panic!("HINT_MAX_CPUPERF must match SCX_CPUPERF_ONE");
    }
};

/// High-bit latch stored inside an atomic hint word marking an RT-isolated CPU.
pub const HINT_RT_ISOLATED_BIT: u32 = 1 << 31;

/// Mask extracting the `0..=1024` performance target from an atomic hint word.
pub const HINT_TARGET_MASK: u32 = 0x7fff;

/// Coherent HFI firmware snapshot for one logical CPU and workload class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxHintSample {
    /// Logical CPU index.
    pub cpu: usize,
    /// Heterogeneous core classification (`ScxCoreType`).
    pub core_type: ScxCoreType,
    /// HFI workload class (`0..MAX_HFI_CLASSES`).
    pub hfi_class: usize,
    /// Firmware-advertised performance capability (`0..=SCX_CPUPERF_ONE`).
    pub perf_cap: u32,
    /// Firmware-advertised efficiency capability (`0..=SCX_CPUPERF_ONE`).
    pub eff_cap: u32,
    /// Monotonic generation stamp at which this sample was committed.
    pub generation: u32,
}

/// Batch request proposing a uniform `scx_bpf_cpuperf` target across a CPU mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxHintBatch {
    /// Bitmask of target logical CPUs (`u64`, must be non-zero).
    pub target_cpu_mask: u64,
    /// Proposed performance target (`0..=SCX_CPUPERF_ONE`).
    pub target_perf: u32,
    /// Bitmask of CPUs reserved for hard-RT execution.
    pub rt_isolated_mask: u64,
    /// True iff caller holds `SCX_CAP_PERF` capability.
    pub has_scx_cap_perf: bool,
}

/// Validate a batch firmware-hint update, failing closed on missing
/// `SCX_CAP_PERF`, empty mask, out-of-range target, or any overlap with
/// `rt_isolated_mask`.
pub const fn validate_hint_batch(batch: ScxHintBatch) -> Result<(), ScxCpuPerfError> {
    if !batch.has_scx_cap_perf {
        return Err(ScxCpuPerfError::PermissionDenied);
    }
    if batch.target_cpu_mask == 0 || batch.target_perf > HINT_MAX_CPUPERF {
        return Err(ScxCpuPerfError::InvalidArg);
    }
    if (batch.target_cpu_mask & batch.rt_isolated_mask) != 0 {
        return Err(ScxCpuPerfError::PermissionDenied);
    }
    Ok(())
}

/// Lock-free `sched_ext` firmware-hint gate with per-CPU atomic target words
/// and a monotonic HFI update generation counter.
pub struct ScxFirmwareHintGate<const N: usize = MAX_SCX_CPUS> {
    rt_isolated_mask: u64,
    cpu_targets: [AtomicU32; N],
    hfi_gen: AtomicU32,
}

impl<const N: usize> ScxFirmwareHintGate<N> {
    /// Construct a new gate marking every CPU in `rt_isolated_mask` with
    /// [`HINT_RT_ISOLATED_BIT`] so concurrent writes fail closed immediately.
    #[cfg(not(loom))]
    pub const fn new(rt_isolated_mask: u64) -> Self {
        let mut init = [const { AtomicU32::new(HINT_MAX_CPUPERF) }; N];
        let mut i = 0;
        while i < N {
            if i < 64 && ((rt_isolated_mask >> i) & 1) != 0 {
                init[i] = AtomicU32::new(HINT_RT_ISOLATED_BIT | HINT_MAX_CPUPERF);
            }
            i += 1;
        }
        Self {
            rt_isolated_mask,
            cpu_targets: init,
            hfi_gen: AtomicU32::new(0),
        }
    }

    /// Construct a new gate under Loom model checking.
    #[cfg(loom)]
    pub fn new(rt_isolated_mask: u64) -> Self {
        let cpu_targets = core::array::from_fn(|i| {
            let base = if i < 64 && ((rt_isolated_mask >> i) & 1) != 0 {
                HINT_RT_ISOLATED_BIT | HINT_MAX_CPUPERF
            } else {
                HINT_MAX_CPUPERF
            };
            AtomicU32::new(base)
        });
        Self {
            rt_isolated_mask,
            cpu_targets,
            hfi_gen: AtomicU32::new(0),
        }
    }

    /// Configured hard-RT isolation mask.
    #[must_use]
    pub const fn rt_isolated_mask(&self) -> u64 {
        self.rt_isolated_mask
    }

    /// Current monotonic HFI generation counter.
    #[must_use]
    pub fn hfi_generation(&self) -> u32 {
        self.hfi_gen.load(Ordering::Acquire)
    }

    /// Advance the HFI generation counter after a firmware capability update.
    pub fn bump_hfi_generation(&self) -> u32 {
        self.hfi_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    /// Read the active performance hint target for `cpu`.
    pub fn scx_bpf_cpuperf_hint_read(
        &self,
        cpu: usize,
        has_scx_cap_perf: bool,
    ) -> Result<u32, ScxCpuPerfError> {
        if !has_scx_cap_perf {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        let Some(slot) = self.cpu_targets.get(cpu) else {
            return Err(ScxCpuPerfError::InvalidArg);
        };
        Ok(slot.load(Ordering::Acquire) & HINT_TARGET_MASK)
    }

    /// Update the performance hint target for `cpu`, refusing RT-isolated CPUs,
    /// callers without `SCX_CAP_PERF`, out-of-range targets, and calls made by
    /// an active hard-RT task (`curr_is_rt_task == true`).
    pub fn scx_bpf_cpuperf_hint_set(
        &self,
        cpu: usize,
        target: u32,
        has_scx_cap_perf: bool,
        curr_is_rt_task: bool,
    ) -> Result<(), ScxCpuPerfError> {
        if !has_scx_cap_perf || curr_is_rt_task {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        if target > HINT_MAX_CPUPERF {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        if cpu >= N {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        if cpu < 64 && ((self.rt_isolated_mask >> cpu) & 1) != 0 {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        let slot = &self.cpu_targets[cpu];
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if (cur & HINT_RT_ISOLATED_BIT) != 0 {
                return Err(ScxCpuPerfError::PermissionDenied);
            }
            match slot.compare_exchange(cur, target, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Permanently latch `cpu` into RT-isolated mode (one-way transition).
    pub fn latch_rt_isolation(&self, cpu: usize) -> Result<(), ScxCpuPerfError> {
        let Some(slot) = self.cpu_targets.get(cpu) else {
            return Err(ScxCpuPerfError::InvalidArg);
        };
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if (cur & HINT_RT_ISOLATED_BIT) != 0 {
                return Ok(());
            }
            let next = (cur & HINT_TARGET_MASK) | HINT_RT_ISOLATED_BIT;
            match slot.compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Validate and stamp an HFI firmware sample for `(cpu, hfi_class)`.
    pub fn record_hfi_sample(
        &self,
        cpu: usize,
        core_type: ScxCoreType,
        hfi_class: usize,
        perf_cap: u32,
        eff_cap: u32,
    ) -> Result<ScxHintSample, ScxCpuPerfError> {
        if cpu >= N || hfi_class >= MAX_HFI_CLASSES {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        if perf_cap > HINT_MAX_CPUPERF || eff_cap > HINT_MAX_CPUPERF {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        let generation = self.bump_hfi_generation();
        Ok(ScxHintSample {
            cpu,
            core_type,
            hfi_class,
            perf_cap,
            eff_cap,
            generation,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn hint_gate_denies_rt_and_preserves_bounds() {
        let gate: ScxFirmwareHintGate<4> = ScxFirmwareHintGate::new(0b0100);
        assert_eq!(gate.rt_isolated_mask(), 0b0100);
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_read(0, true),
            Ok(HINT_MAX_CPUPERF)
        );
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_read(0, false),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        assert_eq!(gate.scx_bpf_cpuperf_hint_set(0, 768, true, false), Ok(()));
        assert_eq!(gate.scx_bpf_cpuperf_hint_read(0, true), Ok(768));
        // RT-isolated CPU 2 refuses mutation.
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_set(2, 512, true, false),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        // Active RT task refuses mutation even on non-isolated CPU.
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_set(0, 512, true, true),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        // Over-scale target rejected.
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_set(0, HINT_MAX_CPUPERF + 1, true, false),
            Err(ScxCpuPerfError::InvalidArg)
        );
        // One-way latch prevents future hint changes.
        assert_eq!(gate.latch_rt_isolation(1), Ok(()));
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_set(1, 256, true, false),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        let s = gate
            .record_hfi_sample(0, ScxCoreType::AmdX3dVCache, 0, 960, 880)
            .expect("valid HFI sample");
        assert_eq!(s.generation, 1);
        assert_eq!(gate.hfi_generation(), 1);
    }

    #[test]
    fn hint_batch_validation_enforces_rt_disjointness() {
        assert_eq!(
            validate_hint_batch(ScxHintBatch {
                target_cpu_mask: 0b0011,
                target_perf: 800,
                rt_isolated_mask: 0b1100,
                has_scx_cap_perf: true,
            }),
            Ok(())
        );
        assert_eq!(
            validate_hint_batch(ScxHintBatch {
                target_cpu_mask: 0b0101,
                target_perf: 800,
                rt_isolated_mask: 0b0100,
                has_scx_cap_perf: true,
            }),
            Err(ScxCpuPerfError::PermissionDenied)
        );
    }
}

#[cfg(all(test, loom))]
mod scx_hint_loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_hint_set_vs_rt_isolation_latch() {
        loom::model(|| {
            let gate = Arc::new(ScxFirmwareHintGate::<1>::new(0));
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);

            let t_latch = thread::spawn(move || g1.latch_rt_isolation(0));
            let t_set = thread::spawn(move || g2.scx_bpf_cpuperf_hint_set(0, 512, true, false));

            t_latch.join().unwrap().unwrap();
            let _ = t_set.join().unwrap();

            // After latch completes, any subsequent mutation MUST fail closed.
            assert_eq!(
                gate.scx_bpf_cpuperf_hint_set(0, 128, true, false),
                Err(ScxCpuPerfError::PermissionDenied)
            );
            let val = gate.scx_bpf_cpuperf_hint_read(0, true).unwrap();
            assert!(val == 512 || val == HINT_MAX_CPUPERF);
        });
    }

    #[test]
    fn loom_hfi_generation_strictly_monotonic() {
        loom::model(|| {
            let gate = Arc::new(ScxFirmwareHintGate::<1>::new(0));
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);

            let t1 = thread::spawn(move || {
                g1.record_hfi_sample(0, ScxCoreType::AmdX3dVCache, 0, 900, 800)
                    .unwrap()
                    .generation
            });
            let t2 = thread::spawn(move || {
                g2.record_hfi_sample(0, ScxCoreType::AmdX3dFreq, 1, 1024, 700)
                    .unwrap()
                    .generation
            });

            let gen1 = t1.join().unwrap();
            let gen2 = t2.join().unwrap();
            assert_ne!(
                gen1, gen2,
                "concurrent HFI samples must get distinct generations"
            );
            assert_eq!(gate.hfi_generation(), 2);
        });
    }
}

#[cfg(kani)]
mod scx_hint_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_hint_batch_denies_rt_overlap_and_overscale() {
        let batch = ScxHintBatch {
            target_cpu_mask: kani::any(),
            target_perf: kani::any(),
            rt_isolated_mask: kani::any(),
            has_scx_cap_perf: kani::any(),
        };
        if validate_hint_batch(batch).is_ok() {
            assert!(batch.has_scx_cap_perf);
            assert!(batch.target_cpu_mask != 0);
            assert!(batch.target_perf <= HINT_MAX_CPUPERF);
            assert_eq!(batch.target_cpu_mask & batch.rt_isolated_mask, 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_hint_gate_latch_is_permanent() {
        let gate: ScxFirmwareHintGate<2> = ScxFirmwareHintGate::new(0b10);
        let cpu: usize = (kani::any::<u8>() % 3) as usize;
        let target: u32 = kani::any();
        let has_cap: bool = kani::any();
        let is_rt: bool = kani::any();
        if cpu == 1 {
            assert!(
                gate.scx_bpf_cpuperf_hint_set(cpu, target, has_cap, is_rt)
                    .is_err()
            );
        } else if cpu == 0 {
            assert!(gate.latch_rt_isolation(0).is_ok());
            assert!(
                gate.scx_bpf_cpuperf_hint_set(0, target, has_cap, is_rt)
                    .is_err()
            );
        } else {
            assert!(
                gate.scx_bpf_cpuperf_hint_set(cpu, target, has_cap, is_rt)
                    .is_err()
            );
        }
    }
}
