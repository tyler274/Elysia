//! Pure-safe scheduler preemption priority comparisons (`SCHED_DEADLINE`,
//! real-time priorities, and EEVDF fallback) and CBS/MemGuard throttle delay
//! merging.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod uclamp;

/// Maximum POSIX real-time priority (`SCHED_FIFO` / `SCHED_RR` `1..=99`).
pub const MAX_RT_PRIO: u8 = 99;

/// Synthetic `rt_priority` assigned to `SCHED_DEADLINE` tasks (above RT 1..=99).
pub const DEADLINE_RT_PRIO: u8 = 100;

/// Returns `true` when `prio` lies within the valid `[0, DEADLINE_RT_PRIO]` domain.
#[must_use]
pub const fn is_valid_rt_prio(prio: u8) -> bool {
    prio <= DEADLINE_RT_PRIO
}

/// Checked variant of [`should_preempt_rt_or_dl`] rejecting out-of-range
/// priorities (`> DEADLINE_RT_PRIO`) so forged values cannot preempt `SCHED_DEADLINE`.
#[must_use]
pub fn should_preempt_rt_or_dl_checked<D: Ord>(
    candidate_rt_prio: u8,
    candidate_dl: Option<D>,
    current_rt_prio: u8,
    current_dl: Option<D>,
) -> Option<bool> {
    if !is_valid_rt_prio(candidate_rt_prio) || !is_valid_rt_prio(current_rt_prio) {
        return None;
    }
    Some(should_preempt_rt_or_dl(
        candidate_rt_prio,
        candidate_dl,
        current_rt_prio,
        current_dl,
    ))
}

/// Returns `true` when a waiting runnable task `candidate` should preempt
/// `current` based on RT priority or `SCHED_DEADLINE` earliest deadline first.
#[must_use]
pub fn should_preempt_rt_or_dl<D: Ord>(
    candidate_rt_prio: u8,
    candidate_dl: Option<D>,
    current_rt_prio: u8,
    current_dl: Option<D>,
) -> bool {
    if candidate_rt_prio > current_rt_prio {
        return true;
    }
    if candidate_rt_prio == DEADLINE_RT_PRIO && current_rt_prio == DEADLINE_RT_PRIO {
        return match (candidate_dl, current_dl) {
            (Some(c), Some(cur)) => c < cur,
            (Some(_), None) => true,
            (None, _) => false,
        };
    }
    false
}

/// Combines optional CBS and MemGuard throttle delays into the governing delay.
#[must_use]
pub const fn merge_throttle_delay_nanos(cbs: Option<u64>, memguard: Option<u64>) -> Option<u64> {
    match (cbs, memguard) {
        (Some(a), Some(b)) => Some(if a > b { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Tracks the earliest upcoming refill timestamp across throttled tasks.
#[must_use]
pub const fn earliest_refill(current: Option<u64>, candidate: u64) -> u64 {
    match current {
        Some(c) if c < candidate => c,
        _ => candidate,
    }
}

/// Bounds-checked test for whether `cpu` is set in `mask` (`CWE-125`).
#[inline]
#[must_use]
pub const fn cpu_mask_has_cpu(mask: &[u8], cpu: usize) -> bool {
    if cpu >= mask.len().saturating_mul(8) {
        return false;
    }
    (mask[cpu / 8] & (1u8 << (cpu % 8))) != 0
}

/// Selects the lowest-weight eligible CPU in a single pass over `weights`.
///
/// Prefers non-RT-isolated CPUs when `rt_isolated != 0`, falling back to any
/// masked CPU if all eligible CPUs are RT-isolated, and returning `0` if no
/// CPU is eligible. Strict `<` breaks ties deterministically by lowest CPU ID.
#[inline]
#[must_use]
pub fn select_best_cpu_id(weights: &[u64], cpu_mask: &[u8], rt_isolated: u64) -> usize {
    let total = weights.len().min(cpu_mask.len().saturating_mul(8));
    if total == 0 {
        return 0;
    }
    if total <= 64 {
        // Pack up to 64 affinity bits into one register to eliminate per-CPU byte indexing.
        let mut mask_bits = 0u64;
        let bytes = total.div_ceil(8).min(8);
        for (i, &b) in cpu_mask.iter().take(bytes).enumerate() {
            mask_bits |= (b as u64) << (i * 8);
        }
        if total < 64 {
            mask_bits &= (1u64 << total) - 1;
        }
        if mask_bits == 0 {
            return 0;
        }
        let non_rt = mask_bits & !rt_isolated;
        let mut active = if non_rt != 0 { non_rt } else { mask_bits };
        let mut best_cpu = active.trailing_zeros() as usize;
        let mut best_w = weights[best_cpu];
        active &= active - 1;
        while active != 0 {
            let cpu = active.trailing_zeros() as usize;
            let w = weights[cpu];
            if w < best_w {
                best_cpu = cpu;
                best_w = w;
            }
            active &= active - 1;
        }
        return best_cpu;
    }
    let mut best_non_rt = (0usize, u64::MAX, false);
    let mut best_any = (0usize, u64::MAX, false);
    for (cpu, &w) in weights.iter().take(total).enumerate() {
        if (cpu_mask[cpu >> 3] & (1u8 << (cpu & 7))) == 0 {
            continue;
        }
        if !best_any.2 || w < best_any.1 {
            best_any = (cpu, w, true);
        }
        let is_rt = cpu < 64 && (rt_isolated & (1u64 << cpu)) != 0;
        if !is_rt && (!best_non_rt.2 || w < best_non_rt.1) {
            best_non_rt = (cpu, w, true);
        }
    }
    if best_non_rt.2 {
        best_non_rt.0
    } else if best_any.2 {
        best_any.0
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_and_deadline_preemption() {
        assert!(should_preempt_rt_or_dl::<u64>(50, None, 10, None));
        assert!(!should_preempt_rt_or_dl::<u64>(10, None, 50, None));
        assert!(should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(100),
            DEADLINE_RT_PRIO,
            Some(200)
        ));
        assert!(!should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(300),
            DEADLINE_RT_PRIO,
            Some(200)
        ));
        assert!(should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            Some(10),
            DEADLINE_RT_PRIO,
            None
        ));
        assert!(!should_preempt_rt_or_dl(
            DEADLINE_RT_PRIO,
            None,
            DEADLINE_RT_PRIO,
            Some(10)
        ));
        assert_eq!(
            should_preempt_rt_or_dl_checked::<u64>(DEADLINE_RT_PRIO + 1, None, 50, None),
            None
        );
        assert_eq!(
            should_preempt_rt_or_dl_checked::<u64>(50, None, u8::MAX, None),
            None
        );
        assert_eq!(
            should_preempt_rt_or_dl_checked::<u64>(MAX_RT_PRIO, None, 10, None),
            Some(true)
        );
    }

    #[test]
    fn throttle_and_refill_merging() {
        assert_eq!(merge_throttle_delay_nanos(None, None), None);
        assert_eq!(merge_throttle_delay_nanos(Some(50), None), Some(50));
        assert_eq!(merge_throttle_delay_nanos(None, Some(80)), Some(80));
        assert_eq!(merge_throttle_delay_nanos(Some(50), Some(80)), Some(80));
        assert_eq!(merge_throttle_delay_nanos(Some(90), Some(80)), Some(90));
        assert_eq!(earliest_refill(None, 500), 500);
        assert_eq!(earliest_refill(Some(400), 500), 400);
        assert_eq!(earliest_refill(Some(600), 500), 500);
    }

    #[test]
    fn select_best_cpu_single_pass_and_rt_isolation() {
        assert_eq!(select_best_cpu_id(&[50, 10], &[0b11], 0), 1);
        assert_eq!(select_best_cpu_id(&[10, 10], &[0b11], 0), 0);
        // Prefer non-RT CPU 1 even though RT CPU 0 has lower weight.
        assert_eq!(select_best_cpu_id(&[1, 90], &[0b11], 0b01), 1);
        // Fall back to RT CPU when all eligible CPUs are RT-isolated.
        assert_eq!(select_best_cpu_id(&[30, 10], &[0b11], 0b11), 1);
        // Out-of-mask CPUs are ignored.
        assert_eq!(select_best_cpu_id(&[1, 20, 5], &[0b10], 0), 1);
        // Empty mask defaults to CPU 0.
        assert_eq!(select_best_cpu_id(&[10, 20], &[0], 0), 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_select_best_cpu_respects_mask_and_bounds() {
        let w0: u64 = kani::any();
        let w1: u64 = kani::any();
        let w2: u64 = kani::any();
        let w3: u64 = kani::any();
        let mask: u8 = kani::any();
        let rt: u64 = kani::any();
        let weights = [w0, w1, w2, w3];
        let picked = select_best_cpu_id(&weights, &[mask], rt);
        assert!(picked < 4);
        if (mask & 0x0F) != 0 {
            assert!(cpu_mask_has_cpu(&[mask], picked));
        } else {
            assert_eq!(picked, 0);
        }
    }

    #[kani::proof]
    fn kani_merge_throttle_takes_max() {
        let a: Option<u64> = kani::any();
        let b: Option<u64> = kani::any();
        let merged = merge_throttle_delay_nanos(a, b);
        if let (Some(x), Some(m)) = (a, merged) {
            assert!(m >= x);
        }
        if let (Some(y), Some(m)) = (b, merged) {
            assert!(m >= y);
        }
    }

    #[kani::proof]
    fn kani_checked_rt_preempt_rejects_out_of_range_prio() {
        let c: u8 = kani::any();
        let cur: u8 = kani::any();
        let res = should_preempt_rt_or_dl_checked::<u64>(c, None, cur, None);
        if c > DEADLINE_RT_PRIO || cur > DEADLINE_RT_PRIO {
            assert!(res.is_none());
        } else {
            assert!(res == Some(c > cur));
        }
    }
}
