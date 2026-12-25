//! Pure-safe KVM `pvclock` TSC frequency conversion and sanity checking.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::sync::atomic::{AtomicU64, Ordering};

/// KVM `MSR_KVM_SYSTEM_TIME_NEW` MSR index.
pub const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
/// CPUID `0x4000_0001` feature bit for `clocksource2`.
pub const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
/// Minimum accepted calibrated TSC frequency (10 MHz).
pub const MIN_SANE_TSC_HZ: u64 = 10_000_000;
/// Maximum accepted calibrated TSC frequency (100 GHz).
pub const MAX_SANE_TSC_HZ: u64 = 100_000_000_000;
/// Maximum retries for a bounded `pvclock` seqlock read (`CWE-835`, `DAB-1213`).
pub const MAX_PVCLOCK_RETRIES: usize = 16;

/// Errors returned by hostile-host `pvclock` guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PvclockError {
    /// Host kept seqlock version odd, regressed it, or exceeded retry budget.
    HostileSeqlock,
    /// `tsc_to_system_mul` or `tsc_shift` is invalid or out of sane frequency bounds.
    InvalidFactor,
    /// Observed TSC regressed below the snapshot timestamp.
    TscRegressed,
    /// Intermediate shift, multiply, or timestamp addition overflowed.
    ArithmeticOverflow,
    /// Computed timestamp regressed below a previously accepted monotonic reading.
    TimeRegressed,
}

/// Snapshot of a KVM `pvclock_vcpu_time_info` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PvclockSnapshot {
    /// Seqlock version counter (even when consistent, odd while updating).
    pub version: u32,
    /// Guest TSC value at snapshot time.
    pub tsc_timestamp: u64,
    /// System time in nanoseconds at snapshot time.
    pub system_time: u64,
    /// Multiplier converting shifted TSC deltas to nanoseconds.
    pub tsc_to_system_mul: u32,
    /// Bit shift applied to TSC delta (positive = left, negative = right).
    pub tsc_shift: i8,
    /// Hypervisor pvclock flags.
    pub flags: u8,
}

/// Evaluates `system_time` in nanoseconds from a [`PvclockSnapshot`] and `tsc_now`,
/// rejecting odd seqlock versions, invalid `mul`/`shift`, backward TSC jumps, and
/// arithmetic overflow (`DAB-1213`).
#[must_use = "pvclock error must be handled fail-closed"]
pub const fn pvclock_read_ns(snap: &PvclockSnapshot, tsc_now: u64) -> Result<u64, PvclockError> {
    if (snap.version & 1) != 0 {
        return Err(PvclockError::HostileSeqlock);
    }
    if pvclock_tsc_hz(snap.tsc_to_system_mul, snap.tsc_shift).is_none() {
        return Err(PvclockError::InvalidFactor);
    }
    if tsc_now < snap.tsc_timestamp {
        return Err(PvclockError::TscRegressed);
    }
    let delta = tsc_now - snap.tsc_timestamp;
    let shifted: u128 = if snap.tsc_shift >= 0 {
        match (delta as u128).checked_shl(snap.tsc_shift as u32) {
            Some(v) => v,
            None => return Err(PvclockError::ArithmeticOverflow),
        }
    } else {
        (delta as u128) >> ((-snap.tsc_shift) as u32)
    };
    let prod = match shifted.checked_mul(snap.tsc_to_system_mul as u128) {
        Some(v) => v,
        None => return Err(PvclockError::ArithmeticOverflow),
    };
    let delta_ns = prod >> 32;
    let total = match (snap.system_time as u128).checked_add(delta_ns) {
        Some(v) => v,
        None => return Err(PvclockError::ArithmeticOverflow),
    };
    if total > u64::MAX as u128 {
        return Err(PvclockError::ArithmeticOverflow);
    }
    Ok(total as u64)
}

/// Performs a bounded seqlock read loop, rejecting a hostile hypervisor that
/// never stabilizes on an even, matching version counter (`CWE-835`).
pub fn pvclock_seqlock_read_bounded<F>(
    max_retries: usize,
    mut read_once: F,
) -> Result<u64, PvclockError>
where
    F: FnMut() -> (u32, u64, u32),
{
    let budget = if max_retries == 0 {
        return Err(PvclockError::HostileSeqlock);
    } else if max_retries > MAX_PVCLOCK_RETRIES {
        MAX_PVCLOCK_RETRIES
    } else {
        max_retries
    };
    for _ in 0..budget {
        let (v1, ns, v2) = read_once();
        if (v1 & 1) == 0 && v1 == v2 {
            return Ok(ns);
        }
    }
    Err(PvclockError::HostileSeqlock)
}

/// Lock-free monotonic `pvclock` watermark rejecting backward host clock jumps.
#[derive(Debug)]
pub struct MonotonicPvclock {
    last_ns: AtomicU64,
}

impl Default for MonotonicPvclock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicPvclock {
    /// Creates a new watermark initialized to `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_ns: AtomicU64::new(0),
        }
    }

    /// Returns the highest accepted monotonic timestamp.
    #[must_use]
    pub fn last_ns(&self) -> u64 {
        self.last_ns.load(Ordering::Acquire)
    }

    /// Advances the watermark if `candidate_ns >= last_ns`, or fails closed
    /// with [`PvclockError::TimeRegressed`] on a backward jump.
    pub fn observe(&self, candidate_ns: u64) -> Result<u64, PvclockError> {
        let mut cur = self.last_ns.load(Ordering::Acquire);
        loop {
            if candidate_ns < cur {
                return Err(PvclockError::TimeRegressed);
            }
            if candidate_ns == cur {
                return Ok(cur);
            }
            match self.last_ns.compare_exchange_weak(
                cur,
                candidate_ns,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(candidate_ns),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Returns `true` if `hz` lies within [`MIN_SANE_TSC_HZ`]`..=`[`MAX_SANE_TSC_HZ`].
#[must_use]
pub const fn is_sane_tsc_hz(hz: u64) -> bool {
    hz >= MIN_SANE_TSC_HZ && hz <= MAX_SANE_TSC_HZ
}

/// Converts KVM pvclock `(tsc_to_system_mul, tsc_shift)` factors into a
/// calibrated TSC frequency in Hz, returning `None` for invalid, zero, or
/// out-of-range values.
#[must_use]
pub const fn pvclock_tsc_hz(mul: u32, shift: i8) -> Option<u64> {
    if mul == 0 || shift < -31 || shift > 31 {
        return None;
    }
    let hz_u128 = if shift >= 0 {
        ((1_000_000_000_u128 << 32) / (mul as u128)) >> (shift as u32)
    } else {
        ((1_000_000_000_u128 << 32) << ((-shift) as u32)) / (mul as u128)
    };
    if hz_u128 > u64::MAX as u128 {
        return None;
    }
    let hz = hz_u128 as u64;
    if is_sane_tsc_hz(hz) { Some(hz) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_typical_kvm_factors_and_rejects_bad_inputs() {
        // 2 GHz: 1 ns per 2 cycles => mul = 0.5 * 2^32 = 2^31, shift = 0
        assert_eq!(pvclock_tsc_hz(1 << 31, 0), Some(2_000_000_000));
        // 1 GHz: mul = 2^31, shift = 1 => (1e9 * 2^32 / 2^31) >> 1 = 1e9
        assert_eq!(pvclock_tsc_hz(1 << 31, 1), Some(1_000_000_000));
        // 4 GHz: mul = 2^31, shift = -1 => (1e9 * 2^32 << 1) / 2^31 = 4e9
        assert_eq!(pvclock_tsc_hz(1 << 31, -1), Some(4_000_000_000));
        assert_eq!(pvclock_tsc_hz(0, 0), None);
        assert_eq!(pvclock_tsc_hz(1, -32), None);
        assert_eq!(pvclock_tsc_hz(1, 32), None);
        assert_eq!(pvclock_tsc_hz(1, 0), None); // exceeds MAX_SANE_TSC_HZ
    }

    #[test]
    fn hostile_host_seqlock_tsc_regression_and_monotonic_watermark() {
        let good = PvclockSnapshot {
            version: 2,
            tsc_timestamp: 1000,
            system_time: 5000,
            tsc_to_system_mul: 1 << 31, // 2 GHz -> 0.5 ns/cycle
            tsc_shift: 0,
            flags: 0,
        };
        assert_eq!(pvclock_read_ns(&good, 3000), Ok(6000));
        assert_eq!(pvclock_read_ns(&good, 999), Err(PvclockError::TscRegressed));
        let odd = PvclockSnapshot { version: 3, ..good };
        assert_eq!(
            pvclock_read_ns(&odd, 3000),
            Err(PvclockError::HostileSeqlock)
        );
        let bad_shift = PvclockSnapshot {
            tsc_shift: -32,
            ..good
        };
        assert_eq!(
            pvclock_read_ns(&bad_shift, 3000),
            Err(PvclockError::InvalidFactor)
        );

        // Bounded seqlock rejects perpetually odd host updates.
        assert_eq!(
            pvclock_seqlock_read_bounded(8, || (3, 123, 3)),
            Err(PvclockError::HostileSeqlock)
        );
        assert_eq!(
            pvclock_seqlock_read_bounded(0, || (2, 123, 2)),
            Err(PvclockError::HostileSeqlock)
        );
        let mut step = 0u32;
        let ok = pvclock_seqlock_read_bounded(4, || {
            step += 1;
            if step < 3 { (1, 0, 2) } else { (4, 999, 4) }
        });
        assert_eq!(ok, Ok(999));

        // Monotonic watermark rejects backward jumps.
        let wm = MonotonicPvclock::new();
        assert_eq!(wm.observe(100), Ok(100));
        assert_eq!(wm.observe(100), Ok(100));
        assert_eq!(wm.observe(99), Err(PvclockError::TimeRegressed));
        assert_eq!(wm.last_ns(), 100);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pvclock_tsc_hz_sane_and_panic_free() {
        let mul: u32 = kani::any();
        let shift: i8 = kani::any();
        if let Some(hz) = pvclock_tsc_hz(mul, shift) {
            assert!(is_sane_tsc_hz(hz));
        }
    }

    #[kani::proof]
    fn kani_pvclock_read_ns_rejects_odd_and_tsc_regression() {
        let snap = PvclockSnapshot {
            version: kani::any(),
            tsc_timestamp: kani::any(),
            system_time: kani::any(),
            tsc_to_system_mul: kani::any(),
            tsc_shift: kani::any(),
            flags: kani::any(),
        };
        let tsc_now: u64 = kani::any();
        match pvclock_read_ns(&snap, tsc_now) {
            Ok(ns) => {
                assert_eq!(snap.version & 1, 0);
                assert!(tsc_now >= snap.tsc_timestamp);
                assert!(ns >= snap.system_time);
            }
            Err(_) => {}
        }
    }
}
