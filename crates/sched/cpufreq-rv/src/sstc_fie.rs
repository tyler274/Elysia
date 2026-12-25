//! RISC-V `Sstc` Frequency-Invariant Engine (FIE) scale calculator.
//!
//! Tracks delta `cycle` / `time` CSR samples across `Sstc` timer ticks and derives
//! a bounded frequency-invariance ratio in `0..=SCHED_CAPACITY_SCALE` (`0..=1024`).

use crate::RvCpufreqError;
use crate::dt_capacity::{SCHED_CAPACITY_SCALE, SCHED_CAPACITY_SHIFT};
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Low 11-bit mask holding a clamped `Sstc` FIE scale factor (`0..=1024`).
pub const FIE_SCALE_BITS: u32 = 11;
/// Bitmask extracting the packed scale factor from [`SstcFieAtomic`].
pub const FIE_SCALE_MASK: u64 = (1u64 << FIE_SCALE_BITS) - 1;
/// All-ones poison sentinel for faulty RISC-V CSR reads (`DAB-1213`).
pub const CSR_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Lock-free atomic snapshot packing `(generation, scale)` for cross-hart reads.
///
/// Packing both fields into a single `AtomicU64` prevents torn observations
/// while clamping every published scale strictly into `0..=SCHED_CAPACITY_SCALE`.
pub struct SstcFieAtomic {
    packed: AtomicU64,
}

impl SstcFieAtomic {
    /// Construct a snapshot initialized to generation `0` and full scale (`1024`).
    #[must_use]
    pub fn new(initial_scale: u64) -> Self {
        let clamped = if initial_scale > SCHED_CAPACITY_SCALE {
            SCHED_CAPACITY_SCALE
        } else {
            initial_scale
        };
        Self {
            packed: AtomicU64::new(clamped),
        }
    }

    /// Publish a new validated scale factor and bump the monotonic generation.
    ///
    /// Returns the new generation number.
    pub fn publish_scale(&self, scale: u64) -> u64 {
        let clamped = if scale > SCHED_CAPACITY_SCALE {
            SCHED_CAPACITY_SCALE
        } else {
            scale
        };
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_gen = (cur >> FIE_SCALE_BITS).wrapping_add(1);
            let next = (next_gen << FIE_SCALE_BITS) | clamped;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_gen,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Read `(generation, scale)` atomically without tearing.
    #[must_use]
    pub fn load_snapshot(&self) -> (u64, u64) {
        let raw = self.packed.load(Ordering::Acquire);
        (raw >> FIE_SCALE_BITS, raw & FIE_SCALE_MASK)
    }

    /// Read the latest published scale factor (`<= SCHED_CAPACITY_SCALE`).
    #[must_use]
    pub fn load_scale(&self) -> u64 {
        self.load_snapshot().1
    }
}

/// Per-hart `Sstc` Frequency-Invariant Engine state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SstcFieState {
    timebase_hz: u64,
    ref_freq_khz: u64,
    max_freq_khz: u64,
    last_cycles: u64,
    last_time: u64,
    primed: bool,
    cur_scale: u64,
}

impl SstcFieState {
    /// Construct an [`SstcFieState`] initialized to full nominal scale (`1024`).
    pub const fn new(
        timebase_hz: u64,
        ref_freq_khz: u64,
        max_freq_khz: u64,
    ) -> Result<Self, RvCpufreqError> {
        if timebase_hz == 0 || ref_freq_khz == 0 || max_freq_khz == 0 || ref_freq_khz > max_freq_khz
        {
            return Err(RvCpufreqError::InvalidParam);
        }
        Ok(Self {
            timebase_hz,
            ref_freq_khz,
            max_freq_khz,
            last_cycles: 0,
            last_time: 0,
            primed: false,
            cur_scale: SCHED_CAPACITY_SCALE,
        })
    }

    /// Current frequency-invariance scale factor in `0..=1024`.
    #[must_use]
    pub const fn current_scale(&self) -> u64 {
        self.cur_scale
    }

    /// Configured reference frequency in kHz.
    #[must_use]
    pub const fn ref_freq_khz(&self) -> u64 {
        self.ref_freq_khz
    }

    /// Ingest a `(cycle, time)` CSR sample pair and return the updated scale if computable.
    ///
    /// Returns `None` on the priming sample or when `delta_time == 0`.
    pub fn update_sample(&mut self, cycles: u64, time: u64) -> Option<u64> {
        if cycles == CSR_POISON_U64 || time == CSR_POISON_U64 {
            return None;
        }
        if !self.primed {
            self.last_cycles = cycles;
            self.last_time = time;
            self.primed = true;
            return None;
        }
        let d_cycles = cycles.wrapping_sub(self.last_cycles);
        let d_time = time.wrapping_sub(self.last_time);
        self.last_cycles = cycles;
        self.last_time = time;
        if d_time == 0 {
            return None;
        }
        // observed_freq_hz = (d_cycles * timebase_hz) / d_time
        // scale = (observed_freq_hz << 10) / (max_freq_khz * 1000)
        // Use checked u128 math so extreme synthetic inputs never panic or overflow.
        let prod = u128::from(d_cycles) * u128::from(self.timebase_hz);
        let max_freq_hz = u128::from(self.max_freq_khz).checked_mul(1000u128)?;
        let den = u128::from(d_time).checked_mul(max_freq_hz)?;
        let clamped = if prod >= den {
            SCHED_CAPACITY_SCALE
        } else {
            let num = prod.checked_shl(SCHED_CAPACITY_SHIFT)?;
            (num / den).min(u128::from(SCHED_CAPACITY_SCALE)) as u64
        };
        self.cur_scale = clamped;
        Some(clamped)
    }

    /// Scale a raw utilization value by [`Self::current_scale`] (`<= util`).
    #[must_use]
    pub const fn scale_util(&self, util: u64) -> u64 {
        let scaled = ((util as u128) * (self.cur_scale as u128)) >> SCHED_CAPACITY_SHIFT;
        if scaled > util as u128 {
            util
        } else {
            scaled as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstc_fie_scales_half_and_full_freq_and_wraps() {
        assert!(SstcFieState::new(0, 1000, 2000).is_err());
        assert!(SstcFieState::new(10_000_000, 3000, 2000).is_err());

        // timebase = 10 MHz, max_freq = 2 GHz (2_000_000 kHz).
        let mut fie = SstcFieState::new(10_000_000, 1_000_000, 2_000_000).unwrap();
        assert_eq!(fie.current_scale(), SCHED_CAPACITY_SCALE);
        assert_eq!(fie.ref_freq_khz(), 1_000_000);

        // Prime sample.
        assert_eq!(fie.update_sample(100, 100), None);
        // Zero delta_time ignored safely.
        assert_eq!(fie.update_sample(500, 100), None);

        // 1 second elapsed (d_time = 10_000_000), 1e9 cycles => 1 GHz => scale = 512.
        let s = fie.update_sample(1_000_000_500, 10_000_100).unwrap();
        assert_eq!(s, 512);
        assert_eq!(fie.scale_util(1000), 500);

        // Boost above max_freq clamps to 1024.
        let s_boost = fie.update_sample(4_000_000_500, 20_000_100).unwrap();
        assert_eq!(s_boost, SCHED_CAPACITY_SCALE);
        assert_eq!(fie.scale_util(1000), 1000);

        // DAB-1213: poisoned CSR reads are ignored without corrupting scale.
        assert_eq!(fie.update_sample(CSR_POISON_U64, 30_000_100), None);
        assert_eq!(fie.update_sample(5_000_000_500, CSR_POISON_U64), None);
        assert_eq!(fie.current_scale(), SCHED_CAPACITY_SCALE);
    }
}
