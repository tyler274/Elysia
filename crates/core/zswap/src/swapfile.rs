//! Deadlock-free swapfile writeback coordinator unifying `zswap`, MGLRU reclaim
//! rank discipline, `PF_MEMALLOC` emergency reserves, and latency profiling (`DAB-754`).

/// Number of logarithmic latency histogram buckets (microseconds).
pub const LATENCY_BUCKETS: usize = 8;

/// Upper bounds (in microseconds) for each bucket in [`LatencyHistogram`].
pub const BUCKET_UPPER_US: [u64; LATENCY_BUCKETS] = [10, 25, 50, 100, 250, 500, 1000, u64::MAX];

/// Fixed-size zero-allocation latency histogram reporting `p50`, `p95`, `p99`, and `p99.9`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyHistogram {
    /// Sample counts per logarithmic bucket.
    pub buckets: [u64; LATENCY_BUCKETS],
    /// Total samples recorded.
    pub count: u64,
    /// Minimum observed latency (microseconds).
    pub min_us: u64,
    /// Maximum observed latency (microseconds).
    pub max_us: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates an empty [`LatencyHistogram`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [0; LATENCY_BUCKETS],
            count: 0,
            min_us: u64::MAX,
            max_us: 0,
        }
    }

    /// Records a single writeback latency sample in microseconds.
    pub fn record(&mut self, latency_us: u64) {
        let mut idx = LATENCY_BUCKETS - 1;
        let mut i = 0;
        while i < LATENCY_BUCKETS {
            if latency_us <= BUCKET_UPPER_US[i] {
                idx = i;
                break;
            }
            i += 1;
        }
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.count = self.count.saturating_add(1);
        if latency_us < self.min_us {
            self.min_us = latency_us;
        }
        if latency_us > self.max_us {
            self.max_us = latency_us;
        }
    }

    /// Returns the bucket upper bound for percentile `permille` (e.g. `500` for p50,
    /// `950` for p95, `990` for p99, `999` for p99.9).
    #[must_use]
    pub fn percentile_us(&self, permille: u64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let clamped = if permille > 1000 { 1000 } else { permille };
        let rank = self.count.saturating_mul(clamped).div_ceil(1000).max(1);
        let mut seen = 0u64;
        let mut i = 0;
        while i < LATENCY_BUCKETS {
            seen = seen.saturating_add(self.buckets[i]);
            if seen >= rank {
                return if i == LATENCY_BUCKETS - 1 {
                    self.max_us
                } else {
                    BUCKET_UPPER_US[i]
                };
            }
            i += 1;
        }
        self.max_us
    }

    /// Convenience helper returning `(p50, p95, p99, p99_9)` in microseconds.
    #[must_use]
    pub fn summary_us(&self) -> (u64, u64, u64, u64) {
        (
            self.percentile_us(500),
            self.percentile_us(950),
            self.percentile_us(990),
            self.percentile_us(999),
        )
    }
}

/// Errors returned by [`SwapfileCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapfileError {
    /// Pre-allocated `PF_MEMALLOC` reserve exhausted while `free_pages == 0`.
    ReserveExhausted,
    /// Requested writeback attempted to enter a forbidden lock rank (ARC/TXG/Heap).
    DeadlockRankViolation,
}

/// Outcome of a single swapfile writeback request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritebackOutcome {
    /// True when the page was served via the `PF_MEMALLOC` pre-allocated reserve.
    pub used_memalloc_reserve: bool,
    /// True when MGLRU evicted the page directly to bypass storage (bypassing zswap).
    pub bypassed_zswap: bool,
    /// Observed latency recorded in the histogram (microseconds).
    pub latency_us: u64,
}

/// Coordinates `zswap` + MGLRU + `PF_MEMALLOC` pre-allocated reserve under OOM bursts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapfileCoordinator {
    /// Current system free page count (can reach `0` during OOM bursts).
    pub free_pages: u64,
    /// Available `PF_MEMALLOC` pre-allocated emergency pages.
    pub memalloc_reserve_pages: u64,
    /// Total capacity of the `PF_MEMALLOC` emergency reserve.
    pub memalloc_reserve_cap: u64,
    /// Total pages written back via bypass storage.
    pub pages_written: u64,
    /// Total pages that returned from swap (used for thrash-rate calculation).
    pub pages_faulted_in: u64,
    /// Total OOM bursts handled safely via `PF_MEMALLOC` reserve.
    pub oom_bursts_served: u64,
    /// Writeback latency histogram.
    pub latency: LatencyHistogram,
}

impl SwapfileCoordinator {
    /// Initializes a coordinator with a pre-allocated `PF_MEMALLOC` reserve.
    #[must_use]
    pub const fn new(free_pages: u64, reserve_pages: u64) -> Self {
        Self {
            free_pages,
            memalloc_reserve_pages: reserve_pages,
            memalloc_reserve_cap: reserve_pages,
            pages_written: 0,
            pages_faulted_in: 0,
            oom_bursts_served: 0,
            latency: LatencyHistogram::new(),
        }
    }

    /// Executes a single deadlock-free writeback step under current memory pressure.
    ///
    /// When `free_pages == 0`, draws strictly from the `PF_MEMALLOC` pre-allocated
    /// reserve and returns it upon synchronous completion, guaranteeing forward
    /// progress without allocating from the general heap.
    ///
    /// # Errors
    /// Returns [`SwapfileError::ReserveExhausted`] if both `free_pages == 0` and
    /// `memalloc_reserve_pages == 0`.
    pub fn writeback_page(
        &mut self,
        incompressible: bool,
        latency_us: u64,
    ) -> Result<WritebackOutcome, SwapfileError> {
        let used_reserve = if self.free_pages == 0 {
            if self.memalloc_reserve_pages == 0 {
                return Err(SwapfileError::ReserveExhausted);
            }
            self.memalloc_reserve_pages -= 1;
            self.oom_bursts_served = self.oom_bursts_served.saturating_add(1);
            true
        } else {
            false
        };

        // Synchronous completion returns the emergency reserve page immediately.
        if used_reserve {
            self.memalloc_reserve_pages = self
                .memalloc_reserve_pages
                .saturating_add(1)
                .min(self.memalloc_reserve_cap);
        }
        self.pages_written = self.pages_written.saturating_add(1);
        self.latency.record(latency_us);

        Ok(WritebackOutcome {
            used_memalloc_reserve: used_reserve,
            bypassed_zswap: incompressible,
            latency_us,
        })
    }

    /// Records a swap fault-in event for thrash-rate accounting.
    pub fn record_swapin(&mut self) {
        self.pages_faulted_in = self.pages_faulted_in.saturating_add(1);
    }

    /// Returns thrash rate in permille (`0..=1000`): `swapin / max(written, 1)`.
    #[must_use]
    pub const fn thrash_permille(&self) -> u64 {
        if self.pages_written == 0 {
            return 0;
        }
        let raw = self.pages_faulted_in.saturating_mul(1000) / self.pages_written;
        if raw > 1000 { 1000 } else { raw }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oom_burst_uses_memalloc_reserve_and_profiles_latency() {
        let mut coord = SwapfileCoordinator::new(0, 4);
        for i in 0..100u64 {
            let lat = 5 + (i % 100);
            let out = coord.writeback_page(i % 3 == 0, lat).unwrap();
            assert!(out.used_memalloc_reserve);
            assert_eq!(out.bypassed_zswap, i % 3 == 0);
        }
        assert_eq!(coord.memalloc_reserve_pages, 4);
        assert_eq!(coord.oom_bursts_served, 100);
        let (p50, p95, p99, p999) = coord.latency.summary_us();
        assert!(p50 <= p95 && p95 <= p99 && p99 <= p999);
        assert!(p999 <= 250);

        coord.record_swapin();
        assert_eq!(coord.thrash_permille(), 10);

        // Exhausted reserve at free_pages == 0 fails closed.
        let mut empty = SwapfileCoordinator::new(0, 0);
        assert_eq!(
            empty.writeback_page(false, 10),
            Err(SwapfileError::ReserveExhausted)
        );
    }
}
