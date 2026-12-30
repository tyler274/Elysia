//! Lock-free kernel VMM backing telemetry counters for `ElyMalloc`.

use core::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time snapshot of [`VmmHealthCounters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmmCounterSnapshot {
    /// Total VMM backing allocation calls.
    pub alloc_calls: u64,
    /// Total VMM backing free calls.
    pub free_calls: u64,
    /// Total pages handed out by the VMM backing allocator.
    pub pages_allocated: u64,
    /// Total pages returned to the VMM backing allocator.
    pub pages_freed: u64,
    /// Currently live VMM backing pages (`pages_allocated.saturating_sub(pages_freed)`).
    pub live_pages: u64,
    /// Total allocation failures, including `order > MAX_ORDER` rejections.
    pub oom_count: u64,
    /// Allocation failures rejected because the requested order exceeded `MAX_ORDER`.
    pub order_reject_count: u64,
    /// Largest request size (in bytes) rejected for exceeding `MAX_ORDER`.
    pub max_rejected_bytes: u64,
    /// Fatal heap corruption events observed by the allocator abort hook.
    pub corruption_events: u64,
}

/// Pure-safe, lock-free atomic telemetry counters for the kernel VMM backing heap.
pub struct VmmHealthCounters {
    alloc_calls: AtomicU64,
    free_calls: AtomicU64,
    pages_allocated: AtomicU64,
    pages_freed: AtomicU64,
    oom_count: AtomicU64,
    order_reject_count: AtomicU64,
    max_rejected_bytes: AtomicU64,
    corruption_events: AtomicU64,
}

impl Default for VmmHealthCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl VmmHealthCounters {
    /// Creates a zero-initialized counter set usable in `static` storage.
    pub const fn new() -> Self {
        Self {
            alloc_calls: AtomicU64::new(0),
            free_calls: AtomicU64::new(0),
            pages_allocated: AtomicU64::new(0),
            pages_freed: AtomicU64::new(0),
            oom_count: AtomicU64::new(0),
            order_reject_count: AtomicU64::new(0),
            max_rejected_bytes: AtomicU64::new(0),
            corruption_events: AtomicU64::new(0),
        }
    }

    /// Records a successful backing allocation of `pages` pages.
    #[inline]
    pub fn record_alloc(&self, pages: u64) {
        self.alloc_calls.fetch_add(1, Ordering::Relaxed);
        self.pages_allocated.fetch_add(pages, Ordering::Relaxed);
    }

    /// Records a backing free of `pages` pages.
    #[inline]
    pub fn record_free(&self, pages: u64) {
        self.free_calls.fetch_add(1, Ordering::Relaxed);
        self.pages_freed.fetch_add(pages, Ordering::Relaxed);
    }

    /// Records a buddy allocator out-of-memory failure.
    #[inline]
    pub fn record_oom(&self) {
        self.oom_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an allocation rejected because its buddy order exceeded `MAX_ORDER`.
    ///
    /// Increments both `order_reject_count` and `oom_count`, and tracks the
    /// largest rejected byte request in `max_rejected_bytes`.
    #[inline]
    pub fn record_order_reject(&self, requested_bytes: u64) {
        self.order_reject_count.fetch_add(1, Ordering::Relaxed);
        self.oom_count.fetch_add(1, Ordering::Relaxed);
        self.max_rejected_bytes
            .fetch_max(requested_bytes, Ordering::Relaxed);
    }

    /// Records a fatal heap corruption event.
    #[inline]
    pub fn record_corruption(&self) {
        self.corruption_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a relaxed point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> VmmCounterSnapshot {
        let pages_allocated = self.pages_allocated.load(Ordering::Relaxed);
        let pages_freed = self.pages_freed.load(Ordering::Relaxed);
        VmmCounterSnapshot {
            alloc_calls: self.alloc_calls.load(Ordering::Relaxed),
            free_calls: self.free_calls.load(Ordering::Relaxed),
            pages_allocated,
            pages_freed,
            live_pages: pages_allocated.saturating_sub(pages_freed),
            oom_count: self.oom_count.load(Ordering::Relaxed),
            order_reject_count: self.order_reject_count.load(Ordering::Relaxed),
            max_rejected_bytes: self.max_rejected_bytes.load(Ordering::Relaxed),
            corruption_events: self.corruption_events.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::VmmHealthCounters;

    #[test]
    fn order_reject_increments_oom_and_tracks_max_bytes() {
        let counters = VmmHealthCounters::new();
        counters.record_order_reject(4 * 1024 * 1024 + 64 * 1024);
        counters.record_order_reject(2 * 1024 * 1024);
        counters.record_order_reject(16 * 1024 * 1024);
        counters.record_oom();

        let snap = counters.snapshot();
        assert_eq!(snap.order_reject_count, 3);
        assert_eq!(snap.oom_count, 4);
        assert_eq!(snap.max_rejected_bytes, 16 * 1024 * 1024);
    }

    #[test]
    fn alloc_free_tracks_live_pages_with_saturation() {
        let counters = VmmHealthCounters::new();
        counters.record_alloc(12);
        counters.record_free(5);
        assert_eq!(counters.snapshot().live_pages, 7);

        counters.record_free(20);
        let snap = counters.snapshot();
        assert_eq!(snap.alloc_calls, 1);
        assert_eq!(snap.free_calls, 2);
        assert_eq!(snap.live_pages, 0);
    }
}
