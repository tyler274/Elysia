//! Overflow-safe memory-pressure chaos evaluator for zswap/MGLRU runs.

/// Observed counters from one bounded memory-pressure chaos window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureSnapshot {
    /// Total managed pages (`>= 1`).
    pub total_pages: u64,
    /// Currently free pages.
    pub free_pages: u64,
    /// Pages currently resident inside zswap pools.
    pub zswap_pages: u64,
    /// Pages currently queued in writeback.
    pub writeback_pending: u64,
    /// Observed OOM killer invocations in the window.
    pub oom_events: u32,
    /// Detected cold/hot eviction inversions.
    pub inversions: u32,
    /// Detected real-time locked pages leaked to swap.
    pub rt_swap_leaks: u32,
    /// Detected `memfd_secret` pages leaked to swap.
    pub secret_swap_leaks: u32,
    /// Detected warm/hot pages evicted by non-kswapd reclaimers.
    pub non_kswapd_hot_evictions: u32,
}

/// Fail-closed verdict returned by [`evaluate_chaos`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosVerdict {
    /// No invariant violations and free memory at or above watermark.
    Healthy,
    /// No invariant violations, but free memory dipped below watermark or OOM fired.
    DegradedPressure,
    /// Accounting overflow or `free + zswap > total` or `total == 0`.
    ViolationOverflow,
    /// Hard failure: RT or `memfd_secret` page touched swap.
    ViolationRtOrSecretSwap,
    /// Hard failure: cold/hot eviction inversion observed.
    ViolationInversion,
    /// Hard failure: non-kswapd caller evicted a protected warm/hot page.
    ViolationNonKswapdHotEvict,
}

/// Evaluate a chaos-window snapshot against `high_watermark_pct` (`0..=100`).
#[must_use]
pub const fn evaluate_chaos(snap: &PressureSnapshot, high_watermark_pct: u8) -> ChaosVerdict {
    if snap.rt_swap_leaks > 0 || snap.secret_swap_leaks > 0 {
        return ChaosVerdict::ViolationRtOrSecretSwap;
    }
    if snap.inversions > 0 {
        return ChaosVerdict::ViolationInversion;
    }
    if snap.non_kswapd_hot_evictions > 0 {
        return ChaosVerdict::ViolationNonKswapdHotEvict;
    }
    if snap.total_pages == 0 || high_watermark_pct > 100 {
        return ChaosVerdict::ViolationOverflow;
    }
    let Some(sum) = snap.free_pages.checked_add(snap.zswap_pages) else {
        return ChaosVerdict::ViolationOverflow;
    };
    if sum > snap.total_pages {
        return ChaosVerdict::ViolationOverflow;
    }
    let free_scaled = (snap.free_pages as u128) * 100u128;
    let target_scaled = (snap.total_pages as u128) * (high_watermark_pct as u128);
    if snap.oom_events > 0 || free_scaled < target_scaled {
        ChaosVerdict::DegradedPressure
    } else {
        ChaosVerdict::Healthy
    }
}
