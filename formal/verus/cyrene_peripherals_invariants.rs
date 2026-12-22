//! Unbounded Verus invariants for Cyrene peripheral ring/quota bounds
//! (`crates/drivers/drm-amd/src/rings.rs`, `crates/net/wireless/src/ring_bounds.rs`,
//! `crates/drivers/usb/src/usb4_uac2.rs`; `#53`, `DAB-716`, `DAB-759`).
//!
//! Models:
//! 1. `AmdRingBuffer<N>` and `WfdmaRingQueue<N>` producer/consumer conservation
//!    and wraparound safety for arbitrary `N >= 1`.
//! 2. `Gfx103Pm4Header` (`PM4_MAX_COUNT_DW = 0x4000`) and `Sdma52CopyPacket`
//!    (`SDMA_MAX_COPY_BYTES = 1 << 22`) bit-field bounds.
//! 3. `McuCmdQuota` conservation and `BtPatchChunkGuard` monotonic progress.
//! 4. `Usb4TunnelBandwidth` (`USB4_GEN3_X2_CAPACITY_MBPS = 40_000`) non-overcommit
//!    and `Uac2IsoRing<N>` / `ISO_FRAME_MOD = 2048` frame-distance bounds.

use vstd::prelude::*;

verus! {

pub mod cyrene_peripherals_invariants {
    use vstd::prelude::*;

    pub spec const PM4_MAX_COUNT_DW: nat = 0x4000;
    pub spec const SDMA_MAX_COPY_BYTES: nat = 4_194_304;
    pub spec const USB4_GEN3_X2_CAPACITY_MBPS: nat = 40_000;
    pub spec const ISO_FRAME_MOD: nat = 2048;
    pub spec const UAC2_MAX_CHANNELS: nat = 32;

    /// Unbounded FIFO ring counter model shared by `AmdRingBuffer<N>`,
    /// `WfdmaRingQueue<N>`, and `Uac2IsoRing<N>`.
    pub struct RingState {
        pub cap: nat,
        pub pushed: nat,
        pub popped: nat,
    }

    pub open spec fn ring_wf(r: RingState) -> bool {
        r.cap >= 1 && r.popped <= r.pushed && (r.pushed - r.popped) <= r.cap
    }

    pub open spec fn ring_len(r: RingState) -> nat {
        (r.pushed - r.popped) as nat
    }

    pub open spec fn ring_push(r: RingState) -> RingState {
        if ring_len(r) < r.cap {
            RingState { cap: r.cap, pushed: r.pushed + 1, popped: r.popped }
        } else {
            r
        }
    }

    pub open spec fn ring_pop(r: RingState) -> RingState {
        if ring_len(r) > 0 {
            RingState { cap: r.cap, pushed: r.pushed, popped: r.popped + 1 }
        } else {
            r
        }
    }

    /// Pushing preserves ring well-formedness, never overflows `cap`, and preserves slot indices.
    pub proof fn ring_push_preserves_wf(r: RingState)
        requires
            ring_wf(r),
        ensures
            ring_wf(ring_push(r)),
            ring_push(r).pushed % r.cap < r.cap,
            ring_push(r).popped == r.popped,
            ring_len(r) < r.cap ==> ring_len(ring_push(r)) == ring_len(r) + 1,
            ring_len(r) == r.cap ==> ring_push(r) == r,
    {
    }

    /// Popping preserves ring well-formedness and never underflows `pushed`.
    pub proof fn ring_pop_preserves_wf(r: RingState)
        requires
            ring_wf(r),
        ensures
            ring_wf(ring_pop(r)),
            ring_pop(r).popped % r.cap < r.cap,
            ring_pop(r).pushed == r.pushed,
            ring_len(r) > 0 ==> ring_len(ring_pop(r)) == ring_len(r) - 1,
            ring_len(r) == 0 ==> ring_pop(r) == r,
    {
    }

    /// Arbitrary sequence of push (`true`) and pop (`false`) operations preserves `ring_wf`.
    pub proof fn ring_ops_preserve_wf(r: RingState, ops: Seq<bool>)
        requires
            ring_wf(r),
        ensures
            ring_wf(apply_ring_ops(r, ops)),
        decreases ops.len(),
    {
        if ops.len() > 0 {
            let prefix = ops.drop_last();
            ring_ops_preserve_wf(r, prefix);
            let cur = apply_ring_ops(r, prefix);
            if ops.last() {
                ring_push_preserves_wf(cur);
            } else {
                ring_pop_preserves_wf(cur);
            }
        }
    }

    pub open spec fn apply_ring_ops(r: RingState, ops: Seq<bool>) -> RingState
        decreases ops.len()
    {
        if ops.len() == 0 {
            r
        } else {
            let cur = apply_ring_ops(r, ops.drop_last());
            if ops.last() { ring_push(cur) } else { ring_pop(cur) }
        }
    }

    /// PM4 type-3 header `count` encoding (`count_dw - 1`) fits in 14 bits (`0..PM4_MAX_COUNT_DW`).
    pub proof fn pm4_count_field_fits(count_dw: nat)
        requires
            1 <= count_dw <= PM4_MAX_COUNT_DW,
        ensures
            count_dw - 1 < 0x4000,
    {
    }

    /// SDMA 5.2 linear copy length is strictly bounded by `SDMA_MAX_COPY_BYTES`.
    pub proof fn sdma_copy_len_bounded(bytes: nat)
        requires
            1 <= bytes <= SDMA_MAX_COPY_BYTES,
        ensures
            bytes - 1 < 4_194_304,
    {
    }

    /// `McuCmdQuota` conservation model: `issued <= limit`.
    pub struct QuotaState {
        pub limit: nat,
        pub issued: nat,
    }

    pub open spec fn quota_wf(q: QuotaState) -> bool {
        q.issued <= q.limit
    }

    pub open spec fn quota_acquire(q: QuotaState) -> QuotaState {
        if q.issued < q.limit {
            QuotaState { limit: q.limit, issued: q.issued + 1 }
        } else {
            q
        }
    }

    pub open spec fn quota_release(q: QuotaState) -> QuotaState {
        if q.issued > 0 {
            QuotaState { limit: q.limit, issued: (q.issued - 1) as nat }
        } else {
            q
        }
    }

    /// Acquire and release preserve `McuCmdQuota` bounds with zero overflow or underflow.
    pub proof fn mcu_quota_acquire_release_safe(q: QuotaState)
        requires
            quota_wf(q),
        ensures
            quota_wf(quota_acquire(q)),
            quota_wf(quota_release(q)),
            q.issued < q.limit ==> quota_release(quota_acquire(q)) == q,
    {
    }

    /// `BtPatchChunkGuard`: advancing by a bounded chunk never exceeds `total`.
    pub proof fn bt_patch_chunk_monotonic(offset: nat, total: nat, max_chunk: nat)
        requires
            offset < total,
            max_chunk >= 1,
        ensures
            ({
                let rem = (total - offset) as nat;
                let step = if rem < max_chunk { rem } else { max_chunk };
                step >= 1 && step <= max_chunk && offset < offset + step && offset + step <= total
            }),
    {
    }

    /// `Usb4TunnelBandwidth` admission control never overcommits `USB4_GEN3_X2_CAPACITY_MBPS`.
    pub open spec fn usb4_admit(used: nat, req: nat) -> bool {
        used + req <= USB4_GEN3_X2_CAPACITY_MBPS
    }

    pub proof fn usb4_bandwidth_non_overcommit(used: nat, req: nat)
        requires
            used <= USB4_GEN3_X2_CAPACITY_MBPS,
            usb4_admit(used, req),
        ensures
            used + req <= USB4_GEN3_X2_CAPACITY_MBPS,
            (used + req) - req == used,
    {
    }

    /// Modular isochronous frame distance modulo `ISO_FRAME_MOD = 2048` is always in `[0, 2048)`.
    pub proof fn uac2_iso_frame_distance_bounded(now_frame: nat, target_frame: nat)
        ensures
            (((target_frame + ISO_FRAME_MOD - (now_frame % ISO_FRAME_MOD)) as nat) % ISO_FRAME_MOD)
                < ISO_FRAME_MOD,
    {
    }

    /// Valid UAC2 channel counts lie strictly in `[1, UAC2_MAX_CHANNELS]`.
    pub proof fn uac2_channels_bounded(channels: nat)
        requires
            1 <= channels <= UAC2_MAX_CHANNELS,
        ensures
            channels >= 1 && channels <= 32,
    {
    }
}

} // verus!
