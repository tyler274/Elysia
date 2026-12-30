// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for elysian-uring74-dmabuf:
//   - DMA-BUF <-> NVMe P2P segment bounds, overflow-safety, and disjointness
//   - Synchronous io_uring close state machine monotonicity and zero-leak reclaim
//   - vsock RX buffer-hint credit bounds and replenishment clamping
//   - Non-vacuous witnesses and necessity counterexamples
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod dmabuf_p2p_model {
    use vstd::prelude::*;

    pub spec const MAX_P2P_BYTES: nat = 2097152;
    pub spec const PAGE_SIZE: nat = 4096;

    pub struct Seg {
        pub iova: nat,
        pub len: nat,
    }

    pub open spec fn seg_in_aperture(s: Seg, ap_base: nat, ap_end: nat) -> bool {
        s.len > 0
            && s.iova + s.len <= u64::MAX as nat
            && s.iova >= ap_base
            && s.iova + s.len <= ap_end
            && s.iova % PAGE_SIZE == 0
            && s.len % PAGE_SIZE == 0
    }

    pub open spec fn disjoint(a: Seg, b: Seg) -> bool {
        a.iova + a.len <= b.iova || b.iova + b.len <= a.iova
    }

    /// Any two valid disjoint segments in an aperture have exact non-overlapping byte coverage.
    pub proof fn lemma_p2p_disjoint_soundness(a: Seg, b: Seg, ap_base: nat, ap_end: nat)
        requires
            seg_in_aperture(a, ap_base, ap_end),
            seg_in_aperture(b, ap_base, ap_end),
            disjoint(a, b),
            a.len + b.len <= MAX_P2P_BYTES,
        ensures
            a.len + b.len <= ap_end - ap_base,
            a.iova + a.len <= u64::MAX as nat,
            b.iova + b.len <= u64::MAX as nat,
    {
    }

    /// Non-vacuous witness and overlap counterexample.
    pub proof fn lemma_p2p_witness_and_counterexample()
        ensures
            seg_in_aperture(Seg { iova: 0x1000_0000, len: 0x4000 }, 0x1000_0000, 0x2000_0000),
            disjoint(
                Seg { iova: 0x1000_0000, len: 0x4000 },
                Seg { iova: 0x1000_8000, len: 0x2000 },
            ),
            !disjoint(
                Seg { iova: 0x1000_0000, len: 0x4000 },
                Seg { iova: 0x1000_2000, len: 0x4000 },
            ),
    {
    }
}

pub mod ring_close_model {
    use vstd::prelude::*;

    pub enum Phase {
        Open,
        Closing,
        Closed,
    }

    pub struct Ring {
        pub phase: Phase,
        pub inflight: nat,
        pub cap: nat,
    }

    pub open spec fn ring_inv(r: Ring) -> bool {
        r.inflight <= r.cap
            && (r.phase == Phase::Closed ==> r.inflight == 0)
    }

    pub open spec fn can_submit(r: Ring) -> bool {
        r.phase == Phase::Open && r.inflight < r.cap
    }

    pub open spec fn can_reclaim(r: Ring) -> bool {
        r.phase == Phase::Closed && r.inflight == 0
    }

    /// Initiating close blocks further submissions and preserves the ring invariant.
    pub proof fn lemma_begin_close_blocks_submit(r: Ring)
        requires
            ring_inv(r),
            r.phase == Phase::Open,
        ensures
            ({
                let next = Ring {
                    phase: if r.inflight == 0 { Phase::Closed } else { Phase::Closing },
                    inflight: r.inflight,
                    cap: r.cap,
                };
                ring_inv(next)
                    && !can_submit(next)
                    && (r.inflight > 0 ==> !can_reclaim(next))
                    && (r.inflight == 0 ==> can_reclaim(next))
            }),
    {
    }

    /// Completing one SQE during close preserves invariant and closes once drained.
    pub proof fn lemma_complete_drains_to_closed(r: Ring)
        requires
            ring_inv(r),
            r.phase == Phase::Closing,
            r.inflight > 0,
        ensures
            ({
                let rem = (r.inflight - 1) as nat;
                let next = Ring {
                    phase: if rem == 0 { Phase::Closed } else { Phase::Closing },
                    inflight: rem,
                    cap: r.cap,
                };
                ring_inv(next)
                    && (rem == 0 ==> can_reclaim(next))
                    && (rem > 0 ==> !can_reclaim(next))
            }),
    {
    }
}

pub mod vsock_hint_model {
    use vstd::prelude::*;

    pub struct Credit {
        pub max_c: nat,
        pub low_wm: nat,
        pub avail: nat,
    }

    pub open spec fn credit_inv(c: Credit) -> bool {
        c.max_c > 0 && c.low_wm <= c.max_c && c.avail <= c.max_c
    }

    /// Consuming and clamping replenishment always preserve `0 <= avail <= max_c`.
    pub proof fn lemma_credit_consume_and_replenish(c: Credit, take: nat, add: nat)
        requires
            credit_inv(c),
            take <= c.avail,
        ensures
            ({
                let after_take = Credit { avail: (c.avail - take) as nat, ..c };
                let room = (c.max_c - after_take.avail) as nat;
                let added = if add > room { room } else { add };
                let after_add = Credit { avail: after_take.avail + added, ..c };
                credit_inv(after_take) && credit_inv(after_add)
            }),
    {
    }
}

fn main() {}

} // verus!
