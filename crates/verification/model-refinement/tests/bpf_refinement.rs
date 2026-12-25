//! Stateful model-to-implementation refinement tests for `bpf` against
//! `formal/verus/bpf_verifier_invariants.rs` and `formal/verus/bpf_maps_stream_invariants.rs`.

use bpf::maps::{
    BPF_RINGBUF_HDR_SZ, BpfQuota, MAX_BPF_KEY_SIZE, MAX_BPF_VALUE_SIZE, QuotaAccount, RcuEpoch,
    quota_can_charge,
};
use bpf::tnum::Tnum;
use bpf::verifier::{DEFAULT_ARENA_SIZE, DEFAULT_MAX_STACK_SIZE};
use model_refinement::{RefinementPair, const_matches_u64, run_refinement_trace};

struct BpfQuotaModel {
    limit: usize,
    live: usize,
    peak: usize,
    allocs: u64,
    denied: u64,
}

enum QuotaOp {
    Charge(usize),
    Release(usize),
}

struct BpfQuotaPair {
    model: BpfQuotaModel,
    imp: BpfQuota,
}

impl BpfQuotaPair {
    fn new(limit: usize) -> Self {
        Self {
            model: BpfQuotaModel {
                limit,
                live: 0,
                peak: 0,
                allocs: 0,
                denied: 0,
            },
            imp: BpfQuota::new(limit),
        }
    }
}

impl RefinementPair<QuotaOp> for BpfQuotaPair {
    fn model_invariant(&self) -> bool {
        self.model.live <= self.model.peak && self.model.peak <= self.model.limit
    }

    fn impl_invariant(&self) -> bool {
        self.imp.live_bytes() <= self.imp.peak_bytes()
            && self.imp.peak_bytes() <= self.imp.limit_bytes()
            && self.imp.live_bytes() + self.imp.remaining_bytes() == self.imp.limit_bytes()
    }

    fn refines(&self) -> bool {
        self.imp.live_bytes() == self.model.live
            && self.imp.peak_bytes() == self.model.peak
            && self.imp.alloc_count() == self.model.allocs
            && self.imp.denied_count() == self.model.denied
    }

    fn step_model(&mut self, op: &QuotaOp) -> bool {
        match *op {
            QuotaOp::Charge(n) => {
                if n == 0 {
                    return true;
                }
                if let Some(next) = quota_can_charge(self.model.live, n, self.model.limit) {
                    self.model.live = next;
                    if next > self.model.peak {
                        self.model.peak = next;
                    }
                    self.model.allocs += 1;
                    true
                } else {
                    self.model.denied += 1;
                    false
                }
            }
            QuotaOp::Release(n) => {
                self.model.live = self.model.live.saturating_sub(n);
                true
            }
        }
    }

    fn step_impl(&mut self, op: &QuotaOp) -> bool {
        match *op {
            QuotaOp::Charge(n) => self.imp.try_charge(n),
            QuotaOp::Release(n) => {
                self.imp.release(n);
                true
            }
        }
    }
}

#[test]
fn bpf_constant_parity_matches_verus_specs() {
    // Matches `formal/verus/bpf_verifier_invariants.rs`.
    assert!(const_matches_u64(65_536, DEFAULT_MAX_STACK_SIZE as u64));
    assert!(const_matches_u64(65_536, DEFAULT_ARENA_SIZE as u64));
    assert!(const_matches_u64(8, BPF_RINGBUF_HDR_SZ as u64));
    assert!(const_matches_u64(4096, MAX_BPF_KEY_SIZE as u64));
    assert!(const_matches_u64(65_536, MAX_BPF_VALUE_SIZE as u64));
}

#[test]
fn bpf_quota_trace_refines_byte_conservation() {
    let mut pair = BpfQuotaPair::new(1024);
    let trace = [
        QuotaOp::Charge(256),
        QuotaOp::Charge(512),
        // Exceeds limit (768 + 512 > 1024) -> denied.
        QuotaOp::Charge(512),
        // Overflow charge -> denied.
        QuotaOp::Charge(usize::MAX),
        QuotaOp::Release(256),
        QuotaOp::Charge(512),
        // Exact boundary fits (1024 == 1024).
        QuotaOp::Charge(0),
        QuotaOp::Release(1024),
        QuotaOp::Charge(1025),
    ];
    let stats = run_refinement_trace(&mut pair, &trace).expect("bpf quota refines");
    assert_eq!(stats.rejected, 3);
    assert_eq!(pair.imp.live_bytes(), 0);
    assert_eq!(pair.imp.peak_bytes(), 1024);
}

#[test]
fn bpf_tnum_soundness_and_well_formedness() {
    let samples = [
        Tnum::constant(0),
        Tnum::constant(0xDEAD_BEEF),
        Tnum::range(0, 15),
        Tnum::range(8, 23),
        Tnum::unknown(),
    ];
    for a in samples {
        assert!(a.is_well_formed());
        assert!(a.is_subset_of(a));
        assert!(a.is_subset_of(Tnum::unknown()));
        for b in samples {
            assert!(a.add(b).is_well_formed());
            assert!(a.sub(b).is_well_formed());
            assert!(a.and(b).is_well_formed());
            assert!(a.or(b).is_well_formed());
            assert!(a.xor(b).is_well_formed());
            let u = a.union(b);
            assert!(u.is_well_formed());
            assert!(a.is_subset_of(u) && b.is_subset_of(u));
            if let Some(i) = a.intersect(b) {
                assert!(i.is_well_formed());
                assert!(i.is_subset_of(a) && i.is_subset_of(b));
            }
        }
    }

    // Concrete containment soundness over small domain.
    let concrete = [0u64, 1, 2, 3, 7, 8, 15, 16, 0xFF];
    for x in concrete {
        for y in concrete {
            let ax = Tnum::range(x & !3, x | 3);
            let by = Tnum::range(y & !1, y | 1);
            assert!(ax.contains(x) && by.contains(y));
            assert!(ax.add(by).contains(x.wrapping_add(y)));
            assert!(ax.sub(by).contains(x.wrapping_sub(y)));
            assert!(ax.and(by).contains(x & y));
            assert!(ax.or(by).contains(x | y));
            assert!(ax.xor(by).contains(x ^ y));
        }
    }
}

#[test]
fn bpf_rcu_epoch_trace_refines_monotonic_grace_period() {
    let rcu = RcuEpoch::<4>::new();
    let e0 = rcu.current_epoch();
    assert_eq!(e0, 1);

    // Reader enters at epoch 1; advancing epoch must not unblock reclamation past 1.
    let pinned = rcu.reader_enter(0).expect("enter slot 0");
    assert_eq!(pinned, 1);
    assert_eq!(rcu.advance_epoch(), 2);
    assert!(!rcu.can_reclaim(1));

    // Reader exits -> grace period completes for epoch 1.
    rcu.reader_exit(0).expect("exit slot 0");
    assert!(rcu.can_reclaim(1));
    assert!(rcu.reader_enter(4).is_err(), "out-of-range slot rejected");
}
