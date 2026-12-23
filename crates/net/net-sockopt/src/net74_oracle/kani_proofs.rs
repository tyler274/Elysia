//! Zero-`kani::assume` bounded model checking proofs for `elysian-net74-oracle`.

use super::*;

#[kani::proof]
#[kani::unwind(6)]
fn kani_sparse_coredump_layout_bounds() {
    let flags: [bool; 4] = kani::any();
    let base: u64 = 0x10_0000;
    let init_off: u64 = 0x1000;
    let mut out = [CoreSegment {
        file_offset: 0,
        vaddr: 0,
        file_size: 0,
        virt_size: 0,
    }; 4];
    let (n, end) = plan_sparse_segments(base, init_off, &flags, &mut out).unwrap();
    let verified = verify_sparse_layout(&out[..n]).unwrap();
    assert_eq!(verified, end);
    assert!(end <= init_off + 4 * coredump::CORE_PAGE_SIZE);
}

#[kani::proof]
fn kani_roccet_cwnd_and_pacing_bounded() {
    let cfg = RoCcetConfig {
        min_cwnd: 1460,
        max_cwnd: 65536,
        max_pacing_bps: 100_000_000,
    };
    let init: u64 = kani::any();
    let mut st = RoCcetState::new(cfg, init).unwrap();
    assert!(st.cwnd() >= cfg.min_cwnd && st.cwnd() <= cfg.max_cwnd);
    assert!(st.pacing_bps() <= cfg.max_pacing_bps);

    let send_req: u64 = kani::any();
    let sent = st.on_send(send_req);
    let ecn: bool = kani::any();
    assert!(st.on_ack(sent, ecn).is_ok());
    assert!(st.cwnd() >= cfg.min_cwnd && st.cwnd() <= cfg.max_cwnd);
    assert!(st.pacing_bps() <= cfg.max_pacing_bps);
}

#[kani::proof]
fn kani_memcg_budget_never_exceeds_or_underflows() {
    let limit: u64 = kani::any();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let mut m = MemcgBudget::new(limit);
    let mut expected = 0u64;
    if m.charge(a).is_ok() {
        expected += a;
    }
    assert_eq!(m.used(), expected);
    assert!(m.used() <= limit);
    if m.uncharge(b).is_ok() {
        expected -= b;
    }
    assert_eq!(m.used(), expected);
    assert!(m.used() <= limit);
}

#[kani::proof]
fn kani_pidfd_rejects_cross_tgid_and_stale_gen() {
    let tgid: u32 = kani::any();
    let peer: u32 = kani::any();
    let generation: u64 = kani::any();
    let min_gen: u64 = kani::any();
    let p = ThreadPidfd::new(PidfdCred {
        tgid,
        tid: 1,
        uid: 1000,
        generation,
    });
    if p.deliver(peer, min_gen).is_ok() {
        assert_eq!(tgid, peer);
        assert!(generation >= min_gen);
    }
}
