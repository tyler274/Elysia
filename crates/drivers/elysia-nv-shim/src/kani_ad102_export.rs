//! Zero-`kani::assume` bounded proofs for `ad102_prime_export`.

use crate::ad102_prime_export::{
    Ad102ExportPhase, AtomicPrimeExportRefcount, BAR_POISON_U32, BAR_POISON_U64, GspInitPollStatus,
    PrimeExportDescRaw, PrimeExportSnapshot, poll_gsp_init_done_bounded,
};
use crate::prime::NvidiaPrimeMeta;

#[kani::proof]
#[kani::unwind(5)]
fn kani_ad102_gsp_init_poll_bounded_and_poison() {
    let status: u32 = kani::any();
    let ready_bit: u32 = kani::any();
    let max_iters: u32 = if kani::any() { 0 } else { 3 };
    let res = poll_gsp_init_done_bounded(|| status, ready_bit, max_iters);
    if max_iters == 0 {
        assert_eq!(res, GspInitPollStatus::TimedOut);
    } else if status == BAR_POISON_U32 {
        assert_eq!(res, GspInitPollStatus::Poisoned);
    } else if ready_bit != 0 && (status & ready_bit) == ready_bit {
        assert_eq!(res, GspInitPollStatus::Ready);
    } else {
        assert_eq!(res, GspInitPollStatus::TimedOut);
    }
}

#[kani::proof]
fn kani_ad102_prime_snapshot_bar_and_poison_safe() {
    let gem_handle: u32 = kani::any();
    let gpu_addr: u64 = kani::any();
    let size_bytes: u64 = kani::any();
    let bar_base: u64 = kani::any();
    let bar_len: u64 = kani::any();

    let res = PrimeExportSnapshot::capture_once(
        || {
            Some(PrimeExportDescRaw {
                gem_handle,
                gpu_addr,
                size_bytes,
                meta: NvidiaPrimeMeta::default(),
            })
        },
        bar_base,
        bar_len,
    );
    if let Ok(snap) = res {
        assert!(bar_base != BAR_POISON_U64 && bar_len > 0 && bar_len != BAR_POISON_U64);
        assert!(gem_handle != 0 && gem_handle != BAR_POISON_U32);
        assert!(gpu_addr != BAR_POISON_U64 && size_bytes > 0 && size_bytes != BAR_POISON_U64);
        let bar_end = bar_base.checked_add(bar_len).unwrap();
        let end = gpu_addr.checked_add(size_bytes).unwrap();
        assert!(snap.gpu_addr() >= bar_base && end <= bar_end);
    }
}

#[kani::proof]
fn kani_ad102_export_refcount_fault_absorbing() {
    let rc = AtomicPrimeExportRefcount::new();
    assert!(rc.acquire_export().is_err());
    assert!(rc.release_export().is_err());
    assert!(rc.mark_init_done().is_ok());
    assert_eq!(rc.acquire_export(), Ok(1));
    assert_eq!(rc.latch_fault(), Ad102ExportPhase::FaultLatched);
    assert!(rc.acquire_export().is_err());
    assert_eq!(rc.release_export(), Ok(0));
    assert!(rc.release_export().is_err());
}
