use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use loom::thread;
use memory::{
    address::PA,
    paging::{PaMapper, PageTableEntry, permissions::PtePermissions},
};

use crate::x86_64::memory::pg_descriptors::{MemoryType, PTE};

#[test]
fn loom_pte_atomic_break_before_make_cas() {
    loom::model(|| {
        let old_pte = PTE::new_map_pa(
            PA::from_value(0x1000_0000),
            MemoryType::WB,
            PtePermissions::rw(false),
        );
        let new_pte_ro = PTE::new_map_pa(
            PA::from_value(0x1000_0000),
            MemoryType::WB,
            PtePermissions::ro(false),
        );
        let new_pte_rx = PTE::new_map_pa(
            PA::from_value(0x1000_0000),
            MemoryType::WB,
            PtePermissions::rx(false),
        );

        let slot = Arc::new(AtomicU64::new(old_pte.as_raw()));

        let s1 = Arc::clone(&slot);
        let t1 = thread::spawn(move || {
            if s1
                .compare_exchange(old_pte.as_raw(), 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // Break-before-make intermediate state is invalid (0).
                assert!(!PTE::from_raw(s1.load(Ordering::Acquire)).is_valid());
                s1.store(new_pte_ro.as_raw(), Ordering::Release);
                true
            } else {
                false
            }
        });

        let s2 = Arc::clone(&slot);
        let t2 = thread::spawn(move || {
            if s2
                .compare_exchange(old_pte.as_raw(), 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                assert!(!PTE::from_raw(s2.load(Ordering::Acquire)).is_valid());
                s2.store(new_pte_rx.as_raw(), Ordering::Release);
                true
            } else {
                false
            }
        });

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();

        // Exactly one writer wins the break-before-make CAS.
        assert!(w1 ^ w2);
        let final_pte = PTE::from_raw(slot.load(Ordering::Acquire));
        assert!(final_pte.is_valid());
        if w1 {
            assert_eq!(final_pte.as_raw(), new_pte_ro.as_raw());
        } else {
            assert_eq!(final_pte.as_raw(), new_pte_rx.as_raw());
        }
    });
}

#[test]
fn loom_tlb_shootdown_generation_and_dekker_fence() {
    loom::model(|| {
        let valid_pte = PTE::new_map_pa(
            PA::from_value(0x2000_0000),
            MemoryType::WB,
            PtePermissions::ro(false),
        )
        .as_raw();

        let pte = Arc::new(AtomicU64::new(valid_pte));
        let shootdown_gen = Arc::new(AtomicUsize::new(0));
        let cpu1_active_asid = Arc::new(AtomicUsize::new(0));

        let p0 = Arc::clone(&pte);
        let g0 = Arc::clone(&shootdown_gen);
        let a0 = Arc::clone(&cpu1_active_asid);
        let cpu0 = thread::spawn(move || {
            p0.store(0, Ordering::Release);
            let gen_after = g0.fetch_add(1, Ordering::AcqRel) + 1;
            fence(Ordering::SeqCst);
            let peer_active = a0.load(Ordering::Acquire);
            (gen_after, peer_active != 0)
        });

        let p1 = Arc::clone(&pte);
        let g1 = Arc::clone(&shootdown_gen);
        let a1 = Arc::clone(&cpu1_active_asid);
        let cpu1 = thread::spawn(move || {
            a1.store(1, Ordering::Release);
            fence(Ordering::SeqCst);
            let observed_pte = p1.load(Ordering::Acquire);
            let observed_gen = g1.load(Ordering::Acquire);
            (observed_pte, observed_gen)
        });

        let (gen_after, must_ipi_cpu1) = cpu0.join().unwrap();
        let (observed_pte, observed_gen) = cpu1.join().unwrap();

        assert_eq!(gen_after, 1);
        // Dekker invariant: either CPU 1 observed the invalidated PTE (0), or
        // CPU 0 observed `cpu1_active_asid != 0` and issues a TLB shootdown IPI.
        assert!(observed_pte == 0 || must_ipi_cpu1);
        let _ = observed_gen;
    });
}

#[test]
fn loom_pg_walk_concurrent_pte_flag_protect_race() {
    loom::model(|| {
        let initial = PTE::new_map_pa(
            PA::from_value(0x3000_0000),
            MemoryType::WB,
            PtePermissions::ro(false),
        );
        let rw_pte = PTE::new_map_pa(
            PA::from_value(0x3000_0000),
            MemoryType::WB,
            PtePermissions::rw(false),
        );

        let slot = Arc::new(AtomicU64::new(initial.as_raw()));

        // Thread 1 upgrades RO -> RW only if still valid and equal to `initial`.
        let s_prot = Arc::clone(&slot);
        let t_prot = thread::spawn(move || {
            let cur = s_prot.load(Ordering::Acquire);
            if PTE::from_raw(cur).is_valid() {
                let _ = s_prot.compare_exchange(
                    cur,
                    rw_pte.as_raw(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        });

        // Thread 2 unmaps (zaps to invalid 0) and observes either `initial` or `rw_pte`.
        let s_unmap = Arc::clone(&slot);
        let t_unmap = thread::spawn(move || s_unmap.swap(0, Ordering::AcqRel));

        t_prot.join().unwrap();
        let prev = t_unmap.join().unwrap();
        assert!(prev == initial.as_raw() || prev == rw_pte.as_raw());

        // An unmapped page (0) must never be resurrected by a racing protect CAS.
        assert_eq!(slot.load(Ordering::Acquire), 0);
    });
}

#[test]
fn loom_cet_shstk_token_busy_bit_exclusive_claim() {
    use crate::x86_64::cet_kcfi::{KERNEL_CANONICAL_BASE, SHSTK_TOKEN_BUSY};

    loom::model(|| {
        let base = KERNEL_CANONICAL_BASE + 0x4000;
        let token = Arc::new(AtomicU64::new(base));
        let winners = Arc::new(AtomicUsize::new(0));

        let t1_tok = Arc::clone(&token);
        let t1_win = Arc::clone(&winners);
        let t1 = thread::spawn(move || {
            if t1_tok
                .compare_exchange(
                    base,
                    base | SHSTK_TOKEN_BUSY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                t1_win.fetch_add(1, Ordering::AcqRel);
                t1_tok.store(base, Ordering::Release);
            }
        });

        let t2_tok = Arc::clone(&token);
        let t2_win = Arc::clone(&winners);
        let t2 = thread::spawn(move || {
            if t2_tok
                .compare_exchange(
                    base,
                    base | SHSTK_TOKEN_BUSY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                t2_win.fetch_add(1, Ordering::AcqRel);
                t2_tok.store(base, Ordering::Release);
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let w = winners.load(Ordering::Acquire);
        assert!(w == 1 || w == 2);
        assert_eq!(token.load(Ordering::Acquire), base);
    });
}

#[test]
fn loom_cfi_policy_latch_monotonic_and_fault_count() {
    use crate::x86_64::cet_kcfi::{CFI_BIT_CET_IBT, CFI_BIT_CET_SS, CFI_BIT_KCFI};

    loom::model(|| {
        let latch = Arc::new(AtomicU64::new(CFI_BIT_KCFI));
        let faults = Arc::new(AtomicU64::new(0));

        let l1 = Arc::clone(&latch);
        let f1 = Arc::clone(&faults);
        let t1 = thread::spawn(move || {
            let prev = l1.fetch_or(CFI_BIT_CET_SS, Ordering::AcqRel);
            assert_eq!(prev & CFI_BIT_KCFI, CFI_BIT_KCFI);
            f1.fetch_add(1, Ordering::AcqRel);
        });

        let l2 = Arc::clone(&latch);
        let f2 = Arc::clone(&faults);
        let t2 = thread::spawn(move || {
            let prev = l2.fetch_or(CFI_BIT_CET_IBT, Ordering::AcqRel);
            assert_eq!(prev & CFI_BIT_KCFI, CFI_BIT_KCFI);
            f2.fetch_add(1, Ordering::AcqRel);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let final_bits = latch.load(Ordering::Acquire);
        assert_eq!(final_bits, CFI_BIT_KCFI | CFI_BIT_CET_SS | CFI_BIT_CET_IBT);
        assert_eq!(faults.load(Ordering::Acquire), 2);
    });
}
