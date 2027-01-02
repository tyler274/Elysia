//! Bounded Kani formal verification proofs for `sync` (`RT-M1` / `M9`).

use crate::smp_cores::{KmsgRing, PiMutex};
use crate::spinlock::{SpinLockIrq, SpinLockIrqGuard};
use elysia_core::CpuOps;

struct KaniCpuOps;

impl CpuOps for KaniCpuOps {
    type InterruptFlags = usize;
    fn id() -> usize {
        0
    }
    fn disable_interrupts() -> usize {
        0
    }
    fn restore_interrupt_state(_flags: usize) {}
    fn enable_interrupts() {}
    fn halt() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pi_mutex_boost_and_handoff_preserves_max_prio() {
    let p_owner: u8 = kani::any();
    let p_w1: u8 = kani::any();
    let p_w2: u8 = kani::any();
    if p_owner == 0 || p_w1 == 0 || p_w2 == 0 {
        return;
    }

    let mu = PiMutex::<KaniCpuOps>::new();
    assert!(mu.try_lock_or_donate(1, p_owner));
    assert_eq!(mu.owner_effective_prio(), p_owner);

    assert!(!mu.try_lock_or_donate(2, p_w1));
    assert_eq!(mu.owner_effective_prio(), p_owner.max(p_w1));

    assert!(!mu.try_lock_or_donate(3, p_w2));
    assert_eq!(mu.owner_effective_prio(), p_owner.max(p_w1).max(p_w2));

    let handoff = mu.unlock_and_handoff().unwrap();
    if p_w1 >= p_w2 {
        assert_eq!(handoff.0, 2);
        assert_eq!(handoff.1, p_w1.max(p_w2));
    } else {
        assert_eq!(handoff.0, 3);
        assert_eq!(handoff.1, p_w2);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_kmsg_ring_wrap_around_preserves_fifo_and_bounds() {
    let v1: u16 = kani::any();
    let v2: u16 = kani::any();
    let v3: u16 = kani::any();
    let ring = KmsgRing::<2>::new();

    ring.push(v1);
    ring.push(v2);
    // Ring capacity is 2: pushing v3 overwrites v1 (wrap-around).
    ring.push(v3);

    assert_eq!(ring.try_pop(), Some(v2));
    assert_eq!(ring.try_pop(), Some(v3));
    assert!(ring.is_empty());
    assert_eq!(ring.try_pop(), None);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pi_mutex_multi_lock_and_duplicate_waiter_drain() {
    let p_owner: u8 = kani::any();
    let p_w1a: u8 = kani::any();
    let p_w1b: u8 = kani::any();
    let p_w2: u8 = kani::any();
    if p_owner == 0 || p_w1a == 0 || p_w1b == 0 || p_w2 == 0 {
        return;
    }

    let m1 = PiMutex::<KaniCpuOps>::new();
    let m2 = PiMutex::<KaniCpuOps>::new();
    assert!(m1.try_lock_or_donate(1, p_owner));
    assert!(m2.try_lock_or_donate(1, p_owner));

    // Duplicate waiter (task 2) donating twice to m1 keeps max priority without duplicating entry.
    assert!(!m1.try_lock_or_donate(2, p_w1a));
    assert!(!m1.try_lock_or_donate(2, p_w1b));
    assert!(!m2.try_lock_or_donate(3, p_w2));

    let expected_m1 = p_owner.max(p_w1a).max(p_w1b);
    let expected_m2 = p_owner.max(p_w2);
    assert_eq!(m1.owner_effective_prio(), expected_m1);
    assert_eq!(m2.owner_effective_prio(), expected_m2);

    // Unlocking m1 hands off to task 2 (without duplicate entry) and leaves m2's boost intact.
    let handoff = m1.unlock_and_handoff().unwrap();
    assert_eq!(handoff.0, 2);
    assert_eq!(handoff.1, p_w1a);
    assert_eq!(m2.owner_effective_prio(), expected_m2);

    // Draining m1 leaves owner_effective_prio == 0; m2 still unaffected.
    assert_eq!(m1.unlock_and_handoff(), None);
    assert_eq!(m1.owner_effective_prio(), 0);
    assert_eq!(m2.owner_effective_prio(), expected_m2);
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_spinlock_irq_guard_map_and_into_inner() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let c: u32 = kani::any();
    let lock = SpinLockIrq::<(u32, u32), KaniCpuOps>::new((a, b));

    {
        let mut g = lock.lock_save_irq();
        g.0 = c;
        let mut mapped = SpinLockIrqGuard::map(g, |pair| &mut pair.1);
        *mapped = a;
    }

    {
        let g2 = lock.lock_save_irq();
        let mapped =
            SpinLockIrqGuard::try_map(
                g2,
                |pair| {
                    if pair.0 == c { Some(&mut pair.1) } else { None }
                },
            );
        assert!(mapped.is_ok());
        if let Ok(m) = mapped {
            assert_eq!(*m, a);
        }
    }

    assert_eq!(lock.into_inner(), (c, a));
}

#[kani::proof]
fn kani_early_init_cell_write_once() {
    use crate::early_init::EarlyInitCell;

    let v1: u32 = kani::any();
    let v2: u32 = kani::any();
    let fallback: u32 = kani::any();
    let cell: EarlyInitCell<u32> = EarlyInitCell::new();

    assert!(!cell.is_ready());
    assert!(cell.get().is_none());
    assert!(*cell.get_or(&fallback) == fallback);

    assert!(cell.try_init(v1).is_ok());
    assert!(cell.is_ready());
    assert!(*cell.get().unwrap() == v1);
    assert!(cell.try_init(v2).is_err());
    assert!(*cell.get().unwrap() == v1);
}

#[kani::proof]
fn kani_take_once_cell_single_consume() {
    use crate::early_init::TakeOnceCell;

    let v1: u32 = kani::any();
    let v2: u32 = kani::any();
    let cell: TakeOnceCell<u32> = TakeOnceCell::new();

    assert!(!cell.is_ready());
    assert!(cell.take().is_none());
    assert!(cell.try_init(v1).is_ok());
    assert!(cell.is_ready());
    assert!(cell.try_init(v2).is_err());
    let taken = cell.take();
    assert!(taken == Some(v1));
    assert!(!cell.is_ready());
    assert!(cell.take().is_none());
    assert!(cell.try_init(v2).is_err());
}

#[kani::proof]
fn kani_take_once_zeroed_single_consume() {
    use crate::early_init::TakeOnceCell;

    let v1: u32 = kani::any();
    let v2: u32 = kani::any();
    let cell: TakeOnceCell<u32> = TakeOnceCell::new();

    assert!(cell.take_zeroed().is_none());
    assert!(cell.try_init(v1).is_ok());
    assert_eq!(cell.take_zeroed(), Some(v1));
    assert!(cell.take_zeroed().is_none());
    assert!(cell.try_init(v2).is_err());
}

#[kani::proof]
fn kani_waker_set_bounded_and_overflow_drains_all() {
    use crate::waker_set::{DEFAULT_MAX_WAKERS, OVERFLOW_TOKEN, WakerSet};
    use core::task::Waker;

    let set: WakerSet = WakerSet::new();
    assert_eq!(set.max_wakers(), DEFAULT_MAX_WAKERS);
    assert!(set.is_empty());
    assert!(!set.is_overflowed());
    assert!(!set.contains_token(OVERFLOW_TOKEN));

    let mut zero: WakerSet = WakerSet::with_capacity(0);
    assert_eq!(zero.register(Waker::noop()), OVERFLOW_TOKEN);
    assert_eq!(zero.len(), 0);
    assert!(zero.is_overflowed());
    assert!(zero.wake_one());
    assert!(!zero.is_overflowed());
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_waker_set_zero_capacity_overflows_without_growth() {
    use crate::waker_set::{OVERFLOW_TOKEN, WakerSet};
    use core::task::Waker;

    let mut set: WakerSet = WakerSet::with_capacity(0);
    assert_eq!(set.register_bounded(Waker::noop()), None);
    assert_eq!(set.len(), 0);
    assert!(set.is_overflowed());
    assert!(!set.contains_token(OVERFLOW_TOKEN));
    assert!(set.take_token(OVERFLOW_TOKEN).is_none());
    assert!(set.wake_one());
    assert!(!set.is_overflowed());
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_rwlock_counters_mutual_exclusion_and_cancel_safety() {
    use crate::rwlock::{rw_can_read, rw_can_write, rw_invariant, rw_is_idle};
    let (mut ar, mut aw, mut gr, mut gw) = (0usize, false, 0usize, false);
    for _ in 0..5 {
        match kani::any::<u8>() & 7 {
            0 if rw_can_read(aw, gw, kani::any()) && ar < 4 => ar += 1,
            1 if rw_can_write(ar, aw, gr, gw, kani::any()) => aw = true,
            2 if !aw && !gw && gr < 4 => gr += 1,
            3 if rw_is_idle(ar, aw, gr, gw) => gw = true,
            4 if gr > 0 => {
                gr -= 1;
                if kani::any() {
                    ar += 1;
                }
            }
            5 if gw => {
                gw = false;
                if kani::any() {
                    aw = true;
                }
            }
            6 if ar > 0 => ar -= 1,
            7 if aw => aw = false,
            _ => {}
        }
        assert!(rw_invariant(ar, aw, gr, gw));
    }
}
