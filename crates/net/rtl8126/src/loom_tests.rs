//! Loom DPOR exhaustive concurrency tests for [`MsixIrqBridge`].

use crate::MsixVector;
use crate::msix_bridge::MsixIrqBridge;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_raise_and_drain_conserves_events() {
    loom::model(|| {
        let bridge = Arc::new(MsixIrqBridge::<1>::new());
        bridge.set_masked(MsixVector::TxQueue(0), false).unwrap();

        let b_irq = Arc::clone(&bridge);
        let b_drv = Arc::clone(&bridge);

        let irq = thread::spawn(move || {
            let w0 = b_irq.raise(MsixVector::TxQueue(0)).unwrap();
            let w1 = b_irq.raise(MsixVector::TxQueue(0)).unwrap();
            assert!(w0 && w1);
        });
        let drv = thread::spawn(move || b_drv.drain(MsixVector::TxQueue(0)).unwrap());

        irq.join().unwrap();
        let d_race = drv.join().unwrap();
        let d_final = bridge.drain(MsixVector::TxQueue(0)).unwrap();

        assert_eq!(d_race + d_final, 2);
        assert!(!bridge.is_pending(MsixVector::TxQueue(0)).unwrap());
        assert!(bridge.conservation_holds(MsixVector::TxQueue(0)).unwrap());
        assert_eq!(bridge.wake_epoch(), 2);
    });
}

#[test]
fn loom_concurrent_raise_and_drain_all_no_lost_events() {
    loom::model(|| {
        let bridge = Arc::new(MsixIrqBridge::<1>::new());
        bridge.set_masked(MsixVector::TxQueue(0), false).unwrap();
        bridge.set_masked(MsixVector::RxQueue(0), false).unwrap();
        bridge.set_masked(MsixVector::LinkChange, false).unwrap();

        let b_irq = Arc::clone(&bridge);
        let b_drv = Arc::clone(&bridge);

        let irq = thread::spawn(move || {
            assert!(b_irq.raise(MsixVector::TxQueue(0)).unwrap());
            assert!(b_irq.raise(MsixVector::RxQueue(0)).unwrap());
            assert!(b_irq.raise(MsixVector::LinkChange).unwrap());
        });
        let drv = thread::spawn(move || b_drv.drain_all());

        irq.join().unwrap();
        let s1 = drv.join().unwrap();
        let s2 = bridge.drain_all();

        assert_eq!(s1.tx_events + s2.tx_events, 1);
        assert_eq!(s1.rx_events + s2.rx_events, 1);
        assert_eq!(s1.link_events + s2.link_events, 1);
        assert_eq!(bridge.wake_epoch(), 3);
        assert!(bridge.conservation_holds(MsixVector::TxQueue(0)).unwrap());
        assert!(bridge.conservation_holds(MsixVector::RxQueue(0)).unwrap());
        assert!(bridge.conservation_holds(MsixVector::LinkChange).unwrap());
    });
}

#[test]
fn loom_wake_epoch_monotonic_across_concurrent_irqs() {
    loom::model(|| {
        let bridge = Arc::new(MsixIrqBridge::<1>::new());
        bridge.set_masked(MsixVector::TxQueue(0), false).unwrap();
        bridge.set_masked(MsixVector::RxQueue(0), false).unwrap();

        let seen = bridge.wake_epoch();
        assert_eq!(seen, 0);

        let b_tx = Arc::clone(&bridge);
        let b_rx = Arc::clone(&bridge);

        let t_tx = thread::spawn(move || {
            assert!(b_tx.raise(MsixVector::TxQueue(0)).unwrap());
        });
        let t_rx = thread::spawn(move || {
            let e_before = b_rx.wake_epoch();
            assert!(b_rx.raise(MsixVector::RxQueue(0)).unwrap());
            let e_after = b_rx.wake_epoch();
            assert!(e_after > e_before);
            assert!(b_rx.has_wakeup_since(seen));
        });

        t_tx.join().unwrap();
        t_rx.join().unwrap();

        assert_eq!(bridge.wake_epoch(), 2);
        assert!(bridge.has_wakeup_since(seen));
    });
}

#[test]
fn loom_concurrent_mask_unmask_and_raise_preserves_pending() {
    loom::model(|| {
        let bridge = Arc::new(MsixIrqBridge::<1>::new());
        let b_mask = Arc::clone(&bridge);
        let b_irq = Arc::clone(&bridge);

        let t_mask = thread::spawn(move || {
            b_mask.set_masked(MsixVector::LinkChange, false).unwrap();
            b_mask.set_masked(MsixVector::LinkChange, true).unwrap();
        });
        let t_irq = thread::spawn(move || b_irq.raise(MsixVector::LinkChange).unwrap());

        t_mask.join().unwrap();
        let woke = t_irq.join().unwrap();

        // Whether masked or unmasked at raise time, the event is never lost.
        assert!(bridge.is_pending(MsixVector::LinkChange).unwrap());
        assert!(bridge.conservation_holds(MsixVector::LinkChange).unwrap());
        let epoch = bridge.wake_epoch();
        assert_eq!(epoch, u64::from(woke));
        assert_eq!(bridge.drain(MsixVector::LinkChange).unwrap(), 1);
        assert!(!bridge.is_pending(MsixVector::LinkChange).unwrap());
        assert!(bridge.conservation_holds(MsixVector::LinkChange).unwrap());
    });
}

#[test]
fn loom_concurrent_dual_drain_monotonic() {
    loom::model(|| {
        let bridge = Arc::new(MsixIrqBridge::<1>::new());
        bridge.set_masked(MsixVector::RxQueue(0), false).unwrap();

        let b_irq = Arc::clone(&bridge);
        let b_d1 = Arc::clone(&bridge);
        let b_d2 = Arc::clone(&bridge);

        let t_irq = thread::spawn(move || {
            assert!(b_irq.raise(MsixVector::RxQueue(0)).unwrap());
            assert!(b_irq.raise(MsixVector::RxQueue(0)).unwrap());
        });
        let t_d1 = thread::spawn(move || b_d1.drain(MsixVector::RxQueue(0)).unwrap());
        let t_d2 = thread::spawn(move || b_d2.drain(MsixVector::RxQueue(0)).unwrap());

        t_irq.join().unwrap();
        let d1 = t_d1.join().unwrap();
        let d2 = t_d2.join().unwrap();
        let d_final = bridge.drain(MsixVector::RxQueue(0)).unwrap();

        // With monotonic fetch_max, drained never regresses and no event is double-counted.
        assert_eq!(d1 + d2 + d_final, 2);
        assert!(!bridge.is_pending(MsixVector::RxQueue(0)).unwrap());
        assert!(bridge.conservation_holds(MsixVector::RxQueue(0)).unwrap());
    });
}
