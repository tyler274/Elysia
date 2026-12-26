//! Loom DPOR concurrency models for `CpuHotplugRegistry`.

use loom::{sync::Arc, thread};

use crate::{registry::CpuHotplugRegistry, state::masks_invariant_ok};

#[test]
fn loom_concurrent_last_two_offline_preserves_liveness() {
    loom::model(|| {
        let reg = Arc::new(CpuHotplugRegistry::from_masks(0b111, 0b110, 0).unwrap());
        let r1 = Arc::clone(&reg);
        let r2 = Arc::clone(&reg);

        let t1 = thread::spawn(move || r1.try_begin_offline(1).is_ok());
        let t2 = thread::spawn(move || r2.try_begin_offline(2).is_ok());

        let ok1 = t1.join().unwrap();
        let ok2 = t2.join().unwrap();
        // Both threads must NEVER simultaneously succeed on the last two active CPUs.
        assert!(!(ok1 && ok2));
        let active = reg.active_routing_mask();
        assert!(active != 0);
        assert!(masks_invariant_ok(
            reg.present_mask(),
            reg.online_mask(),
            reg.draining_mask()
        ));
    });
}

#[test]
fn loom_concurrent_online_and_offline_serialize_cleanly() {
    loom::model(|| {
        let reg = Arc::new(CpuHotplugRegistry::from_masks(0b111, 0b011, 0).unwrap());
        let r1 = Arc::clone(&reg);
        let r2 = Arc::clone(&reg);

        let t1 = thread::spawn(move || {
            if r1.finish_online(2).is_ok() {
                assert!(r1.is_online(2));
            }
        });
        let t2 = thread::spawn(move || {
            if r2.try_begin_offline(1).is_ok() {
                let _ = r2.finish_offline(1);
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert!(reg.is_online(0));
        assert!(masks_invariant_ok(
            reg.present_mask(),
            reg.online_mask(),
            reg.draining_mask()
        ));
    });
}

#[test]
fn loom_generation_strictly_monotonic_on_commit() {
    loom::model(|| {
        let reg = Arc::new(CpuHotplugRegistry::from_masks(0b111, 0b011, 0).unwrap());
        let start_gen = reg.generation();
        let r1 = Arc::clone(&reg);
        let r2 = Arc::clone(&reg);

        let t1 = thread::spawn(move || r1.finish_online(2).is_ok());
        let t2 = thread::spawn(move || r2.try_begin_offline(1).is_ok());

        let c1 = u64::from(t1.join().unwrap());
        let c2 = u64::from(t2.join().unwrap());
        assert_eq!(reg.generation(), start_gen + c1 + c2);
    });
}
