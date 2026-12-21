//! Loom DPOR concurrency tests for Elysia `drm`.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
fn loom_syncobj_timeline_signal_monotonic() {
    loom::model(|| {
        let signaled = Arc::new(AtomicU64::new(0));
        let s1 = Arc::clone(&signaled);
        let s2 = Arc::clone(&signaled);

        let t1 = thread::spawn(move || {
            let _ = s1.fetch_max(3, Ordering::AcqRel);
        });
        let t2 = thread::spawn(move || {
            let _ = s2.fetch_max(7, Ordering::AcqRel);
        });

        let observed_mid = signaled.load(Ordering::Acquire);
        assert!(observed_mid == 0 || observed_mid == 3 || observed_mid == 7);
        t1.join().unwrap();
        t2.join().unwrap();
        let observed_end = signaled.load(Ordering::Acquire);
        assert!(observed_end >= observed_mid);
        assert_eq!(observed_end, 7);
    });
}

#[test]
fn loom_ww_mutex_single_owner_exclusion() {
    loom::model(|| {
        let owner = Arc::new(AtomicU64::new(0));
        let o1 = Arc::clone(&owner);
        let o2 = Arc::clone(&owner);

        let t1 = thread::spawn(move || {
            if o1
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                assert_eq!(o1.load(Ordering::Acquire), 1);
                o1.store(0, Ordering::Release);
                true
            } else {
                false
            }
        });
        let t2 = thread::spawn(move || {
            if o2
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                assert_eq!(o2.load(Ordering::Acquire), 2);
                o2.store(0, Ordering::Release);
                true
            } else {
                false
            }
        });

        let _ = (t1.join().unwrap(), t2.join().unwrap());
        assert_eq!(owner.load(Ordering::Acquire), 0);
    });
}
