// SPDX-License-Identifier: MIT
//! Loom DPOR concurrency proofs for `RdmaDiscoveryEpoch`.

use crate::discovery::RdmaDiscoveryEpoch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_discovery_epoch_strictly_monotonic() {
    loom::model(|| {
        let epoch = Arc::new(RdmaDiscoveryEpoch::new());
        let e1 = Arc::clone(&epoch);
        let e2 = Arc::clone(&epoch);
        let reader = Arc::clone(&epoch);

        let t1 = thread::spawn(move || e1.bump());
        let t2 = thread::spawn(move || e2.bump());
        let obs1 = reader.load();
        let obs2 = reader.load();

        let b1 = t1.join().unwrap();
        let b2 = t2.join().unwrap();
        assert!(obs2 >= obs1);
        assert!(b1 >= 1 && b2 >= 1);
        assert_ne!(b1, b2);
        assert_eq!(epoch.load(), 2);
    });
}
