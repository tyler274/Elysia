//! Loom DPOR concurrency proofs for [`AtomicPrimeExportRefcount`].

use loom::sync::Arc;
use loom::thread;

use crate::ad102_prime_export::{Ad102ExportPhase, AtomicPrimeExportRefcount};

#[test]
fn loom_ad102_export_fault_dominates_acquire_and_drains() {
    loom::model(|| {
        let rc = Arc::new(AtomicPrimeExportRefcount::new());
        rc.mark_init_done().unwrap();

        let r1 = Arc::clone(&rc);
        let r2 = Arc::clone(&rc);
        let t_acq = thread::spawn(move || {
            let acquired = r1.acquire_export().is_ok();
            if acquired {
                assert!(r1.release_export().is_ok());
            }
            acquired
        });
        let t_fault = thread::spawn(move || r2.latch_fault());

        let _ = t_acq.join().unwrap();
        assert_eq!(t_fault.join().unwrap(), Ad102ExportPhase::FaultLatched);
        assert_eq!(rc.snapshot(), (Ad102ExportPhase::FaultLatched, 0));
    });
}
