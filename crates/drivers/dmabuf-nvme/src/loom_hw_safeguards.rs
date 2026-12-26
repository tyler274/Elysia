//! Loom DPOR concurrency proofs for [`AtomicDmaCompletionLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::hw_safeguards::{AtomicDmaCompletionLatch, DmaCompletionState};

#[test]
fn loom_dma_completion_latch_fault_dominates_complete() {
    loom::model(|| {
        let latch = Arc::new(AtomicDmaCompletionLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t_ok = thread::spawn(move || l1.record_complete());
        let t_fault = thread::spawn(move || l2.record_fault());
        let r_ok = t_ok.join().unwrap();
        let r_fault = t_fault.join().unwrap();
        assert!((r_ok as u8) >= (DmaCompletionState::Completed as u8));
        assert_eq!(r_fault, DmaCompletionState::FaultLatched);
        assert_eq!(latch.state(), DmaCompletionState::FaultLatched);
    });
}

#[test]
fn loom_dma_completion_latch_absorbing_terminal_state() {
    loom::model(|| {
        let latch = Arc::new(AtomicDmaCompletionLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.record_fault());
        let t2 = thread::spawn(move || {
            let _ = l2.record_fault();
            l2.record_complete()
        });
        assert_eq!(t1.join().unwrap(), DmaCompletionState::FaultLatched);
        assert_eq!(t2.join().unwrap(), DmaCompletionState::FaultLatched);
        assert!(latch.is_faulted());
    });
}
