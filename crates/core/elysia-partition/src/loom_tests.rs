//! Loom DPOR concurrency tests for `AtomicTuMpPhase` and `AtomicInterferenceLatch`.

use crate::amc20_193::{AtomicInterferenceLatch, InterferenceState};
use crate::tump::{AtomicTuMpPhase, PhaseOutcome};
use loom::sync::Arc;
use loom::thread;
use rt::multicore::CoreMask;

#[test]
fn loom_tump_phase_single_release_per_generation() {
    loom::model(|| {
        let phase = Arc::new(AtomicTuMpPhase::new());
        let p1 = Arc::clone(&phase);
        let p2 = Arc::clone(&phase);
        let req = CoreMask(0b11);
        let t1 = thread::spawn(move || p1.try_arrive_core(0, req));
        let t2 = thread::spawn(move || p2.try_arrive_core(1, req));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let released = usize::from(matches!(r1, PhaseOutcome::Released { next_gen: 1 }))
            + usize::from(matches!(r2, PhaseOutcome::Released { next_gen: 1 }));
        assert_eq!(released, 1, "exactly one core releases generation 1");
        assert_eq!(phase.generation(), 1);
    });
}

#[test]
fn loom_interference_latch_monotonic_and_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicInterferenceLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.escalate_throttled());
        let t2 = thread::spawn(move || l2.latch_fault());
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!((r1 as u8) >= (InterferenceState::Throttled as u8));
        assert_eq!(r2, InterferenceState::FaultLatched);
        assert_eq!(latch.state(), InterferenceState::FaultLatched);
    });
}
