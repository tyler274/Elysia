//! Loom DPOR concurrency tests for `AtomicOracleLatch` and `AtomicCampaignCounter`.

use crate::campaign::AtomicCampaignCounter;
use crate::oracle::{AtomicOracleLatch, OracleState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_oracle_latch_monotonic_and_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.escalate_degraded());
        let t2 = thread::spawn(move || l2.latch_failsafe());
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!((r1 as u8) >= (OracleState::Degraded as u8));
        assert_eq!(r2, OracleState::FailSafe);
        assert_eq!(latch.state(), OracleState::FailSafe);
    });
}

#[test]
fn loom_campaign_counter_unique_case_claims() {
    loom::model(|| {
        let counter = Arc::new(AtomicCampaignCounter::new());
        let c1 = Arc::clone(&counter);
        let c2 = Arc::clone(&counter);
        let t1 = thread::spawn(move || c1.claim_next_case(2));
        let t2 = thread::spawn(move || c2.claim_next_case(2));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_ne!(r1, r2, "parallel workers must never claim the same case");
        assert!(r1.is_some() && r2.is_some());
        assert_eq!(counter.claim_next_case(2), None);
        assert_eq!(counter.claimed(), 2);
    });
}
