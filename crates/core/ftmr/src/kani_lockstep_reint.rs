//! Zero-`kani::assume` bounded model-checking proofs for `lockstep` and
//! `reintegration` (`DAB-283`, `DAB-274`).

use crate::inexact::Tolerance;
use crate::lockstep::{
    DissimilarComMon, LaneProfile, LockstepConfig, LockstepController, LockstepMode,
    SafetyIslandWatchdog, WatchdogState,
};
use crate::reintegration::{ReplicaLifecycle, SeuReintegrationConfig, SeuReintegrationController};

#[kani::proof]
fn kani_lockstep_fault_latched_is_absorbing() {
    let mut ctrl = LockstepController::new(LockstepConfig::STRICT).unwrap();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let s3: u64 = kani::any();
    if s1 != s2 {
        assert_eq!(ctrl.step_cycle(s1, s2), LockstepMode::FaultLatched);
        assert!(!ctrl.actuator_enabled());
        assert_eq!(ctrl.step_cycle(s3, s3), LockstepMode::FaultLatched);
        assert!(ctrl.enter_split().is_err());
        assert!(ctrl.return_to_lockstep(s3, s3).is_err());
    } else {
        assert_eq!(ctrl.step_cycle(s1, s2), LockstepMode::Lockstep);
        assert!(ctrl.actuator_enabled());
    }
}

#[kani::proof]
fn kani_watchdog_rejects_early_late_and_bad_token() {
    let mut wd = SafetyIslandWatchdog::new(10, 100, 1000, 0x55).unwrap();
    let now_us: u64 = kani::any();
    let token: u64 = kani::any();
    let st = wd.kick(now_us, token);
    let in_window = now_us >= 1010 && now_us <= 1100;
    if in_window && token == 0x55 {
        assert_eq!(st, WatchdogState::Armed);
    } else {
        assert_eq!(st, WatchdogState::Tripped);
        assert_eq!(wd.poll_deadline(now_us), WatchdogState::Tripped);
    }
}

#[kani::proof]
fn kani_dissimilar_com_mon_rejects_shared_compiler_or_isa() {
    let c0: u16 = kani::any();
    let i0: u8 = kani::any();
    let c1: u16 = kani::any();
    let i1: u8 = kani::any();
    let p0 = LaneProfile {
        compiler_id: c0,
        isa_family: i0,
    };
    let p1 = LaneProfile {
        compiler_id: c1,
        isa_family: i1,
    };
    let res = DissimilarComMon::new(
        p0,
        p1,
        Tolerance {
            absolute: 4,
            relative_ppm: 0,
        },
        1,
    );
    if c0 == c1 || i0 == i1 {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_seu_uncorrectable_or_over_budget_fails_closed() {
    let cfg = SeuReintegrationConfig {
        required_clean_frames: 1,
        scrub_budget_bytes: 1024,
        max_reintegrations: 2,
    };
    let mut ctrl = SeuReintegrationController::new(cfg).unwrap();
    let scrubbed: usize = kani::any();
    let uncorrectable: u32 = kani::any();
    assert_eq!(ctrl.isolate(), ReplicaLifecycle::Isolated);
    assert!(ctrl.begin_scrub().is_ok());
    let res = ctrl.complete_scrub(scrubbed, uncorrectable, [1u8; 32]);
    if uncorrectable > 0 {
        assert!(res.is_err());
        assert_eq!(ctrl.phase(), ReplicaLifecycle::PermanentFail);
    } else if scrubbed == 0 || scrubbed > 1024 {
        assert!(res.is_err());
        assert_eq!(ctrl.phase(), ReplicaLifecycle::Scrubbing);
    } else {
        assert!(res.is_ok());
        assert_eq!(ctrl.phase(), ReplicaLifecycle::Resyncing);
    }
}
