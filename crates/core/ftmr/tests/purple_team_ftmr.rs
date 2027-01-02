// SPDX-License-Identifier: MIT
//! Independent purple-team tests and unconstrained Kani non-regression proofs
//! for `elysia-ftmr` (Wave 56 Track 56D, DAB-3763).

#![forbid(unsafe_code)]

use ftmr::{
    FtmrError,
    bus_guardian::{Admission, BusGuardian, ChannelSlot, GuardianFault, GuardianSchedule},
    channel::{ChannelId, ChannelSet},
    clock_sync::{CliqueVerdict, MAX_CLOCKS, detect_clique, fault_tolerant_midpoint},
    consensus::{OM1_NODES, Sm1View, om1_vector},
    exact::{Digest, ExactVote, vote, vote_digest},
    quorum::{AtomicQuorum, DegradationPolicy, QuorumMode, QuorumState, ReintegrationEvidence},
    reintegration::{
        AtomicReintGate, ReplicaLifecycle, SeuReintegrationConfig, SeuReintegrationController,
    },
};

const DEFAULT_VAL: u8 = 0xee;

fn simulate_om1(
    inputs: [u8; OM1_NODES],
    faulty: Option<usize>,
    lie: impl Fn(usize, usize) -> u8,
) -> [[u8; OM1_NODES]; OM1_NODES] {
    let sent = |s: usize, r: usize| -> u8 {
        if Some(s) == faulty {
            lie(s, r)
        } else {
            inputs[s]
        }
    };
    core::array::from_fn(|me| {
        let direct = core::array::from_fn(|s| (s != me).then(|| sent(s, me)));
        let relayed = core::array::from_fn(|j| {
            core::array::from_fn(|s| {
                (j != me && j != s).then(|| {
                    if Some(j) == faulty {
                        lie(s.wrapping_mul(17).wrapping_add(me), j)
                    } else {
                        sent(s, j)
                    }
                })
            })
        });
        om1_vector(me, inputs[me], direct, relayed, DEFAULT_VAL)
    })
}

#[test]
fn pt_om1_byzantine_traitor_and_relay_equivocation_matrix() {
    let inputs = [11u8, 22, 33, 44];
    for traitor in 0..OM1_NODES {
        let views = simulate_om1(inputs, Some(traitor), |a, b| {
            (a.wrapping_mul(31) ^ b.wrapping_mul(13)) as u8
        });
        let loyal: Vec<usize> = (0..OM1_NODES).filter(|&n| n != traitor).collect();
        for &n in &loyal {
            assert_eq!(views[n], views[loyal[0]]);
            for &s in &loyal {
                assert_eq!(views[n][s], inputs[s]);
            }
        }
    }
}

#[test]
fn pt_sm1_equivocation_detection_and_replay_suppression() {
    let mut l1 = Sm1View::new();
    let mut l2 = Sm1View::new();
    assert!(l1.accept(1u8));
    assert!(l2.accept(2u8));
    assert!(l1.accept(2));
    assert!(l2.accept(1));
    assert!(!l1.accept(1));
    assert!(!l1.accept(2));
    assert!(l1.equivocation_detected());
    assert!(l2.equivocation_detected());
    assert_eq!(l1.decide(DEFAULT_VAL), DEFAULT_VAL);
    assert_eq!(l2.decide(DEFAULT_VAL), DEFAULT_VAL);
}

#[test]
fn pt_clock_sync_extreme_skew_and_split_brain_clique() {
    // Extreme opposite skews must not overflow i64 midpoint or abs_diff.
    assert_eq!(
        fault_tolerant_midpoint(&[i64::MIN, 0, 2, i64::MAX], 1),
        Ok(1)
    );
    assert_eq!(fault_tolerant_midpoint(&[i64::MIN; 4], 1), Ok(i64::MIN));
    assert_eq!(fault_tolerant_midpoint(&[i64::MAX; 4], 1), Ok(i64::MAX));
    assert_eq!(fault_tolerant_midpoint(&[i64::MIN, i64::MAX], 0), Ok(-1));

    // Split-brain two-and-two cluster must report NoQuorum without overflow.
    let split = detect_clique(&[i64::MIN, i64::MIN, i64::MAX, i64::MAX], 0, 1, 100)
        .expect("split-brain clique");
    assert_eq!(split.verdict, CliqueVerdict::NoQuorum);

    // Invalid clock counts and out-of-range local index fail closed.
    assert_eq!(
        fault_tolerant_midpoint(&[1, 2, 3], 1),
        Err(FtmrError::InvalidConfig)
    );
    assert_eq!(
        fault_tolerant_midpoint(&[0; MAX_CLOCKS + 1], 0),
        Err(FtmrError::InvalidConfig)
    );
    assert_eq!(
        detect_clique(&[0; 4], 4, 1, 0),
        Err(FtmrError::InvalidConfig)
    );
}

#[test]
fn pt_quorum_fail_safe_absorbing_and_reintegration_evidence() {
    assert_eq!(
        QuorumState::new(DegradationPolicy {
            allow_simplex: false,
            reintegration_rounds: 0,
        }),
        Err(FtmrError::InvalidConfig)
    );

    let mut q = QuorumState::new(DegradationPolicy::STRICT).expect("tmr quorum");
    q.isolate(ChannelId::A);
    assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
    assert_eq!(
        q.reintegrate(ReintegrationEvidence {
            channel: ChannelId::B,
            clean_rounds: 100,
        }),
        Err(FtmrError::AlreadyHealthy)
    );
    assert_eq!(
        q.reintegrate(ReintegrationEvidence {
            channel: ChannelId::A,
            clean_rounds: 2,
        }),
        Err(FtmrError::InsufficientEvidence)
    );
    q.trip_fail_safe();
    assert_eq!(
        q.reintegrate(ReintegrationEvidence {
            channel: ChannelId::A,
            clean_rounds: u32::MAX,
        }),
        Err(FtmrError::FailSafeLatched)
    );

    let shared = AtomicQuorum::new(&QuorumState::new(DegradationPolicy::STRICT).expect("tmr"));
    shared.trip_fail_safe();
    assert_eq!(shared.isolate(ChannelId::A), QuorumMode::FailSafe);
    assert_eq!(shared.snapshot(), (ChannelSet::EMPTY, QuorumMode::FailSafe));
}

#[test]
fn pt_exact_vote_tie_and_digest_forgery_resistance() {
    let mut q = QuorumState::new(DegradationPolicy::STRICT).expect("tmr");
    assert_eq!(
        vote(&mut q, [Some(1u8), Some(2), Some(3)]),
        ExactVote::FailSafe
    );
    assert_eq!(q.mode(), QuorumMode::FailSafe);

    let mut q2 = QuorumState::new(DegradationPolicy::STRICT).expect("tmr");
    let good = b"actuator-cmd=safe-stop";
    let forged = b"actuator-cmd=safe-stoq";
    assert_eq!(
        vote_digest(&mut q2, [Some(good), Some(good), Some(forged)]),
        ExactVote::Agreed {
            value: Digest::of(good),
            isolated: ChannelSet::EMPTY.with(ChannelId::C),
        }
    );
    // Once isolated, channel C cannot poison subsequent 2oo2 votes.
    assert_eq!(
        vote_digest(&mut q2, [Some(good), Some(good), Some(forged)]),
        ExactVote::Agreed {
            value: Digest::of(good),
            isolated: ChannelSet::EMPTY,
        }
    );
}

#[test]
fn pt_bus_guardian_cycle_rollback_budget_overflow_and_isolation() {
    let slots = [
        ChannelSlot {
            start: 10,
            end: 30,
            budget: 100,
        },
        ChannelSlot {
            start: 30,
            end: 50,
            budget: 100,
        },
    ];
    // Reject overlapping and out-of-cycle schedules.
    assert_eq!(
        GuardianSchedule::new(
            60,
            [
                ChannelSlot {
                    start: 10,
                    end: 35,
                    budget: 50,
                },
                slots[1],
            ],
        ),
        Err(FtmrError::InvalidConfig)
    );
    assert_eq!(
        GuardianSchedule::new(40, slots),
        Err(FtmrError::InvalidConfig)
    );

    let sched = GuardianSchedule::new(100, slots).expect("valid schedule");
    let mut bg = BusGuardian::new(sched);
    assert_eq!(bg.admit_at(0, 5, 15, 20), Ok(Admission::Admitted));
    // Replaying an older cycle must drop as OutOfSlot.
    assert_eq!(
        bg.admit_at(0, 4, 15, 1),
        Ok(Admission::Dropped(GuardianFault::OutOfSlot))
    );
    // Adding u32::MAX must never wrap used below budget.
    assert_eq!(
        bg.admit_at(0, 5, 20, u32::MAX),
        Ok(Admission::Dropped(GuardianFault::OverBudget))
    );
    assert_eq!(bg.fault_mask(), 0b01);
    assert_eq!(bg.admit(1, 535, 100), Ok(Admission::Admitted));
    assert!(!bg.channel(1).expect("ch1").is_faulted());
}

#[test]
fn pt_seu_reintegration_blocks_bad_checkpoint_and_uncorrectable_errors() {
    let cfg = SeuReintegrationConfig {
        required_clean_frames: 2,
        scrub_budget_bytes: 4096,
        max_reintegrations: 2,
    };
    let mut ctrl = SeuReintegrationController::new(cfg).expect("seu ctrl");
    assert_eq!(ctrl.isolate(), ReplicaLifecycle::Isolated);
    assert!(!ctrl.voting_eligible());
    ctrl.begin_scrub().expect("begin scrub");
    assert_eq!(
        ctrl.complete_scrub(0, 0, [0xaa; 32]),
        Err(FtmrError::InsufficientEvidence)
    );
    assert_eq!(
        ctrl.complete_scrub(8192, 0, [0xaa; 32]),
        Err(FtmrError::InsufficientEvidence)
    );
    ctrl.complete_scrub(1024, 0, [0xaa; 32])
        .expect("valid scrub");
    assert_eq!(
        ctrl.verify_checkpoint([0xbb; 32]),
        Err(FtmrError::InsufficientEvidence)
    );
    assert_eq!(ctrl.phase(), ReplicaLifecycle::Isolated);

    // Uncorrectable ECC error latches PermanentFail permanently.
    ctrl.begin_scrub().expect("re-scrub");
    assert_eq!(
        ctrl.complete_scrub(1024, 1, [0xaa; 32]),
        Err(FtmrError::InsufficientEvidence)
    );
    assert_eq!(ctrl.phase(), ReplicaLifecycle::PermanentFail);
    assert_eq!(ctrl.begin_scrub(), Err(FtmrError::FailSafeLatched));

    // Single-winner atomic scrub gate prevents concurrent reintegration races.
    let gate = AtomicReintGate::new_isolated();
    assert!(gate.try_begin_scrub());
    assert!(!gate.try_begin_scrub());
}

#[cfg(kani)]
mod kani_purple_team {
    use super::*;

    #[kani::proof]
    fn kani_pt_ftm_midpoint_extreme_no_overflow() {
        let a: i64 = kani::any();
        let b: i64 = kani::any();
        let c: i64 = kani::any();
        let d: i64 = kani::any();
        let res = fault_tolerant_midpoint(&[a, b, c, d], 1);
        assert!(res.is_ok());
    }

    #[kani::proof]
    fn kani_pt_sm1_equivocation_forces_default() {
        let x: u8 = kani::any();
        let y: u8 = kani::any();
        let default: u8 = kani::any();
        let mut view = Sm1View::new();
        let _ = view.accept(x);
        let _ = view.accept(y);
        if x != y {
            assert!(view.equivocation_detected());
            assert_eq!(view.decide(default), default);
        }
    }

    #[kani::proof]
    fn kani_pt_bus_guardian_no_u32_budget_wrap() {
        let first: u32 = kani::any();
        let second: u32 = kani::any();
        let sched = GuardianSchedule::new(
            100,
            [ChannelSlot {
                start: 10,
                end: 20,
                budget: 100,
            }],
        )
        .unwrap();
        let mut bg = BusGuardian::new(sched);
        if bg.admit_at(0, 1, 10, first) == Ok(Admission::Admitted) {
            assert!(first <= 100);
            if bg.admit_at(0, 1, 15, second) == Ok(Admission::Admitted) {
                assert!(u64::from(first) + u64::from(second) <= 100);
            }
        }
    }

    #[kani::proof]
    fn kani_pt_quorum_failsafe_absorbing() {
        let rounds: u32 = kani::any();
        let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        q.trip_fail_safe();
        assert_eq!(
            q.reintegrate(ReintegrationEvidence {
                channel: ChannelId::A,
                clean_rounds: rounds,
            }),
            Err(FtmrError::FailSafeLatched)
        );
        assert_eq!(q.mode(), QuorumMode::FailSafe);
    }
}
