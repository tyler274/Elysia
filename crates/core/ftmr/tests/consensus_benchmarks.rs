//! High-iteration `p50`/`p95`/`p99`/`max` consensus benchmarks and fault-injection
//! harnesses exercising `ftmr` directly (`DAB-3760`, Wave 56A).
//!
//! Strictly disjoint from `tests/purple_team_ftmr.rs`.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use ftmr::FtmrError;
use ftmr::channel::ChannelId;
use ftmr::clock_sync::{CliqueVerdict, detect_clique};
use ftmr::consensus::{OM1_NODES, Sm1View, om1_vector};
use ftmr::exact::{ExactVote, vote};
use ftmr::quorum::{DegradationPolicy, QuorumMode, QuorumState, ReintegrationEvidence};

const BENCH_ROUNDS: usize = 10_000;

fn summarize(label: &str, samples_ns: &mut [u64]) {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let p50 = samples_ns[n * 50 / 100];
    let p95 = samples_ns[n * 95 / 100];
    let p99 = samples_ns[n * 99 / 100];
    let max = samples_ns[n - 1];
    println!("{label} ({n} rounds): p50={p50}ns p95={p95}ns p99={p99}ns max={max}ns");
    assert!(p50 <= p95 && p95 <= p99 && p99 <= max);
}

#[test]
fn bench_ftmr_tmr_vote_percentiles() {
    let mut samples_ns = Vec::with_capacity(BENCH_ROUNDS);
    let mut masked = 0u64;
    for round in 0..BENCH_ROUNDS {
        let start = Instant::now();
        let mut quorum = QuorumState::new(DegradationPolicy::STRICT).expect("valid strict policy");
        let base = 1000_i64.wrapping_add(round as i64);
        let outputs = if (round & 1) == 0 {
            [Some(base), Some(base ^ 0x0f0f), Some(base)]
        } else {
            [Some(base), Some(base), Some(base)]
        };
        let verdict = vote(&mut quorum, outputs);
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if let ExactVote::Agreed { value, isolated } = verdict {
            assert_eq!(value, base);
            if !isolated.is_empty() {
                masked += 1;
                assert_eq!(
                    quorum.reintegrate(ReintegrationEvidence {
                        channel: ChannelId::B,
                        clean_rounds: DegradationPolicy::STRICT.reintegration_rounds,
                    }),
                    Ok(QuorumMode::TwoOutOfThree)
                );
            }
        } else {
            panic!("unexpected FailSafe in single-fault TMR bench");
        }
        black_box(verdict);
        samples_ns.push(elapsed_ns);
    }
    assert_eq!(masked, (BENCH_ROUNDS / 2) as u64);
    summarize("ftmr tmr_vote", &mut samples_ns);
}

#[test]
fn bench_ftmr_om1_and_sm1_percentiles() {
    let mut samples_ns = Vec::with_capacity(BENCH_ROUNDS);
    let truth = [10_i64, 20, 30, 40];
    let default_val = -1_i64;
    for round in 0..BENCH_ROUNDS {
        let faulty = round % OM1_NODES;
        let lie = 777_i64.wrapping_add(round as i64);
        let start = Instant::now();
        let mut loyal_vecs = [[default_val; OM1_NODES]; OM1_NODES];
        for (me, slot) in loyal_vecs.iter_mut().enumerate() {
            if me == faulty {
                continue;
            }
            let mut direct = [None; OM1_NODES];
            let mut relayed = [[None; OM1_NODES]; OM1_NODES];
            for s in 0..OM1_NODES {
                direct[s] = if s == faulty {
                    Some(lie.wrapping_add(me as i64))
                } else {
                    Some(truth[s])
                };
            }
            for (j, row) in relayed.iter_mut().enumerate() {
                for (s, cell) in row.iter_mut().enumerate() {
                    *cell = if s == faulty {
                        Some(lie.wrapping_add(j as i64))
                    } else if j == faulty {
                        Some(lie)
                    } else {
                        Some(truth[s])
                    };
                }
            }
            *slot = om1_vector(me, truth[me], direct, relayed, default_val);
        }
        let mut sm1 = Sm1View::new();
        let first_new = sm1.accept(truth[0]);
        let conflict_new = sm1.accept(lie);
        let decided = sm1.decide(default_val);
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        assert!(first_new && conflict_new && sm1.equivocation_detected());
        assert_eq!(decided, default_val);
        black_box((loyal_vecs, decided));
        samples_ns.push(elapsed_ns);
    }
    summarize("ftmr om1+sm1", &mut samples_ns);
}

#[test]
fn bench_ftmr_clock_sync_ftm_percentiles() {
    let mut samples_ns = Vec::with_capacity(BENCH_ROUNDS);
    for round in 0..BENCH_ROUNDS {
        let base = (round as i64).saturating_mul(10);
        let outlier = if (round & 1) == 0 { i64::MAX } else { i64::MIN };
        let readings = [base, base + 2, base - 2, outlier];
        let start = Instant::now();
        let report = detect_clique(&readings, 0, 1, 5).expect("valid clique config");
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        assert_eq!(report.verdict, CliqueVerdict::Synchronized);
        assert_eq!(report.synchronized_count(), 3);
        black_box(report);
        samples_ns.push(elapsed_ns);
    }
    summarize("ftmr clock_sync_ftm", &mut samples_ns);
}

#[test]
fn fault_injection_isolation_reintegration_cycle() {
    for &faulty in &ChannelId::TMR {
        let mut quorum = QuorumState::new(DegradationPolicy::STRICT).expect("valid strict policy");
        let mut outputs = [Some(42_u64); 3];
        outputs[faulty.index()] = Some(42 ^ 0xDEAD);

        match vote(&mut quorum, outputs) {
            ExactVote::Agreed { value, isolated } => {
                assert_eq!(value, 42);
                assert!(isolated.contains(faulty));
                assert_eq!(quorum.mode(), QuorumMode::TwoOutOfTwo);
            }
            ExactVote::FailSafe => panic!("single fault must not trip FailSafe"),
        }

        assert_eq!(
            quorum.reintegrate(ReintegrationEvidence {
                channel: faulty,
                clean_rounds: DegradationPolicy::STRICT.reintegration_rounds - 1,
            }),
            Err(FtmrError::InsufficientEvidence)
        );
        assert_eq!(
            quorum.reintegrate(ReintegrationEvidence {
                channel: faulty,
                clean_rounds: DegradationPolicy::STRICT.reintegration_rounds,
            }),
            Ok(QuorumMode::TwoOutOfThree)
        );

        let mut silent = [Some(7_u64); 3];
        silent[faulty.index()] = None;
        assert!(matches!(
            vote(&mut quorum, silent),
            ExactVote::Agreed { value: 7, .. }
        ));
        assert_eq!(quorum.mode(), QuorumMode::TwoOutOfTwo);

        let mut pair_mismatch = [Some(1_u64), Some(2_u64), Some(3_u64)];
        pair_mismatch[faulty.index()] = None;
        assert_eq!(vote(&mut quorum, pair_mismatch), ExactVote::FailSafe);
        assert_eq!(quorum.mode(), QuorumMode::FailSafe);
        assert_eq!(
            quorum.reintegrate(ReintegrationEvidence {
                channel: faulty,
                clean_rounds: 99,
            }),
            Err(FtmrError::FailSafeLatched)
        );
    }
}
