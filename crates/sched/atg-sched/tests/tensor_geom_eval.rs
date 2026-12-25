//! Deterministic evaluation comparing baseline greedy placement against
//! pure-safe fixed-point ATG geometry evaluators (`DAB-551`).

use std::time::Instant;

use asym_sched::{ArbitrationCandidate, CoreDescriptor, CoreKind};
use atg::{Point2D, cat0_placement_cost, cut_rank_bound, mean_width_price};
use atg_sched::{CandidateSite, EvalWeights, compare_greedy_vs_atg};

fn make_dual_ccd_topology() -> [CandidateSite; 8] {
    [
        // CCD0 (V-Cache): cores 0..4, core 0 is RT-isolated.
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(0, 0, 0, 0, CoreKind::VCache, 1024, 200, 100)
                    .with_rt_isolated(true),
                allowed: true,
                current_util: 0,
                delta_energy: 1,
            },
            position: Point2D { x: 0, y: 0 },
            interference_penalty: 0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(1, 0, 0, 1, CoreKind::VCache, 1024, 200, 100),
                allowed: true,
                current_util: 150,
                delta_energy: 30,
            },
            position: Point2D { x: 1, y: 0 },
            interference_penalty: 0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(2, 0, 0, 2, CoreKind::VCache, 1024, 200, 100),
                allowed: true,
                current_util: 220,
                delta_energy: 28,
            },
            position: Point2D { x: 2, y: 0 },
            interference_penalty: 1,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(3, 0, 0, 3, CoreKind::VCache, 1024, 200, 100),
                allowed: true,
                current_util: 300,
                delta_energy: 26,
            },
            position: Point2D { x: 3, y: 0 },
            interference_penalty: 1,
        },
        // CCD1 (Frequency): cores 4..8, farther from CCD0 data sites, lower static energy.
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(4, 1, 1, 4, CoreKind::Frequency, 1024, 200, 100),
                allowed: true,
                current_util: 50,
                delta_energy: 12,
            },
            position: Point2D { x: 16, y: 0 },
            interference_penalty: 2,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(5, 1, 1, 5, CoreKind::Frequency, 1024, 200, 100),
                allowed: true,
                current_util: 80,
                delta_energy: 15,
            },
            position: Point2D { x: 17, y: 0 },
            interference_penalty: 2,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(6, 1, 1, 6, CoreKind::Frequency, 1024, 200, 100),
                allowed: false,
                current_util: 0,
                delta_energy: 2,
            },
            position: Point2D { x: 18, y: 0 },
            interference_penalty: 0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(7, 1, 1, 7, CoreKind::Frequency, 1024, 200, 100),
                allowed: true,
                current_util: 100,
                delta_energy: 18,
            },
            position: Point2D { x: 19, y: 0 },
            interference_penalty: 3,
        },
    ]
}

#[test]
fn greedy_vs_atg_deterministic_matrix_and_timing() {
    let topo = make_dual_ccd_topology();
    let targets = [
        Point2D { x: 0, y: 0 },
        Point2D { x: 1, y: 0 },
        Point2D { x: 2, y: 1 },
        Point2D { x: 4, y: 0 },
        Point2D { x: 16, y: 0 },
        Point2D { x: 10, y: 2 },
    ];

    let mut greedy_total: u128 = 0;
    let mut atg_total: u128 = 0;
    let mut atg_wins = 0usize;
    let mut ties = 0usize;

    for target in targets {
        let cmp = compare_greedy_vs_atg(target, &topo, EvalWeights::DEFAULT).unwrap();
        assert!(!cmp.rt_violation);
        assert_ne!(cmp.greedy_cpu, 0);
        assert_ne!(cmp.atg_cpu, 0);
        assert_ne!(cmp.greedy_cpu, 6);
        assert_ne!(cmp.atg_cpu, 6);
        assert!(cmp.atg_cost_q16 <= cmp.greedy_cost_q16);
        greedy_total += u128::from(cmp.greedy_cost_q16);
        atg_total += u128::from(cmp.atg_cost_q16);
        if cmp.atg_cost_q16 < cmp.greedy_cost_q16 {
            atg_wins += 1;
        } else {
            ties += 1;
        }
    }
    assert!(
        atg_wins >= 4,
        "expected ATG to outperform greedy on CCD0/remote cases"
    );
    assert!(atg_total < greedy_total);

    // Measure hot-path O(1) evaluators vs full compare_greedy_vs_atg across 50_000 iterations.
    let iters = 50_000u32;
    let t0 = Instant::now();
    let mut sink = 0u64;
    for k in 0..iters {
        let d = u128::from((k % 64) + 1);
        let rk = (k % 4) as usize;
        sink ^= mean_width_price(d as u64, (d as u64) + 16, 1u64 << 16).unwrap();
        sink ^= cut_rank_bound(8, 8, rk, 8).unwrap() as u64;
        sink ^= cat0_placement_cost(d, rk, 1u64 << 16, 64u64 << 16).unwrap();
    }
    let dt_o1 = t0.elapsed();

    let t1 = Instant::now();
    for k in 0..iters {
        let tgt = targets[(k as usize) % targets.len()];
        let cmp = compare_greedy_vs_atg(tgt, &topo, EvalWeights::DEFAULT).unwrap();
        sink ^= u64::from(cmp.atg_cpu) ^ cmp.atg_cost_q16;
    }
    let dt_cmp = t1.elapsed();
    std::hint::black_box(sink);

    eprintln!(
        "EVAL_SUMMARY targets={} atg_wins={} ties={} greedy_total_q16={} atg_total_q16={} o1_ns_per_op={:.2} cmp_ns_per_op={:.2}",
        targets.len(),
        atg_wins,
        ties,
        greedy_total,
        atg_total,
        dt_o1.as_nanos() as f64 / f64::from(iters),
        dt_cmp.as_nanos() as f64 / f64::from(iters),
    );
}
