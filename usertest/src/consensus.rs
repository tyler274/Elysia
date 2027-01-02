//! Ring-3 CPU consensus telemetry tests and latency benchmark (`DAB-3760`, Wave 56A).
//!
//! Uses only `std` and existing `usertest` dependencies (zero extra crates).
//! Validates `/proc/kdebug` `resilience_wire:` telemetry when running on Elysia,
//! plus self-contained `2oo3` TMR fault-injection, Byzantine `OM(1)`/`SM(1)`,
//! Welch-Lynch Fault-Tolerant Midpoint clock-skew, quarantine recovery budget,
//! and percentile latency benchmarks.

use std::hint::black_box;
use std::time::Instant;

use crate::register_test;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuorumMode {
    Tmr,
    Dual,
    FailSafe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VoteResult<T> {
    Agreed { value: T, isolated: Option<u8> },
    FailSafe,
}

struct StrictQuorum {
    healthy: [bool; 3],
    mode: QuorumMode,
}

impl StrictQuorum {
    const fn new() -> Self {
        Self {
            healthy: [true; 3],
            mode: QuorumMode::Tmr,
        }
    }

    fn vote<T: Copy + Eq>(&mut self, samples: [Option<T>; 3]) -> VoteResult<T> {
        match self.mode {
            QuorumMode::FailSafe => VoteResult::FailSafe,
            QuorumMode::Tmr => {
                let (a, b, c) = (samples[0], samples[1], samples[2]);
                if let Some(v) = a
                    && b == Some(v)
                    && c == Some(v)
                {
                    return VoteResult::Agreed {
                        value: v,
                        isolated: None,
                    };
                }
                if let Some(v) = a {
                    if b == Some(v) {
                        self.healthy[2] = false;
                        self.mode = QuorumMode::Dual;
                        return VoteResult::Agreed {
                            value: v,
                            isolated: Some(2),
                        };
                    }
                    if c == Some(v) {
                        self.healthy[1] = false;
                        self.mode = QuorumMode::Dual;
                        return VoteResult::Agreed {
                            value: v,
                            isolated: Some(1),
                        };
                    }
                }
                if let Some(v) = b
                    && c == Some(v)
                {
                    self.healthy[0] = false;
                    self.mode = QuorumMode::Dual;
                    return VoteResult::Agreed {
                        value: v,
                        isolated: Some(0),
                    };
                }
                self.healthy = [false; 3];
                self.mode = QuorumMode::FailSafe;
                VoteResult::FailSafe
            }
            QuorumMode::Dual => {
                let mut seen: Option<T> = None;
                let mut count = 0u8;
                for (idx, is_ok) in self.healthy.iter().enumerate() {
                    if !*is_ok {
                        continue;
                    }
                    match (seen, samples[idx]) {
                        (None, Some(v)) => {
                            seen = Some(v);
                            count = 1;
                        }
                        (Some(prev), Some(v)) if prev == v => count += 1,
                        _ => {
                            self.healthy = [false; 3];
                            self.mode = QuorumMode::FailSafe;
                            return VoteResult::FailSafe;
                        }
                    }
                }
                if count == 2
                    && let Some(value) = seen
                {
                    VoteResult::Agreed {
                        value,
                        isolated: None,
                    }
                } else {
                    self.healthy = [false; 3];
                    self.mode = QuorumMode::FailSafe;
                    VoteResult::FailSafe
                }
            }
        }
    }
}

const OM1_NODES: usize = 4;

fn majority_or_default(values: [Option<i64>; OM1_NODES], default_value: i64) -> i64 {
    let mut best_val = default_value;
    let mut best_count = 0usize;
    let mut tie = false;
    for candidate in values.into_iter().flatten() {
        let count = values.into_iter().filter(|v| *v == Some(candidate)).count();
        if count > best_count {
            best_val = candidate;
            best_count = count;
            tie = false;
        } else if count == best_count && candidate != best_val {
            tie = true;
        }
    }
    if best_count >= 2 && !tie {
        best_val
    } else {
        default_value
    }
}

fn om1_exchange(
    true_values: [i64; OM1_NODES],
    faulty_vm: usize,
    lie_value: i64,
    default_value: i64,
) -> [[i64; OM1_NODES]; OM1_NODES] {
    let mut vectors = [[default_value; OM1_NODES]; OM1_NODES];
    for (me, out_vec) in vectors.iter_mut().enumerate() {
        if me == faulty_vm {
            continue;
        }
        let mut direct = [None; OM1_NODES];
        let mut relayed = [[None; OM1_NODES]; OM1_NODES];
        for s in 0..OM1_NODES {
            direct[s] = if s == faulty_vm {
                Some(lie_value.wrapping_add(me as i64))
            } else {
                Some(true_values[s])
            };
        }
        for (j, row) in relayed.iter_mut().enumerate() {
            for (s, cell) in row.iter_mut().enumerate() {
                *cell = if s == faulty_vm {
                    Some(lie_value.wrapping_add(j as i64))
                } else if j == faulty_vm {
                    Some(lie_value)
                } else {
                    Some(true_values[s])
                };
            }
        }
        for s in 0..OM1_NODES {
            if s == me {
                out_vec[s] = true_values[me];
            } else {
                let mut gathered = [None; OM1_NODES];
                gathered[me] = direct[s];
                for j in 0..OM1_NODES {
                    if j != me && j != s {
                        gathered[j] = relayed[j][s];
                    }
                }
                out_vec[s] = majority_or_default(gathered, default_value);
            }
        }
    }
    vectors
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sm1Msg {
    commander: u8,
    value: i64,
    sig: u64,
}

fn sm1_sign(commander: u8, value: i64) -> u64 {
    (value as u64).rotate_left(13) ^ 0xA5A5_5A5A_u64.wrapping_add(u64::from(commander))
}

fn sm1_decide(msgs: &[Sm1Msg], default_value: i64) -> i64 {
    let mut accepted: Option<i64> = None;
    for msg in msgs {
        if msg.sig != sm1_sign(msg.commander, msg.value) {
            continue;
        }
        match accepted {
            None => accepted = Some(msg.value),
            Some(prev) if prev == msg.value => {}
            Some(_) => return default_value,
        }
    }
    accepted.unwrap_or(default_value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliqueVerdict {
    Synchronized,
    LocalOutOfSync,
    NoQuorum,
}

const fn midpoint_floor(a: i64, b: i64) -> i64 {
    (a >> 1) + (b >> 1) + (a & b & 1)
}

fn ftm_midpoint(readings: &[i64], f: usize) -> Option<i64> {
    let n = readings.len();
    if n == 0 || n > 16 || f >= 16 || 3 * f >= n {
        return None;
    }
    let mut buf = [0i64; 16];
    buf[..n].copy_from_slice(readings);
    buf[..n].sort_unstable();
    Some(midpoint_floor(buf[f], buf[n - 1 - f]))
}

fn detect_clique(
    readings: &[i64],
    local: usize,
    f: usize,
    precision: u64,
) -> Option<(i64, u16, CliqueVerdict)> {
    if local >= readings.len() {
        return None;
    }
    let mid = ftm_midpoint(readings, f)?;
    let mut mask = 0u16;
    for (idx, &val) in readings.iter().enumerate() {
        if val.abs_diff(mid) <= precision {
            mask |= 1 << idx;
        }
    }
    let quorum = readings.len() - f;
    let verdict = if (mask.count_ones() as usize) < quorum {
        CliqueVerdict::NoQuorum
    } else if mask & (1 << local) == 0 {
        CliqueVerdict::LocalOutOfSync
    } else {
        CliqueVerdict::Synchronized
    };
    Some((mid, mask, verdict))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryDisposition {
    Recover { attempt: u32 },
    Quarantined,
}

struct RecoveryBudgetGate {
    max_attempts: u32,
    window_ns: u64,
    window_start_ns: u64,
    used: u32,
    quarantined: bool,
    recoveries: u64,
}

impl RecoveryBudgetGate {
    const fn new(max_attempts: u32, window_ns: u64) -> Self {
        Self {
            max_attempts,
            window_ns,
            window_start_ns: 0,
            used: 0,
            quarantined: false,
            recoveries: 0,
        }
    }

    fn on_fault(&mut self, now_ns: u64) -> RecoveryDisposition {
        if self.quarantined {
            return RecoveryDisposition::Quarantined;
        }
        if now_ns.saturating_sub(self.window_start_ns) >= self.window_ns {
            self.window_start_ns = now_ns;
            self.used = 0;
        }
        if self.used >= self.max_attempts {
            self.quarantined = true;
            return RecoveryDisposition::Quarantined;
        }
        self.used += 1;
        RecoveryDisposition::Recover { attempt: self.used }
    }

    fn on_clean_round(&mut self) {
        if !self.quarantined && self.used > 0 {
            self.recoveries = self.recoveries.saturating_add(1);
        }
    }
}

fn parse_kv_u64(line: &str, key: &str) -> Option<u64> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
        .and_then(|val| val.parse::<u64>().ok())
}

fn parse_kv_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
}

fn test_kdebug_consensus_telemetry() {
    let Ok(first) = std::fs::read_to_string("/proc/kdebug") else {
        println!("consensus: /proc/kdebug unavailable; skipping live telemetry check");
        return;
    };
    let line1 = first
        .lines()
        .find(|line| line.starts_with("resilience_wire:"))
        .expect("missing resilience_wire line in /proc/kdebug");
    assert_eq!(parse_kv_u64(line1, "atg_ok"), Some(1), "line={line1}");
    assert_eq!(parse_kv_u64(line1, "ftmr_ok"), Some(1), "line={line1}");
    assert_eq!(parse_kv_u64(line1, "tmr_ok"), Some(1), "line={line1}");
    assert_eq!(
        parse_kv_str(line1, "clock_verdict"),
        Some("synchronized"),
        "line={line1}"
    );
    assert_eq!(parse_kv_u64(line1, "consensus_ok"), Some(1), "line={line1}");
    let rounds1 = parse_kv_u64(line1, "consensus_rounds").expect("consensus_rounds");
    let masked1 = parse_kv_u64(line1, "masked_faults").expect("masked_faults");
    let om1_1 = parse_kv_u64(line1, "om1_defeated").expect("om1_defeated");
    assert!(rounds1 >= 1, "expected consensus_rounds >= 1: {line1}");
    assert!(masked1 >= 1, "expected masked_faults >= 1: {line1}");
    assert!(om1_1 >= 1, "expected om1_defeated >= 1: {line1}");
    assert!(
        parse_kv_u64(line1, "quarantine_recoveries").is_some(),
        "missing quarantine_recoveries: {line1}"
    );

    let second = std::fs::read_to_string("/proc/kdebug").expect("second /proc/kdebug read");
    let line2 = second
        .lines()
        .find(|line| line.starts_with("resilience_wire:"))
        .expect("missing resilience_wire line on second read");
    let rounds2 = parse_kv_u64(line2, "consensus_rounds").expect("consensus_rounds 2");
    let recoveries2 =
        parse_kv_u64(line2, "quarantine_recoveries").expect("quarantine_recoveries 2");
    assert!(
        rounds2 > rounds1,
        "consensus_rounds must advance: {rounds1} -> {rounds2}"
    );
    assert!(
        recoveries2 >= 1,
        "expected quarantine_recoveries >= 1 after second cycle: {line2}"
    );
}
register_test!(test_kdebug_consensus_telemetry);

fn test_tmr_3replica_fault_masking_and_failsafe() {
    let mut unanimous = StrictQuorum::new();
    assert_eq!(
        unanimous.vote([Some(42u32), Some(42), Some(42)]),
        VoteResult::Agreed {
            value: 42,
            isolated: None
        }
    );

    let mut bitflip = StrictQuorum::new();
    assert_eq!(
        bitflip.vote([Some(42u32), Some(42 ^ 0x0f0f), Some(42)]),
        VoteResult::Agreed {
            value: 42,
            isolated: Some(1)
        }
    );
    assert_eq!(
        bitflip.vote([Some(99u32), Some(1), Some(99)]),
        VoteResult::Agreed {
            value: 99,
            isolated: None
        }
    );
    assert_eq!(
        bitflip.vote([Some(99u32), Some(1), Some(100)]),
        VoteResult::FailSafe
    );
    assert_eq!(
        bitflip.vote([Some(99u32), Some(99), Some(99)]),
        VoteResult::FailSafe
    );

    let mut silent = StrictQuorum::new();
    assert_eq!(
        silent.vote([Some(7u32), None, Some(7)]),
        VoteResult::Agreed {
            value: 7,
            isolated: Some(1)
        }
    );

    let mut split = StrictQuorum::new();
    assert_eq!(
        split.vote([Some(1u32), Some(2), Some(3)]),
        VoteResult::FailSafe
    );
}
register_test!(test_tmr_3replica_fault_masking_and_failsafe);

fn test_byzantine_om1_and_sm1_equivocation() {
    let truth = [10i64, 20, 30, 40];
    for faulty in 0..OM1_NODES {
        let vectors = om1_exchange(truth, faulty, 777, -1);
        let loyal: Vec<[i64; OM1_NODES]> = vectors
            .into_iter()
            .enumerate()
            .filter_map(|(idx, vec)| if idx == faulty { None } else { Some(vec) })
            .collect();
        assert_eq!(loyal.len(), 3);
        assert_eq!(loyal[0], loyal[1]);
        assert_eq!(loyal[1], loyal[2]);
        for (slot, &expected) in truth.iter().enumerate() {
            if slot != faulty {
                assert_eq!(loyal[0][slot], expected);
            }
        }
    }

    let valid = Sm1Msg {
        commander: 0,
        value: 55,
        sig: sm1_sign(0, 55),
    };
    let conflict = Sm1Msg {
        commander: 0,
        value: 66,
        sig: sm1_sign(0, 66),
    };
    let forged = Sm1Msg {
        commander: 0,
        value: 77,
        sig: 0xDEAD_BEEF,
    };
    assert_eq!(sm1_decide(&[valid, forged], -1), 55);
    assert_eq!(sm1_decide(&[valid, conflict], -1), -1);
    assert_eq!(sm1_decide(&[forged], -1), -1);
}
register_test!(test_byzantine_om1_and_sm1_equivocation);

fn test_clock_skew_midpoint_and_clique_detection() {
    assert_eq!(ftm_midpoint(&[1, 2, 3], 1), None);
    assert_eq!(ftm_midpoint(&[i64::MIN, 10, 20, i64::MAX], 1), Some(15));
    assert_eq!(ftm_midpoint(&[5, -100, 7, 1000, 6, 6, 9], 2), Some(6));
    assert_eq!(ftm_midpoint(&[i64::MIN, i64::MAX], 0), Some(-1));

    let sync = detect_clique(&[100, 101, 99, 5000], 0, 1, 5).expect("sync clique");
    assert_eq!(sync.2, CliqueVerdict::Synchronized);
    assert_eq!(sync.1, 0b0111);

    let local_bad = detect_clique(&[100, 101, 99, 5000], 3, 1, 5).expect("local out of sync");
    assert_eq!(local_bad.2, CliqueVerdict::LocalOutOfSync);

    let split = detect_clique(&[0, 0, 1000, 1000], 0, 1, 5).expect("split clique");
    assert_eq!(split.2, CliqueVerdict::NoQuorum);
}
register_test!(test_clock_skew_midpoint_and_clique_detection);

fn test_quarantine_budget_and_recovery_reset() {
    let mut gate = RecoveryBudgetGate::new(2, 1_000);
    assert_eq!(
        gate.on_fault(100),
        RecoveryDisposition::Recover { attempt: 1 }
    );
    gate.on_clean_round();
    assert_eq!(gate.recoveries, 1);

    assert_eq!(
        gate.on_fault(200),
        RecoveryDisposition::Recover { attempt: 2 }
    );
    assert_eq!(gate.on_fault(300), RecoveryDisposition::Quarantined);
    assert_eq!(gate.on_fault(5_000), RecoveryDisposition::Quarantined);

    let mut renewed = RecoveryBudgetGate::new(2, 1_000);
    assert_eq!(
        renewed.on_fault(10),
        RecoveryDisposition::Recover { attempt: 1 }
    );
    assert_eq!(
        renewed.on_fault(20),
        RecoveryDisposition::Recover { attempt: 2 }
    );
    assert_eq!(
        renewed.on_fault(1_010),
        RecoveryDisposition::Recover { attempt: 1 }
    );
    renewed.on_clean_round();
    assert_eq!(renewed.recoveries, 1);
}
register_test!(test_quarantine_budget_and_recovery_reset);

fn bench_consensus_latency_percentiles() {
    const ROUNDS: usize = 2048;
    let mut samples_ns = Vec::with_capacity(ROUNDS);
    for round in 0..ROUNDS {
        let start = Instant::now();
        let mut q = StrictQuorum::new();
        let base = 1000i64.wrapping_add(round as i64);
        let replica1 = if (round & 1) == 0 {
            base ^ 0x0f0f
        } else {
            base
        };
        let vote = q.vote([Some(base), Some(replica1), Some(base)]);
        let vectors = om1_exchange([10, 20, 30, 999], 3, 777, -1);
        let mid = ftm_midpoint(&[100, 102, 98, 5000], 1);
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        black_box((vote, vectors[0], mid));
        samples_ns.push(elapsed_ns);
    }
    samples_ns.sort_unstable();
    let p50 = samples_ns[ROUNDS * 50 / 100];
    let p95 = samples_ns[ROUNDS * 95 / 100];
    let p99 = samples_ns[ROUNDS * 99 / 100];
    let max = samples_ns[ROUNDS - 1];
    println!("consensus bench ({ROUNDS} rounds): p50={p50}ns p95={p95}ns p99={p99}ns max={max}ns");
    assert_eq!(samples_ns.len(), ROUNDS);
    assert!(p50 <= p95 && p95 <= p99 && p99 <= max);
}
register_test!(bench_consensus_latency_percentiles);
