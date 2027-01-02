//! Pure-safe `#![forbid(unsafe_code)]` kernel facade wiring `elysia-recover`,
//! `atg`, `ftmr`, `tt-sync`, `elysia-tmr-oracle`, and opt-in FPGA/Ultra96-V2/mlx5
//! hardware contract crates (`DAB-3482`, Milestone M61.3).

#![forbid(unsafe_code)]

use core::fmt;

use atg::convex_hull::{MAX_COORD, Point2D, orient};
use elysia_fpga_mgr::manager::{MAX_PR_REGIONS, PR_REGION_PAGE_SIZE};
use elysia_mlx5::cmd::{MAX_CMD_SLOTS, Mlx5CmdQueue};
use elysia_recover::RecoverController;
use elysia_tmr_oracle::{ConsensusTelemetry, OracleFrameVerdict, TmrVmOracle};
use elysia_ultra96v2::silicon_gate::blocked_gate_count;
use ftmr::exact::{ExactVote, vote};
use ftmr::quorum::{DegradationPolicy, QuorumState};
use tt_sync::sync_bus::{ClockSnapshot, SharedClockSnapshot};
use tt_sync::tas::FaultState;

use crate::sync::SpinLock;

static RECOVER_CTRL: SpinLock<RecoverController> = SpinLock::new(RecoverController::fail_closed());
static CONSENSUS_ENGINE: SpinLock<ConsensusTelemetry> = SpinLock::new(ConsensusTelemetry::new());
static TT_CLOCK_SNAP: SharedClockSnapshot = SharedClockSnapshot::new();
static TT_GUARDIAN: tt_sync::sync_bus::AtomicGuardianLatch =
    tt_sync::sync_bus::AtomicGuardianLatch::new();

/// Evaluates pure-safe self-checks across the wired resilience crates and
/// returns `(atg_ok, ftmr_ok, tmr_ok)`.
#[must_use]
pub fn resilience_self_check() -> (bool, bool, bool) {
    let atg_ok = MAX_COORD > 0
        && orient(
            Point2D { x: 0, y: 0 },
            Point2D { x: 1, y: 0 },
            Point2D { x: 0, y: 1 },
        ) == 1;

    let ftmr_ok = match QuorumState::new(DegradationPolicy::STRICT) {
        Ok(mut quorum) => matches!(
            vote(&mut quorum, [Some(1u32), Some(1u32), Some(1u32)]),
            ExactVote::Agreed { value: 1, .. }
        ),
        Err(_) => false,
    };

    let mut oracle = TmrVmOracle::new_strict();
    let tmr_ok = matches!(
        oracle.step_tmr_frame(0, 1, [None, None]),
        OracleFrameVerdict::Masked {
            value: 1,
            faulty_vm: None
        }
    );

    (atg_ok, ftmr_ok, tmr_ok)
}

/// Formats resilience and opt-in hardware contract status for `/proc/kdebug`.
pub fn format_resilience_status(w: &mut impl fmt::Write) -> fmt::Result {
    let (recover_faults, quarantined) = {
        let ctrl = RECOVER_CTRL.lock_save_irq();
        (ctrl.total_faults(), ctrl.is_quarantined())
    };
    let (atg_ok, ftmr_ok, tmr_ok) = resilience_self_check();
    let consensus = {
        let mut engine = CONSENSUS_ENGINE.lock_save_irq();
        let c = engine.step_default_cycle();
        TT_CLOCK_SNAP.publish(ClockSnapshot {
            global_time_ns: u64::try_from(c.clock_skew_midpoint).unwrap_or(0),
            epoch: c.rounds,
            max_error_ns: c.clock_precision_ns,
        });
        c
    };
    let snap: ClockSnapshot = TT_CLOCK_SNAP.read_snapshot(2).unwrap_or(ClockSnapshot {
        global_time_ns: 0,
        epoch: 0,
        max_error_ns: 0,
    });
    let guardian_healthy = TT_GUARDIAN.load() == FaultState::Healthy;
    let mlx5_q = Mlx5CmdQueue::<4>::new();
    let mlx5_idle = mlx5_q.in_flight() == 0 && mlx5_q.completed_count() == 0;
    write!(
        w,
        "resilience_wire: recover_faults={recover_faults} quarantined={} atg_ok={} ftmr_ok={} tmr_ok={} tt_epoch={} guardian_healthy={guardian_healthy} fpga_pr_regions={MAX_PR_REGIONS} fpga_page_bytes={PR_REGION_PAGE_SIZE} ultra96v2_blocked={} mlx5_cmd_slots={MAX_CMD_SLOTS} mlx5_idle={mlx5_idle}",
        u8::from(quarantined),
        u8::from(atg_ok),
        u8::from(ftmr_ok),
        u8::from(tmr_ok),
        snap.epoch,
        blocked_gate_count(),
    )?;
    consensus.write_kdebug_fields(w)
}

#[cfg(test)]
pub(super) fn verify_self_check_and_status() {
    use alloc::string::String;

    let (atg_ok, ftmr_ok, tmr_ok) = resilience_self_check();
    assert!(atg_ok && ftmr_ok && tmr_ok);
    assert_eq!(blocked_gate_count(), 6);
    assert_eq!(PR_REGION_PAGE_SIZE, 4096);
    assert_eq!(MAX_PR_REGIONS, 8);
    assert_eq!(MAX_CMD_SLOTS, 32);

    let mut quorum = QuorumState::new(DegradationPolicy::STRICT).expect("quorum");
    assert!(matches!(
        vote(&mut quorum, [Some(42u32), Some(42u32), Some(99u32)]),
        ExactVote::Agreed { value: 42, .. }
    ));

    let mut out = String::new();
    format_resilience_status(&mut out).expect("format status");
    assert!(out.contains("resilience_wire:"));
    assert!(out.contains("recover_faults=0"));
    assert!(out.contains("atg_ok=1 ftmr_ok=1 tmr_ok=1"));
    assert!(out.contains("ultra96v2_blocked=6"));
    assert!(out.contains("consensus_rounds="));
    assert!(out.contains("masked_faults="));
    assert!(out.contains("om1_defeated="));
    assert!(out.contains("clock_verdict=synchronized"));
    assert!(out.contains("consensus_ok=1"));
    assert!(out.contains("quarantine_recoveries="));
}
