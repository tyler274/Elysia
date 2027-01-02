//! Pure-safe `#![no_std]` multi-VM `2oo3`/TMR and Byzantine fault-injection
//! oracle, AMC 20-193 deterministic WCET bound evaluator, and fault-campaign
//! runner (`RT-M8.6`).
//!
//! Zero `unsafe` code.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod campaign;
pub mod oracle;
pub mod telemetry;
pub mod wcet;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use campaign::{
    AtomicCampaignCounter, CampaignCase, CampaignCaseOutcome, CampaignReport, FaultCampaignRunner,
    MAX_CAMPAIGN_CASES,
};
pub use oracle::{
    AtomicOracleLatch, OracleFrameVerdict, OracleState, TmrVmOracle, VmFaultInjection, VmFaultKind,
};
pub use telemetry::{
    ClockVerdictCode, ConsensusCycleInput, ConsensusSnapshot, ConsensusTelemetry,
    DEFAULT_CLOCK_PRECISION_NS,
};
pub use wcet::{MAX_WCET_SAMPLES, WcetBudget, WcetEvaluation, WcetEvaluator, WcetVerdict};
