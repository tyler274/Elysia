//! Pure-safe `#![no_std]` deterministic multi-core partitioning (AMP / BMP /
//! SMP tuMP) and AMC 20-193 shared-resource interference mitigation.
//!
//! Builds on [`rt::multicore`], [`rt::cache_partition`], and [`rt::memguard`]
//! without duplicating schedule or cache-plan primitives. Zero `unsafe` code.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod amc20_193;
pub mod tump;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use amc20_193::{
    Amc20193Assessment, Amc20193Registry, AmcViolation, AtomicInterferenceLatch,
    InterferenceChannel, InterferenceState, MAX_INTERFERENCE_CHANNELS, MitigationStrategy,
    SharedResourceKind,
};
pub use tump::{
    AtomicTuMpPhase, MAX_DOMAIN_DESCRIPTORS, PartitionArch, PartitionDomainDescriptor,
    PhaseOutcome, TuMpError, TuMpModeConfig, TuMpScheduleValidator,
};
