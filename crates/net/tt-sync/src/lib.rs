// SPDX-License-Identifier: MIT
//! Pure-safe `#![no_std]` time-triggered global clock synchronization and
//! Bus Guardian policing for Elysia (`DAB-263`):
//! - [`ptp`]: IEEE 1588v2 PTP wire header/timestamp codecs, E2E two-step delay
//!   and offset math, PI slew-limited servo, and BMCA dataset comparison.
//! - [`tas`]: IEEE 802.1Qbv Time-Aware Shaper gate control lists (GCL), guard
//!   bands, egress admission, and per-port ingress Bus Guardian policing with
//!   monotonic quarantine isolation.
//! - [`tte`]: SAE AS6802 TTEthernet Protocol Control Frame (PCF) codecs and
//!   Byzantine Fault-Tolerant Midpoint (FTM) compression master.
//! - [`sync_bus`]: lock-free atomic seqlock clock snapshot publisher and
//!   monotonic Bus Guardian isolation latch (verified under Loom DPOR).
//!
//! Complements `crates/core/ftmr`'s `clock_sync` and `bus_guardian` primitives
//! without duplicating them, supplying the network wire codecs, IEEE 1588v2
//! PTP/BMCA/servo, IEEE 802.1Qbv TSN guard bands, AS6802 PCF compression
//! master, and lock-free snapshot/quarantine bridge.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ptp;
pub mod sync_bus;
pub mod tas;
pub mod tte;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use ptp::{
    BmcDataset, ClockMeasurement, ClockQuality, ClockServo, PTP_ETHER_TYPE, PTP_EVENT_PORT,
    PTP_GENERAL_PORT, PTP_HEADER_LEN, PTP_VERSION_2, PtpError, PtpHeader, PtpMessageType,
    PtpTimestamp, ServoConfig, ServoState, compare_bmca, compute_e2e_offset_delay,
};
pub use sync_bus::{AtomicGuardianLatch, ClockSnapshot, SharedClockSnapshot};
pub use tas::{
    BusGuardianPolicy, FaultState, GateDecision, GateReject, GclEntry, GuardianReject,
    MAX_GCL_ENTRIES, NUM_TRAFFIC_CLASSES, TasError, TasSchedule,
};
pub use tte::{
    ArrivalSample, CompressionMaster, CompressionResult, PCF_FRAME_LEN, PcfFrame, PcfType,
    TTE_ETHER_TYPE, TteError, fault_tolerant_midpoint,
};
