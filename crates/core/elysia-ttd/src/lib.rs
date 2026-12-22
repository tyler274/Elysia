//! Host Time-Travel Debugging (`M7.7b`) engine for Elysia:
//! - [`replay`]: `.elysiatrace` (`ELYSTRC1`) & `elysia-wire` mux loader, Pernosco
//!   `WriteIndex` queries (`history_of_addr`, `last_writer_before`), and
//!   forward/reverse deterministic stepping.
//! - [`rsp_server`]: GDB Remote Serial Protocol reverse server (`qSupported`,
//!   `bc`, `bs`, `Z2`..`Z4`, `g`/`p`/`m`).
//! - [`timeline`]: TimeMachine `EventAnalyzer`, Chrome/Perfetto JSON exporter,
//!   and folded-stack exporter.
//! - [`bridge`]: Bounded-buffer live `elysia-wire` multiplexed receiver (`Ch0..Ch3`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bridge;
pub mod replay;
pub mod rsp_server;
pub mod timeline;

#[cfg(not(miri))]
#[cfg(test)]
mod proptest_tests;
