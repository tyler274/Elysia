//! Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` multi-topology asymmetric
//! scheduler differential oracle, unified assurance ratchet evaluator, MCP
//! JSON-RPC 2.0 frame validator, and lock-free cross-CCD migration coordinator.

pub mod assurance;
pub mod migration;
pub mod topology;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(kani)]
mod kani_proofs;
