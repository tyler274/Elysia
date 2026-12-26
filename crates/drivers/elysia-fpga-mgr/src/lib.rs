//! Pure-safe `#![no_std]` FPGA Manager, Partial Reconfiguration (PR/DFX) bridge
//! decoupler state machine, signed bitstream envelope verifier (Ed25519 + SHA-384),
//! and IOMMU-isolated PR region contracts for Elysia.
//!
//! Hardware register writes, DMA buffer allocation, and TPM2 TIS locality I/O stay
//! behind controller traits outside this crate so every verification, state-machine,
//! and isolation invariant executes under host tests, Kani, Loom, and Miri.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod crypto;
pub mod envelope;
pub mod manager;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
