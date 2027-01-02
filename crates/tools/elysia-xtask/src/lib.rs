//! Pure-Rust zero-dependency verification, ratchet, and parallel proof runner
//! crate for `tyler274/Elysia` (`DAB-1914`, Milestone M45.12).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod json;
pub mod kernel_facade;
pub mod lexer;
pub mod model_refinement;
pub mod proof_drift;
pub mod proof_ratchet;
pub mod publish_tiers;
pub mod release;
pub mod runners;
pub mod semver_check;
pub mod stale_brand;
pub mod traceability;
pub mod unsafe_ratchet;

#[cfg(kani)]
mod kani_proofs;
