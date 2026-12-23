//! Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` proofs for `zsmalloc`
//! handle-slot ownership (`DAB-303`), ephemeral VAES-XTS swap encryption nonce
//! uniqueness, `MI_SECURE` zero-on-free verification, and hard `memfd_secret` /
//! RT non-swappable gating (`DAB-292`).

pub mod slab_slot;
pub mod swap_crypto;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(kani)]
mod kani_proofs;
