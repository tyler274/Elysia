//! Pure-safe `#![no_std]` models for Cyrene A/V hardware (`DAB-228`).

pub mod hda;
mod sync;
pub mod uac2;
pub mod uvc;
pub mod v4l2loopback;

#[cfg(kani)]
mod kani_proofs;
