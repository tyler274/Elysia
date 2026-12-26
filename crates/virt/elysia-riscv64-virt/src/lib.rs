//! Pure-safe `#![no_std]` library surface for `elysia-riscv64-virt` validators.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod sigframe;
