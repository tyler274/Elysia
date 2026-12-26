// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic primitive facade switching cleanly between `core` and `loom`.

#[cfg(not(all(test, loom)))]
pub use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(test, loom))]
pub use loom::sync::atomic::{AtomicU64, Ordering};
