//! Lock-free `#![no_std]` `#![forbid(unsafe_code)]` MSI-X IRQ-to-waker ring
//! bridge for RTL8126 queue and link-change interrupts.
//!
//! Uses only portable atomics (`Acquire`/`Release`/`AcqRel`) so an interrupt
//! handler can signal an async executor safely with zero allocations and zero
//! `unsafe` blocks, and a monotonic `wake_epoch` eliminates lost wakeups.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{MsixVector, Rtl8126Error};

/// Per-vector drain summary returned by [`MsixIrqBridge::drain`] and
/// [`MsixIrqBridge::drain_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    pub tx_events: u64,
    pub rx_events: u64,
    pub link_events: u64,
}

/// Pure-safe atomic MSI-X IRQ-to-waker bridge covering `Q` TX/RX queue pairs
/// plus one link-change vector.
pub struct MsixIrqBridge<const Q: usize> {
    tx_masked: [AtomicBool; Q],
    tx_pending: [AtomicBool; Q],
    tx_events: [AtomicU64; Q],
    tx_drained: [AtomicU64; Q],
    rx_masked: [AtomicBool; Q],
    rx_pending: [AtomicBool; Q],
    rx_events: [AtomicU64; Q],
    rx_drained: [AtomicU64; Q],
    link_masked: AtomicBool,
    link_pending: AtomicBool,
    link_events: AtomicU64,
    link_drained: AtomicU64,
    wake_epoch: AtomicU64,
}

impl<const Q: usize> Default for MsixIrqBridge<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> MsixIrqBridge<Q> {
    /// Creates a new bridge with all vectors initially masked and zero pending events.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tx_masked: [const { AtomicBool::new(true) }; Q],
            tx_pending: [const { AtomicBool::new(false) }; Q],
            tx_events: [const { AtomicU64::new(0) }; Q],
            tx_drained: [const { AtomicU64::new(0) }; Q],
            rx_masked: [const { AtomicBool::new(true) }; Q],
            rx_pending: [const { AtomicBool::new(false) }; Q],
            rx_events: [const { AtomicU64::new(0) }; Q],
            rx_drained: [const { AtomicU64::new(0) }; Q],
            link_masked: AtomicBool::new(true),
            link_pending: AtomicBool::new(false),
            link_events: AtomicU64::new(0),
            link_drained: AtomicU64::new(0),
            wake_epoch: AtomicU64::new(0),
        }
    }

    /// Creates a new bridge with all vectors initially masked and zero pending events.
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            tx_masked: core::array::from_fn(|_| AtomicBool::new(true)),
            tx_pending: core::array::from_fn(|_| AtomicBool::new(false)),
            tx_events: core::array::from_fn(|_| AtomicU64::new(0)),
            tx_drained: core::array::from_fn(|_| AtomicU64::new(0)),
            rx_masked: core::array::from_fn(|_| AtomicBool::new(true)),
            rx_pending: core::array::from_fn(|_| AtomicBool::new(false)),
            rx_events: core::array::from_fn(|_| AtomicU64::new(0)),
            rx_drained: core::array::from_fn(|_| AtomicU64::new(0)),
            link_masked: AtomicBool::new(true),
            link_pending: AtomicBool::new(false),
            link_events: AtomicU64::new(0),
            link_drained: AtomicU64::new(0),
            wake_epoch: AtomicU64::new(0),
        }
    }

    /// Masks or unmasks a specific MSI-X vector.
    pub fn set_masked(&self, vec: MsixVector, masked: bool) -> Result<(), Rtl8126Error> {
        match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                self.tx_masked[q as usize].store(masked, Ordering::Release);
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                self.rx_masked[q as usize].store(masked, Ordering::Release);
            }
            MsixVector::LinkChange => {
                self.link_masked.store(masked, Ordering::Release);
            }
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        }
        Ok(())
    }

    /// Returns `true` when `vec` is currently pending.
    pub fn is_pending(&self, vec: MsixVector) -> Result<bool, Rtl8126Error> {
        match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                Ok(self.tx_pending[q as usize].load(Ordering::Acquire))
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                Ok(self.rx_pending[q as usize].load(Ordering::Acquire))
            }
            MsixVector::LinkChange => Ok(self.link_pending.load(Ordering::Acquire)),
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                Err(Rtl8126Error::InvalidMsixVector { vector: q })
            }
        }
    }

    /// Current monotonic wake epoch observed by an async consumer before parking.
    #[must_use]
    pub fn wake_epoch(&self) -> u64 {
        self.wake_epoch.load(Ordering::Acquire)
    }

    /// Returns `true` if at least one unmasked interrupt fired since `seen_epoch`.
    #[must_use]
    pub fn has_wakeup_since(&self, seen_epoch: u64) -> bool {
        self.wake_epoch.load(Ordering::Acquire) != seen_epoch
    }

    /// Raises `vec`, increments its event counter, sets pending, and bumps
    /// `wake_epoch` if unmasked. Returns `true` when the consumer should wake.
    pub fn raise(&self, vec: MsixVector) -> Result<bool, Rtl8126Error> {
        let should_wake = match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                self.tx_events[idx].fetch_add(1, Ordering::AcqRel);
                self.tx_pending[idx].store(true, Ordering::Release);
                !self.tx_masked[idx].load(Ordering::Acquire)
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                self.rx_events[idx].fetch_add(1, Ordering::AcqRel);
                self.rx_pending[idx].store(true, Ordering::Release);
                !self.rx_masked[idx].load(Ordering::Acquire)
            }
            MsixVector::LinkChange => {
                self.link_events.fetch_add(1, Ordering::AcqRel);
                self.link_pending.store(true, Ordering::Release);
                !self.link_masked.load(Ordering::Acquire)
            }
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        };
        if should_wake {
            self.wake_epoch.fetch_add(1, Ordering::AcqRel);
        }
        Ok(should_wake)
    }

    /// Drains all coalesced events recorded for `vec` and clears its pending flag.
    pub fn drain(&self, vec: MsixVector) -> Result<u64, Rtl8126Error> {
        let (pending, events, drained) = match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                (
                    &self.tx_pending[idx],
                    &self.tx_events[idx],
                    &self.tx_drained[idx],
                )
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                (
                    &self.rx_pending[idx],
                    &self.rx_events[idx],
                    &self.rx_drained[idx],
                )
            }
            MsixVector::LinkChange => (&self.link_pending, &self.link_events, &self.link_drained),
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        };
        pending.store(false, Ordering::Release);
        let total = events.load(Ordering::Acquire);
        // Use monotonic fetch_max so concurrent drain() callers never regress
        // the drained watermark and double-count events (CWE-362).
        let prev = drained.fetch_max(total, Ordering::AcqRel);
        Ok(total.saturating_sub(prev))
    }

    /// Drains all queues and link-change events and returns aggregated counts.
    #[must_use]
    pub fn drain_all(&self) -> DrainStats {
        let mut stats = DrainStats {
            tx_events: 0,
            rx_events: 0,
            link_events: 0,
        };
        let mut q = 0usize;
        while q < Q {
            if let Ok(n) = self.drain(MsixVector::TxQueue(q as u8)) {
                stats.tx_events = stats.tx_events.saturating_add(n);
            }
            if let Ok(n) = self.drain(MsixVector::RxQueue(q as u8)) {
                stats.rx_events = stats.rx_events.saturating_add(n);
            }
            q += 1;
        }
        if let Ok(n) = self.drain(MsixVector::LinkChange) {
            stats.link_events = n;
        }
        stats
    }

    /// Returns `true` when `events >= drained` and any undrained delta implies
    /// `pending` is still asserted.
    pub fn conservation_holds(&self, vec: MsixVector) -> Result<bool, Rtl8126Error> {
        let (pending, events, drained) = match vec {
            MsixVector::TxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                (
                    self.tx_pending[idx].load(Ordering::Acquire),
                    self.tx_events[idx].load(Ordering::Acquire),
                    self.tx_drained[idx].load(Ordering::Acquire),
                )
            }
            MsixVector::RxQueue(q) if (q as usize) < Q => {
                let idx = q as usize;
                (
                    self.rx_pending[idx].load(Ordering::Acquire),
                    self.rx_events[idx].load(Ordering::Acquire),
                    self.rx_drained[idx].load(Ordering::Acquire),
                )
            }
            MsixVector::LinkChange => (
                self.link_pending.load(Ordering::Acquire),
                self.link_events.load(Ordering::Acquire),
                self.link_drained.load(Ordering::Acquire),
            ),
            MsixVector::TxQueue(q) | MsixVector::RxQueue(q) => {
                return Err(Rtl8126Error::InvalidMsixVector { vector: q });
            }
        };
        Ok(events >= drained && (events == drained || pending))
    }
}
