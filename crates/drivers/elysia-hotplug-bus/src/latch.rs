//! Lock-free single-word epoch-tagged bus hotplug & IOMMU revocation latch
//! (`DAB-1429`, `M23.2`).
//!
//! Packs [`HotplugLatchState`] (`bits 0..=2`) and a monotonic 61-bit generation
//! `epoch` (`bits 3..=63`) in one `AtomicU64` so concurrent hotplug IRQ and
//! DMA teardown paths never observe torn `(state, epoch)` pairs and buffer
//! reuse cannot race ahead of IOMMU invalidation completion.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state stored inside [`AtomicBusHotplugLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HotplugLatchState {
    /// Slot idle / empty with no active DMA mappings.
    Empty = 0,
    /// Device online and holding active DMA mappings.
    Online = 1,
    /// Graceful eject drain in progress.
    Draining = 2,
    /// Surprise removal or power fault latched (absorbing until revoke begins).
    SurpriseLost = 3,
    /// IOMMU invalidation fence in flight.
    Revoking = 4,
    /// IOMMU invalidation fence acknowledged; buffers safe to reclaim.
    Reclaimable = 5,
}

impl HotplugLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Online,
            2 => Self::Draining,
            3 => Self::SurpriseLost,
            4 => Self::Revoking,
            5 => Self::Reclaimable,
            _ => Self::Empty,
        }
    }
}

/// Errors returned by [`AtomicBusHotplugLatch`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugLatchError {
    /// Transition disallowed in current state.
    InvalidTransition,
    /// Supplied epoch token does not match current generation.
    EpochMismatch,
    /// Generation counter reached [`MAX_EPOCH`].
    EpochExhausted,
}

/// Bitmask covering the 3-bit [`HotplugLatchState`] field.
pub const STATE_MASK: u64 = 0x7;
/// Bit shift locating the 61-bit monotonic epoch field.
pub const EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit epoch value.
pub const MAX_EPOCH: u64 = (1u64 << 61) - 1;

/// Packs `(state, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_hotplug_word(state: HotplugLatchState, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | (state as u64)
}

/// Unpacks a single atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_hotplug_word(word: u64) -> (HotplugLatchState, u64) {
    (
        HotplugLatchState::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Single-word lock-free bus hotplug & IOMMU revocation latch.
pub struct AtomicBusHotplugLatch {
    word: AtomicU64,
}

impl Default for AtomicBusHotplugLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicBusHotplugLatch {
    /// Creates an empty latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(HotplugLatchState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (HotplugLatchState, u64) {
        unpack_hotplug_word(self.word.load(Ordering::Acquire))
    }

    /// Brings an empty slot online (`Empty -> Online`) with a fresh epoch.
    pub fn mark_online(&self) -> Result<u64, HotplugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_hotplug_word(cur);
            if st != HotplugLatchState::Empty {
                return Err(HotplugLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(HotplugLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_hotplug_word(HotplugLatchState::Online, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Starts graceful drain (`Online -> Draining`) only if `expected_epoch` matches.
    pub fn begin_drain(&self, expected_epoch: u64) -> Result<(), HotplugLatchError> {
        if expected_epoch > MAX_EPOCH {
            return Err(HotplugLatchError::EpochMismatch);
        }
        let cur = pack_hotplug_word(HotplugLatchState::Online, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack_hotplug_word(HotplugLatchState::Draining, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack_hotplug_word(obs);
                if ep != expected_epoch {
                    Err(HotplugLatchError::EpochMismatch)
                } else {
                    Err(HotplugLatchError::InvalidTransition)
                }
            }
        }
    }

    /// Latches surprise removal from `Online | Draining` with an epoch bump.
    pub fn trip_surprise_remove(&self) -> Result<u64, HotplugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_hotplug_word(cur);
            if !matches!(st, HotplugLatchState::Online | HotplugLatchState::Draining) {
                return Err(HotplugLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(HotplugLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_hotplug_word(HotplugLatchState::SurpriseLost, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Begins IOMMU invalidation (`Draining | SurpriseLost -> Revoking`) with an epoch bump.
    pub fn begin_revoke(&self) -> Result<u64, HotplugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_hotplug_word(cur);
            if !matches!(
                st,
                HotplugLatchState::Draining | HotplugLatchState::SurpriseLost
            ) {
                return Err(HotplugLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(HotplugLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_hotplug_word(HotplugLatchState::Revoking, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Acknowledges IOMMU invalidation completion (`Revoking -> Reclaimable`).
    pub fn ack_revoke(&self, expected_epoch: u64) -> Result<u64, HotplugLatchError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(HotplugLatchError::EpochMismatch);
        }
        let cur = pack_hotplug_word(HotplugLatchState::Revoking, expected_epoch);
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_hotplug_word(HotplugLatchState::Reclaimable, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack_hotplug_word(obs);
                if ep != expected_epoch {
                    Err(HotplugLatchError::EpochMismatch)
                } else {
                    Err(HotplugLatchError::InvalidTransition)
                }
            }
        }
    }

    /// Completes buffer reclamation (`Reclaimable -> Empty`).
    pub fn finish_reclaim(&self, expected_epoch: u64) -> Result<u64, HotplugLatchError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(HotplugLatchError::EpochMismatch);
        }
        let cur = pack_hotplug_word(HotplugLatchState::Reclaimable, expected_epoch);
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_hotplug_word(HotplugLatchState::Empty, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack_hotplug_word(obs);
                if ep != expected_epoch {
                    Err(HotplugLatchError::EpochMismatch)
                } else {
                    Err(HotplugLatchError::InvalidTransition)
                }
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn hotplug_latch_surprise_and_revoke_fencing() {
        let latch = AtomicBusHotplugLatch::new();
        let e1 = latch.mark_online().unwrap();
        let e2 = latch.trip_surprise_remove().unwrap();
        assert_eq!(latch.begin_drain(e1), Err(HotplugLatchError::EpochMismatch));
        let e3 = latch.begin_revoke().unwrap();
        assert_eq!(latch.ack_revoke(e2), Err(HotplugLatchError::EpochMismatch));
        let e4 = latch.ack_revoke(e3).unwrap();
        let e5 = latch.finish_reclaim(e4).unwrap();
        assert_eq!(latch.snapshot(), (HotplugLatchState::Empty, e5));
    }
}
