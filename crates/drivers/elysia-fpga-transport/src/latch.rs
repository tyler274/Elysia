//! Single-word lock-free discrete FPGA transport & lease latch (`DAB-1434`).
//!
//! Packs `(state: 3 bits, active_leases: 5 bits, epoch: 56 bits)` into one
//! `AtomicU64` so concurrent lease acquisition, PR reconfiguration, and hotplug
//! revocation never observe torn state or reuse a slot before revocation.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state stored inside [`AtomicTransportLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TransportLatchState {
    /// Transport idle with zero active leases.
    Idle = 0,
    /// Transport online and accepting capability leases.
    Online = 1,
    /// Exclusive PR/DFX reconfiguration in progress (leases frozen).
    Reconfiguring = 2,
    /// Draining active leases before preemption or eject.
    Draining = 3,
    /// Transport poisoned or surprise-removed (absorbing until recovery).
    Faulted = 4,
}

impl TransportLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Online,
            2 => Self::Reconfiguring,
            3 => Self::Draining,
            4 => Self::Faulted,
            _ => Self::Idle,
        }
    }
}

/// Errors produced by [`AtomicTransportLatch`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportLatchError {
    /// Operation disallowed in the current latch state.
    InvalidState,
    /// Active lease count is at maximum (`MAX_LEASE_COUNT`).
    LeaseLimitReached,
    /// No active lease exists to release.
    LeaseUnderflow,
    /// Supplied generation epoch does not match current latch epoch.
    EpochMismatch,
    /// Epoch counter reached [`MAX_TRANSPORT_EPOCH`].
    EpochExhausted,
}

/// Bitmask covering the 3-bit [`TransportLatchState`] field.
pub const TRANSPORT_STATE_MASK: u64 = 0x7;
/// Bitmask covering the shifted 5-bit active lease count field.
pub const TRANSPORT_LEASE_MASK: u64 = 0x1F;
/// Bit shift locating the 5-bit active lease count.
pub const TRANSPORT_LEASE_SHIFT: u32 = 3;
/// Bit shift locating the 56-bit monotonic epoch.
pub const TRANSPORT_EPOCH_SHIFT: u32 = 8;
/// Maximum concurrent leases tracked in the latch word.
pub const MAX_LEASE_COUNT: u8 = 31;
/// Maximum representable 56-bit generation epoch.
pub const MAX_TRANSPORT_EPOCH: u64 = (1u64 << 56) - 1;

/// Packs `(state, active_leases, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_transport_word(state: TransportLatchState, active_leases: u8, epoch: u64) -> u64 {
    ((epoch & MAX_TRANSPORT_EPOCH) << TRANSPORT_EPOCH_SHIFT)
        | (((active_leases & (TRANSPORT_LEASE_MASK as u8)) as u64) << TRANSPORT_LEASE_SHIFT)
        | (state as u64)
}

/// Unpacks a single atomic word into `(state, active_leases, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_transport_word(word: u64) -> (TransportLatchState, u8, u64) {
    (
        TransportLatchState::from_bits((word & TRANSPORT_STATE_MASK) as u8),
        ((word >> TRANSPORT_LEASE_SHIFT) & TRANSPORT_LEASE_MASK) as u8,
        word >> TRANSPORT_EPOCH_SHIFT,
    )
}

/// Lock-free single-word transport & lease concurrency guard.
pub struct AtomicTransportLatch {
    word: AtomicU64,
}

impl Default for AtomicTransportLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicTransportLatch {
    /// Creates an idle latch with zero leases at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an idle latch with zero leases at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Loads a coherent `(state, active_leases, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (TransportLatchState, u8, u64) {
        unpack_transport_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Idle -> Online` with a fresh monotonic epoch.
    pub fn bring_online(&self) -> Result<u64, TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if state != TransportLatchState::Idle || leases != 0 {
                return Err(TransportLatchError::InvalidState);
            }
            if epoch >= MAX_TRANSPORT_EPOCH {
                return Err(TransportLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_transport_word(TransportLatchState::Online, 0, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Acquires one capability lease strictly while `Online`.
    pub fn try_acquire_lease(&self) -> Result<u64, TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if state != TransportLatchState::Online {
                return Err(TransportLatchError::InvalidState);
            }
            if leases >= MAX_LEASE_COUNT {
                return Err(TransportLatchError::LeaseLimitReached);
            }
            let next = pack_transport_word(state, leases + 1, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases one capability lease matching `expected_epoch`.
    pub fn release_lease(&self, expected_epoch: u64) -> Result<(), TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if epoch != expected_epoch {
                return Err(TransportLatchError::EpochMismatch);
            }
            if leases == 0 {
                return Err(TransportLatchError::LeaseUnderflow);
            }
            let next = pack_transport_word(state, leases - 1, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Enters exclusive `Reconfiguring` strictly when `Online` with zero active leases.
    pub fn enter_reconfigure(&self) -> Result<u64, TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if state != TransportLatchState::Online || leases != 0 {
                return Err(TransportLatchError::InvalidState);
            }
            let next = pack_transport_word(TransportLatchState::Reconfiguring, 0, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Completes `Reconfiguring -> Online`, advancing epoch monotonically.
    pub fn finish_reconfigure(&self, expected_epoch: u64) -> Result<u64, TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if epoch != expected_epoch {
                return Err(TransportLatchError::EpochMismatch);
            }
            if state != TransportLatchState::Reconfiguring || leases != 0 {
                return Err(TransportLatchError::InvalidState);
            }
            if epoch >= MAX_TRANSPORT_EPOCH {
                return Err(TransportLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_transport_word(TransportLatchState::Online, 0, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Absorbing fault latch: forces `Faulted` regardless of prior state.
    pub fn latch_fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, leases, epoch) = unpack_transport_word(cur);
            let next = pack_transport_word(TransportLatchState::Faulted, leases, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Recovers `Faulted -> Idle` strictly after zero active leases remain.
    pub fn recover_idle(&self) -> Result<u64, TransportLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, leases, epoch) = unpack_transport_word(cur);
            if state != TransportLatchState::Faulted || leases != 0 {
                return Err(TransportLatchError::InvalidState);
            }
            if epoch >= MAX_TRANSPORT_EPOCH {
                return Err(TransportLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_transport_word(TransportLatchState::Idle, 0, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }
}
