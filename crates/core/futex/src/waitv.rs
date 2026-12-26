//! Multi-waiter `futex_waitv` (fsync) batch decoding and wakeup state machine (`DAB-256`).
//!
//! Pure-safe `#![no_std]` implementation supporting DXVK, VKD3D-Proton, and
//! Wine `fsync` multi-wait synchronization over up to [`FUTEX_WAITV_MAX`] entries.

#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU8, Ordering};

use crate::{
    FUTEX_WAITV_MAX, FutexError, validate_futex2_waitv_entry, validate_futex2_waitv_header,
};

/// Atomic multi-waiter lifecycle: armed and waiting for any entry or timeout.
pub const WAITV_ARMED: u8 = 0;
/// Atomic multi-waiter lifecycle: woken by a matching futex key (terminal).
pub const WAITV_WOKEN: u8 = 1;
/// Atomic multi-waiter lifecycle: cancelled due to timeout expiration (terminal).
pub const WAITV_TIMED_OUT: u8 = 2;

/// Linux UAPI `struct futex_waitv` (24 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWaitvEntry {
    /// Expected futex word value.
    pub val: u64,
    /// Userspace futex word address.
    pub uaddr: u64,
    /// `FUTEX2_*` flags word (`FUTEX2_SIZE_U32`, optional `FUTEX2_PRIVATE`).
    pub flags: u32,
    /// Reserved padding (must be `0`).
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<FutexWaitvEntry>() == 24);
    assert!(align_of::<FutexWaitvEntry>() == 8);
};

/// Result of resolving a [`WaitvMultiWaiter`] batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitvOutcome {
    /// Still armed across all entries.
    Pending,
    /// Woken by entry index `idx` (either immediate mismatch or `wake_key`).
    Woken(usize),
    /// Cancelled due to monotonic deadline expiration.
    TimedOut,
}

/// Validates a bounded `futex_waitv` batch (explicit non-zero `max_entries`,
/// header, single-pass per-entry alignment/flags/reserved, and duplicate
/// `(uaddr, private)` rejection).
pub fn validate_waitv_batch_bounded(
    entries: &[FutexWaitvEntry],
    flags: u32,
    max_entries: usize,
) -> Result<usize, FutexError> {
    if max_entries == 0 || max_entries > FUTEX_WAITV_MAX {
        return Err(FutexError::InvalidValue);
    }
    let nr = u32::try_from(entries.len()).map_err(|_| FutexError::InvalidValue)?;
    validate_futex2_waitv_header(nr, flags)?;
    if entries.len() > max_entries {
        return Err(FutexError::InvalidValue);
    }
    let mut seen = [(0u64, false); FUTEX_WAITV_MAX];
    for (i, e) in entries.iter().enumerate() {
        let priv_i = validate_futex2_waitv_entry(e.val, e.uaddr, e.flags, e.reserved)?;
        let mut j = 0usize;
        while j < i {
            if seen[j].0 == e.uaddr && seen[j].1 == priv_i {
                return Err(FutexError::InvalidValue);
            }
            j += 1;
        }
        seen[i] = (e.uaddr, priv_i);
    }
    Ok(entries.len())
}

/// Validates a full `futex_waitv` batch (header, per-entry alignment/flags/reserved,
/// and duplicate `(uaddr, private)` rejection).
pub fn decode_waitv_batch(
    entries: &[FutexWaitvEntry],
    flags: u32,
    max_entries: usize,
) -> Result<usize, FutexError> {
    let cap = max_entries.min(FUTEX_WAITV_MAX);
    validate_waitv_batch_bounded(entries, flags, cap)
}

/// Lock-free terminal latch enforcing mutual exclusion between wakeup and timeout.
#[derive(Debug, Default)]
pub struct AtomicWaitvState {
    state: AtomicU8,
}

impl AtomicWaitvState {
    /// Creates an armed multi-waiter state latch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(WAITV_ARMED),
        }
    }

    /// Reads the current lifecycle constant (`WAITV_*`).
    #[inline]
    #[must_use]
    pub fn load(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Atomically attempts `WAITV_ARMED -> WAITV_WOKEN`. Returns `true` iff this
    /// caller won the wake-vs-timeout race.
    #[inline]
    pub fn try_wake(&self) -> bool {
        self.state
            .compare_exchange(
                WAITV_ARMED,
                WAITV_WOKEN,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Atomically attempts `WAITV_ARMED -> WAITV_TIMED_OUT`. Returns `true` iff
    /// this caller won the wake-vs-timeout race.
    #[inline]
    pub fn try_timeout(&self) -> bool {
        self.state
            .compare_exchange(
                WAITV_ARMED,
                WAITV_TIMED_OUT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArmedSlot {
    uaddr: u64,
    expected_val: u64,
    private: bool,
    active: bool,
}

/// Bounded multi-waiter `futex_waitv` state machine guaranteeing exactly-once
/// wakeup and zero dangling registrations after resolution.
#[derive(Debug)]
pub struct WaitvMultiWaiter<const N: usize> {
    slots: [Option<ArmedSlot>; N],
    len: usize,
    outcome: WaitvOutcome,
    latch: AtomicWaitvState,
}

impl<const N: usize> Default for WaitvMultiWaiter<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WaitvMultiWaiter<N> {
    /// Creates an empty, armed multi-waiter table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
            outcome: WaitvOutcome::Pending,
            latch: AtomicWaitvState::new(),
        }
    }

    /// Returns the number of still-registered waiter slots.
    #[must_use]
    pub fn active_registrations(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, Some(slot) if slot.active))
            .count()
    }

    /// Returns the resolved [`WaitvOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> WaitvOutcome {
        self.outcome
    }

    /// Arms a validated `futex_waitv` entry in this waiter batch.
    pub fn arm(&mut self, entry: FutexWaitvEntry) -> Result<usize, FutexError> {
        if self.latch.load() != WAITV_ARMED || self.len >= N {
            return Err(FutexError::InvalidValue);
        }
        let private =
            validate_futex2_waitv_entry(entry.val, entry.uaddr, entry.flags, entry.reserved)?;
        for s in self.slots.iter().take(self.len).flatten() {
            if s.uaddr == entry.uaddr && s.private == private {
                return Err(FutexError::InvalidValue);
            }
        }
        let idx = self.len;
        self.slots[idx] = Some(ArmedSlot {
            uaddr: entry.uaddr,
            expected_val: entry.val,
            private,
            active: true,
        });
        self.len += 1;
        Ok(idx)
    }

    /// Checks initial observed futex words; if any word already differs from its
    /// expected value, immediately resolves to `Woken(idx)` and clears all slots.
    pub fn evaluate_initial_words(&mut self, observed: &[u64]) -> Result<WaitvOutcome, FutexError> {
        if observed.len() != self.len {
            return Err(FutexError::InvalidValue);
        }
        for (idx, &val) in observed.iter().enumerate() {
            if let Some(slot) = self.slots[idx]
                && val != slot.expected_val
            {
                if self.latch.try_wake() {
                    self.outcome = WaitvOutcome::Woken(idx);
                    self.clear_all();
                }
                return Ok(self.outcome);
            }
        }
        Ok(self.outcome)
    }

    /// Signals a matching `(uaddr, private)` key, waking at most once and clearing
    /// all remaining registrations on resolution.
    pub fn wake_key(&mut self, uaddr: u64, private: bool) -> WaitvOutcome {
        if self.latch.load() != WAITV_ARMED {
            return self.outcome;
        }
        for idx in 0..self.len {
            if let Some(slot) = self.slots[idx]
                && slot.active
                && slot.uaddr == uaddr
                && slot.private == private
            {
                if self.latch.try_wake() {
                    self.outcome = WaitvOutcome::Woken(idx);
                    self.clear_all();
                }
                break;
            }
        }
        self.outcome
    }

    /// Cancels all waiters due to timeout if still armed, clearing every slot.
    pub fn timeout_cancel(&mut self) -> WaitvOutcome {
        if self.latch.try_timeout() {
            self.outcome = WaitvOutcome::TimedOut;
            self.clear_all();
        }
        self.outcome
    }

    fn clear_all(&mut self) {
        for s in self.slots[..self.len].iter_mut().flatten() {
            s.active = false;
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::{FUTEX2_PRIVATE, FUTEX2_SIZE_U32};

    fn entry(uaddr: u64, val: u64, private: bool) -> FutexWaitvEntry {
        FutexWaitvEntry {
            val,
            uaddr,
            flags: FUTEX2_SIZE_U32 | if private { FUTEX2_PRIVATE } else { 0 },
            reserved: 0,
        }
    }

    #[test]
    fn batch_decode_rejects_duplicates_reserved_and_overflow() {
        let ok = [entry(0x1000, 1, true), entry(0x1008, 2, true)];
        assert_eq!(decode_waitv_batch(&ok, 0, 8), Ok(2));

        let dup = [entry(0x1000, 1, true), entry(0x1000, 2, true)];
        assert_eq!(
            decode_waitv_batch(&dup, 0, 8),
            Err(FutexError::InvalidValue)
        );

        // Different private domain is distinct.
        let cross = [entry(0x1000, 1, true), entry(0x1000, 1, false)];
        assert_eq!(decode_waitv_batch(&cross, 0, 8), Ok(2));

        assert_eq!(decode_waitv_batch(&ok, 0, 1), Err(FutexError::InvalidValue));

        let mut bad_res = ok;
        bad_res[1].reserved = 1;
        assert_eq!(
            decode_waitv_batch(&bad_res, 0, 8),
            Err(FutexError::InvalidValue)
        );
        // Bounded helper rejects zero or oversized `max_entries`.
        assert_eq!(
            validate_waitv_batch_bounded(&ok, 0, 0),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_waitv_batch_bounded(&ok, 0, FUTEX_WAITV_MAX + 1),
            Err(FutexError::InvalidValue)
        );
    }

    #[test]
    fn multi_waiter_wakes_once_and_clears_all_slots() {
        let mut w = WaitvMultiWaiter::<4>::new();
        assert_eq!(w.arm(entry(0x1000, 10, true)), Ok(0));
        assert_eq!(w.arm(entry(0x2000, 20, false)), Ok(1));
        assert_eq!(w.active_registrations(), 2);

        assert_eq!(
            w.evaluate_initial_words(&[10, 20]),
            Ok(WaitvOutcome::Pending)
        );
        assert_eq!(w.wake_key(0x2000, false), WaitvOutcome::Woken(1));
        assert_eq!(w.active_registrations(), 0);
        // Subsequent wake or timeout cannot override terminal outcome.
        assert_eq!(w.wake_key(0x1000, true), WaitvOutcome::Woken(1));
        assert_eq!(w.timeout_cancel(), WaitvOutcome::Woken(1));

        let mut w2 = WaitvMultiWaiter::<2>::new();
        w2.arm(entry(0x3000, 5, true)).unwrap();
        assert_eq!(w2.timeout_cancel(), WaitvOutcome::TimedOut);
        assert_eq!(w2.active_registrations(), 0);
        assert_eq!(w2.wake_key(0x3000, true), WaitvOutcome::TimedOut);

        // Immediate mismatch avoids lost wakeup.
        let mut w3 = WaitvMultiWaiter::<2>::new();
        w3.arm(entry(0x4000, 7, true)).unwrap();
        assert_eq!(w3.evaluate_initial_words(&[8]), Ok(WaitvOutcome::Woken(0)));
        assert_eq!(w3.active_registrations(), 0);
    }
}

#[cfg(kani)]
mod waitv_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_waitv_latch_wake_and_timeout_mutually_exclusive() {
        let latch = AtomicWaitvState::new();
        let wake_first: bool = kani::any();
        let (w_ok, t_ok) = if wake_first {
            (latch.try_wake(), latch.try_timeout())
        } else {
            let t = latch.try_timeout();
            (latch.try_wake(), t)
        };
        assert_ne!(w_ok, t_ok);
        let final_state = latch.load();
        assert!(final_state == WAITV_WOKEN || final_state == WAITV_TIMED_OUT);
    }

    #[kani::proof]
    fn kani_waitv_bounded_cap_rejects_invalid() {
        let cap: usize = kani::any();
        let res = validate_waitv_batch_bounded(&[], 0, cap);
        assert!(res.is_err());
    }
}
