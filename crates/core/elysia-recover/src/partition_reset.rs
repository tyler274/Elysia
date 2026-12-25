//! Deterministic cold partition reset orchestrator for `DAB-232`.
//!
//! Coordinates `VMA_CHECKPOINT_COW` rollback ([`CowVmaRegion::rollback`]) with
//! partition FD table teardown, futex waiter bucket clearing, address-space
//! mapping reset, and a monotonic generation epoch so stale handles and waiter
//! tokens from a prior partition incarnation are unconditionally rejected.
//!
//! Pure-safe `#![no_std]` implementation; uses `loom::sync::atomic` only under
//! `#[cfg(all(test, loom))]`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use core::fmt;

use crate::abi::ELYSIA_RECOVER_RESTART_COLD;
use crate::cow::{CowError, CowVmaRegion};

/// Initial generation epoch assigned to a newly created partition.
pub const PARTITION_EPOCH_INITIAL: u64 = 1;

/// Maximum representable partition generation epoch (fails closed on overflow).
pub const MAX_RESET_GENERATION: u64 = u64::MAX;

/// Lifecycle phase of a [`ColdPartitionReset`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionPhase {
    /// Partition is running normally and serving requests.
    Running,
    /// Partition is quiescing before cold reset teardown.
    Quiescing,
    /// Cold reset is actively executing (re-entry rejected).
    Resetting,
    /// Cold reset completed; caller must explicitly resume.
    Ready,
}

/// Errors returned by [`ColdPartitionReset`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdResetError {
    /// Operation is invalid in the current [`PartitionPhase`].
    InvalidPhase,
    /// Slot index is out of bounds for the configured table capacity.
    SlotOutOfBounds,
    /// A pinned kernel FD prevented cold reset when `force_reclaim_pinned` is `false`.
    PinnedFdLeaked {
        /// Numeric descriptor of the pinned FD blocking teardown.
        fd: u32,
    },
    /// Monotonic generation epoch reached [`MAX_RESET_GENERATION`].
    EpochExhausted,
    /// Underlying `VMA_CHECKPOINT_COW` rollback failed.
    CowFailure(CowError),
}

impl fmt::Display for ColdResetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhase => f.write_str("invalid partition reset phase"),
            Self::SlotOutOfBounds => f.write_str("partition resource slot out of bounds"),
            Self::PinnedFdLeaked { fd } => write!(f, "pinned kernel fd {fd} blocks cold reset"),
            Self::EpochExhausted => f.write_str("partition generation epoch exhausted"),
            Self::CowFailure(err) => write!(f, "CoW rollback failed during cold reset: {err}"),
        }
    }
}

/// Per-partition file descriptor entry tracked for cold reset teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdResetEntry {
    /// Numeric file descriptor inside the partition.
    pub fd: u32,
    /// Whether the FD is pinned by an in-flight kernel operation.
    pub pinned_kernel: bool,
    /// Whether the FD is marked for automatic close on reset.
    pub close_on_reset: bool,
}

/// Per-partition futex waiter bucket tracked for cold reset teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FutexBucketState {
    /// Opaque futex key identifying the wait queue.
    pub key: u64,
    /// Number of blocked waiters queued on this bucket.
    pub waiters: u32,
    /// Partition generation epoch that registered this waiter bucket.
    pub generation: u64,
}

/// Summary returned after a successful [`ColdPartitionReset::reset_cold`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdResetReport {
    /// Partition generation epoch prior to reset.
    pub previous_epoch: u64,
    /// New strictly greater partition generation epoch after reset.
    pub new_epoch: u64,
    /// Number of unique `VMA_CHECKPOINT_COW` pages restored via rollback.
    pub restored_cow_pages: usize,
    /// Number of non-pinned file descriptors closed during teardown.
    pub closed_fds: usize,
    /// Number of pinned kernel file descriptors force-reclaimed.
    pub forced_pinned_fds: usize,
    /// Total futex waiters woken and detached.
    pub woken_futex_waiters: u64,
    /// Number of futex waiter buckets cleared.
    pub cleared_futex_buckets: usize,
    /// Number of address-space mapped pages dropped.
    pub cleared_mappings: usize,
    /// ABI return code (`ELYSIA_RECOVER_RESTART_COLD`).
    pub return_code: i64,
}

/// Cold partition address-space, FD, and futex reset controller.
pub struct ColdPartitionReset<const FDS: usize, const FUTEXES: usize> {
    epoch: AtomicU64,
    phase: PartitionPhase,
    mapped_pages: usize,
    fds: [Option<FdResetEntry>; FDS],
    futexes: [Option<FutexBucketState>; FUTEXES],
}

impl<const FDS: usize, const FUTEXES: usize> ColdPartitionReset<FDS, FUTEXES> {
    /// Creates a new partition reset tracker starting at [`PARTITION_EPOCH_INITIAL`].
    #[must_use]
    pub fn new(mapped_pages: usize) -> Self {
        Self::with_epoch(mapped_pages, PARTITION_EPOCH_INITIAL)
    }

    /// Creates a new partition reset tracker starting at a caller-chosen epoch.
    #[must_use]
    pub fn with_epoch(mapped_pages: usize, initial_epoch: u64) -> Self {
        Self {
            epoch: AtomicU64::new(initial_epoch),
            phase: PartitionPhase::Running,
            mapped_pages,
            fds: [None; FDS],
            futexes: [None; FUTEXES],
        }
    }

    /// Returns the current monotonic partition generation epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> PartitionPhase {
        self.phase
    }

    /// Returns the count of currently tracked address-space mapped pages.
    #[must_use]
    pub const fn mapped_pages(&self) -> usize {
        self.mapped_pages
    }

    /// Returns the number of currently occupied FD slots.
    #[must_use]
    pub fn active_fd_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < FDS {
            if self.fds[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns the number of currently occupied futex waiter buckets.
    #[must_use]
    pub fn active_futex_bucket_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < FUTEXES {
            if self.futexes[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` if `handle_epoch` does not match the active partition epoch.
    #[must_use]
    pub fn is_stale_handle(&self, handle_epoch: u64) -> bool {
        handle_epoch != self.epoch()
    }

    /// Records an FD entry in `slot` while the partition is running.
    ///
    /// Rejects overwriting an existing pinned kernel FD so callers cannot
    /// bypass [`ColdResetError::PinnedFdLeaked`] checks (`CWE-459`).
    pub fn register_fd(&mut self, slot: usize, entry: FdResetEntry) -> Result<(), ColdResetError> {
        if self.phase != PartitionPhase::Running {
            return Err(ColdResetError::InvalidPhase);
        }
        if slot >= FDS {
            return Err(ColdResetError::SlotOutOfBounds);
        }
        if let Some(existing) = self.fds[slot]
            && existing.pinned_kernel
        {
            return Err(ColdResetError::PinnedFdLeaked { fd: existing.fd });
        }
        self.fds[slot] = Some(entry);
        Ok(())
    }

    /// Records a futex waiter bucket in `slot`, stamped with the active epoch.
    pub fn register_futex(
        &mut self,
        slot: usize,
        key: u64,
        waiters: u32,
    ) -> Result<(), ColdResetError> {
        if self.phase != PartitionPhase::Running {
            return Err(ColdResetError::InvalidPhase);
        }
        if slot >= FUTEXES {
            return Err(ColdResetError::SlotOutOfBounds);
        }
        let generation = self.epoch();
        self.futexes[slot] = Some(FutexBucketState {
            key,
            waiters,
            generation,
        });
        Ok(())
    }

    /// Transitions the partition from [`PartitionPhase::Running`] to
    /// [`PartitionPhase::Quiescing`].
    pub fn begin_quiesce(&mut self) -> Result<(), ColdResetError> {
        if self.phase != PartitionPhase::Running {
            return Err(ColdResetError::InvalidPhase);
        }
        self.phase = PartitionPhase::Quiescing;
        Ok(())
    }

    /// Executes an atomic cold partition reset.
    ///
    /// Pre-flight checks run before any mutation:
    /// - Rejects invalid phases (`Resetting` / `Ready`).
    /// - Rejects epoch overflow (`MAX_RESET_GENERATION`).
    /// - Rejects pinned kernel FDs when `force_reclaim_pinned` is `false`.
    ///
    /// On success, rolls back any active `VMA_CHECKPOINT_COW` scope, closes all
    /// FDs, wakes and clears all futex buckets, zeroes tracked mappings, bumps
    /// the generation epoch monotonically via `compare_exchange`, and enters
    /// [`PartitionPhase::Ready`].
    pub fn reset_cold(
        &mut self,
        cow: &mut CowVmaRegion,
        force_reclaim_pinned: bool,
    ) -> Result<ColdResetReport, ColdResetError> {
        if !matches!(
            self.phase,
            PartitionPhase::Running | PartitionPhase::Quiescing
        ) {
            return Err(ColdResetError::InvalidPhase);
        }

        let previous_epoch = self.epoch.load(Ordering::Acquire);
        let new_epoch = previous_epoch
            .checked_add(1)
            .ok_or(ColdResetError::EpochExhausted)?;

        if !force_reclaim_pinned {
            let mut i = 0usize;
            while i < FDS {
                if let Some(entry) = self.fds[i]
                    && entry.pinned_kernel
                {
                    return Err(ColdResetError::PinnedFdLeaked { fd: entry.fd });
                }
                i += 1;
            }
        }

        self.phase = PartitionPhase::Resetting;

        let restored_cow_pages = if cow.is_checkpoint_active() {
            match cow.rollback() {
                Ok(stats) => stats.restored_pages,
                Err(err) => {
                    self.phase = PartitionPhase::Quiescing;
                    return Err(ColdResetError::CowFailure(err));
                }
            }
        } else {
            0
        };

        // Advance generation epoch before returning Ready so concurrent readers
        // never observe cleared state under an old handle epoch.
        if self
            .epoch
            .compare_exchange(
                previous_epoch,
                new_epoch,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            self.phase = PartitionPhase::Quiescing;
            return Err(ColdResetError::EpochExhausted);
        }

        let mut closed_fds = 0usize;
        let mut forced_pinned_fds = 0usize;
        let mut i = 0usize;
        while i < FDS {
            if let Some(entry) = self.fds[i].take() {
                if entry.pinned_kernel {
                    forced_pinned_fds += 1;
                } else {
                    closed_fds += 1;
                }
            }
            i += 1;
        }

        let mut woken_futex_waiters = 0u64;
        let mut cleared_futex_buckets = 0usize;
        let mut j = 0usize;
        while j < FUTEXES {
            if let Some(bucket) = self.futexes[j].take() {
                woken_futex_waiters = woken_futex_waiters.saturating_add(u64::from(bucket.waiters));
                cleared_futex_buckets += 1;
            }
            j += 1;
        }

        let cleared_mappings = self.mapped_pages;
        self.mapped_pages = 0;
        self.phase = PartitionPhase::Ready;

        Ok(ColdResetReport {
            previous_epoch,
            new_epoch,
            restored_cow_pages,
            closed_fds,
            forced_pinned_fds,
            woken_futex_waiters,
            cleared_futex_buckets,
            cleared_mappings,
            return_code: ELYSIA_RECOVER_RESTART_COLD,
        })
    }

    /// Transitions a reset partition from [`PartitionPhase::Ready`] back to
    /// [`PartitionPhase::Running`] with fresh `mapped_pages`.
    pub fn resume_after_reset(&mut self, mapped_pages: usize) -> Result<u64, ColdResetError> {
        if self.phase != PartitionPhase::Ready {
            return Err(ColdResetError::InvalidPhase);
        }
        self.mapped_pages = mapped_pages;
        self.phase = PartitionPhase::Running;
        Ok(self.epoch())
    }
}

/// Attempts a single monotonic epoch advance on an atomic generation counter.
///
/// Exposed for concurrent callers and Loom DPOR verification.
#[must_use]
pub fn try_advance_epoch(epoch: &AtomicU64) -> Option<u64> {
    let mut cur = epoch.load(Ordering::Acquire);
    loop {
        let next = cur.checked_add(1)?;
        match epoch.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(observed) => cur = observed,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn cold_reset_rolls_back_cow_and_clears_fds_futexes_and_mappings() {
        let mut cow = CowVmaRegion::new(4096, 2).unwrap();
        let baseline = [0xA5u8; 16];
        cow.write_slice(0, &baseline).unwrap();
        cow.begin_checkpoint(99, 2).unwrap();
        cow.write_slice(0, &[0x5Au8; 16]).unwrap();

        let mut reset: ColdPartitionReset<4, 4> = ColdPartitionReset::new(2);
        let old_epoch = reset.epoch();
        assert_eq!(old_epoch, PARTITION_EPOCH_INITIAL);

        reset
            .register_fd(
                0,
                FdResetEntry {
                    fd: 3,
                    pinned_kernel: false,
                    close_on_reset: true,
                },
            )
            .unwrap();
        reset
            .register_fd(
                1,
                FdResetEntry {
                    fd: 4,
                    pinned_kernel: false,
                    close_on_reset: true,
                },
            )
            .unwrap();
        reset.register_futex(0, 0x1000, 5).unwrap();
        reset.register_futex(2, 0x2000, 3).unwrap();

        reset.begin_quiesce().unwrap();
        let report = reset.reset_cold(&mut cow, false).unwrap();

        assert_eq!(report.previous_epoch, old_epoch);
        assert_eq!(report.new_epoch, old_epoch + 1);
        assert_eq!(report.restored_cow_pages, 1);
        assert_eq!(report.closed_fds, 2);
        assert_eq!(report.forced_pinned_fds, 0);
        assert_eq!(report.woken_futex_waiters, 8);
        assert_eq!(report.cleared_futex_buckets, 2);
        assert_eq!(report.cleared_mappings, 2);
        assert_eq!(report.return_code, ELYSIA_RECOVER_RESTART_COLD);

        assert_eq!(reset.active_fd_count(), 0);
        assert_eq!(reset.active_futex_bucket_count(), 0);
        assert_eq!(reset.mapped_pages(), 0);
        assert_eq!(reset.phase(), PartitionPhase::Ready);
        assert!(reset.is_stale_handle(old_epoch));
        assert!(!reset.is_stale_handle(report.new_epoch));

        let mut after = [0u8; 16];
        cow.read_slice(0, &mut after).unwrap();
        assert_eq!(after, baseline);

        // Cannot double-reset before resuming.
        assert_eq!(
            reset.reset_cold(&mut cow, false),
            Err(ColdResetError::InvalidPhase)
        );

        let resumed_epoch = reset.resume_after_reset(4).unwrap();
        assert_eq!(resumed_epoch, report.new_epoch);
        assert_eq!(reset.phase(), PartitionPhase::Running);
        assert_eq!(reset.mapped_pages(), 4);
    }

    #[test]
    fn pinned_fd_fails_closed_without_mutation_unless_forced() {
        let mut cow = CowVmaRegion::new(4096, 1).unwrap();
        cow.write_slice(0, &[1, 2, 3, 4]).unwrap();
        cow.begin_checkpoint(7, 1).unwrap();
        cow.write_slice(0, &[9, 9, 9, 9]).unwrap();

        let mut reset: ColdPartitionReset<2, 2> = ColdPartitionReset::new(1);
        reset
            .register_fd(
                0,
                FdResetEntry {
                    fd: 11,
                    pinned_kernel: true,
                    close_on_reset: true,
                },
            )
            .unwrap();
        reset.register_futex(0, 0x3000, 2).unwrap();

        let err = reset.reset_cold(&mut cow, false).unwrap_err();
        assert_eq!(err, ColdResetError::PinnedFdLeaked { fd: 11 });
        assert_eq!(reset.epoch(), PARTITION_EPOCH_INITIAL);
        assert_eq!(reset.phase(), PartitionPhase::Running);
        assert_eq!(reset.active_fd_count(), 1);
        assert_eq!(reset.active_futex_bucket_count(), 1);
        assert_eq!(reset.mapped_pages(), 1);
        assert!(cow.is_checkpoint_active());

        // CWE-459: overwriting a pinned FD slot must fail closed.
        assert_eq!(
            reset.register_fd(
                0,
                FdResetEntry {
                    fd: 12,
                    pinned_kernel: false,
                    close_on_reset: true,
                },
            ),
            Err(ColdResetError::PinnedFdLeaked { fd: 11 })
        );

        let report = reset.reset_cold(&mut cow, true).unwrap();
        assert_eq!(report.forced_pinned_fds, 1);
        assert_eq!(report.closed_fds, 0);
        assert_eq!(report.restored_cow_pages, 1);
        assert_eq!(report.woken_futex_waiters, 2);

        let mut restored = [0u8; 4];
        cow.read_slice(0, &mut restored).unwrap();
        assert_eq!(restored, [1, 2, 3, 4]);
    }

    #[test]
    fn epoch_exhaustion_fails_closed_without_mutation() {
        let mut cow = CowVmaRegion::new(4096, 1).unwrap();
        let mut reset: ColdPartitionReset<1, 1> =
            ColdPartitionReset::with_epoch(3, MAX_RESET_GENERATION);
        reset
            .register_fd(
                0,
                FdResetEntry {
                    fd: 5,
                    pinned_kernel: false,
                    close_on_reset: true,
                },
            )
            .unwrap();

        assert_eq!(
            reset.reset_cold(&mut cow, true),
            Err(ColdResetError::EpochExhausted)
        );
        assert_eq!(reset.epoch(), MAX_RESET_GENERATION);
        assert_eq!(reset.active_fd_count(), 1);
        assert_eq!(reset.mapped_pages(), 3);
    }

    #[test]
    fn slot_bounds_and_phase_guards_enforced() {
        let mut reset: ColdPartitionReset<1, 1> = ColdPartitionReset::new(0);
        assert_eq!(
            reset.register_fd(
                1,
                FdResetEntry {
                    fd: 1,
                    pinned_kernel: false,
                    close_on_reset: true,
                },
            ),
            Err(ColdResetError::SlotOutOfBounds)
        );
        assert_eq!(
            reset.register_futex(1, 0x10, 1),
            Err(ColdResetError::SlotOutOfBounds)
        );
        assert_eq!(
            reset.resume_after_reset(1),
            Err(ColdResetError::InvalidPhase)
        );
        reset.begin_quiesce().unwrap();
        assert_eq!(reset.begin_quiesce(), Err(ColdResetError::InvalidPhase));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_concurrent_epoch_advance_yields_distinct_monotonic_epochs() {
        loom::model(|| {
            let epoch = Arc::new(AtomicU64::new(PARTITION_EPOCH_INITIAL));
            let e1 = Arc::clone(&epoch);
            let e2 = Arc::clone(&epoch);

            let t1 = thread::spawn(move || try_advance_epoch(&e1));
            let t2 = thread::spawn(move || try_advance_epoch(&e2));

            let r1 = t1.join().unwrap().unwrap();
            let r2 = t2.join().unwrap().unwrap();

            assert_ne!(r1, r2);
            assert!(r1 > PARTITION_EPOCH_INITIAL);
            assert!(r2 > PARTITION_EPOCH_INITIAL);
            assert_eq!(epoch.load(Ordering::Acquire), PARTITION_EPOCH_INITIAL + 2);
        });
    }
}
