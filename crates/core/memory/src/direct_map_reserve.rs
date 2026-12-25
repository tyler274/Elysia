//! Dynamic map-entry reserve and early non-random boot allocation accounting
//! (`DAB-298`).
//!
//! Replaces reliance on a static direct physical map with:
//! 1. [`DynamicMapReserve`]: a `#![forbid(unsafe_code)]`, lock-free atomic pool
//!    of transient mapping slots enforcing 4 KiB alignment, strict `W^X`
//!    permissions, and explicit release-before-reuse teardown.
//! 2. [`EarlyBootAllocLedger`]: deterministic accounting for pre-heap,
//!    non-random early boot allocations with a one-way finalization latch that
//!    prevents unrandomized boot allocations after cutover to randomized KVA.

#![forbid(unsafe_code)]

use crate::PAGE_SIZE;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Permission bit: readable mapping.
pub const MAP_PERM_READ: u8 = 1 << 0;
/// Permission bit: writable mapping.
pub const MAP_PERM_WRITE: u8 = 1 << 1;
/// Permission bit: executable mapping.
pub const MAP_PERM_EXEC: u8 = 1 << 2;

// Low two bits of `ReserveSlot::state_gen` encode lifecycle state; upper 62
// bits carry a monotonically increasing non-zero generation tag so concurrent
// `release()` and `reserve_and_map()` calls cannot race on separate atomics.
const STATE_MASK: u64 = 0b11;
const SLOT_FREE: u64 = 0;
const SLOT_RESERVED: u64 = 1;
const SLOT_MAPPED: u64 = 2;
const GEN_SHIFT: u32 = 2;
const GEN_MAX: u64 = u64::MAX >> GEN_SHIFT;

#[inline]
const fn pack_state_gen(generation: u64, state: u64) -> u64 {
    (generation << GEN_SHIFT) | state
}

#[inline]
const fn next_generation(generation: u64) -> u64 {
    if generation >= GEN_MAX {
        1
    } else {
        generation + 1
    }
}

/// Handle referencing one active dynamic map-entry reserve slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapSlotHandle {
    /// Zero-based slot index (`< N`).
    pub index: usize,
    /// Generation counter preventing stale double-release reuse bugs.
    pub generation: u64,
}

/// Errors returned by [`DynamicMapReserve`] and [`EarlyBootAllocLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveError {
    /// All dynamic map slots are currently occupied.
    Exhausted,
    /// Physical address is zero or not 4 KiB page-aligned.
    UnalignedOrZeroPa,
    /// Mapping permissions violate `W^X` (writable + executable) or contain unknown bits.
    InvalidPermissions,
    /// Slot handle index or generation does not match an active mapping.
    InvalidHandle,
    /// Alignment parameter is zero or not a power of two.
    InvalidAlignment,
    /// Allocation size is zero or arithmetic overflowed `u64`.
    Overflow,
    /// Requested early boot allocation exceeds remaining budget.
    BudgetExceeded,
    /// Early boot allocation attempted after finalization cutover.
    EarlyBootFinalized,
}

/// Validates dynamic map-slot permission flags (non-empty, known bits, strict `W^X`).
#[must_use]
pub const fn map_perms_valid(perms: u8) -> bool {
    let allowed = MAP_PERM_READ | MAP_PERM_WRITE | MAP_PERM_EXEC;
    if perms == 0 || (perms & !allowed) != 0 {
        return false;
    }
    let wx = MAP_PERM_WRITE | MAP_PERM_EXEC;
    (perms & wx) != wx
}

struct ReserveSlot {
    state_gen: AtomicU64,
    pa: AtomicU64,
    perms: AtomicU8,
}

impl ReserveSlot {
    #[cfg(not(all(test, loom)))]
    const fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_state_gen(1, SLOT_FREE)),
            pa: AtomicU64::new(0),
            perms: AtomicU8::new(0),
        }
    }

    #[cfg(all(test, loom))]
    fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_state_gen(1, SLOT_FREE)),
            pa: AtomicU64::new(0),
            perms: AtomicU8::new(0),
        }
    }
}

/// Fixed-capacity, lock-free dynamic map-entry reserve (`N` transient slots).
pub struct DynamicMapReserve<const N: usize> {
    slots: [ReserveSlot; N],
}

impl<const N: usize> DynamicMapReserve<N> {
    /// Creates an empty reserve of `N` free slots (`const` outside Loom test builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { ReserveSlot::new() }; N],
        }
    }

    /// Creates an empty reserve of `N` free slots under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| ReserveSlot::new()),
        }
    }

    /// Total configured slot capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Snapshot count of currently active (`RESERVED` or `MAPPED`) slots.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let mut count = 0usize;
        for slot in &self.slots {
            if (slot.state_gen.load(Ordering::Acquire) & STATE_MASK) != SLOT_FREE {
                count += 1;
            }
        }
        count
    }

    /// Reserves and binds one free slot to page-aligned `pa` with `W^X`-checked `perms`.
    pub fn reserve_and_map(&self, pa: u64, perms: u8) -> Result<MapSlotHandle, ReserveError> {
        let mask = (PAGE_SIZE as u64) - 1;
        if pa == 0 || (pa & mask) != 0 {
            return Err(ReserveError::UnalignedOrZeroPa);
        }
        if !map_perms_valid(perms) {
            return Err(ReserveError::InvalidPermissions);
        }
        for (index, slot) in self.slots.iter().enumerate() {
            let observed = slot.state_gen.load(Ordering::Acquire);
            if (observed & STATE_MASK) != SLOT_FREE {
                continue;
            }
            let generation = observed >> GEN_SHIFT;
            let reserved = pack_state_gen(generation, SLOT_RESERVED);
            if slot
                .state_gen
                .compare_exchange(observed, reserved, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.pa.store(pa, Ordering::Release);
                slot.perms.store(perms, Ordering::Release);
                slot.state_gen
                    .store(pack_state_gen(generation, SLOT_MAPPED), Ordering::Release);
                return Ok(MapSlotHandle { index, generation });
            }
        }
        Err(ReserveError::Exhausted)
    }

    /// Reads the physical address bound to an active `handle`.
    pub fn mapped_pa(&self, handle: MapSlotHandle) -> Result<u64, ReserveError> {
        let slot = self
            .slots
            .get(handle.index)
            .ok_or(ReserveError::InvalidHandle)?;
        let expected = pack_state_gen(handle.generation, SLOT_MAPPED);
        if slot.state_gen.load(Ordering::Acquire) != expected {
            return Err(ReserveError::InvalidHandle);
        }
        let pa = slot.pa.load(Ordering::Acquire);
        if slot.state_gen.load(Ordering::Acquire) != expected {
            return Err(ReserveError::InvalidHandle);
        }
        Ok(pa)
    }

    /// Revokes `handle`, scrubs its metadata, increments its generation, and frees the slot.
    pub fn release(&self, handle: MapSlotHandle) -> Result<u64, ReserveError> {
        let slot = self
            .slots
            .get(handle.index)
            .ok_or(ReserveError::InvalidHandle)?;
        let expected = pack_state_gen(handle.generation, SLOT_MAPPED);
        let draining = pack_state_gen(handle.generation, SLOT_RESERVED);
        if slot
            .state_gen
            .compare_exchange(expected, draining, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ReserveError::InvalidHandle);
        }
        let pa = slot.pa.swap(0, Ordering::AcqRel);
        slot.perms.store(0, Ordering::Release);
        slot.state_gen.store(
            pack_state_gen(next_generation(handle.generation), SLOT_FREE),
            Ordering::Release,
        );
        Ok(pa)
    }
}

impl<const N: usize> Default for DynamicMapReserve<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary snapshot of early non-random boot allocation accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyBootSummary {
    /// Total bytes accounted to early non-random boot allocations.
    pub allocated_bytes: u64,
    /// Remaining budget bytes (`total_budget - allocated_bytes`).
    pub remaining_bytes: u64,
    /// Number of recorded early boot allocations.
    pub entry_count: u64,
    /// Whether early non-random allocation has been permanently closed.
    pub finalized: bool,
}

/// Deterministic accounting ledger for pre-heap, non-random early boot allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyBootAllocLedger {
    total_budget: u64,
    allocated_bytes: u64,
    entry_count: u64,
    finalized: bool,
}

impl EarlyBootAllocLedger {
    /// Creates a new ledger with a fixed byte budget.
    #[must_use]
    pub const fn new(total_budget: u64) -> Self {
        Self {
            total_budget,
            allocated_bytes: 0,
            entry_count: 0,
            finalized: false,
        }
    }

    /// Accounts one aligned early non-random boot allocation, failing closed after
    /// finalization or on alignment/overflow/budget violations.
    pub const fn record_alloc(&mut self, bytes: u64, align: u64) -> Result<u64, ReserveError> {
        if self.finalized {
            return Err(ReserveError::EarlyBootFinalized);
        }
        if align == 0 || !align.is_power_of_two() {
            return Err(ReserveError::InvalidAlignment);
        }
        if bytes == 0 {
            return Err(ReserveError::Overflow);
        }
        let mask = align - 1;
        let aligned_start = match self.allocated_bytes.checked_add(mask) {
            Some(v) => v & !mask,
            None => return Err(ReserveError::Overflow),
        };
        let next_end = match aligned_start.checked_add(bytes) {
            Some(v) => v,
            None => return Err(ReserveError::Overflow),
        };
        if next_end > self.total_budget {
            return Err(ReserveError::BudgetExceeded);
        }
        self.allocated_bytes = next_end;
        self.entry_count = self.entry_count.saturating_add(1);
        Ok(aligned_start)
    }

    /// Permanently closes early non-random allocations upon randomized KVA cutover.
    pub const fn finalize(&mut self) {
        self.finalized = true;
    }

    /// Returns the current accounting snapshot.
    #[must_use]
    pub const fn summary(&self) -> EarlyBootSummary {
        EarlyBootSummary {
            allocated_bytes: self.allocated_bytes,
            remaining_bytes: self.total_budget - self.allocated_bytes,
            entry_count: self.entry_count,
            finalized: self.finalized,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn dynamic_reserve_enforces_wx_alignment_generation_and_reuse() {
        let reserve: DynamicMapReserve<2> = DynamicMapReserve::new();
        assert_eq!(
            reserve.reserve_and_map(0, MAP_PERM_READ),
            Err(ReserveError::UnalignedOrZeroPa)
        );
        assert_eq!(
            reserve.reserve_and_map(4097, MAP_PERM_READ),
            Err(ReserveError::UnalignedOrZeroPa)
        );
        assert_eq!(
            reserve.reserve_and_map(4096, MAP_PERM_READ | MAP_PERM_WRITE | MAP_PERM_EXEC),
            Err(ReserveError::InvalidPermissions)
        );
        let h0 = reserve
            .reserve_and_map(0x1000, MAP_PERM_READ | MAP_PERM_WRITE)
            .expect("slot 0");
        let h1 = reserve
            .reserve_and_map(0x2000, MAP_PERM_READ | MAP_PERM_EXEC)
            .expect("slot 1");
        assert_eq!(reserve.active_count(), 2);
        assert_eq!(
            reserve.reserve_and_map(0x3000, MAP_PERM_READ),
            Err(ReserveError::Exhausted)
        );
        assert_eq!(reserve.mapped_pa(h0), Ok(0x1000));
        assert_eq!(reserve.release(h0), Ok(0x1000));
        assert_eq!(reserve.release(h0), Err(ReserveError::InvalidHandle));
        assert_eq!(reserve.active_count(), 1);
        let h2 = reserve
            .reserve_and_map(0x4000, MAP_PERM_READ)
            .expect("reused slot 0");
        assert_ne!(h2.generation, h0.generation);
        assert_eq!(reserve.release(h1), Ok(0x2000));
        assert_eq!(reserve.release(h2), Ok(0x4000));
        assert_eq!(reserve.active_count(), 0);
    }

    #[test]
    fn early_boot_ledger_conserves_budget_and_locks_on_finalize() {
        let mut ledger = EarlyBootAllocLedger::new(16 * 1024);
        assert_eq!(ledger.record_alloc(128, 16), Ok(0));
        assert_eq!(ledger.record_alloc(4096, 4096), Ok(4096));
        let snap = ledger.summary();
        assert_eq!(snap.allocated_bytes, 8192);
        assert_eq!(snap.remaining_bytes, 8192);
        assert_eq!(snap.entry_count, 2);
        assert!(!snap.finalized);
        assert_eq!(
            ledger.record_alloc(12 * 1024, 4096),
            Err(ReserveError::BudgetExceeded)
        );
        ledger.finalize();
        assert_eq!(
            ledger.record_alloc(64, 64),
            Err(ReserveError::EarlyBootFinalized)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_map_perms_rejects_wx() {
        let p: u8 = kani::any();
        if map_perms_valid(p) {
            assert!(p != 0);
            assert!((p & (MAP_PERM_WRITE | MAP_PERM_EXEC)) != (MAP_PERM_WRITE | MAP_PERM_EXEC));
            assert!((p & !(MAP_PERM_READ | MAP_PERM_WRITE | MAP_PERM_EXEC)) == 0);
        }
    }

    #[kani::proof]
    fn kani_early_alloc_conserves_budget_and_blocks_post_finalize() {
        let budget: u64 = kani::any();
        let bytes: u64 = kani::any();
        let align_shift: u32 = kani::any::<u32>() & 15;
        let align: u64 = 1u64 << align_shift;
        let mut ledger = EarlyBootAllocLedger::new(budget);
        if let Ok(offset) = ledger.record_alloc(bytes, align) {
            let s = ledger.summary();
            assert_eq!(s.allocated_bytes + s.remaining_bytes, budget);
            assert!(offset % align == 0);
            assert_eq!(s.allocated_bytes, offset + bytes);
        }
        ledger.finalize();
        assert_eq!(
            ledger.record_alloc(bytes, align),
            Err(ReserveError::EarlyBootFinalized)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_dynamic_map_reserve_no_double_alloc() {
        loom::model(|| {
            let reserve = Arc::new(DynamicMapReserve::<1>::new());
            let r1 = Arc::clone(&reserve);
            let t1 = thread::spawn(move || r1.reserve_and_map(0x1000, MAP_PERM_READ));
            let r2 = Arc::clone(&reserve);
            let t2 = thread::spawn(move || r2.reserve_and_map(0x2000, MAP_PERM_READ));

            let res1 = t1.join().unwrap();
            let res2 = t2.join().unwrap();
            assert_ne!(res1.is_ok(), res2.is_ok());
            assert_eq!(reserve.active_count(), 1);

            let winner = res1.or(res2).unwrap();
            assert!(reserve.release(winner).is_ok());
            assert_eq!(reserve.active_count(), 0);
        });
    }

    #[test]
    fn loom_dynamic_map_reserve_no_double_release() {
        loom::model(|| {
            let reserve = Arc::new(DynamicMapReserve::<1>::new());
            let h = reserve.reserve_and_map(0x1000, MAP_PERM_READ).unwrap();

            let r1 = Arc::clone(&reserve);
            let t1 = thread::spawn(move || r1.release(h));
            let r2 = Arc::clone(&reserve);
            let t2 = thread::spawn(move || r2.release(h));

            let res1 = t1.join().unwrap();
            let res2 = t2.join().unwrap();
            assert_ne!(res1.is_ok(), res2.is_ok());
            assert_eq!(res1.or(res2), Ok(0x1000));
            assert_eq!(reserve.active_count(), 0);
        });
    }
}
