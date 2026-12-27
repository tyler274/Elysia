//! Lock-free absorbing loader fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a fatal Mach-O/Darwin loader fault is latched.
pub const DARWIN_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit loader epoch stored in bits `32..=62`.
pub const DARWIN_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit loader epoch after shifting right by [`DARWIN_EPOCH_SHIFT`].
pub const DARWIN_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit loaded slice count stored in bits `0..=31`.
pub const DARWIN_LOADED_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, loaded_slices, faulted)` into a single 64-bit atomic word.
pub const fn pack_darwin_latch(epoch: u32, loaded_slices: u32, faulted: bool) -> u64 {
    let fault = if faulted { DARWIN_FAULT_BIT } else { 0 };
    let ep = ((epoch & DARWIN_EPOCH_MASK) as u64) << DARWIN_EPOCH_SHIFT;
    fault | ep | (loaded_slices as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, loaded_slices, faulted)`.
pub const fn unpack_darwin_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & DARWIN_FAULT_BIT) != 0;
    let epoch = ((raw >> DARWIN_EPOCH_SHIFT) as u32) & DARWIN_EPOCH_MASK;
    let loaded_slices = (raw as u32) & DARWIN_LOADED_MASK;
    (epoch, loaded_slices, faulted)
}

/// Single-word atomic latch guarding Mach-O loader and Darwin IPC fault state.
pub struct AtomicDarwinLatch {
    state: AtomicU64,
}

impl AtomicDarwinLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    pub const fn new(epoch: u32, loaded_slices: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_darwin_latch(epoch, loaded_slices, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    pub fn new(epoch: u32, loaded_slices: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_darwin_latch(epoch, loaded_slices, false)),
        }
    }

    /// Records a validated loaded Mach-O slice while preserving any latched fault.
    pub fn record_slice_loaded(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, loaded, faulted) = unpack_darwin_latch(cur);
            let next = pack_darwin_latch(epoch, loaded.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_darwin_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the loader epoch while preserving any latched fault.
    pub fn advance_epoch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, loaded, faulted) = unpack_darwin_latch(cur);
            let next_epoch = epoch.saturating_add(1) & DARWIN_EPOCH_MASK;
            let next = pack_darwin_latch(next_epoch, loaded, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_darwin_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(DARWIN_FAULT_BIT, Ordering::AcqRel);
        unpack_darwin_latch(prev | DARWIN_FAULT_BIT)
    }

    /// Loads the current `(epoch, loaded_slices, faulted)` snapshot.
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_darwin_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DARWIN_FAULT_BIT) != 0
    }
}

impl Default for AtomicDarwinLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
