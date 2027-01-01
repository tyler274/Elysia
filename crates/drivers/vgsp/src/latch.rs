//! Lock-free absorbing device fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a host-wide vGSP fault is latched.
pub const VGSP_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit RPC epoch stored in bits `32..=62`.
pub const VGSP_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit RPC epoch after shifting right by [`VGSP_EPOCH_SHIFT`].
pub const VGSP_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit active tenant count stored in bits `0..=31`.
pub const VGSP_ACTIVE_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, active_tenants, faulted)` into a single 64-bit atomic word.
pub const fn pack_vgsp_latch(epoch: u32, active_tenants: u32, faulted: bool) -> u64 {
    let fault = if faulted { VGSP_FAULT_BIT } else { 0 };
    let ep = ((epoch & VGSP_EPOCH_MASK) as u64) << VGSP_EPOCH_SHIFT;
    fault | ep | (active_tenants as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, active_tenants, faulted)`.
pub const fn unpack_vgsp_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & VGSP_FAULT_BIT) != 0;
    let epoch = ((raw >> VGSP_EPOCH_SHIFT) as u32) & VGSP_EPOCH_MASK;
    let active_tenants = (raw as u32) & VGSP_ACTIVE_MASK;
    (epoch, active_tenants, faulted)
}

/// Single-word atomic latch guarding host-wide vGSP fault isolation.
pub struct AtomicVgspLatch {
    state: AtomicU64,
}

impl AtomicVgspLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    pub const fn new(epoch: u32, active_tenants: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_vgsp_latch(epoch, active_tenants, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    pub fn new(epoch: u32, active_tenants: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_vgsp_latch(epoch, active_tenants, false)),
        }
    }

    /// Increments the active tenant count while preserving any latched fault.
    pub fn register_tenant(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, active, faulted) = unpack_vgsp_latch(cur);
            let next = pack_vgsp_latch(epoch, active.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_vgsp_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Decrements the active tenant count (saturating at `0`) while preserving any latched fault.
    pub fn unregister_tenant(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, active, faulted) = unpack_vgsp_latch(cur);
            let next = pack_vgsp_latch(epoch, active.saturating_sub(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_vgsp_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the RPC epoch while preserving any latched fault.
    pub fn advance_epoch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, active, faulted) = unpack_vgsp_latch(cur);
            let next_epoch = epoch.saturating_add(1) & VGSP_EPOCH_MASK;
            let next = pack_vgsp_latch(next_epoch, active, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_vgsp_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently sets the absorbing host-wide fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(VGSP_FAULT_BIT, Ordering::AcqRel);
        unpack_vgsp_latch(prev | VGSP_FAULT_BIT)
    }

    /// Loads the current `(epoch, active_tenants, faulted)` snapshot.
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_vgsp_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & VGSP_FAULT_BIT) != 0
    }
}

impl Default for AtomicVgspLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
