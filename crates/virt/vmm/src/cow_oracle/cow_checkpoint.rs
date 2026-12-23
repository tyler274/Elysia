//! `elysia-bhyve` CoW checkpoint/resume epoch refcounts and vCPU/LAPIC/TSC restore verifier.

/// Errors returned while verifying a checkpoint resume snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuRestoreError {
    /// Snapshot epoch did not match active checkpoint epoch.
    EpochMismatch,
    /// Guest TSC regressed relative to source checkpoint TSC.
    TscRegression,
    /// LAPIC APIC ID exceeded configured vCPU topology limit.
    InvalidApicId,
    /// vCPU instruction pointer or stack pointer was non-canonical.
    NonCanonicalAddress,
    /// Epoch table exhausted or refcount overflow/underflow.
    RefcountError,
}

/// Fixed-capacity CoW memory snapshot epoch refcount table (zero heap alloc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowEpochTable<const N: usize> {
    refs: [u32; N],
    active_epoch: u64,
}

impl<const N: usize> CowEpochTable<N> {
    /// Creates an empty CoW epoch table starting at epoch 0.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            refs: [0; N],
            active_epoch: 0,
        }
    }

    /// Returns the active snapshot epoch.
    #[inline]
    #[must_use]
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Returns the current reference count for `slot`.
    #[inline]
    #[must_use]
    pub fn refcount(&self, slot: usize) -> Option<u32> {
        self.refs.get(slot).copied()
    }

    /// Takes a new CoW snapshot retaining `slot` and advancing the epoch.
    pub fn snapshot(&mut self, slot: usize) -> Result<u64, VcpuRestoreError> {
        let rc = self
            .refs
            .get_mut(slot)
            .ok_or(VcpuRestoreError::RefcountError)?;
        let next_rc = rc.checked_add(1).ok_or(VcpuRestoreError::RefcountError)?;
        let next_ep = self
            .active_epoch
            .checked_add(1)
            .ok_or(VcpuRestoreError::RefcountError)?;
        *rc = next_rc;
        self.active_epoch = next_ep;
        Ok(next_ep)
    }

    /// Releases one reference to `slot` without underflowing.
    ///
    /// Returns `Ok(remaining)` when valid.
    pub fn release(&mut self, slot: usize) -> Result<u32, VcpuRestoreError> {
        let rc = self
            .refs
            .get_mut(slot)
            .ok_or(VcpuRestoreError::RefcountError)?;
        let next = rc.checked_sub(1).ok_or(VcpuRestoreError::RefcountError)?;
        *rc = next;
        Ok(next)
    }
}

impl<const N: usize> Default for CowEpochTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Captured vCPU, LAPIC, and TSC state included in a CoW checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcpuStateSnapshot {
    /// Checkpoint epoch associated with this vCPU record.
    pub epoch: u64,
    /// Guest virtual CPU / LAPIC APIC ID.
    pub apic_id: u32,
    /// Guest RIP register value.
    pub rip: u64,
    /// Guest RSP register value.
    pub rsp: u64,
    /// Guest TSC value captured at checkpoint freeze.
    pub tsc: u64,
    /// LAPIC timer initial count.
    pub lapic_icr: u32,
}

#[inline]
const fn is_canonical_x86_64(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Verifies a checkpoint restore record against active epoch, topology, and source TSC.
pub const fn verify_checkpoint_restore(
    snap: VcpuStateSnapshot,
    expected_epoch: u64,
    max_vcpus: u32,
    min_tsc: u64,
) -> Result<(), VcpuRestoreError> {
    if snap.epoch != expected_epoch {
        return Err(VcpuRestoreError::EpochMismatch);
    }
    if snap.apic_id >= max_vcpus {
        return Err(VcpuRestoreError::InvalidApicId);
    }
    if !is_canonical_x86_64(snap.rip) || !is_canonical_x86_64(snap.rsp) {
        return Err(VcpuRestoreError::NonCanonicalAddress);
    }
    if snap.tsc < min_tsc {
        return Err(VcpuRestoreError::TscRegression);
    }
    Ok(())
}
