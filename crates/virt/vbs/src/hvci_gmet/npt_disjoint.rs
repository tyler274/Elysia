//! VTL0/VTL1 NPT frame-disjointness verifier and monotonic `W^X` seal latch
//! (`DAB-289`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};

/// Trust-level identifier for dual-NPT isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VtlId {
    /// Normal OS / untrusted virtual trust level (`VTL0`).
    Vtl0 = 0,
    /// Isolated security kernel / key-vault level (`VTL1`).
    Vtl1 = 1,
}

/// Exclusive ownership state of a single 4 KiB host physical frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameOwner {
    /// Available for assignment (already wiped).
    Free = 0,
    /// Owned exclusively by the L0 hypervisor.
    L0Hypervisor = 1,
    /// Owned exclusively by `VTL1`.
    Vtl1Private = 2,
    /// Owned by `VTL0`.
    Vtl0Guest = 3,
    /// Shared non-executable bounce page for `VMCALL` IPC.
    BounceShared = 4,
    /// Undergoing mandatory L0 zeroing before returning to `Free`.
    Wiping = 5,
}

impl FrameOwner {
    /// Returns `true` when `VTL0` must never hold any mapping to this frame.
    #[inline]
    #[must_use]
    pub const fn protected_from_vtl0(self) -> bool {
        matches!(self, Self::L0Hypervisor | Self::Vtl1Private | Self::Wiping)
    }

    /// Returns `true` when `VTL1` must never hold any mapping to this frame.
    #[inline]
    #[must_use]
    pub const fn protected_from_vtl1(self) -> bool {
        matches!(self, Self::L0Hypervisor | Self::Wiping)
    }
}

/// Page access kind checked against [`NptPerm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    /// Data read.
    Read,
    /// Data write.
    Write,
    /// Instruction fetch.
    Execute,
}

/// NPT leaf permissions with explicit `W^X` predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptPerm {
    /// Read allowed.
    pub read: bool,
    /// Write allowed.
    pub write: bool,
    /// Execute allowed.
    pub exec: bool,
}

impl NptPerm {
    /// Read-only permission.
    pub const RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    /// Read-write (non-executable) permission.
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    /// Read-execute (non-writable) permission.
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
    /// Forbidden read-write-execute permission.
    pub const RWX: Self = Self {
        read: true,
        write: true,
        exec: true,
    };

    /// Returns `true` iff `!(self.write && self.exec)`.
    #[inline]
    #[must_use]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && self.exec)
    }

    /// Checks whether `kind` is authorized.
    #[inline]
    #[must_use]
    pub const fn allows(self, kind: AccessKind) -> bool {
        match kind {
            AccessKind::Read => self.read,
            AccessKind::Write => self.write,
            AccessKind::Execute => self.exec,
        }
    }
}

/// Errors reported by [`NptFrameTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NptError {
    /// Frame index out of bounds or table capacity exhausted.
    InvalidFrame,
    /// Cross-VTL isolation or `W^X` policy violation.
    IsolationViolation,
    /// Illegal ownership state transition (e.g. skipping `Wiping`).
    InvalidTransition,
}

/// Lock-free monotonic `W^X` seal latch shared across CPUs.
///
/// Once sealed, [`WxSealLatch::is_sealed`] can never transition back to `false`,
/// and [`WxSealLatch::allow_mapping`] permanently denies any mapping with both
/// `write` and `exec` set.
#[derive(Debug)]
pub struct WxSealLatch {
    sealed: AtomicBool,
}

impl Default for WxSealLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl WxSealLatch {
    /// Constructs an unsealed latch.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sealed: AtomicBool::new(false),
        }
    }

    /// Constructs an unsealed latch under Loom.
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            sealed: AtomicBool::new(false),
        }
    }

    /// Monotonically seals `W^X` enforcement across all cores (`Release` store).
    #[inline]
    pub fn seal(&self) {
        self.sealed.store(true, Ordering::Release);
    }

    /// Reads whether `W^X` enforcement is permanently sealed (`Acquire` load).
    #[inline]
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.sealed.load(Ordering::Acquire)
    }

    /// Returns `Ok(())` iff `perm` is allowed under the current seal state.
    #[inline]
    pub fn allow_mapping(&self, perm: NptPerm) -> Result<(), NptError> {
        if self.is_sealed() && !perm.is_wx_safe() {
            return Err(NptError::IsolationViolation);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrameSlot {
    owner: FrameOwner,
    vtl0_perm: Option<NptPerm>,
    vtl1_perm: Option<NptPerm>,
}

/// Fixed-capacity dual-NPT frame ownership and mapping table.
#[derive(Clone, Debug)]
pub struct NptFrameTable<const N: usize> {
    slots: [FrameSlot; N],
    wx_sealed: bool,
}

impl<const N: usize> Default for NptFrameTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> NptFrameTable<N> {
    /// Creates an empty table with all frames `Free` and unmapped.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [FrameSlot {
                owner: FrameOwner::Free,
                vtl0_perm: None,
                vtl1_perm: None,
            }; N],
            wx_sealed: false,
        }
    }

    /// Monotonically seals `W^X` enforcement; rejects sealing if any existing
    /// mapping violates `W^X`.
    pub fn seal_wx(&mut self) -> Result<(), NptError> {
        let mut i = 0;
        while i < N {
            if let Some(p) = self.slots[i].vtl0_perm
                && !p.is_wx_safe()
            {
                return Err(NptError::IsolationViolation);
            }
            if let Some(p) = self.slots[i].vtl1_perm
                && !p.is_wx_safe()
            {
                return Err(NptError::IsolationViolation);
            }
            i += 1;
        }
        self.wx_sealed = true;
        Ok(())
    }

    /// Returns whether `W^X` sealing is permanently active.
    #[inline]
    #[must_use]
    pub const fn is_wx_sealed(&self) -> bool {
        self.wx_sealed
    }

    /// Assigns a `Free` frame to `owner` (cannot transition directly to `Wiping`).
    pub fn assign(&mut self, frame: usize, owner: FrameOwner) -> Result<(), NptError> {
        let slot = self.slots.get_mut(frame).ok_or(NptError::InvalidFrame)?;
        if slot.owner != FrameOwner::Free || owner == FrameOwner::Wiping {
            return Err(NptError::InvalidTransition);
        }
        slot.owner = owner;
        Ok(())
    }

    /// Installs a mapping for `frame` in `vtl`'s NPT, enforcing disjointness
    /// and monotonic `W^X`.
    pub fn map(&mut self, vtl: VtlId, frame: usize, perm: NptPerm) -> Result<(), NptError> {
        if self.wx_sealed && !perm.is_wx_safe() {
            return Err(NptError::IsolationViolation);
        }
        let slot = self.slots.get_mut(frame).ok_or(NptError::InvalidFrame)?;
        if slot.owner == FrameOwner::BounceShared && perm.exec {
            return Err(NptError::IsolationViolation);
        }
        match vtl {
            VtlId::Vtl0 => {
                if slot.owner.protected_from_vtl0() || slot.owner == FrameOwner::Free {
                    return Err(NptError::IsolationViolation);
                }
                slot.vtl0_perm = Some(perm);
            }
            VtlId::Vtl1 => {
                if slot.owner.protected_from_vtl1() || slot.owner == FrameOwner::Free {
                    return Err(NptError::IsolationViolation);
                }
                slot.vtl1_perm = Some(perm);
            }
        }
        Ok(())
    }

    /// Unmaps `frame` from both VTLs and transitions it into `Wiping`.
    pub fn begin_reclaim(&mut self, frame: usize) -> Result<(), NptError> {
        let slot = self.slots.get_mut(frame).ok_or(NptError::InvalidFrame)?;
        if matches!(slot.owner, FrameOwner::Free | FrameOwner::Wiping) {
            return Err(NptError::InvalidTransition);
        }
        slot.vtl0_perm = None;
        slot.vtl1_perm = None;
        slot.owner = FrameOwner::Wiping;
        Ok(())
    }

    /// Completes frame zeroing, moving `Wiping -> Free`.
    pub fn finish_wipe(&mut self, frame: usize) -> Result<(), NptError> {
        let slot = self.slots.get_mut(frame).ok_or(NptError::InvalidFrame)?;
        if slot.owner != FrameOwner::Wiping {
            return Err(NptError::InvalidTransition);
        }
        slot.owner = FrameOwner::Free;
        Ok(())
    }

    /// Returns `true` iff all frame-disjointness and (when sealed) `W^X`
    /// invariants hold across the table.
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        let mut i = 0;
        while i < N {
            let s = self.slots[i];
            if let Some(p0) = s.vtl0_perm {
                if s.owner.protected_from_vtl0() || s.owner == FrameOwner::Free {
                    return false;
                }
                if s.owner == FrameOwner::BounceShared && p0.exec {
                    return false;
                }
                if self.wx_sealed && !p0.is_wx_safe() {
                    return false;
                }
            }
            if let Some(p1) = s.vtl1_perm {
                if s.owner.protected_from_vtl1() || s.owner == FrameOwner::Free {
                    return false;
                }
                if s.owner == FrameOwner::BounceShared && p1.exec {
                    return false;
                }
                if self.wx_sealed && !p1.is_wx_safe() {
                    return false;
                }
            }
            i += 1;
        }
        true
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn npt_disjointness_wx_seal_and_wipe_lifecycle() {
        let mut tbl = NptFrameTable::<4>::new();
        tbl.assign(0, FrameOwner::L0Hypervisor).unwrap();
        tbl.assign(1, FrameOwner::Vtl1Private).unwrap();
        tbl.assign(2, FrameOwner::Vtl0Guest).unwrap();
        tbl.assign(3, FrameOwner::BounceShared).unwrap();

        assert_eq!(
            tbl.map(VtlId::Vtl0, 0, NptPerm::RO),
            Err(NptError::IsolationViolation)
        );
        assert_eq!(
            tbl.map(VtlId::Vtl0, 1, NptPerm::RW),
            Err(NptError::IsolationViolation)
        );
        assert_eq!(
            tbl.map(VtlId::Vtl0, 3, NptPerm::RX),
            Err(NptError::IsolationViolation)
        );

        tbl.map(VtlId::Vtl1, 1, NptPerm::RX).unwrap();
        tbl.map(VtlId::Vtl0, 2, NptPerm::RW).unwrap();
        tbl.seal_wx().unwrap();
        assert!(tbl.is_wx_sealed());
        assert_eq!(
            tbl.map(VtlId::Vtl0, 2, NptPerm::RWX),
            Err(NptError::IsolationViolation)
        );

        // Cannot skip Wiping before returning to Free.
        assert_eq!(tbl.finish_wipe(1), Err(NptError::InvalidTransition));
        tbl.begin_reclaim(1).unwrap();
        assert_eq!(
            tbl.map(VtlId::Vtl1, 1, NptPerm::RW),
            Err(NptError::IsolationViolation)
        );
        tbl.finish_wipe(1).unwrap();
        tbl.assign(1, FrameOwner::Vtl0Guest).unwrap();
        assert!(tbl.invariants_hold());
    }
}
