//! Tier 2 microVM and `L0 -> L1 -> L2` nested virtualization agent containment.
//!
//! Enforces five fail-closed invariants without `unsafe` or heap allocation:
//! - Explicit [`MAX_NESTED_DEPTH`] cap (`L0 = 0`, `L1 = 1`, `L2 = 2`; `L3+` denied).
//! - Overflow-safe L1 vs L2 NPT/EPT/Stage-2 frame interval disjointness.
//! - Guest memory and vCPU quota bounds strictly bounded by parent quotas.
//! - `AF_VSOCK` CID binding and isolation (no guest-to-guest routing, no host
//!   CID `2` or reserved CID `0`/`1`/`u32::MAX` spoofing).
//! - Monotonic no-downgrade containment transitions and a single-winner
//!   lock-free lifecycle/teardown latch verified under Loom DPOR.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::containment::{ContainmentTier, HardwareFeatures};

/// Maximum permitted virtualization nesting depth (`L0` host = `0`, `L1` = `1`, `L2` = `2`).
pub const MAX_NESTED_DEPTH: u8 = 2;

/// Maximum vCPU count permitted for any sandboxed microVM or nested guest.
pub const MAX_GUEST_VCPUS: u16 = 64;

/// Maximum memory quota in MiB permitted for any sandboxed microVM or nested guest (64 GiB).
pub const MAX_GUEST_MEM_MIB: u64 = 65_536;

/// Architectural 4 KiB page size used for NPT/EPT/Stage-2 frame accounting.
pub const NPT_FRAME_SIZE: u64 = 4096;

/// Reserved `AF_VSOCK` hypervisor CID (`VMADDR_CID_HYPERVISOR`).
pub const VMADDR_CID_HYPERVISOR: u32 = 0;

/// Reserved `AF_VSOCK` local loopback CID (`VMADDR_CID_LOCAL`).
pub const VMADDR_CID_LOCAL: u32 = 1;

/// Reserved `AF_VSOCK` host CID (`VMADDR_CID_HOST`).
pub const VMADDR_CID_HOST: u32 = 2;

/// Wildcard `AF_VSOCK` CID (`VMADDR_CID_ANY`).
pub const VMADDR_CID_ANY: u32 = u32::MAX;

/// Smallest assignable unprivileged guest `AF_VSOCK` CID.
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

/// Encoded lifecycle state: idle, eligible to start L1.
pub const NESTED_STATE_IDLE: u8 = 0;
/// Encoded lifecycle state: L1 microVM active.
pub const NESTED_STATE_ACTIVE_L1: u8 = 1;
/// Encoded lifecycle state: L2 nested guest active inside L1.
pub const NESTED_STATE_ACTIVE_L2: u8 = 2;
/// Encoded lifecycle state: exclusive teardown in progress.
pub const NESTED_STATE_TEARING_DOWN: u8 = 3;
/// Encoded lifecycle state: terminal torn-down state (no re-entry).
pub const NESTED_STATE_TORN_DOWN: u8 = 4;

/// Fail-closed error returned by nested sandbox containment checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NestedSandboxError {
    /// Requested nesting depth exceeds [`MAX_NESTED_DEPTH`] or skips a level.
    NestedDepthExceeded,
    /// Guest quota contains zero memory, zero vCPUs, or exceeds hard caps.
    InvalidQuota,
    /// Child guest memory or vCPU quota exceeds its parent's allocation.
    QuotaExceeded,
    /// Arithmetic overflow while validating frame or quota bounds.
    QuotaOverflow,
    /// NPT frame range has zero length, invalid level, or overflows `u64`.
    InvalidFrameRange,
    /// L1/L2 (or same-level) NPT frame ranges overlap.
    FrameOverlap,
    /// `AF_VSOCK` CID is reserved (`0`, `1`, `2`, `u32::MAX`) or binding is invalid.
    InvalidVsockCid,
    /// Guest attempted to spoof host CID `2` or send outside host endpoint.
    VsockHostSpoofDenied,
    /// Direct guest-to-guest `AF_VSOCK` routing is prohibited.
    VsockGuestToGuestDenied,
    /// Source or destination CID does not match the authenticated binding.
    VsockBindingMismatch,
    /// Containment tier downgrade or equal-tier no-op was denied.
    TierDowngradeDenied,
    /// Required hardware isolation feature is unavailable.
    HardwareRequirementMissing,
    /// Nested lifecycle state transition is invalid.
    InvalidLifecycleTransition,
}

/// Validates that `depth` lies within `0..=MAX_NESTED_DEPTH`.
#[inline]
pub const fn validate_nested_depth(depth: u8) -> Result<(), NestedSandboxError> {
    if depth > MAX_NESTED_DEPTH {
        return Err(NestedSandboxError::NestedDepthExceeded);
    }
    Ok(())
}

/// Compute and vCPU quota envelope attached to a host (`L0`), microVM (`L1`),
/// or nested guest (`L2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestQuota {
    /// Hard memory ceiling in MiB (`1..=MAX_GUEST_MEM_MIB`).
    pub memory_mib: u64,
    /// Hard vCPU ceiling (`1..=MAX_GUEST_VCPUS`).
    pub vcpus: u16,
    /// Virtualization nesting level (`0` = L0 host, `1` = L1, `2` = L2).
    pub nested_depth: u8,
}

impl GuestQuota {
    /// Constructs a validated standalone quota envelope.
    #[inline]
    pub const fn new(
        memory_mib: u64,
        vcpus: u16,
        nested_depth: u8,
    ) -> Result<Self, NestedSandboxError> {
        if nested_depth > MAX_NESTED_DEPTH {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        if memory_mib == 0 || memory_mib > MAX_GUEST_MEM_MIB {
            return Err(NestedSandboxError::InvalidQuota);
        }
        if vcpus == 0 || vcpus > MAX_GUEST_VCPUS {
            return Err(NestedSandboxError::InvalidQuota);
        }
        Ok(Self {
            memory_mib,
            vcpus,
            nested_depth,
        })
    }

    /// Validates that `self` is a well-formed direct child of `parent`
    /// (`self.nested_depth == parent.nested_depth + 1 <= MAX_NESTED_DEPTH`) and
    /// never exceeds `parent`'s memory or vCPU budget.
    #[inline]
    pub const fn validate_child_of(&self, parent: &Self) -> Result<(), NestedSandboxError> {
        if parent.nested_depth > MAX_NESTED_DEPTH || self.nested_depth > MAX_NESTED_DEPTH {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        if parent.memory_mib == 0
            || parent.memory_mib > MAX_GUEST_MEM_MIB
            || parent.vcpus == 0
            || parent.vcpus > MAX_GUEST_VCPUS
            || self.memory_mib == 0
            || self.memory_mib > MAX_GUEST_MEM_MIB
            || self.vcpus == 0
            || self.vcpus > MAX_GUEST_VCPUS
        {
            return Err(NestedSandboxError::InvalidQuota);
        }
        let expected_depth = match parent.nested_depth.checked_add(1) {
            Some(d) if d <= MAX_NESTED_DEPTH => d,
            _ => return Err(NestedSandboxError::NestedDepthExceeded),
        };
        if self.nested_depth != expected_depth {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        if self.memory_mib > parent.memory_mib || self.vcpus > parent.vcpus {
            return Err(NestedSandboxError::QuotaExceeded);
        }
        Ok(())
    }

    /// Total memory quota in bytes, checked against `u64` overflow.
    #[inline]
    pub const fn memory_bytes(&self) -> Result<u64, NestedSandboxError> {
        match self.memory_mib.checked_mul(1024 * 1024) {
            Some(b) => Ok(b),
            None => Err(NestedSandboxError::QuotaOverflow),
        }
    }
}

/// Half-open NPT/EPT/Stage-2 physical frame range `[base_frame, base_frame + page_count)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptFrameRange {
    /// Starting 4 KiB frame number (PFN).
    pub base_frame: u64,
    /// Number of contiguous 4 KiB frames (`>= 1`).
    pub page_count: u64,
    /// Owning nesting level (`1` = L1, `2` = L2).
    pub level: u8,
}

impl NptFrameRange {
    /// Constructs a validated non-empty, frame- and byte-space overflow-free range for L1 or L2.
    #[inline]
    pub const fn new(
        base_frame: u64,
        page_count: u64,
        level: u8,
    ) -> Result<Self, NestedSandboxError> {
        if level == 0 || level > MAX_NESTED_DEPTH {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        if page_count == 0 {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        let end = match base_frame.checked_add(page_count) {
            Some(v) => v,
            None => return Err(NestedSandboxError::InvalidFrameRange),
        };
        if end.checked_mul(NPT_FRAME_SIZE).is_none() {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        Ok(Self {
            base_frame,
            page_count,
            level,
        })
    }

    /// Returns the exclusive end frame number, rejecting both frame-space and
    /// `end * NPT_FRAME_SIZE` byte-space `u64` overflow.
    #[inline]
    pub const fn end_exclusive(&self) -> Result<u64, NestedSandboxError> {
        if self.page_count == 0 {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        let end = match self.base_frame.checked_add(self.page_count) {
            Some(v) => v,
            None => return Err(NestedSandboxError::InvalidFrameRange),
        };
        if end.checked_mul(NPT_FRAME_SIZE).is_none() {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        Ok(end)
    }

    /// Returns `true` iff `self` and `other` share at least one 4 KiB frame.
    #[inline]
    pub const fn overlaps(&self, other: &Self) -> Result<bool, NestedSandboxError> {
        let a_end = match self.end_exclusive() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let b_end = match other.end_exclusive() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(self.base_frame < b_end && other.base_frame < a_end)
    }
}

/// Validates that all L1 and L2 NPT frame ranges are well-formed, level-tagged
/// accurately, pairwise disjoint within each level, and strictly disjoint
/// across L1 and L2.
pub fn validate_l1_l2_npt_disjoint(
    l1_ranges: &[NptFrameRange],
    l2_ranges: &[NptFrameRange],
) -> Result<(), NestedSandboxError> {
    let mut i = 0;
    while i < l1_ranges.len() {
        let a = l1_ranges[i];
        if a.level != 1 {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        let _ = a.end_exclusive()?;
        let mut j = i + 1;
        while j < l1_ranges.len() {
            if a.overlaps(&l1_ranges[j])? {
                return Err(NestedSandboxError::FrameOverlap);
            }
            j += 1;
        }
        i += 1;
    }

    let mut i = 0;
    while i < l2_ranges.len() {
        let b = l2_ranges[i];
        if b.level != 2 {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        let _ = b.end_exclusive()?;
        let mut j = i + 1;
        while j < l2_ranges.len() {
            if b.overlaps(&l2_ranges[j])? {
                return Err(NestedSandboxError::FrameOverlap);
            }
            j += 1;
        }
        let mut k = 0;
        while k < l1_ranges.len() {
            if b.overlaps(&l1_ranges[k])? {
                return Err(NestedSandboxError::FrameOverlap);
            }
            k += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Returns `true` iff `cid` is an assignable unprivileged guest `AF_VSOCK` CID.
#[inline]
#[must_use]
pub const fn is_valid_guest_vsock_cid(cid: u32) -> bool {
    cid >= MIN_GUEST_VSOCK_CID && cid != VMADDR_CID_ANY
}

/// Authenticated `AF_VSOCK` CID binding owned by one sandboxed microVM or nested guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockCidBinding {
    /// Assigned guest CID (`3..=u32::MAX - 1`).
    pub guest_cid: u32,
    /// Unprivileged owner UID (`!= 0`, `!= u32::MAX`).
    pub owner_uid: u32,
    /// Unique non-zero sandbox identifier.
    pub sandbox_id: u64,
    /// Nesting level of the bound guest (`1` = L1, `2` = L2).
    pub level: u8,
}

impl VsockCidBinding {
    /// Creates a validated `AF_VSOCK` CID binding, rejecting reserved CIDs,
    /// root/sentinel UIDs, zero sandbox IDs, and out-of-range nesting levels.
    #[inline]
    pub const fn new(
        guest_cid: u32,
        owner_uid: u32,
        sandbox_id: u64,
        level: u8,
    ) -> Result<Self, NestedSandboxError> {
        if !is_valid_guest_vsock_cid(guest_cid) {
            return Err(NestedSandboxError::InvalidVsockCid);
        }
        if owner_uid == 0 || owner_uid == u32::MAX || sandbox_id == 0 {
            return Err(NestedSandboxError::VsockBindingMismatch);
        }
        if level == 0 || level > MAX_NESTED_DEPTH {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        Ok(Self {
            guest_cid,
            owner_uid,
            sandbox_id,
            level,
        })
    }
}

/// Authorizes an `AF_VSOCK` packet/connection route for `binding`.
///
/// Enforces strict host-mediation:
/// - Guest-originated traffic (`from_guest == true`):
///   - `src_cid == VMADDR_CID_HOST` is rejected as host spoofing.
///   - `src_cid != binding.guest_cid` is rejected as CID spoofing/mismatch.
///   - `dst_cid` matching another guest CID (`>= 3 && != u32::MAX`) is rejected
///     as guest-to-guest routing.
///   - Only `dst_cid == VMADDR_CID_HOST` is permitted.
/// - Host-originated traffic (`from_guest == false`):
///   - `src_cid` must equal `VMADDR_CID_HOST`.
///   - `dst_cid` must equal `binding.guest_cid`.
#[inline]
pub const fn authorize_vsock_route(
    binding: &VsockCidBinding,
    src_cid: u32,
    dst_cid: u32,
    from_guest: bool,
) -> Result<(), NestedSandboxError> {
    if !is_valid_guest_vsock_cid(binding.guest_cid)
        || binding.owner_uid == 0
        || binding.owner_uid == u32::MAX
        || binding.sandbox_id == 0
    {
        return Err(NestedSandboxError::InvalidVsockCid);
    }
    if binding.level == 0 || binding.level > MAX_NESTED_DEPTH {
        return Err(NestedSandboxError::NestedDepthExceeded);
    }

    if from_guest {
        if src_cid == VMADDR_CID_HOST {
            return Err(NestedSandboxError::VsockHostSpoofDenied);
        }
        if !is_valid_guest_vsock_cid(src_cid) {
            return Err(NestedSandboxError::InvalidVsockCid);
        }
        if src_cid != binding.guest_cid {
            return Err(NestedSandboxError::VsockBindingMismatch);
        }
        if is_valid_guest_vsock_cid(dst_cid) {
            return Err(NestedSandboxError::VsockGuestToGuestDenied);
        }
        if dst_cid != VMADDR_CID_HOST {
            return Err(NestedSandboxError::InvalidVsockCid);
        }
        Ok(())
    } else {
        if src_cid != VMADDR_CID_HOST {
            return Err(NestedSandboxError::VsockHostSpoofDenied);
        }
        if !is_valid_guest_vsock_cid(dst_cid) {
            return Err(NestedSandboxError::InvalidVsockCid);
        }
        if dst_cid != binding.guest_cid {
            return Err(NestedSandboxError::VsockBindingMismatch);
        }
        Ok(())
    }
}

/// Validates and applies a strictly monotonic containment tier upgrade
/// (`elysian-ns` < `elysian-microvm` < `elysian-vtl1`).
///
/// Rejects downgrades, equal-tier no-ops, and missing hardware requirements.
#[inline]
pub const fn upgrade_nested_tier(
    current: &mut ContainmentTier,
    target: ContainmentTier,
    hw: &HardwareFeatures,
) -> Result<(), NestedSandboxError> {
    if (target as u8) <= (*current as u8) {
        return Err(NestedSandboxError::TierDowngradeDenied);
    }
    if target.check_hardware(hw).is_err() {
        return Err(NestedSandboxError::HardwareRequirementMissing);
    }
    *current = target;
    Ok(())
}

/// Typed lifecycle state of a [`NestedContainmentGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NestedLifecycleState {
    /// No active L1/L2 guest.
    Idle,
    /// L1 microVM active.
    ActiveL1,
    /// L2 nested guest executing inside L1.
    ActiveL2,
    /// Exclusive teardown claimed; waiting for release completion.
    TearingDown,
    /// Terminal torn-down state; no further entry permitted.
    TornDown,
}

impl NestedLifecycleState {
    /// Decodes a raw atomic byte into [`NestedLifecycleState`].
    #[inline]
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            NESTED_STATE_IDLE => Self::Idle,
            NESTED_STATE_ACTIVE_L1 => Self::ActiveL1,
            NESTED_STATE_ACTIVE_L2 => Self::ActiveL2,
            NESTED_STATE_TEARING_DOWN => Self::TearingDown,
            _ => Self::TornDown,
        }
    }
}

/// Lock-free single-winner lifecycle and teardown latch for an `L1 -> L2`
/// nested sandbox instance.
///
/// Once [`Self::begin_teardown`] succeeds, neither L1 nor L2 can re-enter, and
/// [`Self::finish_teardown`] transitions permanently into [`NestedLifecycleState::TornDown`].
pub struct NestedContainmentGuard {
    state: AtomicU8,
}

impl Default for NestedContainmentGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl NestedContainmentGuard {
    /// Constructs a new latch in [`NestedLifecycleState::Idle`].
    #[cfg(not(loom))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(NESTED_STATE_IDLE),
        }
    }

    /// Constructs a new latch under Loom in [`NestedLifecycleState::Idle`].
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(NESTED_STATE_IDLE),
        }
    }

    /// Reads the current lifecycle state with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn state(&self) -> NestedLifecycleState {
        NestedLifecycleState::from_raw(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` iff teardown has completed permanently.
    #[inline]
    #[must_use]
    pub fn is_torn_down(&self) -> bool {
        matches!(self.state(), NestedLifecycleState::TornDown)
    }

    /// Transitions `Idle -> ActiveL1`.
    #[inline]
    #[must_use]
    pub fn begin_l1(&self) -> bool {
        self.cas(NESTED_STATE_IDLE, NESTED_STATE_ACTIVE_L1)
    }

    /// Transitions `ActiveL1 -> ActiveL2`.
    #[inline]
    #[must_use]
    pub fn begin_l2(&self) -> bool {
        self.cas(NESTED_STATE_ACTIVE_L1, NESTED_STATE_ACTIVE_L2)
    }

    /// Transitions `ActiveL2 -> ActiveL1`.
    #[inline]
    #[must_use]
    pub fn exit_l2(&self) -> bool {
        self.cas(NESTED_STATE_ACTIVE_L2, NESTED_STATE_ACTIVE_L1)
    }

    /// Atomically claims exclusive teardown ownership from `ActiveL1` or `ActiveL2`.
    #[inline]
    #[must_use]
    pub fn begin_teardown(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            match cur {
                NESTED_STATE_ACTIVE_L1 | NESTED_STATE_ACTIVE_L2 => {
                    match self.state.compare_exchange_weak(
                        cur,
                        NESTED_STATE_TEARING_DOWN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(actual) => cur = actual,
                    }
                }
                _ => return false,
            }
        }
    }

    /// Finalizes teardown (`TearingDown -> TornDown`, terminal).
    #[inline]
    #[must_use]
    pub fn finish_teardown(&self) -> bool {
        self.cas(NESTED_STATE_TEARING_DOWN, NESTED_STATE_TORN_DOWN)
    }

    #[inline]
    fn cas(&self, expected: u8, next: u8) -> bool {
        self.state
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Verified configuration bundle for launching a nested `L1 -> L2` sandbox pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NestedSandboxConfig {
    /// Host budget (`nested_depth == 0`).
    pub l0_quota: GuestQuota,
    /// L1 microVM quota (`nested_depth == 1`).
    pub l1_quota: GuestQuota,
    /// L2 nested guest quota (`nested_depth == 2`).
    pub l2_quota: GuestQuota,
    /// L1 `AF_VSOCK` CID binding.
    pub l1_vsock: VsockCidBinding,
    /// L2 `AF_VSOCK` CID binding.
    pub l2_vsock: VsockCidBinding,
    /// Active containment tier (must be at least `ElysianMicroVm` for nested virt).
    pub tier: ContainmentTier,
}

/// Validates that the total byte footprint of `ranges` fits within `quota.memory_bytes()`.
pub fn validate_frames_within_quota(
    ranges: &[NptFrameRange],
    quota: &GuestQuota,
) -> Result<(), NestedSandboxError> {
    let max_bytes = quota.memory_bytes()?;
    let mut total_pages = 0u64;
    let mut i = 0;
    while i < ranges.len() {
        let r = ranges[i];
        let _ = r.end_exclusive()?;
        total_pages = total_pages
            .checked_add(r.page_count)
            .ok_or(NestedSandboxError::QuotaOverflow)?;
        i += 1;
    }
    let total_bytes = total_pages
        .checked_mul(NPT_FRAME_SIZE)
        .ok_or(NestedSandboxError::QuotaOverflow)?;
    if total_bytes > max_bytes {
        return Err(NestedSandboxError::QuotaExceeded);
    }
    Ok(())
}

impl NestedSandboxConfig {
    /// Validates the complete `L0 -> L1 -> L2` containment contract, including
    /// depth caps, quotas, disjoint L1/L2 NPT frames bounded by quota, distinct
    /// isolated vsock CIDs, and hardware-gated containment tier.
    pub fn validate(
        &self,
        l1_frames: &[NptFrameRange],
        l2_frames: &[NptFrameRange],
        hw: &HardwareFeatures,
    ) -> Result<(), NestedSandboxError> {
        if self.l0_quota.nested_depth != 0 {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        self.l1_quota.validate_child_of(&self.l0_quota)?;
        self.l2_quota.validate_child_of(&self.l1_quota)?;
        if l1_frames.is_empty() || l2_frames.is_empty() {
            return Err(NestedSandboxError::InvalidFrameRange);
        }
        validate_l1_l2_npt_disjoint(l1_frames, l2_frames)?;
        validate_frames_within_quota(l1_frames, &self.l1_quota)?;
        validate_frames_within_quota(l2_frames, &self.l2_quota)?;
        if self.l1_vsock.level != 1 || self.l2_vsock.level != 2 {
            return Err(NestedSandboxError::NestedDepthExceeded);
        }
        if self.l1_vsock.guest_cid == self.l2_vsock.guest_cid
            || self.l1_vsock.sandbox_id == self.l2_vsock.sandbox_id
        {
            return Err(NestedSandboxError::VsockBindingMismatch);
        }
        if self.tier < ContainmentTier::ElysianMicroVm {
            return Err(NestedSandboxError::TierDowngradeDenied);
        }
        self.tier
            .check_hardware(hw)
            .map_err(|_| NestedSandboxError::HardwareRequirementMissing)?;
        authorize_vsock_route(
            &self.l1_vsock,
            self.l1_vsock.guest_cid,
            VMADDR_CID_HOST,
            true,
        )?;
        authorize_vsock_route(
            &self.l2_vsock,
            self.l2_vsock.guest_cid,
            VMADDR_CID_HOST,
            true,
        )?;
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn full_hw() -> HardwareFeatures {
        HardwareFeatures {
            has_userns: true,
            has_seccomp: true,
            has_landlock: true,
            has_kvm_hw_virt: true,
            has_vbs_vtl1: true,
            has_tpm_attestation: true,
        }
    }

    #[test]
    fn nested_depth_and_quota_bounds() {
        let l0 = GuestQuota::new(16_384, 16, 0).unwrap();
        let l1 = GuestQuota::new(8_192, 8, 1).unwrap();
        let l2 = GuestQuota::new(2_048, 4, 2).unwrap();
        assert_eq!(l1.validate_child_of(&l0), Ok(()));
        assert_eq!(l2.validate_child_of(&l1), Ok(()));

        // L3 exceeds MAX_NESTED_DEPTH.
        assert_eq!(
            GuestQuota::new(512, 1, 3),
            Err(NestedSandboxError::NestedDepthExceeded)
        );
        // Skipping L1 (0 -> 2) denied.
        assert_eq!(
            l2.validate_child_of(&l0),
            Err(NestedSandboxError::NestedDepthExceeded)
        );
        // Exceeding parent memory or vCPUs denied.
        let fat_mem = GuestQuota::new(10_000, 4, 2).unwrap();
        assert_eq!(
            fat_mem.validate_child_of(&l1),
            Err(NestedSandboxError::QuotaExceeded)
        );
        let fat_cpu = GuestQuota::new(1_024, 9, 2).unwrap();
        assert_eq!(
            fat_cpu.validate_child_of(&l1),
            Err(NestedSandboxError::QuotaExceeded)
        );
        // Zero and overflow-domain quotas denied.
        assert_eq!(
            GuestQuota::new(0, 1, 1),
            Err(NestedSandboxError::InvalidQuota)
        );
        assert_eq!(
            GuestQuota::new(1024, 0, 1),
            Err(NestedSandboxError::InvalidQuota)
        );
        assert_eq!(
            GuestQuota::new(MAX_GUEST_MEM_MIB + 1, 1, 1),
            Err(NestedSandboxError::InvalidQuota)
        );
        assert_eq!(
            GuestQuota::new(1024, MAX_GUEST_VCPUS + 1, 1),
            Err(NestedSandboxError::InvalidQuota)
        );
    }

    #[test]
    fn npt_frame_disjointness_and_overflow() {
        let l1 = [
            NptFrameRange::new(0x1000, 256, 1).unwrap(),
            NptFrameRange::new(0x2000, 128, 1).unwrap(),
        ];
        let l2 = [NptFrameRange::new(0x3000, 256, 2).unwrap()];
        assert_eq!(validate_l1_l2_npt_disjoint(&l1, &l2), Ok(()));

        // Adjacent ranges [0x1000, 0x1100) and [0x1100, 0x1200) are disjoint.
        let l2_adj = [NptFrameRange::new(0x1100, 256, 2).unwrap()];
        assert_eq!(validate_l1_l2_npt_disjoint(&l1, &l2_adj), Ok(()));

        // Overlapping by a single frame fails closed.
        let l2_ov = [NptFrameRange::new(0x10ff, 2, 2).unwrap()];
        assert_eq!(
            validate_l1_l2_npt_disjoint(&l1, &l2_ov),
            Err(NestedSandboxError::FrameOverlap)
        );

        // Overflow (frame space and byte space end * 4096) and zero-length rejected.
        assert_eq!(
            NptFrameRange::new(u64::MAX - 3, 8, 1),
            Err(NestedSandboxError::InvalidFrameRange)
        );
        assert_eq!(
            NptFrameRange::new(u64::MAX / NPT_FRAME_SIZE, 2, 1),
            Err(NestedSandboxError::InvalidFrameRange)
        );
        assert_eq!(
            NptFrameRange::new(0x1000, 0, 1),
            Err(NestedSandboxError::InvalidFrameRange)
        );
        // Frame sum exceeding GuestQuota rejected.
        let q1 = GuestQuota::new(1, 1, 1).unwrap(); // 256 frames (1 MiB)
        let ok_frames = [NptFrameRange::new(0x100, 256, 1).unwrap()];
        let over_frames = [
            NptFrameRange::new(0x100, 200, 1).unwrap(),
            NptFrameRange::new(0x200, 57, 1).unwrap(),
        ];
        assert_eq!(validate_frames_within_quota(&ok_frames, &q1), Ok(()));
        assert_eq!(
            validate_frames_within_quota(&over_frames, &q1),
            Err(NestedSandboxError::QuotaExceeded)
        );
        // Wrong level tag in L2 slice rejected.
        let wrong_lvl = [NptFrameRange::new(0x4000, 16, 1).unwrap()];
        assert_eq!(
            validate_l1_l2_npt_disjoint(&l1, &wrong_lvl),
            Err(NestedSandboxError::InvalidFrameRange)
        );
    }

    #[test]
    fn vsock_cid_isolation_blocks_spoof_and_guest_to_guest() {
        for bad in [
            VMADDR_CID_HYPERVISOR,
            VMADDR_CID_LOCAL,
            VMADDR_CID_HOST,
            VMADDR_CID_ANY,
        ] {
            assert_eq!(
                VsockCidBinding::new(bad, 1000, 10, 1),
                Err(NestedSandboxError::InvalidVsockCid)
            );
        }
        let b1 = VsockCidBinding::new(10, 1000, 100, 1).unwrap();
        // Valid guest -> host and host -> guest.
        assert_eq!(
            authorize_vsock_route(&b1, 10, VMADDR_CID_HOST, true),
            Ok(())
        );
        assert_eq!(
            authorize_vsock_route(&b1, VMADDR_CID_HOST, 10, false),
            Ok(())
        );
        // Guest spoofing host CID 2 denied.
        assert_eq!(
            authorize_vsock_route(&b1, VMADDR_CID_HOST, VMADDR_CID_HOST, true),
            Err(NestedSandboxError::VsockHostSpoofDenied)
        );
        // Guest spoofing another guest's CID denied.
        assert_eq!(
            authorize_vsock_route(&b1, 11, VMADDR_CID_HOST, true),
            Err(NestedSandboxError::VsockBindingMismatch)
        );
        // Direct guest-to-guest routing denied.
        assert_eq!(
            authorize_vsock_route(&b1, 10, 11, true),
            Err(NestedSandboxError::VsockGuestToGuestDenied)
        );
        // Host spoofing from non-host CID denied.
        assert_eq!(
            authorize_vsock_route(&b1, 10, 10, false),
            Err(NestedSandboxError::VsockHostSpoofDenied)
        );
        // Host sending to unbound guest CID denied.
        assert_eq!(
            authorize_vsock_route(&b1, VMADDR_CID_HOST, 11, false),
            Err(NestedSandboxError::VsockBindingMismatch)
        );
    }

    #[test]
    fn e2e_l1_to_l2_nested_virt_smoke_harness() {
        let hw = full_hw();
        let cfg = NestedSandboxConfig {
            l0_quota: GuestQuota::new(16_384, 16, 0).unwrap(),
            l1_quota: GuestQuota::new(4_096, 4, 1).unwrap(),
            l2_quota: GuestQuota::new(1_024, 2, 2).unwrap(),
            l1_vsock: VsockCidBinding::new(10, 1000, 101, 1).unwrap(),
            l2_vsock: VsockCidBinding::new(11, 1000, 102, 2).unwrap(),
            tier: ContainmentTier::ElysianMicroVm,
        };
        let l1_frames = [NptFrameRange::new(0x10_000, 1024, 1).unwrap()];
        let l2_frames = [NptFrameRange::new(0x20_000, 256, 2).unwrap()];
        assert_eq!(cfg.validate(&l1_frames, &l2_frames, &hw), Ok(()));

        // Cross-guest L1 <-> L2 vsock traffic is unconditionally blocked.
        assert_eq!(
            authorize_vsock_route(&cfg.l1_vsock, 10, 11, true),
            Err(NestedSandboxError::VsockGuestToGuestDenied)
        );
        assert_eq!(
            authorize_vsock_route(&cfg.l2_vsock, 11, 10, true),
            Err(NestedSandboxError::VsockGuestToGuestDenied)
        );

        // Monotonic upgrade microVM -> VTL1 succeeds; downgrade fails closed.
        let mut active_tier = cfg.tier;
        assert_eq!(
            upgrade_nested_tier(&mut active_tier, ContainmentTier::ElysianVtl1, &hw),
            Ok(())
        );
        assert_eq!(active_tier, ContainmentTier::ElysianVtl1);
        assert_eq!(
            upgrade_nested_tier(&mut active_tier, ContainmentTier::ElysianMicroVm, &hw),
            Err(NestedSandboxError::TierDowngradeDenied)
        );
        assert_eq!(
            upgrade_nested_tier(&mut active_tier, ContainmentTier::ElysianNs, &hw),
            Err(NestedSandboxError::TierDowngradeDenied)
        );

        // Full lifecycle: Idle -> ActiveL1 -> ActiveL2 -> ActiveL1 -> TearingDown -> TornDown.
        let guard = NestedContainmentGuard::new();
        assert!(guard.begin_l1());
        assert!(guard.begin_l2());
        assert_eq!(guard.state(), NestedLifecycleState::ActiveL2);
        assert!(guard.exit_l2());
        assert!(guard.begin_teardown());
        assert!(!guard.begin_l2());
        assert!(guard.finish_teardown());
        assert!(guard.is_torn_down());
        // Terminal state cannot re-enter L1 or L2.
        assert!(!guard.begin_l1());
        assert!(!guard.begin_l2());
        assert!(!guard.begin_teardown());
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::{NestedContainmentGuard, NestedLifecycleState};

    #[test]
    fn loom_nested_l2_entry_vs_teardown_single_winner() {
        loom::model(|| {
            let guard = Arc::new(NestedContainmentGuard::new());
            assert!(guard.begin_l1());

            let g1 = Arc::clone(&guard);
            let g2 = Arc::clone(&guard);

            let t_l2 = thread::spawn(move || {
                if g1.begin_l2() {
                    if !g1.exit_l2() {
                        assert!(matches!(
                            g1.state(),
                            NestedLifecycleState::TearingDown | NestedLifecycleState::TornDown
                        ));
                    }
                    true
                } else {
                    false
                }
            });
            let t_tear = thread::spawn(move || g2.begin_teardown());

            let _entered_l2 = t_l2.join().expect("l2 thread");
            let tore = t_tear.join().expect("teardown thread");
            // With the atomic CAS loop, teardown always succeeds when racing L1<->L2.
            assert!(tore);
            assert_eq!(guard.state(), NestedLifecycleState::TearingDown);
            assert!(guard.finish_teardown());
            assert!(guard.is_torn_down());
            assert!(!guard.begin_l1());
            assert!(!guard.begin_l2());
        });
    }

    #[test]
    fn loom_nested_concurrent_teardown_single_winner() {
        loom::model(|| {
            let guard = Arc::new(NestedContainmentGuard::new());
            assert!(guard.begin_l1());
            assert!(guard.begin_l2());

            let g1 = Arc::clone(&guard);
            let g2 = Arc::clone(&guard);

            let t1 = thread::spawn(move || {
                if g1.begin_teardown() {
                    assert!(g1.finish_teardown());
                    true
                } else {
                    false
                }
            });
            let t2 = thread::spawn(move || {
                if g2.begin_teardown() {
                    assert!(g2.finish_teardown());
                    true
                } else {
                    false
                }
            });

            let w1 = t1.join().expect("teardown 1");
            let w2 = t2.join().expect("teardown 2");
            assert_ne!(w1, w2, "strictly one thread may claim teardown");
            assert!(guard.is_torn_down());
            assert!(!guard.begin_l1());
            assert!(!guard.begin_l2());
        });
    }
}
