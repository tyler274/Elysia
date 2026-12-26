// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared pure-safe GPUDirect NVMe <-> GPU `dma-buf` P2P streaming traits,
//! CoW extent planner, and lock-free epoch drain fence (`DAB-1398`).
//!
//! Brings `elysia-zfs::nvme_p2p` fail-closed PCIe ACS / IOMMU eligibility,
//! CoW disjointness, transparent host-bounce fallback, and pin-vs-commit
//! fencing to `fs-xfs`, `fs-f2fs`, and `fs-bcachefs`.

use crate::flash_geometry::{FlashError, MMIO_POISON_U64, NvmeFlashGeometry};
use crate::sync_prim::{AtomicU64, Ordering};

/// Required DMA alignment unit for GPUDirect NVMe <-> GPU P2P transfers (`4 KiB`).
pub const P2P_PAGE_SIZE: u64 = 4096;

/// Maximum extents accepted in a single bounded P2P batch plan.
pub const MAX_P2P_BATCH_EXTENTS: usize = 64;

/// Bit 63: commit/checkpoint has begun; new P2P pins are rejected.
const FENCE_COMMITTING_BIT: u64 = 1u64 << 63;

/// Bit 62: drain completion was signaled exactly once.
const FENCE_DONE_BIT: u64 = 1u64 << 62;

/// Mask isolating active P2P pin count (bits `0..62`).
const FENCE_PIN_MASK: u64 = !(FENCE_COMMITTING_BIT | FENCE_DONE_BIT);

/// Maximum active P2P pins representable in [`AtomicP2pEpochFence`].
pub const MAX_P2P_ACTIVE_PINS: u64 = FENCE_PIN_MASK;

/// Errors returned by the shared P2P streaming planner and CoW validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pError {
    /// Underlying flash geometry validation failed.
    Geometry(FlashError),
    /// Extent length is zero.
    EmptyExtent,
    /// Offset or length is not aligned to [`P2P_PAGE_SIZE`].
    Unaligned,
    /// Address or length arithmetic overflowed `u64`.
    Overflow,
    /// Input carried an all-ones bus-fault poison sentinel (`DAB-1213`).
    PoisonInput,
    /// CoW destination epoch is not strictly greater than the source epoch.
    InvalidEpochOrder,
    /// CoW destination physical range overlaps a protected source extent.
    CowExtentOverlap,
    /// Attempted in-place mutation of a snapshotted extent.
    SnapshotProtected,
    /// Batch exceeded [`MAX_P2P_BATCH_EXTENTS`].
    BatchTooLarge,
}

impl From<FlashError> for P2pError {
    fn from(value: FlashError) -> Self {
        Self::Geometry(value)
    }
}

/// Direction of a direct NVMe <-> GPU `dma-buf` transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pDirection {
    /// Read from NVMe directly into GPU VRAM.
    NvmeToGpu,
    /// Write from GPU VRAM directly to NVMe.
    GpuToNvme,
}

/// Checksum verification mode chosen for a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumMode {
    /// Inline NVMe/IOMMU hardware offload.
    InlineHardware,
    /// GPU compute shader verification before commit/consumption.
    GpuCompute,
    /// Host CPU bounce-buffer verification.
    HostBounce,
}

/// Reason why a transfer transparently falls back to a host bounce buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BounceReason {
    /// PCIe ACS or IOMMU isolation was not verified (fail-closed).
    RouteNotIsolated,
    /// Hardware returned a poison sentinel or transfer exceeds max bytes.
    InvalidHardwareState,
    /// Extent offset or length is not 4 KiB page aligned.
    Unaligned,
    /// Extent is compressed (requires CPU/codec decode).
    Compressed,
    /// Extent is encrypted without inline offload.
    Encrypted,
    /// Extent belongs to a RAID parity stripe.
    ParityStripe,
    /// Extent is snapshotted and cannot be written in place.
    Snapshotted,
    /// Neither inline nor GPU checksum offload is available.
    NoChecksumOffload,
}

/// Physical extent metadata supplied by any filesystem implementing [`FlashExtentSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pExtent {
    /// Starting physical logical block address.
    pub lba_start: u64,
    /// Transfer length in bytes.
    pub byte_len: u64,
    /// Filesystem commit epoch (`txg`, checkpoint, or journal seq).
    pub tx_epoch: u64,
    /// Whether the extent is compressed.
    pub compressed: bool,
    /// Whether the extent is encrypted.
    pub encrypted: bool,
    /// Whether the extent is pinned by a snapshot or clone.
    pub snapshotted: bool,
    /// Whether the extent resides on a RAID parity stripe.
    pub parity_stripe: bool,
}

impl P2pExtent {
    /// Checked physical byte start using `geo`.
    pub const fn byte_start(&self, geo: NvmeFlashGeometry) -> Result<u64, P2pError> {
        if self.lba_start == MMIO_POISON_U64 || self.tx_epoch == MMIO_POISON_U64 {
            return Err(P2pError::PoisonInput);
        }
        match geo.checked_lba_to_bytes(self.lba_start) {
            Ok(v) => Ok(v),
            Err(e) => Err(P2pError::Geometry(e)),
        }
    }

    /// Checked exclusive physical byte end using `geo`.
    pub const fn byte_end(&self, geo: NvmeFlashGeometry) -> Result<u64, P2pError> {
        if self.byte_len == MMIO_POISON_U64 {
            return Err(P2pError::PoisonInput);
        }
        if self.byte_len == 0 {
            return Err(P2pError::EmptyExtent);
        }
        let start = match self.byte_start(geo) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        match start.checked_add(self.byte_len) {
            Some(end) => Ok(end),
            None => Err(P2pError::Overflow),
        }
    }

    /// Returns `true` if `self` and `other` overlap on physical bytes under `geo`.
    pub const fn overlaps(&self, other: &Self, geo: NvmeFlashGeometry) -> Result<bool, P2pError> {
        let a_start = match self.byte_start(geo) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let a_end = match self.byte_end(geo) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let b_start = match other.byte_start(geo) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let b_end = match other.byte_end(geo) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(a_start < b_end && b_start < a_end)
    }
}

/// Hardware isolation and offload capabilities for a GPUDirect NVMe <-> GPU route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pRouteCaps {
    /// Whether IOMMU translation and isolation are active for both endpoints.
    pub iommu_isolated: bool,
    /// Whether PCIe ACS path verification succeeded with no bypass bridges.
    pub acs_verified: bool,
    /// Whether NVMe/IOMMU inline checksum offload is available.
    pub inline_checksum: bool,
    /// Whether a GPU compute checksum verification stage is available.
    pub gpu_checksum: bool,
    /// Maximum single P2P transfer bytes supported by the route.
    pub max_transfer_bytes: u64,
}

/// Execution plan selecting direct P2P or transparent host-bounce fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pPlan {
    /// Transfer direction.
    pub direction: P2pDirection,
    /// Checksum verification path.
    pub checksum_mode: ChecksumMode,
    /// `None` means direct P2P is safe; `Some(reason)` selects host bounce.
    pub bounce_reason: Option<BounceReason>,
    /// Validated transfer byte length.
    pub transfer_bytes: u64,
}

impl P2pPlan {
    /// Returns `true` when the plan executes directly between NVMe and GPU VRAM.
    #[must_use]
    pub const fn is_direct_p2p(&self) -> bool {
        self.bounce_reason.is_none()
    }
}

#[inline]
const fn bounce_plan(
    direction: P2pDirection,
    reason: BounceReason,
    transfer_bytes: u64,
) -> P2pPlan {
    P2pPlan {
        direction,
        checksum_mode: ChecksumMode::HostBounce,
        bounce_reason: Some(reason),
        transfer_bytes,
    }
}

/// Plan a single NVMe <-> GPU transfer fail-closed (`DAB-1213`).
#[must_use]
pub const fn plan_p2p_extent(
    direction: P2pDirection,
    ext: P2pExtent,
    geo: NvmeFlashGeometry,
    caps: P2pRouteCaps,
) -> P2pPlan {
    if caps.max_transfer_bytes == 0
        || caps.max_transfer_bytes == MMIO_POISON_U64
        || ext.byte_len == 0
        || ext.byte_len == MMIO_POISON_U64
        || ext.byte_len > caps.max_transfer_bytes
    {
        return bounce_plan(direction, BounceReason::InvalidHardwareState, ext.byte_len);
    }
    if !caps.iommu_isolated || !caps.acs_verified {
        return bounce_plan(direction, BounceReason::RouteNotIsolated, ext.byte_len);
    }
    let start = match ext.byte_start(geo) {
        Ok(v) => v,
        Err(_) => return bounce_plan(direction, BounceReason::InvalidHardwareState, ext.byte_len),
    };
    if ext.byte_end(geo).is_err() {
        return bounce_plan(direction, BounceReason::InvalidHardwareState, ext.byte_len);
    }
    if start % P2P_PAGE_SIZE != 0 || ext.byte_len % P2P_PAGE_SIZE != 0 {
        return bounce_plan(direction, BounceReason::Unaligned, ext.byte_len);
    }
    if matches!(direction, P2pDirection::GpuToNvme) && ext.snapshotted {
        return bounce_plan(direction, BounceReason::Snapshotted, ext.byte_len);
    }
    if ext.compressed {
        return bounce_plan(direction, BounceReason::Compressed, ext.byte_len);
    }
    if ext.encrypted {
        return bounce_plan(direction, BounceReason::Encrypted, ext.byte_len);
    }
    if ext.parity_stripe {
        return bounce_plan(direction, BounceReason::ParityStripe, ext.byte_len);
    }
    let checksum_mode = if caps.inline_checksum {
        ChecksumMode::InlineHardware
    } else if caps.gpu_checksum {
        ChecksumMode::GpuCompute
    } else {
        return bounce_plan(direction, BounceReason::NoChecksumOffload, ext.byte_len);
    };
    P2pPlan {
        direction,
        checksum_mode,
        bounce_reason: None,
        transfer_bytes: ext.byte_len,
    }
}

/// Validate CoW safety when writing `dst` to replace a protected `src` extent.
pub const fn validate_cow_extent(
    src: &P2pExtent,
    dst: &P2pExtent,
    geo: NvmeFlashGeometry,
) -> Result<(), P2pError> {
    if dst.tx_epoch <= src.tx_epoch {
        return Err(P2pError::InvalidEpochOrder);
    }
    let overlaps = match src.overlaps(dst, geo) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if overlaps {
        return Err(P2pError::CowExtentOverlap);
    }
    Ok(())
}

/// Shared trait implemented by `elysia-zfs`, `fs-xfs`, `fs-f2fs`, and `fs-bcachefs`.
pub trait FlashExtentSource {
    /// Return the validated NVMe namespace geometry backing this filesystem.
    fn flash_geometry(&self) -> NvmeFlashGeometry;

    /// Resolve a logical `(object_id, byte_offset, byte_len)` slice to a physical [`P2pExtent`].
    fn map_p2p_extent(
        &self,
        object_id: u64,
        byte_offset: u64,
        byte_len: u64,
    ) -> Result<P2pExtent, P2pError>;
}

/// Shared sink trait for submitting planned P2P or host-bounce transfers.
pub trait GpuDmaSink {
    /// Query current route isolation and checksum offload capabilities.
    fn route_caps(&self) -> P2pRouteCaps;

    /// Execute `plan` for `ext`, returning the number of bytes transferred.
    fn submit_p2p(&mut self, ext: P2pExtent, plan: P2pPlan) -> Result<u64, P2pError>;
}

/// Lock-free pin-vs-commit epoch fence shared across TXG/checkpoint commit paths.
///
/// Packs `(committing: bit 63, fence_done: bit 62, active_pins: bits 0..62)`
/// into a single `AtomicU64`. Once `begin_commit` sets bit 63, new pins fail
/// closed and `try_complete_drain` returns `true` **at most once** after all
/// active pins release to `0`.
pub struct AtomicP2pEpochFence {
    state: AtomicU64,
}

impl Default for AtomicP2pEpochFence {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicP2pEpochFence {
    /// Construct a fence in the open, unpinned state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Construct a fence in the open, unpinned state.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Acquire one P2P extent pin if commit has not begun and pins have not saturated.
    pub fn try_pin(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (FENCE_COMMITTING_BIT | FENCE_DONE_BIT)) != 0 {
                return false;
            }
            let pins = cur & FENCE_PIN_MASK;
            if pins >= MAX_P2P_ACTIVE_PINS {
                return false;
            }
            let next = cur + 1;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Release one previously acquired pin (`false` if active count is already `0`).
    pub fn try_unpin(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let pins = cur & FENCE_PIN_MASK;
            if pins == 0 {
                return false;
            }
            let next = (cur & !FENCE_PIN_MASK) | (pins - 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latch committing mode, blocking all future [`Self::try_pin`] calls.
    pub fn begin_commit(&self) {
        self.state.fetch_or(FENCE_COMMITTING_BIT, Ordering::AcqRel);
    }

    /// Complete the drain fence exactly once once committing is set and `active_pins == 0`.
    pub fn try_complete_drain(&self) -> bool {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & FENCE_COMMITTING_BIT) == 0
            || (cur & FENCE_DONE_BIT) != 0
            || (cur & FENCE_PIN_MASK) != 0
        {
            return false;
        }
        self.state
            .compare_exchange(
                cur,
                cur | FENCE_DONE_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Read current `(active_pins, committing, fence_done)` state.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool, bool) {
        let raw = self.state.load(Ordering::Acquire);
        (
            raw & FENCE_PIN_MASK,
            (raw & FENCE_COMMITTING_BIT) != 0,
            (raw & FENCE_DONE_BIT) != 0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_caps() -> P2pRouteCaps {
        P2pRouteCaps {
            iommu_isolated: true,
            acs_verified: true,
            inline_checksum: true,
            gpu_checksum: true,
            max_transfer_bytes: 1024 * 1024,
        }
    }

    fn good_ext(lba_start: u64, tx_epoch: u64) -> P2pExtent {
        P2pExtent {
            lba_start,
            byte_len: 8192,
            tx_epoch,
            compressed: false,
            encrypted: false,
            snapshotted: false,
            parity_stripe: false,
        }
    }

    #[test]
    fn planner_fails_closed_on_isolation_poison_and_flags() {
        let geo = NvmeFlashGeometry::NATIVE_4K;
        let ok = plan_p2p_extent(P2pDirection::NvmeToGpu, good_ext(4, 1), geo, good_caps());
        assert!(ok.is_direct_p2p());
        assert_eq!(ok.checksum_mode, ChecksumMode::InlineHardware);

        let mut no_acs = good_caps();
        no_acs.acs_verified = false;
        assert_eq!(
            plan_p2p_extent(P2pDirection::NvmeToGpu, good_ext(4, 1), geo, no_acs).bounce_reason,
            Some(BounceReason::RouteNotIsolated)
        );

        let mut poison = good_ext(4, 1);
        poison.lba_start = MMIO_POISON_U64;
        assert_eq!(
            plan_p2p_extent(P2pDirection::NvmeToGpu, poison, geo, good_caps()).bounce_reason,
            Some(BounceReason::InvalidHardwareState)
        );

        let mut snap = good_ext(4, 1);
        snap.snapshotted = true;
        assert_eq!(
            plan_p2p_extent(P2pDirection::GpuToNvme, snap, geo, good_caps()).bounce_reason,
            Some(BounceReason::Snapshotted)
        );
        // Read of snapshotted extent still allows direct P2P.
        assert!(plan_p2p_extent(P2pDirection::NvmeToGpu, snap, geo, good_caps()).is_direct_p2p());
    }

    #[test]
    fn cow_validation_and_epoch_fence_enforce_invariants() {
        let geo = NvmeFlashGeometry::NATIVE_4K;
        let src = good_ext(4, 10);
        let overlap = good_ext(5, 11);
        let old_epoch = good_ext(20, 10);
        let valid_dst = good_ext(20, 11);

        assert_eq!(
            validate_cow_extent(&src, &overlap, geo),
            Err(P2pError::CowExtentOverlap)
        );
        assert_eq!(
            validate_cow_extent(&src, &old_epoch, geo),
            Err(P2pError::InvalidEpochOrder)
        );
        assert_eq!(validate_cow_extent(&src, &valid_dst, geo), Ok(()));

        let fence = AtomicP2pEpochFence::new();
        assert!(fence.try_pin());
        fence.begin_commit();
        assert!(!fence.try_pin());
        assert!(!fence.try_complete_drain());
        assert!(fence.try_unpin());
        assert!(fence.try_complete_drain());
        assert!(!fence.try_complete_drain());
    }
}
