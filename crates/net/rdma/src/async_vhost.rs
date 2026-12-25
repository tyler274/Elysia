// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-copy `io_uring` / async RDMA completion bridge, `vhost-rdma` virtio
//! command backend, and SR-IOV PF/VF resource partitioning (`DAB-343`).
//!
//! Reuses existing `rdma` primitives with zero duplication:
//! - [`crate::pin::DmaGate`] and [`crate::pin::DmaTicket`] for revoke-before-free
//!   pinning across asynchronous SQE-to-CQE flight.
//! - [`crate::handle::Key`] and [`crate::RdmaError`] for typed key/error semantics.

extern crate alloc;

use crate::RdmaError;
use crate::handle::Key;
use crate::pin::{DmaGate, DmaTicket};
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Zero-copy io_uring / Async RDMA Completion Bridge
// ---------------------------------------------------------------------------

/// `io_uring` SQE flag requesting linked execution of the next entry.
pub const URING_SQE_IO_LINK: u32 = 1 << 0;
/// `io_uring` SQE flag indicating a pre-registered zero-copy fixed buffer.
pub const URING_SQE_FIXED_BUFFER: u32 = 1 << 1;
/// `io_uring` CQE flag indicating additional completions will follow for the same op.
pub const URING_CQE_F_MORE: u32 = 1 << 0;
/// `io_uring` CQE flag indicating the zero-copy fixed buffer stayed pinned through completion.
pub const URING_CQE_F_ZERO_COPY: u32 = 1 << 1;

/// Asynchronous RDMA operation encoded in [`RdmaUringSqe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RdmaUringOp {
    /// Post a send WR referencing a pinned MR.
    PostSend = 1,
    /// Post a receive WR referencing a pinned MR.
    PostRecv = 2,
    /// Poll one batch of completions from a CQ.
    PollCq = 3,
    /// Bind a pre-registered `io_uring` fixed buffer to an RDMA MR `lkey`.
    RegMrFixedBuf = 4,
}

/// Submission queue entry for [`RdmaUringBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaUringSqe {
    /// Caller correlation token echoed verbatim in [`RdmaUringCqe::user_data`].
    pub user_data: u64,
    /// Asynchronous RDMA operation.
    pub op: RdmaUringOp,
    /// `URING_SQE_*` flags.
    pub flags: u32,
    /// Target queue-pair or completion-queue number.
    pub queue_num: u32,
    /// Registered memory region `lkey`.
    pub lkey: Key,
    /// Fixed-buffer slot index (used when `URING_SQE_FIXED_BUFFER` is set).
    pub buf_index: u16,
    /// Byte length of the zero-copy transfer.
    pub len: u32,
}

/// Completion queue entry emitted by [`RdmaUringBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaUringCqe {
    /// Caller correlation token copied from [`RdmaUringSqe::user_data`].
    pub user_data: u64,
    /// Linux-style result (`>= 0` byte count on success, negative errno on failure).
    pub res: i32,
    /// `URING_CQE_F_*` flags.
    pub flags: u32,
}

/// Lock-free SPSC `io_uring` completion ring carrying zero-copy RDMA CQEs.
///
/// Uses `Release`/`Acquire` ordering on `head` and `tail` so every completion
/// written by the producer is visible to the consumer without locks or `unsafe`.
/// Exhaustively model-checked under Loom DPOR.
pub struct RdmaUringRing<const N: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
    user_data: [AtomicU64; N],
    res: [AtomicUsize; N],
    flags: [AtomicUsize; N],
}

impl<const N: usize> RdmaUringRing<N> {
    /// Constructs an empty completion ring of capacity `N`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            user_data: core::array::from_fn(|_| AtomicU64::new(0)),
            res: core::array::from_fn(|_| AtomicUsize::new(0)),
            flags: core::array::from_fn(|_| AtomicUsize::new(0)),
        }
    }

    /// Enqueues a single [`RdmaUringCqe`], returning `Err(RdmaError::TableFull)` if full.
    pub fn try_push(&self, cqe: RdmaUringCqe) -> Result<(), RdmaError> {
        if N == 0 {
            return Err(RdmaError::TableFull);
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= N {
            return Err(RdmaError::TableFull);
        }
        let slot = head % N;
        self.user_data[slot].store(cqe.user_data, Ordering::Relaxed);
        self.res[slot].store(cqe.res as i64 as usize, Ordering::Relaxed);
        self.flags[slot].store(cqe.flags as usize, Ordering::Relaxed);
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Pops the oldest [`RdmaUringCqe`], if available.
    #[must_use]
    pub fn try_pop(&self) -> Option<RdmaUringCqe> {
        if N == 0 {
            return None;
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = tail % N;
        let user_data = self.user_data[slot].load(Ordering::Relaxed);
        let res = self.res[slot].load(Ordering::Relaxed) as isize as i32;
        let flags = self.flags[slot].load(Ordering::Relaxed) as u32;
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(RdmaUringCqe {
            user_data,
            res,
            flags,
        })
    }

    /// Drains up to `max_entries` completions in FIFO order.
    pub fn drain(&self, max_entries: usize) -> Vec<RdmaUringCqe> {
        let mut out = Vec::new();
        for _ in 0..max_entries {
            match self.try_pop() {
                Some(cqe) => out.push(cqe),
                None => break,
            }
        }
        out
    }

    /// Current occupancy (`head - tail`).
    #[must_use]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail)
    }

    /// True if no completions are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<const N: usize> Default for RdmaUringRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// An in-flight zero-copy operation holding its [`DmaTicket`] until CQE emission.
#[derive(Debug)]
pub struct InflightUringOp {
    /// Original submission entry.
    pub sqe: RdmaUringSqe,
    /// Active DMA pin ticket preventing MR deregistration until completion.
    ticket: DmaTicket,
}

impl InflightUringOp {
    /// Completes the operation, pushing its CQE before releasing the DMA ticket.
    pub fn complete<const N: usize>(
        self,
        ring: &RdmaUringRing<N>,
        bytes_or_err: Result<u32, RdmaError>,
    ) -> Result<(), (Self, RdmaError)> {
        let (res, extra_flags) = match bytes_or_err {
            Ok(bytes) => {
                let zc = if (self.sqe.flags & URING_SQE_FIXED_BUFFER) != 0 {
                    URING_CQE_F_ZERO_COPY
                } else {
                    0
                };
                (bytes as i32, zc)
            }
            Err(err) => (-err.errno(), 0),
        };
        let cqe = RdmaUringCqe {
            user_data: self.sqe.user_data,
            res,
            flags: extra_flags,
        };
        if let Err(err) = ring.try_push(cqe) {
            return Err((self, err));
        }
        // Only drop the DMA ticket after the CQE is published to the ring.
        drop(self.ticket);
        Ok(())
    }
}

/// Submits a zero-copy `io_uring` RDMA SQE after acquiring a [`DmaTicket`] from `gate`.
///
/// If the MR is revoking/unmapped/released, fails closed with [`RdmaError::InvalidTransition`]
/// or [`RdmaError::Busy`] without issuing DMA.
pub fn submit_zero_copy_op(
    sqe: RdmaUringSqe,
    gate: &Arc<DmaGate>,
) -> Result<InflightUringOp, RdmaError> {
    if (sqe.flags & !(URING_SQE_IO_LINK | URING_SQE_FIXED_BUFFER)) != 0 {
        return Err(RdmaError::InvalidArgument);
    }
    if sqe.len == 0 && sqe.op != RdmaUringOp::PollCq {
        return Err(RdmaError::InvalidArgument);
    }
    if sqe.len > i32::MAX as u32 {
        return Err(RdmaError::OutOfBounds);
    }
    let ticket = gate.try_begin_dma()?;
    Ok(InflightUringOp { sqe, ticket })
}

// ---------------------------------------------------------------------------
// vhost-rdma Virtio Backend & SR-IOV PF/VF Isolation
// ---------------------------------------------------------------------------

/// `VIRTIO_F_VERSION_1` (bit 32).
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
/// `VIRTIO_F_RING_INDIRECT_DESC` (bit 28).
pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1 << 28;
/// Custom `vhost-rdma` feature: RoCEv2 transport available.
pub const VIRTIO_RDMA_F_ROCEV2: u64 = 1 << 40;
/// Custom `vhost-rdma` feature: UET multi-path transport available.
pub const VIRTIO_RDMA_F_UET: u64 = 1 << 41;
/// Custom `vhost-rdma` feature: SR-IOV VF partitioning enabled.
pub const VIRTIO_RDMA_F_SRIOV: u64 = 1 << 42;
/// Supported `vhost-rdma` feature mask advertised by the backend.
pub const VIRTIO_RDMA_SUPPORTED_FEATURES: u64 = VIRTIO_F_VERSION_1
    | VIRTIO_F_RING_INDIRECT_DESC
    | VIRTIO_RDMA_F_ROCEV2
    | VIRTIO_RDMA_F_UET
    | VIRTIO_RDMA_F_SRIOV;

/// Maximum SR-IOV Virtual Functions managed by one [`SriovPfManager`].
pub const MAX_SRIOV_VFS: usize = 16;

/// Negotiates virtio `vhost-rdma` device/driver feature bits (requires `VIRTIO_F_VERSION_1`).
pub const fn negotiate_vhost_rdma_features(driver_features: u64) -> Result<u64, RdmaError> {
    if (driver_features & VIRTIO_F_VERSION_1) == 0 {
        return Err(RdmaError::InvalidArgument);
    }
    if (driver_features & !VIRTIO_RDMA_SUPPORTED_FEATURES) != 0 {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(driver_features & VIRTIO_RDMA_SUPPORTED_FEATURES)
}

/// Lifecycle state of one SR-IOV Virtual Function (`VF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SriovVfState {
    /// Slot is unallocated.
    Unconfigured,
    /// VF is active and permitted to allocate RDMA resources within its quota.
    Enabled,
    /// VF is draining live resources and in-flight DMA before reset.
    Quiescing,
    /// VF has been cleanly quiesced and reset.
    Reset,
}

/// Per-VF (or total PF) resource quota enforced by [`SriovPfManager`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SriovQuota {
    /// Maximum live protection domains.
    pub max_pd: u32,
    /// Maximum live memory regions.
    pub max_mr: u32,
    /// Maximum live completion queues.
    pub max_cq: u32,
    /// Maximum live queue pairs.
    pub max_qp: u32,
    /// Maximum pinned pages charged across all MRs.
    pub max_pinned_pages: u64,
    /// Maximum aggregate transmit bandwidth in Mbps.
    pub max_tx_mbps: u32,
}

impl SriovQuota {
    /// Adds two quotas with overflow checking.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let (
            Some(max_pd),
            Some(max_mr),
            Some(max_cq),
            Some(max_qp),
            Some(max_pinned_pages),
            Some(max_tx_mbps),
        ) = (
            self.max_pd.checked_add(rhs.max_pd),
            self.max_mr.checked_add(rhs.max_mr),
            self.max_cq.checked_add(rhs.max_cq),
            self.max_qp.checked_add(rhs.max_qp),
            self.max_pinned_pages.checked_add(rhs.max_pinned_pages),
            self.max_tx_mbps.checked_add(rhs.max_tx_mbps),
        )
        else {
            return None;
        };
        Some(Self {
            max_pd,
            max_mr,
            max_cq,
            max_qp,
            max_pinned_pages,
            max_tx_mbps,
        })
    }

    /// True if every field of `self` is `<=` the matching field of `cap`.
    #[must_use]
    pub const fn fits_within(self, cap: Self) -> bool {
        self.max_pd <= cap.max_pd
            && self.max_mr <= cap.max_mr
            && self.max_cq <= cap.max_cq
            && self.max_qp <= cap.max_qp
            && self.max_pinned_pages <= cap.max_pinned_pages
            && self.max_tx_mbps <= cap.max_tx_mbps
    }
}

/// Live resource counters tracked per VF.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SriovUsage {
    /// Live protection domains.
    pub pd: u32,
    /// Live memory regions.
    pub mr: u32,
    /// Live completion queues.
    pub cq: u32,
    /// Live queue pairs.
    pub qp: u32,
    /// Currently pinned pages.
    pub pinned_pages: u64,
    /// Active in-flight DMA operations.
    pub inflight_dma: u32,
}

impl SriovUsage {
    /// True if zero objects and zero DMA operations remain live.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.pd == 0
            && self.mr == 0
            && self.cq == 0
            && self.qp == 0
            && self.pinned_pages == 0
            && self.inflight_dma == 0
    }
}

/// VF-scoped opaque handle preventing cross-VF object access or forgery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SriovHandle {
    /// Owning VF identifier (`1..=MAX_SRIOV_VFS`).
    pub vf_id: u8,
    /// Resource kind tag.
    pub kind_tag: u8,
    /// Underlying generation-checked key.
    pub key: Key,
}

impl SriovHandle {
    /// Validates that `caller_vf` owns this handle, returning [`RdmaError::CrossDomain`]
    /// on any mismatch.
    pub const fn validate_owner(self, caller_vf: u8) -> Result<Key, RdmaError> {
        if self.vf_id == 0 || caller_vf != self.vf_id {
            return Err(RdmaError::CrossDomain);
        }
        Ok(self.key)
    }
}

/// Control virtqueue command emitted by a `vhost-rdma` guest frontend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VhostRdmaCmd {
    /// Query device capabilities and negotiated features.
    QueryDevice,
    /// Allocate a protection domain in the calling VF.
    CreatePd,
    /// Destroy a protection domain in the calling VF.
    DestroyPd {
        /// Handle to destroy.
        handle: SriovHandle,
    },
    /// Register a memory region charging `pages` against the VF pin quota.
    RegMr {
        /// Number of pinned pages requested.
        pages: u64,
    },
    /// Deregister a memory region refunding `pages`.
    DeregMr {
        /// Handle to destroy.
        handle: SriovHandle,
        /// Pinned pages released.
        pages: u64,
    },
    /// Create a completion queue.
    CreateCq,
    /// Destroy a completion queue.
    DestroyCq {
        /// Handle to destroy.
        handle: SriovHandle,
    },
    /// Create a queue pair.
    CreateQp,
    /// Destroy a queue pair.
    DestroyQp {
        /// Handle to destroy.
        handle: SriovHandle,
    },
    /// Begin an in-flight DMA operation against a VF.
    BeginDma,
    /// End an in-flight DMA operation against a VF.
    EndDma,
}

/// Kind tag constants used by [`SriovHandle`].
pub const VHOST_KIND_PD: u8 = 1;
/// Kind tag for MR handles.
pub const VHOST_KIND_MR: u8 = 2;
/// Kind tag for CQ handles.
pub const VHOST_KIND_CQ: u8 = 3;
/// Kind tag for QP handles.
pub const VHOST_KIND_QP: u8 = 4;

/// Response produced by [`SriovPfManager::dispatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VhostRdmaResp {
    /// Negotiated virtio feature mask and remaining PF-bounded VF quota.
    DeviceInfo {
        /// Negotiated virtio feature bits.
        features: u64,
        /// Configured quota for the calling VF.
        quota: SriovQuota,
    },
    /// Newly allocated VF-scoped resource handle.
    Created(SriovHandle),
    /// Command completed with no payload.
    Ack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VfSlot {
    state: SriovVfState,
    quota: SriovQuota,
    usage: SriovUsage,
    next_gen: u16,
    next_idx: u16,
}

impl Default for VfSlot {
    fn default() -> Self {
        Self {
            state: SriovVfState::Unconfigured,
            quota: SriovQuota::default(),
            usage: SriovUsage::default(),
            next_gen: 1,
            next_idx: 1,
        }
    }
}

/// Physical Function (`PF`) manager enforcing SR-IOV quota conservation,
/// cross-VF handle isolation, and revoke-before-reset semantics for `vhost-rdma`.
#[derive(Clone, Debug)]
pub struct SriovPfManager {
    pf_capacity: SriovQuota,
    negotiated_features: u64,
    vfs: [VfSlot; MAX_SRIOV_VFS],
}

impl SriovPfManager {
    /// Creates a new PF manager with aggregate resource ceiling `pf_capacity`.
    pub const fn new(pf_capacity: SriovQuota, driver_features: u64) -> Result<Self, RdmaError> {
        let negotiated = match negotiate_vhost_rdma_features(driver_features) {
            Ok(f) => f,
            Err(e) => return Err(e),
        };
        Ok(Self {
            pf_capacity,
            negotiated_features: negotiated,
            vfs: [VfSlot {
                state: SriovVfState::Unconfigured,
                quota: SriovQuota {
                    max_pd: 0,
                    max_mr: 0,
                    max_cq: 0,
                    max_qp: 0,
                    max_pinned_pages: 0,
                    max_tx_mbps: 0,
                },
                usage: SriovUsage {
                    pd: 0,
                    mr: 0,
                    cq: 0,
                    qp: 0,
                    pinned_pages: 0,
                    inflight_dma: 0,
                },
                next_gen: 1,
                next_idx: 1,
            }; MAX_SRIOV_VFS],
        })
    }

    /// Negotiated `vhost-rdma` virtio feature bits.
    #[must_use]
    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    /// Total quota currently committed across all enabled/quiescing VFs.
    #[must_use]
    pub fn committed_quota(&self) -> SriovQuota {
        let mut sum = SriovQuota::default();
        for slot in &self.vfs {
            if matches!(slot.state, SriovVfState::Enabled | SriovVfState::Quiescing)
                && let Some(next) = sum.checked_add(slot.quota)
            {
                sum = next;
            }
        }
        sum
    }

    fn slot_index(vf_id: u8) -> Result<usize, RdmaError> {
        if vf_id == 0 || (vf_id as usize) > MAX_SRIOV_VFS {
            return Err(RdmaError::InvalidHandle);
        }
        Ok((vf_id - 1) as usize)
    }

    /// Configures and enables `vf_id` (`1..=MAX_SRIOV_VFS`) if the sum of active
    /// VF quotas stays within `pf_capacity`.
    pub fn enable_vf(&mut self, vf_id: u8, quota: SriovQuota) -> Result<(), RdmaError> {
        let idx = Self::slot_index(vf_id)?;
        if matches!(
            self.vfs[idx].state,
            SriovVfState::Enabled | SriovVfState::Quiescing
        ) {
            return Err(RdmaError::InvalidTransition);
        }
        let Some(new_total) = self.committed_quota().checked_add(quota) else {
            return Err(RdmaError::QuotaExceeded);
        };
        if !new_total.fits_within(self.pf_capacity) {
            return Err(RdmaError::QuotaExceeded);
        }
        self.vfs[idx].quota = quota;
        self.vfs[idx].state = SriovVfState::Enabled;
        Ok(())
    }

    /// Transitions `vf_id` from `Enabled` to `Quiescing`, blocking new allocations.
    pub fn begin_quiesce_vf(&mut self, vf_id: u8) -> Result<(), RdmaError> {
        let idx = Self::slot_index(vf_id)?;
        if self.vfs[idx].state != SriovVfState::Enabled {
            return Err(RdmaError::InvalidTransition);
        }
        self.vfs[idx].state = SriovVfState::Quiescing;
        Ok(())
    }

    /// Completes reset of `vf_id` only after all live resources and DMA are drained.
    pub fn reset_vf(&mut self, vf_id: u8) -> Result<(), RdmaError> {
        let idx = Self::slot_index(vf_id)?;
        if self.vfs[idx].state != SriovVfState::Quiescing {
            return Err(RdmaError::InvalidTransition);
        }
        if !self.vfs[idx].usage.is_empty() {
            return Err(RdmaError::Busy);
        }
        self.vfs[idx].quota = SriovQuota::default();
        self.vfs[idx].state = SriovVfState::Reset;
        Ok(())
    }

    /// Reads the current lifecycle state of `vf_id`.
    pub fn vf_state(&self, vf_id: u8) -> Result<SriovVfState, RdmaError> {
        Ok(self.vfs[Self::slot_index(vf_id)?].state)
    }

    /// Dispatches one `vhost-rdma` command on behalf of `caller_vf`.
    pub fn dispatch(
        &mut self,
        caller_vf: u8,
        cmd: VhostRdmaCmd,
    ) -> Result<VhostRdmaResp, RdmaError> {
        let idx = Self::slot_index(caller_vf)?;
        let features = self.negotiated_features;
        let slot = &mut self.vfs[idx];
        match cmd {
            VhostRdmaCmd::QueryDevice => Ok(VhostRdmaResp::DeviceInfo {
                features,
                quota: slot.quota,
            }),
            VhostRdmaCmd::CreatePd => {
                if slot.state != SriovVfState::Enabled {
                    return Err(RdmaError::InvalidTransition);
                }
                if slot.usage.pd >= slot.quota.max_pd {
                    return Err(RdmaError::QuotaExceeded);
                }
                slot.usage.pd += 1;
                Ok(VhostRdmaResp::Created(alloc_handle(
                    slot,
                    caller_vf,
                    VHOST_KIND_PD,
                )))
            }
            VhostRdmaCmd::DestroyPd { handle } => {
                handle.validate_owner(caller_vf)?;
                if handle.kind_tag != VHOST_KIND_PD || slot.usage.pd == 0 {
                    return Err(RdmaError::InvalidHandle);
                }
                slot.usage.pd -= 1;
                Ok(VhostRdmaResp::Ack)
            }
            VhostRdmaCmd::RegMr { pages } => {
                if slot.state != SriovVfState::Enabled {
                    return Err(RdmaError::InvalidTransition);
                }
                if pages == 0 {
                    return Err(RdmaError::InvalidArgument);
                }
                if slot.usage.mr >= slot.quota.max_mr {
                    return Err(RdmaError::QuotaExceeded);
                }
                let Some(next_pages) = slot.usage.pinned_pages.checked_add(pages) else {
                    return Err(RdmaError::QuotaExceeded);
                };
                if next_pages > slot.quota.max_pinned_pages {
                    return Err(RdmaError::QuotaExceeded);
                }
                slot.usage.mr += 1;
                slot.usage.pinned_pages = next_pages;
                Ok(VhostRdmaResp::Created(alloc_handle(
                    slot,
                    caller_vf,
                    VHOST_KIND_MR,
                )))
            }
            VhostRdmaCmd::DeregMr { handle, pages } => {
                handle.validate_owner(caller_vf)?;
                if handle.kind_tag != VHOST_KIND_MR
                    || slot.usage.mr == 0
                    || pages > slot.usage.pinned_pages
                {
                    return Err(RdmaError::InvalidHandle);
                }
                slot.usage.mr -= 1;
                slot.usage.pinned_pages -= pages;
                Ok(VhostRdmaResp::Ack)
            }
            VhostRdmaCmd::CreateCq => {
                if slot.state != SriovVfState::Enabled {
                    return Err(RdmaError::InvalidTransition);
                }
                if slot.usage.cq >= slot.quota.max_cq {
                    return Err(RdmaError::QuotaExceeded);
                }
                slot.usage.cq += 1;
                Ok(VhostRdmaResp::Created(alloc_handle(
                    slot,
                    caller_vf,
                    VHOST_KIND_CQ,
                )))
            }
            VhostRdmaCmd::DestroyCq { handle } => {
                handle.validate_owner(caller_vf)?;
                if handle.kind_tag != VHOST_KIND_CQ || slot.usage.cq == 0 {
                    return Err(RdmaError::InvalidHandle);
                }
                slot.usage.cq -= 1;
                Ok(VhostRdmaResp::Ack)
            }
            VhostRdmaCmd::CreateQp => {
                if slot.state != SriovVfState::Enabled {
                    return Err(RdmaError::InvalidTransition);
                }
                if slot.usage.qp >= slot.quota.max_qp {
                    return Err(RdmaError::QuotaExceeded);
                }
                slot.usage.qp += 1;
                Ok(VhostRdmaResp::Created(alloc_handle(
                    slot,
                    caller_vf,
                    VHOST_KIND_QP,
                )))
            }
            VhostRdmaCmd::DestroyQp { handle } => {
                handle.validate_owner(caller_vf)?;
                if handle.kind_tag != VHOST_KIND_QP || slot.usage.qp == 0 {
                    return Err(RdmaError::InvalidHandle);
                }
                slot.usage.qp -= 1;
                Ok(VhostRdmaResp::Ack)
            }
            VhostRdmaCmd::BeginDma => {
                if slot.state != SriovVfState::Enabled {
                    return Err(RdmaError::InvalidTransition);
                }
                let Some(next) = slot.usage.inflight_dma.checked_add(1) else {
                    return Err(RdmaError::Busy);
                };
                slot.usage.inflight_dma = next;
                Ok(VhostRdmaResp::Ack)
            }
            VhostRdmaCmd::EndDma => {
                if slot.usage.inflight_dma == 0 {
                    return Err(RdmaError::InvalidTransition);
                }
                slot.usage.inflight_dma -= 1;
                Ok(VhostRdmaResp::Ack)
            }
        }
    }
}

fn alloc_handle(slot: &mut VfSlot, vf_id: u8, kind_tag: u8) -> SriovHandle {
    let idx = slot.next_idx;
    let generation = slot.next_gen;
    slot.next_idx = slot.next_idx.wrapping_add(1).max(1);
    if slot.next_idx == 1 {
        slot.next_gen = slot.next_gen.wrapping_add(1).max(1);
    }
    let raw = (u32::from(idx) << 16) | u32::from(generation);
    SriovHandle {
        vf_id,
        kind_tag,
        key: Key(raw),
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::pin::PinPhase;

    #[test]
    fn uring_zero_copy_op_pins_until_cqe_published() {
        let gate = Arc::new(DmaGate::new());
        gate.complete_map().unwrap();
        let ring = RdmaUringRing::<4>::new();
        let sqe = RdmaUringSqe {
            user_data: 0x1234_5678,
            op: RdmaUringOp::PostSend,
            flags: URING_SQE_FIXED_BUFFER,
            queue_num: 1,
            lkey: Key(0x0001_0001),
            buf_index: 3,
            len: 4096,
        };
        let inflight = submit_zero_copy_op(sqe, &gate).unwrap();
        assert_eq!(gate.inflight(), 1);
        assert!(gate.revoke());
        gate.complete_unmap().unwrap();
        // Cannot quiesce while zero-copy op holds its DMA ticket.
        assert_eq!(gate.try_quiesce(), Err(RdmaError::Busy));
        // New ops fail closed once revoking.
        assert!(submit_zero_copy_op(sqe, &gate).is_err());

        inflight.complete(&ring, Ok(4096)).unwrap();
        assert_eq!(gate.inflight(), 0);
        assert_eq!(gate.try_quiesce(), Ok(()));
        assert_eq!(gate.release(), Ok(()));
        assert_eq!(gate.phase(), PinPhase::Released);

        let cqe = ring.try_pop().unwrap();
        assert_eq!(cqe.user_data, 0x1234_5678);
        assert_eq!(cqe.res, 4096);
        assert_eq!(cqe.flags, URING_CQE_F_ZERO_COPY);
        assert!(ring.is_empty());
    }

    #[test]
    fn uring_ring_backpressure_keeps_ticket_alive() {
        let gate = Arc::new(DmaGate::new());
        gate.complete_map().unwrap();
        let ring = RdmaUringRing::<1>::new();
        ring.try_push(RdmaUringCqe {
            user_data: 1,
            res: 64,
            flags: 0,
        })
        .unwrap();
        let sqe = RdmaUringSqe {
            user_data: 2,
            op: RdmaUringOp::PostRecv,
            flags: 0,
            queue_num: 1,
            lkey: Key(1),
            buf_index: 0,
            len: 64,
        };
        let op = submit_zero_copy_op(sqe, &gate).unwrap();
        let (op, err) = op.complete(&ring, Ok(64)).err().unwrap();
        assert_eq!(err, RdmaError::TableFull);
        assert_eq!(gate.inflight(), 1);
        let _ = ring.try_pop();
        op.complete(&ring, Ok(64)).unwrap();
        assert_eq!(gate.inflight(), 0);
        assert_eq!(ring.try_pop().unwrap().user_data, 2);
    }

    #[test]
    fn vhost_rdma_sriov_quota_isolation_and_revoke_before_reset() {
        let pf_cap = SriovQuota {
            max_pd: 4,
            max_mr: 8,
            max_cq: 8,
            max_qp: 8,
            max_pinned_pages: 100,
            max_tx_mbps: 100_000,
        };
        let mut mgr = SriovPfManager::new(
            pf_cap,
            VIRTIO_F_VERSION_1 | VIRTIO_RDMA_F_ROCEV2 | VIRTIO_RDMA_F_UET | VIRTIO_RDMA_F_SRIOV,
        )
        .unwrap();
        // Missing VIRTIO_F_VERSION_1 rejected.
        assert_eq!(
            negotiate_vhost_rdma_features(VIRTIO_RDMA_F_ROCEV2),
            Err(RdmaError::InvalidArgument)
        );
        // Unknown feature bit rejected.
        assert_eq!(
            negotiate_vhost_rdma_features(VIRTIO_F_VERSION_1 | (1 << 63)),
            Err(RdmaError::InvalidArgument)
        );

        let vf_q = SriovQuota {
            max_pd: 2,
            max_mr: 4,
            max_cq: 4,
            max_qp: 4,
            max_pinned_pages: 60,
            max_tx_mbps: 50_000,
        };
        mgr.enable_vf(1, vf_q).unwrap();
        // Second VF exceeding pinned pages or bandwidth is rejected.
        assert_eq!(mgr.enable_vf(2, vf_q), Err(RdmaError::QuotaExceeded));
        let vf2_q = SriovQuota {
            max_pinned_pages: 40,
            max_tx_mbps: 50_000,
            ..vf_q
        };
        mgr.enable_vf(2, vf2_q).unwrap();

        let VhostRdmaResp::Created(mr1) =
            mgr.dispatch(1, VhostRdmaCmd::RegMr { pages: 20 }).unwrap()
        else {
            panic!("expected Created handle");
        };
        // Cross-VF handle forgery rejected.
        assert_eq!(
            mgr.dispatch(
                2,
                VhostRdmaCmd::DeregMr {
                    handle: mr1,
                    pages: 20
                }
            ),
            Err(RdmaError::CrossDomain)
        );
        mgr.dispatch(1, VhostRdmaCmd::BeginDma).unwrap();
        mgr.begin_quiesce_vf(1).unwrap();
        // Cannot create new resources or reset while quiescing with live MR + DMA.
        assert_eq!(
            mgr.dispatch(1, VhostRdmaCmd::CreatePd),
            Err(RdmaError::InvalidTransition)
        );
        assert_eq!(mgr.reset_vf(1), Err(RdmaError::Busy));

        mgr.dispatch(1, VhostRdmaCmd::EndDma).unwrap();
        assert_eq!(mgr.reset_vf(1), Err(RdmaError::Busy));
        mgr.dispatch(
            1,
            VhostRdmaCmd::DeregMr {
                handle: mr1,
                pages: 20,
            },
        )
        .unwrap();
        mgr.reset_vf(1).unwrap();
        assert_eq!(mgr.vf_state(1), Ok(SriovVfState::Reset));
    }
}
