//! Pure-safe `#![no_std]` RDMA Shared Receive Queues (SRQ), eXtended Reliable
//! Connection (XRC) domains, Memory Windows (Type 1 & Type 2), and atomic
//! operations (`DAB-190`).

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Maximum work requests permitted on a single SRQ.
pub const SRQ_MAX_WR: u32 = 4096;
/// Maximum scatter-gather entries per SRQ receive work request.
pub const SRQ_MAX_SGE: u32 = 16;
/// Maximum SRQs or target QPs tracked in one XRC domain.
pub const XRC_MAX_MEMBERS: usize = 64;
/// IBTA Type 1 memory window identifier (`IB_MW_TYPE_1`).
pub const MW_TYPE_1: u8 = 1;
/// IBTA Type 2 memory window identifier (`IB_MW_TYPE_2`).
pub const MW_TYPE_2: u8 = 2;
/// Fixed width in bytes of RDMA atomic operands and replies.
pub const IB_ATOMIC_BYTES: u64 = 8;

/// Kind of shared receive queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrqType {
    /// Basic shared receive queue (`IB_SRQT_BASIC`).
    Basic,
    /// eXtended Reliable Connection receive queue (`IB_SRQT_XRC`).
    Xrc,
    /// Tag-matching receive queue (`IB_SRQT_TM`).
    TagMatching,
}

/// Lifecycle state of an SRQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrqState {
    /// Normal operation; limit event armed if `srq_limit > 0`.
    Active,
    /// Queue depth crossed at or below `srq_limit`; event fired until re-armed.
    LimitReached,
    /// Terminal error state; new receives are rejected.
    Error,
}

/// Capacity and low-watermark attributes for an SRQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrqAttr {
    /// Maximum number of posted receive work requests.
    pub max_wr: u32,
    /// Maximum scatter-gather entries per work request.
    pub max_sge: u32,
    /// Low-watermark threshold (`0` disables limit events).
    pub srq_limit: u32,
}

/// One posted receive buffer descriptor on an SRQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrqRecvEntry {
    /// Caller-supplied work request identifier.
    pub wr_id: u64,
    /// Number of scatter-gather entries attached to this WR.
    pub sge_count: u32,
    /// Total byte capacity described by the WR's SGE list.
    pub bytes: u64,
}

/// Pure-safe Shared Receive Queue state machine.
#[derive(Clone, Debug)]
pub struct SharedReceiveQueue {
    srq_id: u32,
    pd_id: u32,
    srq_type: SrqType,
    xrcd_id: Option<u32>,
    attr: SrqAttr,
    state: SrqState,
    entries: VecDeque<SrqRecvEntry>,
}

impl SharedReceiveQueue {
    /// Creates a new SRQ after validating bounds and XRC domain pairing.
    pub fn new(
        srq_id: u32,
        pd_id: u32,
        srq_type: SrqType,
        xrcd_id: Option<u32>,
        attr: SrqAttr,
    ) -> Result<Self, RdmaError> {
        if attr.max_wr == 0
            || attr.max_wr > SRQ_MAX_WR
            || attr.max_sge == 0
            || attr.max_sge > SRQ_MAX_SGE
            || attr.srq_limit > attr.max_wr
        {
            return Err(RdmaError::InvalidArgument);
        }
        match (srq_type, xrcd_id) {
            (SrqType::Xrc, Some(_)) => {}
            (SrqType::Xrc, None) => return Err(RdmaError::InvalidArgument),
            (_, Some(_)) => return Err(RdmaError::InvalidArgument),
            (_, None) => {}
        }
        Ok(Self {
            srq_id,
            pd_id,
            srq_type,
            xrcd_id,
            attr,
            state: SrqState::Active,
            entries: VecDeque::new(),
        })
    }

    /// SRQ identifier.
    pub const fn srq_id(&self) -> u32 {
        self.srq_id
    }

    /// Owning protection domain identifier.
    pub const fn pd_id(&self) -> u32 {
        self.pd_id
    }

    /// SRQ kind.
    pub const fn srq_type(&self) -> SrqType {
        self.srq_type
    }

    /// Associated XRC domain identifier, if `SrqType::Xrc`.
    pub const fn xrcd_id(&self) -> Option<u32> {
        self.xrcd_id
    }

    /// Current SRQ state.
    pub const fn state(&self) -> SrqState {
        self.state
    }

    /// Current number of posted receive work requests.
    pub fn depth(&self) -> u32 {
        self.entries.len() as u32
    }

    /// Posts one receive work request onto the SRQ tail.
    pub fn post_recv(&mut self, entry: SrqRecvEntry) -> Result<(), RdmaError> {
        if self.state == SrqState::Error {
            return Err(RdmaError::InvalidTransition);
        }
        if entry.sge_count > self.attr.max_sge {
            return Err(RdmaError::OutOfBounds);
        }
        if self.depth() >= self.attr.max_wr {
            return Err(RdmaError::QuotaExceeded);
        }
        self.entries.push_back(entry);
        Ok(())
    }

    /// Consumes the oldest posted receive WR. Returns `(entry, limit_event)` where
    /// `limit_event` is `true` on the transition into [`SrqState::LimitReached`].
    pub fn consume_recv(&mut self) -> Result<(SrqRecvEntry, bool), RdmaError> {
        if self.state == SrqState::Error {
            return Err(RdmaError::InvalidTransition);
        }
        let entry = self.entries.pop_front().ok_or(RdmaError::OutOfBounds)?;
        let limit_event = if self.state == SrqState::Active
            && self.attr.srq_limit > 0
            && self.depth() <= self.attr.srq_limit
        {
            self.state = SrqState::LimitReached;
            true
        } else {
            false
        };
        Ok((entry, limit_event))
    }

    /// Re-arms `srq_limit` (`0` disables limit notifications).
    pub fn modify_limit(&mut self, new_limit: u32) -> Result<(), RdmaError> {
        if self.state == SrqState::Error {
            return Err(RdmaError::InvalidTransition);
        }
        if new_limit > self.attr.max_wr {
            return Err(RdmaError::InvalidArgument);
        }
        self.attr.srq_limit = new_limit;
        self.state = SrqState::Active;
        Ok(())
    }

    /// Moves the SRQ to its terminal error state.
    pub fn mark_error(&mut self) {
        self.state = SrqState::Error;
    }
}

/// eXtended Reliable Connection domain enforcing shared isolation between XRC
/// SRQs and target QPs.
#[derive(Clone, Debug)]
pub struct XrcDomain {
    xrcd_id: u32,
    pd_id: u32,
    srq_ids: Vec<u32>,
    tgt_qp_ids: Vec<u32>,
}

impl XrcDomain {
    /// Creates an empty XRC domain bound to `pd_id`.
    pub const fn new(xrcd_id: u32, pd_id: u32) -> Self {
        Self {
            xrcd_id,
            pd_id,
            srq_ids: Vec::new(),
            tgt_qp_ids: Vec::new(),
        }
    }

    /// XRC domain identifier.
    pub const fn xrcd_id(&self) -> u32 {
        self.xrcd_id
    }

    /// Owning protection domain identifier.
    pub const fn pd_id(&self) -> u32 {
        self.pd_id
    }

    /// Attaches an XRC SRQ to this domain.
    pub fn attach_srq(&mut self, srq: &SharedReceiveQueue) -> Result<(), RdmaError> {
        if srq.srq_type() != SrqType::Xrc
            || srq.xrcd_id() != Some(self.xrcd_id)
            || srq.pd_id() != self.pd_id
        {
            return Err(RdmaError::CrossDomain);
        }
        if self.srq_ids.contains(&srq.srq_id()) {
            return Err(RdmaError::InvalidArgument);
        }
        if self.srq_ids.len() >= XRC_MAX_MEMBERS {
            return Err(RdmaError::TableFull);
        }
        self.srq_ids.push(srq.srq_id());
        Ok(())
    }

    /// Attaches a target QP (owned by `qp_pd_id`) to this domain.
    pub fn attach_tgt_qp(&mut self, qp_num: u32, qp_pd_id: u32) -> Result<(), RdmaError> {
        if qp_pd_id != self.pd_id {
            return Err(RdmaError::CrossDomain);
        }
        if self.tgt_qp_ids.contains(&qp_num) {
            return Err(RdmaError::InvalidArgument);
        }
        if self.tgt_qp_ids.len() >= XRC_MAX_MEMBERS {
            return Err(RdmaError::TableFull);
        }
        self.tgt_qp_ids.push(qp_num);
        Ok(())
    }

    /// Verifies that both `tgt_qp_num` and `srq_id` are members of this XRC domain.
    pub fn validate_route(&self, tgt_qp_num: u32, srq_id: u32) -> Result<(), RdmaError> {
        if self.tgt_qp_ids.contains(&tgt_qp_num) && self.srq_ids.contains(&srq_id) {
            Ok(())
        } else {
            Err(RdmaError::CrossDomain)
        }
    }
}

/// Memory Window type (`IB_MW_TYPE_1` vs `IB_MW_TYPE_2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MwType {
    /// Type 1 MW: bound via `post_send(IB_WR_BIND_MW)`, rebound freely by owning PD.
    Type1 = MW_TYPE_1,
    /// Type 2 MW: bound exclusively to one QP and invalidated only by that QP.
    Type2 = MW_TYPE_2,
}

/// Lifecycle state of a memory window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MwState {
    /// Unbound and unusable by remote peers.
    Free = 0,
    /// Bound to a parent memory region subrange with an active `rkey`.
    Bound = 1,
    /// Invalidated; `rkey` generation bumped and cannot be reused without rebind.
    Invalidated = 2,
}

const MW_STATE_MASK: u64 = 0x3;
const MW_GEN_SHIFT: u32 = 2;

/// Packs `(generation, state)` into one atomic word.
pub const fn pack_mw_rkey_state(generation: u64, state: MwState) -> u64 {
    (generation << MW_GEN_SHIFT) | (state as u64)
}

/// Unpacks `(generation, state)` from a packed atomic word.
pub const fn unpack_mw_rkey_state(word: u64) -> (u64, MwState) {
    let state = match word & MW_STATE_MASK {
        0 => MwState::Free,
        1 => MwState::Bound,
        _ => MwState::Invalidated,
    };
    (word >> MW_GEN_SHIFT, state)
}

/// Lock-free generation latch for memory window `rkey` bind/invalidate ordering.
#[derive(Debug)]
pub struct MwRkeyLatch {
    word: AtomicU64,
}

impl Default for MwRkeyLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl MwRkeyLatch {
    /// Creates a latch in [`MwState::Free`] with generation `0`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_mw_rkey_state(0, MwState::Free)),
        }
    }

    /// Creates a latch in [`MwState::Free`] with generation `0`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_mw_rkey_state(0, MwState::Free)),
        }
    }

    /// Loads the current `(generation, state)`.
    pub fn snapshot(&self) -> (u64, MwState) {
        unpack_mw_rkey_state(self.word.load(Ordering::Acquire))
    }

    /// Transitions into [`MwState::Bound`], strictly bumping generation so prior
    /// `rkey`s can never alias the new binding.
    pub fn bind(&self, mw_type: MwType) -> Result<u64, RdmaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (epoch, state) = unpack_mw_rkey_state(cur);
            if mw_type == MwType::Type2 && state == MwState::Bound {
                return Err(RdmaError::InvalidTransition);
            }
            let next_gen = epoch.checked_add(1).ok_or(RdmaError::QuotaExceeded)?;
            let next = pack_mw_rkey_state(next_gen, MwState::Bound);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_gen),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Invalidates a currently bound MW, strictly bumping generation.
    pub fn invalidate(&self) -> Result<u64, RdmaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (epoch, state) = unpack_mw_rkey_state(cur);
            if state != MwState::Bound {
                return Err(RdmaError::InvalidTransition);
            }
            let next_gen = epoch.checked_add(1).ok_or(RdmaError::QuotaExceeded)?;
            let next = pack_mw_rkey_state(next_gen, MwState::Invalidated);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_gen),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Parameters required to bind a [`MemoryWindow`] onto a subrange of an MR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MwBindRequest {
    /// Protection domain owning the parent MR.
    pub mr_pd_id: u32,
    /// Access flags of the parent MR.
    pub mr_access: Access,
    /// Starting virtual address of the parent MR.
    pub mr_base: u64,
    /// Byte length of the parent MR.
    pub mr_len: u64,
    /// Requested starting virtual address of the MW.
    pub mw_addr: u64,
    /// Requested byte length of the MW.
    pub mw_len: u64,
    /// Requested remote/local access flags for the MW.
    pub mw_access_raw: u32,
    /// Protection domain owning the binding QP.
    pub qp_pd_id: u32,
    /// QP number issuing the bind.
    pub qp_num: u32,
}

/// Validated pure-safe Type 1 / Type 2 RDMA Memory Window.
#[derive(Debug)]
pub struct MemoryWindow {
    mw_id: u32,
    pd_id: u32,
    mw_type: MwType,
    bound_range: Option<(u64, u64)>,
    bound_access: Option<Access>,
    bound_qp: Option<u32>,
    latch: MwRkeyLatch,
}

impl MemoryWindow {
    /// Allocates an unbound memory window in `pd_id`.
    #[cfg(not(loom))]
    pub const fn new(mw_id: u32, pd_id: u32, mw_type: MwType) -> Self {
        Self {
            mw_id,
            pd_id,
            mw_type,
            bound_range: None,
            bound_access: None,
            bound_qp: None,
            latch: MwRkeyLatch::new(),
        }
    }

    /// Allocates an unbound memory window in `pd_id`.
    #[cfg(loom)]
    pub fn new(mw_id: u32, pd_id: u32, mw_type: MwType) -> Self {
        Self {
            mw_id,
            pd_id,
            mw_type,
            bound_range: None,
            bound_access: None,
            bound_qp: None,
            latch: MwRkeyLatch::new(),
        }
    }

    /// Window identifier.
    pub const fn mw_id(&self) -> u32 {
        self.mw_id
    }

    /// Current `(generation, state)`.
    pub fn snapshot(&self) -> (u64, MwState) {
        self.latch.snapshot()
    }

    /// Validates cross-PD isolation, parent `MW_BIND` privilege, access subsetting,
    /// and overflow-checked subrange containment, then binds the window and returns
    /// the new `rkey` generation.
    pub fn bind(&mut self, req: MwBindRequest) -> Result<u64, RdmaError> {
        if req.mr_pd_id != self.pd_id || req.qp_pd_id != self.pd_id {
            return Err(RdmaError::CrossDomain);
        }
        if !req.mr_access.contains(Access::MW_BIND) {
            return Err(RdmaError::AccessDenied);
        }
        let mw_access = Access::decode(req.mw_access_raw)?;
        // Reject privilege escalation outside the parent MR's granted flags.
        let allowed = req
            .mr_access
            .difference(Access::MW_BIND.union(Access::ON_DEMAND));
        if !allowed.contains(mw_access) {
            return Err(RdmaError::AccessDenied);
        }
        if req.mw_len == 0 || req.mr_len == 0 {
            return Err(RdmaError::OutOfBounds);
        }
        let mr_end = req
            .mr_base
            .checked_add(req.mr_len)
            .ok_or(RdmaError::OutOfBounds)?;
        let mw_end = req
            .mw_addr
            .checked_add(req.mw_len)
            .ok_or(RdmaError::OutOfBounds)?;
        if req.mw_addr < req.mr_base || mw_end > mr_end {
            return Err(RdmaError::OutOfBounds);
        }
        let new_gen = self.latch.bind(self.mw_type)?;
        self.bound_range = Some((req.mw_addr, req.mw_len));
        self.bound_access = Some(mw_access);
        self.bound_qp = match self.mw_type {
            MwType::Type1 => None,
            MwType::Type2 => Some(req.qp_num),
        };
        Ok(new_gen)
    }

    /// Invalidates the window. For Type 2 MWs, only the binding QP may invalidate.
    pub fn local_invalidate(&mut self, qp_num: u32) -> Result<u64, RdmaError> {
        if self.mw_type == MwType::Type2 && self.bound_qp != Some(qp_num) {
            return Err(RdmaError::AccessDenied);
        }
        let new_gen = self.latch.invalidate()?;
        self.bound_range = None;
        self.bound_access = None;
        self.bound_qp = None;
        Ok(new_gen)
    }
}

/// Supported 64-bit RDMA atomic operations (standard and masked IBTA extensions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    /// Standard 64-bit compare-and-swap.
    CmpAndSwp {
        /// Expected value.
        compare: u64,
        /// Replacement value when equal.
        swap: u64,
    },
    /// Standard 64-bit wrapping fetch-and-add.
    FetchAndAdd {
        /// Increment added to target.
        add: u64,
    },
    /// Masked 64-bit compare-and-swap.
    MaskedCmpAndSwp {
        /// Expected bits under `compare_mask`.
        compare: u64,
        /// Replacement bits under `swap_mask`.
        swap: u64,
        /// Mask applied to comparison.
        compare_mask: u64,
        /// Mask applied to writeback.
        swap_mask: u64,
    },
    /// Masked 64-bit fetch-and-add without carry across `field_boundary` bits.
    MaskedFetchAndAdd {
        /// Increment added to target.
        add: u64,
        /// Bitmask marking the highest bit of each independent sub-field.
        field_boundary: u64,
    },
}

/// Validates target alignment, length, and permissions for an RDMA atomic operation.
pub const fn validate_atomic_target(addr: u64, len: u64, access: Access) -> Result<(), RdmaError> {
    if (addr & (IB_ATOMIC_BYTES - 1)) != 0 || len != IB_ATOMIC_BYTES {
        return Err(RdmaError::OutOfBounds);
    }
    if !access.contains(Access::REMOTE_ATOMIC) || !access.contains(Access::LOCAL_WRITE) {
        return Err(RdmaError::AccessDenied);
    }
    Ok(())
}

/// Executes an IBTA atomic operation on `target`, returning the original 64-bit value.
pub fn apply_rdma_atomic(target: &mut u64, op: AtomicOp) -> u64 {
    let old = *target;
    *target = match op {
        AtomicOp::CmpAndSwp { compare, swap } => {
            if old == compare {
                swap
            } else {
                old
            }
        }
        AtomicOp::FetchAndAdd { add } => old.wrapping_add(add),
        AtomicOp::MaskedCmpAndSwp {
            compare,
            swap,
            compare_mask,
            swap_mask,
        } => {
            if (old & compare_mask) == (compare & compare_mask) {
                (old & !swap_mask) | (swap & swap_mask)
            } else {
                old
            }
        }
        AtomicOp::MaskedFetchAndAdd {
            add,
            field_boundary,
        } => masked_add_64(old, add, field_boundary),
    };
    old
}

/// Adds `add` to `old` while blocking carry propagation across every bit set in
/// `field_boundary` (per IBTA `MASKED_ATOMIC_FETCH_AND_ADD`).
pub const fn masked_add_64(old: u64, add: u64, field_boundary: u64) -> u64 {
    let carry_suppress = !field_boundary;
    let sum_no_carry = old ^ add;
    let mut carry = (old & add) & carry_suppress;
    let mut res = sum_no_carry;
    // Propagate carries bounded by 64 bits with carry stopped at field boundaries.
    let mut i = 0u32;
    while i < 63 {
        let shifted = carry << 1;
        if shifted == 0 {
            break;
        }
        carry = (res & shifted) & carry_suppress;
        res ^= shifted;
        i += 1;
    }
    res
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn srq_lifecycle_limit_and_xrc_isolation() {
        let attr = SrqAttr {
            max_wr: 4,
            max_sge: 2,
            srq_limit: 1,
        };
        let mut srq =
            SharedReceiveQueue::new(7, 1, SrqType::Xrc, Some(9), attr).expect("valid xrc srq");
        srq.post_recv(SrqRecvEntry {
            wr_id: 100,
            sge_count: 1,
            bytes: 64,
        })
        .expect("post 1");
        srq.post_recv(SrqRecvEntry {
            wr_id: 101,
            sge_count: 2,
            bytes: 128,
        })
        .expect("post 2");
        assert_eq!(
            srq.post_recv(SrqRecvEntry {
                wr_id: 102,
                sge_count: 3,
                bytes: 64,
            }),
            Err(RdmaError::OutOfBounds)
        );
        let (e1, fired) = srq.consume_recv().expect("consume 1");
        assert_eq!(e1.wr_id, 100);
        assert!(fired);
        assert_eq!(srq.state(), SrqState::LimitReached);
        let (_e2, fired2) = srq.consume_recv().expect("consume 2");
        assert!(!fired2);
        srq.modify_limit(2).expect("rearm");
        assert_eq!(srq.state(), SrqState::Active);

        let mut xrcd = XrcDomain::new(9, 1);
        xrcd.attach_srq(&srq).expect("attach srq");
        xrcd.attach_tgt_qp(42, 1).expect("attach tgt qp");
        assert_eq!(xrcd.attach_tgt_qp(43, 2), Err(RdmaError::CrossDomain));
        assert!(xrcd.validate_route(42, 7).is_ok());
        assert_eq!(xrcd.validate_route(99, 7), Err(RdmaError::CrossDomain));
    }

    #[test]
    fn memory_window_type1_type2_and_atomics() {
        let mr_access = Access::LOCAL_WRITE | Access::REMOTE_READ | Access::MW_BIND;
        let mut mw2 = MemoryWindow::new(3, 10, MwType::Type2);
        let req = MwBindRequest {
            mr_pd_id: 10,
            mr_access,
            mr_base: 0x1000,
            mr_len: 0x4000,
            mw_addr: 0x2000,
            mw_len: 0x1000,
            mw_access_raw: Access::REMOTE_READ.bits(),
            qp_pd_id: 10,
            qp_num: 77,
        };
        let g1 = mw2.bind(req).expect("bind type2");
        assert_eq!(g1, 1);
        // Type 2 refuses rebind while already bound and refuses invalidation by another QP.
        assert_eq!(mw2.bind(req), Err(RdmaError::InvalidTransition));
        assert_eq!(mw2.local_invalidate(78), Err(RdmaError::AccessDenied));
        let g2 = mw2.local_invalidate(77).expect("owner invalidate");
        assert_eq!(g2, 2);
        // Escalating to REMOTE_WRITE is rejected.
        assert_eq!(
            mw2.bind(MwBindRequest {
                mw_access_raw: (Access::LOCAL_WRITE | Access::REMOTE_WRITE).bits(),
                ..req
            }),
            Err(RdmaError::AccessDenied)
        );
        // Atomics alignment and masked non-carrying add.
        assert_eq!(
            validate_atomic_target(0x1004, 8, Access::LOCAL_WRITE | Access::REMOTE_ATOMIC),
            Err(RdmaError::OutOfBounds)
        );
        assert!(
            validate_atomic_target(0x1000, 8, Access::LOCAL_WRITE | Access::REMOTE_ATOMIC).is_ok()
        );
        let mut val = 0x00ff_0001u64;
        let old = apply_rdma_atomic(
            &mut val,
            AtomicOp::MaskedFetchAndAdd {
                add: 0x0001_0001,
                field_boundary: 0x0000_0000_0080_0000,
            },
        );
        assert_eq!(old, 0x00ff_0001);
        // Carry blocked at bit 23 (0x0080_0000): 0x00ff wraps within bits 16..=23 -> 0x0000.
        assert_eq!(val, 0x0000_0002);
        let mut cas = 0xaa_bb_cc_ddu64;
        assert_eq!(
            apply_rdma_atomic(
                &mut cas,
                AtomicOp::MaskedCmpAndSwp {
                    compare: 0x00_00_cc_00,
                    swap: 0x00_00_55_00,
                    compare_mask: 0x00_00_ff_00,
                    swap_mask: 0x00_00_ff_00,
                }
            ),
            0xaa_bb_cc_dd
        );
        assert_eq!(cas, 0xaa_bb_55_dd);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use alloc::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_mw_type2_concurrent_bind_exclusive() {
        loom::model(|| {
            let latch = Arc::new(MwRkeyLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.bind(MwType::Type2));
            let t2 = thread::spawn(move || l2.bind(MwType::Type2));
            let r1 = t1.join().expect("t1");
            let r2 = t2.join().expect("t2");
            assert!(r1.is_ok() ^ r2.is_ok());
            assert_eq!(latch.snapshot(), (1, MwState::Bound));
        });
    }
}

#[cfg(kani)]
mod srq_mw_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_mw_rkey_pack_roundtrip() {
        let raw_gen: u64 = kani::any();
        let epoch = raw_gen & ((1u64 << 62) - 1);
        let state_bits: u8 = kani::any();
        let state = match state_bits % 3 {
            0 => MwState::Free,
            1 => MwState::Bound,
            _ => MwState::Invalidated,
        };
        let packed = pack_mw_rkey_state(epoch, state);
        let (ug, us) = unpack_mw_rkey_state(packed);
        assert_eq!(ug, epoch);
        assert_eq!(us, state);
    }

    #[kani::proof]
    fn kani_atomic_target_requires_8_byte_alignment() {
        let addr: u64 = kani::any();
        let len: u64 = kani::any();
        if validate_atomic_target(addr, len, Access::LOCAL_WRITE | Access::REMOTE_ATOMIC).is_ok() {
            assert_eq!(addr % 8, 0);
            assert_eq!(len, 8);
        }
    }
}
