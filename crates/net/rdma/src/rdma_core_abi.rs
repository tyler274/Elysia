// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unified Linux `rdma-core` ABI compatibility layer (`DAB-358`, `[M6.6b]`):
//! - `/dev/infiniband/uverbs*` RC/UC/UD/SRQ/ODP Queue Pair state machine following
//!   the IBTA / Linux `ib_modify_qp_is_ok` transition matrix with a lock-free
//!   packed `(generation << 3) | state` atomic latch.
//! - `/dev/infiniband/rdma_cm` connection lifecycle validator separating
//!   connection-oriented (`RC`) and datagram/multicast (`UD`) state graphs.
//! - `NETLINK_RDMA` (`RDMA_NL_NLDEV`) query header decoder and `RES_GET` /
//!   `SYS_GET` reply encoders reusing [`crate::rdma_core`].

extern crate alloc;

use crate::RdmaError;
use crate::rdma_cm::{
    RDMA_USER_CM_CMD_ACCEPT, RDMA_USER_CM_CMD_JOIN_IP_MCAST, RDMA_USER_CM_CMD_LEAVE_MCAST,
    RDMA_USER_CM_CMD_REJECT,
};
use crate::rdma_core::{
    NLM_F_MULTI, RDMA_NL_NLDEV, RDMA_NLDEV_ATTR_DEV_INDEX, RDMA_NLDEV_ATTR_DEV_NAME,
    RDMA_USER_CM_CMD_BIND_IP, RDMA_USER_CM_CMD_CONNECT, RDMA_USER_CM_CMD_CREATE_ID,
    RDMA_USER_CM_CMD_DESTROY_ID, RDMA_USER_CM_CMD_DISCONNECT, RDMA_USER_CM_CMD_LISTEN,
    RDMA_USER_CM_CMD_RESOLVE_IP, RDMA_USER_CM_CMD_RESOLVE_ROUTE, parse_nlmsg_header,
    rdma_nl_client, rdma_nl_op, rdma_nl_type,
};
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// 1. /dev/infiniband/uverbs* RC/UC/UD/SRQ/ODP Queue Pair state machine
// ---------------------------------------------------------------------------

/// Linux `enum ib_qp_type` transport values supported by `rdma-core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QpTransportType {
    /// Reliable Connection (`IB_QPT_RC = 2`).
    Rc = 2,
    /// Unreliable Connection (`IB_QPT_UC = 3`).
    Uc = 3,
    /// Unreliable Datagram (`IB_QPT_UD = 4`).
    Ud = 4,
}

impl QpTransportType {
    /// Decodes a Linux `ib_qp_type` integer into a supported transport.
    pub const fn from_uapi(raw: u8) -> Result<Self, RdmaError> {
        match raw {
            2 => Ok(Self::Rc),
            3 => Ok(Self::Uc),
            4 => Ok(Self::Ud),
            _ => Err(RdmaError::InvalidArgument),
        }
    }

    /// Returns `true` if this transport supports Shared Receive Queues (`SRQ`).
    #[must_use]
    pub const fn supports_srq(self) -> bool {
        matches!(self, Self::Rc | Self::Uc)
    }

    /// Returns `true` if this transport allows remote RDMA read/write/atomic access flags.
    #[must_use]
    pub const fn supports_rdma_access(self) -> bool {
        matches!(self, Self::Rc | Self::Uc)
    }
}

/// Linux `enum ib_qp_state` (`0..=6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QpAbiState {
    /// Initial unconfigured state (`IB_QPS_RESET = 0`).
    Reset = 0,
    /// Basic access/pkey/port assigned (`IB_QPS_INIT = 1`).
    Init = 1,
    /// Ready to receive (`IB_QPS_RTR = 2`).
    Rtr = 2,
    /// Ready to send (`IB_QPS_RTS = 3`).
    Rts = 3,
    /// Send queue drained (`IB_QPS_SQD = 4`).
    Sqd = 4,
    /// Send queue error (`IB_QPS_SQE = 5`).
    Sqe = 5,
    /// Terminal error state (`IB_QPS_ERR = 6`).
    Err = 6,
}

impl QpAbiState {
    /// Decodes a 3-bit state value (`0..=6`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Reset),
            1 => Some(Self::Init),
            2 => Some(Self::Rtr),
            3 => Some(Self::Rts),
            4 => Some(Self::Sqd),
            5 => Some(Self::Sqe),
            6 => Some(Self::Err),
            _ => None,
        }
    }
}

/// `IB_QP_ACCESS_FLAGS` bitmask subset validated during `modify_qp`.
pub const IB_QP_ACCESS_REMOTE_WRITE: u32 = 1 << 1;
/// `IB_ACCESS_REMOTE_READ`.
pub const IB_QP_ACCESS_REMOTE_READ: u32 = 1 << 2;
/// `IB_ACCESS_REMOTE_ATOMIC`.
pub const IB_QP_ACCESS_REMOTE_ATOMIC: u32 = 1 << 3;
/// Combined remote RDMA access mask forbidden on `UD` QPs.
pub const IB_QP_ACCESS_REMOTE_ALL: u32 =
    IB_QP_ACCESS_REMOTE_WRITE | IB_QP_ACCESS_REMOTE_READ | IB_QP_ACCESS_REMOTE_ATOMIC;

/// Validates an IBTA / Linux `ib_modify_qp_is_ok` state transition for `qp_type`.
pub const fn is_valid_qp_transition(
    qp_type: QpTransportType,
    cur: QpAbiState,
    next: QpAbiState,
) -> bool {
    // Every state may transition to Reset or Err.
    if matches!(next, QpAbiState::Reset | QpAbiState::Err) {
        return true;
    }
    match (cur, next) {
        (QpAbiState::Reset, QpAbiState::Init)
        | (QpAbiState::Init, QpAbiState::Init | QpAbiState::Rtr)
        | (QpAbiState::Rtr, QpAbiState::Rts)
        | (QpAbiState::Rts, QpAbiState::Rts | QpAbiState::Sqd)
        | (QpAbiState::Sqd, QpAbiState::Sqd | QpAbiState::Rts) => true,
        // SQE recovery exists for UC and UD (RC transitions straight to ERR on send fault).
        (QpAbiState::Rts, QpAbiState::Sqe) | (QpAbiState::Sqe, QpAbiState::Rts) => {
            !matches!(qp_type, QpTransportType::Rc)
        }
        _ => false,
    }
}

/// Validates QP capability constraints across transport type, SRQ attachment,
/// ODP memory-region epoch, and remote RDMA access flags.
pub const fn validate_qp_capabilities(
    qp_type: QpTransportType,
    has_srq: bool,
    has_odp: bool,
    odp_active_invalidations: u64,
    access_flags: u32,
) -> Result<(), RdmaError> {
    if has_srq && !qp_type.supports_srq() {
        return Err(RdmaError::InvalidArgument);
    }
    if !qp_type.supports_rdma_access() && (access_flags & IB_QP_ACCESS_REMOTE_ALL) != 0 {
        return Err(RdmaError::AccessDenied);
    }
    // UD cannot host RDMA/ODP remote-fault memory operations with active invalidations.
    if has_odp && odp_active_invalidations > 0 {
        return Err(RdmaError::Busy);
    }
    if has_odp && !qp_type.supports_rdma_access() {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(())
}

// Low 3 bits store `QpAbiState` (`0..=6`); upper 61 bits carry a monotonically
// increasing non-zero generation tag to prevent ABA across resets.
const QP_STATE_MASK: u64 = 0b111;
const QP_GEN_SHIFT: u32 = 3;
const QP_GEN_MAX: u64 = u64::MAX >> QP_GEN_SHIFT;

#[inline]
const fn pack_qp_word(generation: u64, state: QpAbiState) -> u64 {
    (generation << QP_GEN_SHIFT) | (state as u64)
}

#[inline]
const fn next_qp_gen(generation: u64) -> u64 {
    if generation >= QP_GEN_MAX {
        1
    } else {
        generation + 1
    }
}

/// Lock-free atomic Queue Pair state latch coordinating concurrent `modify_qp`,
/// completion-queue polling, and asynchronous error transitions.
pub struct AtomicQpStateWord {
    qp_type: QpTransportType,
    word: AtomicU64,
}

impl AtomicQpStateWord {
    /// Creates a `Reset` QP state word at generation `1` (`const` outside Loom builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(qp_type: QpTransportType) -> Self {
        Self {
            qp_type,
            word: AtomicU64::new(pack_qp_word(1, QpAbiState::Reset)),
        }
    }

    /// Creates a `Reset` QP state word at generation `1` under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(qp_type: QpTransportType) -> Self {
        Self {
            qp_type,
            word: AtomicU64::new(pack_qp_word(1, QpAbiState::Reset)),
        }
    }

    /// Loads `(generation, state)` with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> (u64, QpAbiState) {
        let raw = self.word.load(Ordering::Acquire);
        let state = QpAbiState::from_u8((raw & QP_STATE_MASK) as u8).unwrap_or(QpAbiState::Err);
        (raw >> QP_GEN_SHIFT, state)
    }

    /// Attempts an atomic transition from `expected` at `generation` to `next`,
    /// bumping the generation counter when returning to `Reset`.
    pub fn try_transition(
        &self,
        generation: u64,
        expected: QpAbiState,
        next: QpAbiState,
    ) -> Result<u64, RdmaError> {
        if !is_valid_qp_transition(self.qp_type, expected, next) {
            return Err(RdmaError::InvalidTransition);
        }
        let next_gen = if matches!(next, QpAbiState::Reset) {
            next_qp_gen(generation)
        } else {
            generation
        };
        self.word
            .compare_exchange(
                pack_qp_word(generation, expected),
                pack_qp_word(next_gen, next),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| next_gen)
            .map_err(|_| RdmaError::Busy)
    }
}

// ---------------------------------------------------------------------------
// 2. /dev/infiniband/rdma_cm connection lifecycle validator
// ---------------------------------------------------------------------------

/// High-level `/dev/infiniband/rdma_cm` lifecycle phase for a CM ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdmaCmPhase {
    /// No CM ID allocated yet.
    Uncreated,
    /// `CREATE_ID` succeeded.
    Idle,
    /// `BIND_IP` bound a local endpoint.
    Bound,
    /// `RESOLVE_IP` resolved destination address.
    AddrResolved,
    /// `RESOLVE_ROUTE` resolved path record / route.
    RouteResolved,
    /// `LISTEN` active on a passive `RC` server ID.
    Listening,
    /// `CONNECT` in flight on an active `RC` client ID.
    Connecting,
    /// `ACCEPT` or established notification completed (`RC`).
    Connected,
    /// `DISCONNECT` completed; awaiting `TIMEWAIT_EXIT` or `DESTROY_ID`.
    Disconnecting,
    /// Destroyed (terminal).
    Destroyed,
}

/// Validates one `/dev/infiniband/rdma_cm` command transition for `qp_type`.
///
/// Enforces that `UD` (datagram) IDs cannot enter connection-oriented states
/// (`LISTEN`, `CONNECT`, `ACCEPT`, `REJECT`, `DISCONNECT`), and `RC` IDs follow
/// the strict address -> route -> connect/listen -> connected -> disconnect graph.
pub const fn validate_cm_lifecycle_step(
    cur: RdmaCmPhase,
    cmd: u32,
    qp_type: QpTransportType,
) -> Result<RdmaCmPhase, RdmaError> {
    if matches!(cmd, RDMA_USER_CM_CMD_DESTROY_ID) {
        return if matches!(cur, RdmaCmPhase::Uncreated | RdmaCmPhase::Destroyed) {
            Err(RdmaError::InvalidTransition)
        } else {
            Ok(RdmaCmPhase::Destroyed)
        };
    }

    match (cur, cmd) {
        (RdmaCmPhase::Uncreated, RDMA_USER_CM_CMD_CREATE_ID) => Ok(RdmaCmPhase::Idle),
        (RdmaCmPhase::Idle, RDMA_USER_CM_CMD_BIND_IP) => Ok(RdmaCmPhase::Bound),
        (RdmaCmPhase::Idle | RdmaCmPhase::Bound, RDMA_USER_CM_CMD_RESOLVE_IP) => {
            Ok(RdmaCmPhase::AddrResolved)
        }
        (RdmaCmPhase::AddrResolved, RDMA_USER_CM_CMD_RESOLVE_ROUTE) => {
            Ok(RdmaCmPhase::RouteResolved)
        }
        // Multicast join/leave allowed once address/route resolved on UD.
        (
            RdmaCmPhase::AddrResolved | RdmaCmPhase::RouteResolved | RdmaCmPhase::Bound,
            RDMA_USER_CM_CMD_JOIN_IP_MCAST | RDMA_USER_CM_CMD_LEAVE_MCAST,
        ) => {
            if matches!(qp_type, QpTransportType::Ud) {
                Ok(cur)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        // Connection-oriented commands require RC transport.
        (RdmaCmPhase::Bound, RDMA_USER_CM_CMD_LISTEN) => {
            if matches!(qp_type, QpTransportType::Rc) {
                Ok(RdmaCmPhase::Listening)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        (RdmaCmPhase::RouteResolved, RDMA_USER_CM_CMD_CONNECT) => {
            if matches!(qp_type, QpTransportType::Rc) {
                Ok(RdmaCmPhase::Connecting)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        (RdmaCmPhase::Listening, RDMA_USER_CM_CMD_ACCEPT)
        | (RdmaCmPhase::Connecting, RDMA_USER_CM_CMD_ACCEPT) => {
            if matches!(qp_type, QpTransportType::Rc) {
                Ok(RdmaCmPhase::Connected)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        (RdmaCmPhase::Listening, RDMA_USER_CM_CMD_REJECT) => {
            if matches!(qp_type, QpTransportType::Rc) {
                Ok(RdmaCmPhase::Listening)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        (RdmaCmPhase::Connected | RdmaCmPhase::Connecting, RDMA_USER_CM_CMD_DISCONNECT) => {
            if matches!(qp_type, QpTransportType::Rc) {
                Ok(RdmaCmPhase::Disconnecting)
            } else {
                Err(RdmaError::InvalidArgument)
            }
        }
        _ => Err(RdmaError::InvalidTransition),
    }
}

// ---------------------------------------------------------------------------
// 3. NETLINK_RDMA (RDMA_NL_NLDEV) query & RES_GET/SYS_GET serialization
// ---------------------------------------------------------------------------

/// `RDMA_NLDEV_CMD_RES_GET` (`include/uapi/rdma/rdma_netlink.h`).
pub const RDMA_NLDEV_CMD_RES_GET: u16 = 9;
/// `RDMA_NLDEV_CMD_SYS_GET`.
pub const RDMA_NLDEV_CMD_SYS_GET: u16 = 11;
/// `RDMA_NLDEV_CMD_STAT_GET`.
pub const RDMA_NLDEV_CMD_STAT_GET: u16 = 17;

/// `RDMA_NLDEV_ATTR_RES_SUMMARY`.
pub const RDMA_NLDEV_ATTR_RES_SUMMARY: u16 = 45;
/// `RDMA_NLDEV_ATTR_RES_PD`.
pub const RDMA_NLDEV_ATTR_RES_PD: u16 = 46;
/// `RDMA_NLDEV_ATTR_RES_CQ`.
pub const RDMA_NLDEV_ATTR_RES_CQ: u16 = 47;
/// `RDMA_NLDEV_ATTR_RES_QP`.
pub const RDMA_NLDEV_ATTR_RES_QP: u16 = 48;
/// `RDMA_NLDEV_ATTR_RES_MR`.
pub const RDMA_NLDEV_ATTR_RES_MR: u16 = 49;
/// `RDMA_NLDEV_ATTR_RES_SRQ`.
pub const RDMA_NLDEV_ATTR_RES_SRQ: u16 = 50;
/// `RDMA_NLDEV_SYS_ATTR_NETNS_MODE` (`0 = exclusive`, `1 = shared`).
pub const RDMA_NLDEV_SYS_ATTR_NETNS_MODE: u16 = 66;
/// `RDMA_NLDEV_ATTR_RES_ODP_MR` (Elysia extension summary counter).
pub const RDMA_NLDEV_ATTR_RES_ODP_MR: u16 = 95;

/// Validated `NETLINK_RDMA` (`RDMA_NL_NLDEV`) query header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaNlQueryHeader {
    /// Total message length (`>= 16`, `<= buf.len()`).
    pub len: u32,
    /// `RDMA_NLDEV_CMD_*` opcode.
    pub op: u16,
    /// Raw netlink header flags.
    pub flags: u16,
    /// Sequence number echoed in replies.
    pub seq: u32,
    /// Port ID echoed in replies.
    pub pid: u32,
}

/// Decodes and validates a `NETLINK_RDMA` (`RDMA_NL_NLDEV`) query header.
pub fn decode_nldev_query_header(buf: &[u8]) -> Result<RdmaNlQueryHeader, RdmaError> {
    let (len, msg_type, flags, seq, pid) =
        parse_nlmsg_header(buf).map_err(|_| RdmaError::InvalidArgument)?;
    if rdma_nl_client(msg_type) != RDMA_NL_NLDEV {
        return Err(RdmaError::InvalidArgument);
    }
    Ok(RdmaNlQueryHeader {
        len,
        op: rdma_nl_op(msg_type),
        flags,
        seq,
        pid,
    })
}

/// Live resource counters serialized in `RDMA_NLDEV_CMD_RES_GET`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RdmaNlResSummary {
    /// Protection domain count.
    pub pd_count: u64,
    /// Completion queue count.
    pub cq_count: u64,
    /// Queue pair count.
    pub qp_count: u64,
    /// Memory region count.
    pub mr_count: u64,
    /// Shared receive queue count.
    pub srq_count: u64,
    /// On-demand paging memory region count.
    pub odp_mr_count: u64,
}

/// Computes the 4-byte-aligned total byte length of an NLA attribute with `payload_len`.
#[must_use]
pub const fn aligned_nla_len(payload_len: usize) -> Option<usize> {
    let raw = match payload_len.checked_add(4) {
        Some(v) => v,
        None => return None,
    };
    let rem = raw & 3;
    if rem == 0 {
        Some(raw)
    } else {
        raw.checked_add(4 - rem)
    }
}

/// Maximum InfiniBand/RDMA device name buffer length including trailing NUL (`IB_DEVICE_NAME_MAX`).
const IB_DEVICE_NAME_MAX: usize = 64;

fn push_nla(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let raw_len = payload
        .len()
        .checked_add(4)
        .expect("NLA payload length overflow");
    let nla_len = u16::try_from(raw_len).expect("NLA attribute exceeds u16::MAX");
    out.extend_from_slice(&nla_len.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let pad = (4 - (payload.len() & 3)) & 3;
    out.resize(out.len().checked_add(pad).expect("NLA pad overflow"), 0);
}

fn push_nla_cstr_bounded(out: &mut Vec<u8>, attr_type: u16, value: &str, max_with_nul: usize) {
    let max_body = max_with_nul.saturating_sub(1);
    let body_len = value.len().min(max_body);
    let payload_len = body_len.checked_add(1).expect("NLA cstr overflow");
    let nla_len =
        u16::try_from(payload_len.checked_add(4).expect("NLA header overflow")).expect("u16 NLA");
    out.extend_from_slice(&nla_len.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(&value.as_bytes()[..body_len]);
    out.push(0);
    let pad = (4 - (payload_len & 3)) & 3;
    out.resize(out.len().checked_add(pad).expect("NLA pad overflow"), 0);
}

fn begin_nldev_msg(out: &mut Vec<u8>, op: u16, flags: u16, seq: u32, pid: u32) {
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&rdma_nl_type(RDMA_NL_NLDEV, op).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
}

fn patch_nldev_len(out: &mut [u8]) {
    let total = u32::try_from(out.len()).expect("NETLINK_RDMA message exceeds u32::MAX");
    out[0..4].copy_from_slice(&total.to_le_bytes());
}

/// Encodes one `RDMA_NLDEV_CMD_RES_GET` summary reply with 4-byte-aligned NLA framing.
///
/// Bounds `dev_name` to `IB_DEVICE_NAME_MAX - 1` bytes (NUL-terminated) and writes into
/// a single pre-sized allocation with checked `u16`/`u32` lengths (`CWE-190`).
pub fn encode_nldev_res_get_reply(
    seq: u32,
    pid: u32,
    dev_index: u32,
    dev_name: &str,
    summary: RdmaNlResSummary,
) -> Vec<u8> {
    // 16 (nlmsghdr) + 8 (dev_index) + (4 + 64) (max dev_name) + 4 (nested hdr) + 72 (6 u64 attrs) = 168.
    let mut out = Vec::with_capacity(168);
    begin_nldev_msg(&mut out, RDMA_NLDEV_CMD_RES_GET, NLM_F_MULTI, seq, pid);
    push_nla(
        &mut out,
        RDMA_NLDEV_ATTR_DEV_INDEX,
        &dev_index.to_le_bytes(),
    );
    push_nla_cstr_bounded(
        &mut out,
        RDMA_NLDEV_ATTR_DEV_NAME,
        dev_name,
        IB_DEVICE_NAME_MAX,
    );

    let mut nested = [0u8; 72];
    for (idx, (attr, val)) in [
        (RDMA_NLDEV_ATTR_RES_PD, summary.pd_count),
        (RDMA_NLDEV_ATTR_RES_CQ, summary.cq_count),
        (RDMA_NLDEV_ATTR_RES_QP, summary.qp_count),
        (RDMA_NLDEV_ATTR_RES_MR, summary.mr_count),
        (RDMA_NLDEV_ATTR_RES_SRQ, summary.srq_count),
        (RDMA_NLDEV_ATTR_RES_ODP_MR, summary.odp_mr_count),
    ]
    .into_iter()
    .enumerate()
    {
        let off = idx * 12;
        nested[off..off + 2].copy_from_slice(&12u16.to_le_bytes());
        nested[off + 2..off + 4].copy_from_slice(&attr.to_le_bytes());
        nested[off + 4..off + 12].copy_from_slice(&val.to_le_bytes());
    }
    push_nla(&mut out, RDMA_NLDEV_ATTR_RES_SUMMARY, &nested);
    patch_nldev_len(&mut out);
    out
}

/// Encodes one `RDMA_NLDEV_CMD_SYS_GET` reply reporting `netns` isolation mode.
pub fn encode_nldev_sys_get_reply(seq: u32, pid: u32, exclusive_netns: bool) -> Vec<u8> {
    let mode: u8 = u8::from(!exclusive_netns);
    let mut out = Vec::with_capacity(24);
    begin_nldev_msg(&mut out, RDMA_NLDEV_CMD_SYS_GET, 0, seq, pid);
    push_nla(&mut out, RDMA_NLDEV_SYS_ATTR_NETNS_MODE, &[mode]);
    patch_nldev_len(&mut out);
    out
}

// ---------------------------------------------------------------------------
// Unit tests (non-Loom)
// ---------------------------------------------------------------------------

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn qp_transition_matrix_matches_ibta_per_transport() {
        assert!(is_valid_qp_transition(
            QpTransportType::Rc,
            QpAbiState::Reset,
            QpAbiState::Init
        ));
        assert!(is_valid_qp_transition(
            QpTransportType::Rc,
            QpAbiState::Init,
            QpAbiState::Rtr
        ));
        assert!(is_valid_qp_transition(
            QpTransportType::Rc,
            QpAbiState::Rtr,
            QpAbiState::Rts
        ));
        assert!(!is_valid_qp_transition(
            QpTransportType::Rc,
            QpAbiState::Rts,
            QpAbiState::Sqe
        ));
        assert!(is_valid_qp_transition(
            QpTransportType::Uc,
            QpAbiState::Rts,
            QpAbiState::Sqe
        ));
        assert!(is_valid_qp_transition(
            QpTransportType::Ud,
            QpAbiState::Sqe,
            QpAbiState::Rts
        ));
        assert!(!is_valid_qp_transition(
            QpTransportType::Rc,
            QpAbiState::Reset,
            QpAbiState::Rts
        ));
    }

    #[test]
    fn qp_capabilities_enforce_srq_odp_and_ud_access() {
        assert_eq!(
            validate_qp_capabilities(QpTransportType::Rc, true, true, 0, IB_QP_ACCESS_REMOTE_ALL),
            Ok(())
        );
        assert_eq!(
            validate_qp_capabilities(QpTransportType::Ud, true, false, 0, 0),
            Err(RdmaError::InvalidArgument)
        );
        assert_eq!(
            validate_qp_capabilities(
                QpTransportType::Ud,
                false,
                false,
                0,
                IB_QP_ACCESS_REMOTE_WRITE
            ),
            Err(RdmaError::AccessDenied)
        );
        assert_eq!(
            validate_qp_capabilities(QpTransportType::Rc, false, true, 1, 0),
            Err(RdmaError::Busy)
        );
        assert_eq!(
            validate_qp_capabilities(QpTransportType::Ud, false, true, 0, 0),
            Err(RdmaError::InvalidArgument)
        );
    }

    #[test]
    fn atomic_qp_state_word_advances_and_bumps_gen_on_reset() {
        let qp = AtomicQpStateWord::new(QpTransportType::Rc);
        let (g1, st) = qp.load();
        assert_eq!(g1, 1);
        assert_eq!(st, QpAbiState::Reset);
        assert_eq!(
            qp.try_transition(g1, QpAbiState::Reset, QpAbiState::Init),
            Ok(g1)
        );
        assert_eq!(
            qp.try_transition(g1, QpAbiState::Init, QpAbiState::Rtr),
            Ok(g1)
        );
        assert_eq!(
            qp.try_transition(g1, QpAbiState::Rtr, QpAbiState::Rts),
            Ok(g1)
        );
        let g2 = qp
            .try_transition(g1, QpAbiState::Rts, QpAbiState::Reset)
            .unwrap();
        assert_ne!(g1, g2);
        assert_eq!(
            qp.try_transition(g1, QpAbiState::Reset, QpAbiState::Init),
            Err(RdmaError::Busy)
        );
    }

    #[test]
    fn cm_lifecycle_separates_rc_and_ud() {
        let mut p = RdmaCmPhase::Uncreated;
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_CREATE_ID, QpTransportType::Rc).unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_BIND_IP, QpTransportType::Rc).unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_RESOLVE_IP, QpTransportType::Rc)
            .unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_RESOLVE_ROUTE, QpTransportType::Rc)
            .unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_CONNECT, QpTransportType::Rc).unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_ACCEPT, QpTransportType::Rc).unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_DISCONNECT, QpTransportType::Rc)
            .unwrap();
        p = validate_cm_lifecycle_step(p, RDMA_USER_CM_CMD_DESTROY_ID, QpTransportType::Rc)
            .unwrap();
        assert_eq!(p, RdmaCmPhase::Destroyed);

        // UD rejects LISTEN/CONNECT but permits multicast join/leave.
        let ud_bound = validate_cm_lifecycle_step(
            RdmaCmPhase::Idle,
            RDMA_USER_CM_CMD_BIND_IP,
            QpTransportType::Ud,
        )
        .unwrap();
        assert_eq!(
            validate_cm_lifecycle_step(ud_bound, RDMA_USER_CM_CMD_LISTEN, QpTransportType::Ud),
            Err(RdmaError::InvalidArgument)
        );
        assert_eq!(
            validate_cm_lifecycle_step(
                ud_bound,
                RDMA_USER_CM_CMD_JOIN_IP_MCAST,
                QpTransportType::Ud
            ),
            Ok(ud_bound)
        );
    }

    #[test]
    fn netlink_res_get_and_sys_get_roundtrip_and_reject_bad_headers() {
        let msg = encode_nldev_res_get_reply(
            42,
            1337,
            1,
            "elysia0",
            RdmaNlResSummary {
                pd_count: 2,
                cq_count: 4,
                qp_count: 3,
                mr_count: 5,
                srq_count: 1,
                odp_mr_count: 1,
            },
        );
        assert_eq!(msg.len() % 4, 0);
        let hdr = decode_nldev_query_header(&msg).unwrap();
        assert_eq!(hdr.op, RDMA_NLDEV_CMD_RES_GET);
        assert_eq!(hdr.seq, 42);
        assert_eq!(hdr.pid, 1337);
        assert_eq!(hdr.len as usize, msg.len());

        let sys = encode_nldev_sys_get_reply(7, 99, true);
        assert_eq!(sys.len() % 4, 0);
        let shdr = decode_nldev_query_header(&sys).unwrap();
        assert_eq!(shdr.op, RDMA_NLDEV_CMD_SYS_GET);
        assert_eq!(shdr.seq, 7);

        // Truncated header and wrong netlink client rejected.
        assert_eq!(
            decode_nldev_query_header(&msg[..8]),
            Err(RdmaError::InvalidArgument)
        );
        let mut wrong_client = msg.clone();
        let bad_type = rdma_nl_type(1, RDMA_NLDEV_CMD_RES_GET).to_le_bytes();
        wrong_client[4..6].copy_from_slice(&bad_type);
        assert_eq!(
            decode_nldev_query_header(&wrong_client),
            Err(RdmaError::InvalidArgument)
        );

        // Oversized dev_name (> u16::MAX) is bounded to IB_DEVICE_NAME_MAX without truncation.
        let huge = "x".repeat(70_000);
        let bounded = encode_nldev_res_get_reply(9, 10, 1, &huge, RdmaNlResSummary::default());
        assert_eq!(bounded.len(), 168);
        let bhdr = decode_nldev_query_header(&bounded).unwrap();
        assert_eq!(bhdr.len as usize, bounded.len());
    }
}

// ---------------------------------------------------------------------------
// Loom DPOR concurrency tests
// ---------------------------------------------------------------------------

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_qp_single_init_winner() {
        loom::model(|| {
            let qp = Arc::new(AtomicQpStateWord::new(QpTransportType::Rc));
            let q1 = Arc::clone(&qp);
            let t1 =
                thread::spawn(move || q1.try_transition(1, QpAbiState::Reset, QpAbiState::Init));
            let q2 = Arc::clone(&qp);
            let t2 =
                thread::spawn(move || q2.try_transition(1, QpAbiState::Reset, QpAbiState::Init));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_ok(), r2.is_ok());
            assert_eq!(qp.load().1, QpAbiState::Init);
        });
    }

    #[test]
    fn loom_qp_rts_vs_err_single_winner() {
        loom::model(|| {
            let qp = Arc::new(AtomicQpStateWord::new(QpTransportType::Rc));
            assert!(
                qp.try_transition(1, QpAbiState::Reset, QpAbiState::Init)
                    .is_ok()
            );
            assert!(
                qp.try_transition(1, QpAbiState::Init, QpAbiState::Rtr)
                    .is_ok()
            );

            let q1 = Arc::clone(&qp);
            let t1 = thread::spawn(move || q1.try_transition(1, QpAbiState::Rtr, QpAbiState::Rts));
            let q2 = Arc::clone(&qp);
            let t2 = thread::spawn(move || q2.try_transition(1, QpAbiState::Rtr, QpAbiState::Err));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_ok(), r2.is_ok());
            let final_state = qp.load().1;
            if r1.is_ok() {
                assert_eq!(final_state, QpAbiState::Rts);
            } else {
                assert_eq!(final_state, QpAbiState::Err);
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Kani harnesses (zero kani::assume)
// ---------------------------------------------------------------------------

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_qp_gen_next_stays_nonzero_and_bounded() {
        let raw: u64 = kani::any();
        let cur = if raw == 0 {
            1
        } else if raw > QP_GEN_MAX {
            QP_GEN_MAX
        } else {
            raw
        };
        let next = next_qp_gen(cur);
        assert!(next >= 1 && next <= QP_GEN_MAX);
    }

    #[kani::proof]
    fn kani_ud_forbids_srq_odp_and_remote_access() {
        let has_srq: bool = kani::any();
        let has_odp: bool = kani::any();
        let active_inv: u64 = kani::any();
        let access: u32 = kani::any();
        if validate_qp_capabilities(QpTransportType::Ud, has_srq, has_odp, active_inv, access)
            .is_ok()
        {
            assert!(!has_srq);
            assert!(!has_odp);
            assert_eq!(access & IB_QP_ACCESS_REMOTE_ALL, 0);
        }
    }

    #[kani::proof]
    fn kani_ud_cm_forbids_listen_and_connect() {
        let raw_phase: u8 = kani::any();
        let phase = match raw_phase % 10 {
            0 => RdmaCmPhase::Uncreated,
            1 => RdmaCmPhase::Idle,
            2 => RdmaCmPhase::Bound,
            3 => RdmaCmPhase::AddrResolved,
            4 => RdmaCmPhase::RouteResolved,
            5 => RdmaCmPhase::Listening,
            6 => RdmaCmPhase::Connecting,
            7 => RdmaCmPhase::Connected,
            8 => RdmaCmPhase::Disconnecting,
            _ => RdmaCmPhase::Destroyed,
        };
        assert!(
            validate_cm_lifecycle_step(phase, RDMA_USER_CM_CMD_LISTEN, QpTransportType::Ud)
                .is_err()
        );
        assert!(
            validate_cm_lifecycle_step(phase, RDMA_USER_CM_CMD_CONNECT, QpTransportType::Ud)
                .is_err()
        );
    }

    #[kani::proof]
    fn kani_nla_aligned_len_multiple_of_four() {
        let payload_len: usize = kani::any();
        if let Some(aligned) = aligned_nla_len(payload_len) {
            assert!(aligned >= 4);
            assert_eq!(aligned & 3, 0);
            assert!(aligned >= payload_len + 4);
        }
    }
}
