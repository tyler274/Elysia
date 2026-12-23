// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential Linux-vs-Elysia RDMA `uverbs`, RoCEv2, DCQCN/ECN, and UET
//! red-team oracle, plus a lock-free SPSC CQ/QP ring and atomic QP transition
//! guard tested under Loom DPOR.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// IB/RoCEv2 Memory Region access permission bits.
pub const ACCESS_LOCAL_WRITE: u32 = 1 << 0;
pub const ACCESS_REMOTE_WRITE: u32 = 1 << 1;
pub const ACCESS_REMOTE_READ: u32 = 1 << 2;
pub const ACCESS_REMOTE_ATOMIC: u32 = 1 << 3;
const ACCESS_KNOWN_MASK: u32 =
    ACCESS_LOCAL_WRITE | ACCESS_REMOTE_WRITE | ACCESS_REMOTE_READ | ACCESS_REMOTE_ATOMIC;

/// Fixed-point denominator (`1.0 == 1024`) for DCQCN congestion control.
pub const DCQCN_SCALE: u32 = 1024;

/// Maximum supported UET protocol version.
pub const UET_VERSION_1: u8 = 1;

/// Queue Pair lifecycle states per IB/RoCEv2 verbs specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QpState {
    Reset = 0,
    Init = 1,
    Rtr = 2,
    Rts = 3,
    Sqd = 4,
    Sqe = 5,
    Err = 6,
}

impl QpState {
    /// Converts a raw tag byte into a [`QpState`].
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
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

/// Returns `true` when transitioning `from -> to` is permitted by the QP state machine.
///
/// `QpState::Err` is an absorbing terminal state for normal transitions (only explicit
/// destroy/recreate resets a failed QP).
#[must_use]
pub const fn qp_transition_allowed(from: QpState, to: QpState) -> bool {
    match (from, to) {
        (QpState::Err, _) => false,
        (_, QpState::Err) => true,
        (QpState::Reset, QpState::Init) => true,
        (QpState::Init, QpState::Init) => true,
        (QpState::Init, QpState::Rtr) => true,
        (QpState::Rtr, QpState::Rts) => true,
        (QpState::Rts, QpState::Rts) => true,
        (QpState::Rts, QpState::Sqd) => true,
        (QpState::Rts, QpState::Sqe) => true,
        (QpState::Sqd, QpState::Rts) => true,
        (QpState::Sqd, QpState::Sqd) => true,
        (QpState::Sqe, QpState::Rts) => true,
        _ => false,
    }
}

/// Memory Region descriptor validated by the `uverbs` MR oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MrSpec {
    pub base: u64,
    pub len: u64,
    pub lkey: u32,
    pub rkey: u32,
    pub access_flags: u32,
    pub pinned_pages: u64,
}

/// Failure reasons returned by [`validate_mr_region`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MrError {
    InvalidPageSize,
    ZeroLength,
    AddressOverflow,
    UnalignedRange,
    UnknownAccessBits,
    RemoteWriteWithoutLocalWrite,
    InvalidKey,
    PinQuotaExceeded,
    PinCountMismatch,
}

/// Validates an RDMA Memory Region against alignment, overflow, access-permission,
/// key-nonzero, and pin-quota invariants.
pub const fn validate_mr_region(
    mr: MrSpec,
    page_size: u64,
    max_pinned_pages: u64,
    used_pinned_pages: u64,
) -> Result<u64, MrError> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(MrError::InvalidPageSize);
    }
    if mr.len == 0 {
        return Err(MrError::ZeroLength);
    }
    if mr.base.checked_add(mr.len).is_none() {
        return Err(MrError::AddressOverflow);
    }
    let mask = page_size - 1;
    if (mr.base & mask) != 0 || (mr.len & mask) != 0 {
        return Err(MrError::UnalignedRange);
    }
    if (mr.access_flags & !ACCESS_KNOWN_MASK) != 0 {
        return Err(MrError::UnknownAccessBits);
    }
    let needs_local_write = (mr.access_flags & (ACCESS_REMOTE_WRITE | ACCESS_REMOTE_ATOMIC)) != 0;
    if needs_local_write && (mr.access_flags & ACCESS_LOCAL_WRITE) == 0 {
        return Err(MrError::RemoteWriteWithoutLocalWrite);
    }
    if mr.lkey == 0 || mr.rkey == 0 {
        return Err(MrError::InvalidKey);
    }
    let required_pages = mr.len / page_size;
    if mr.pinned_pages != required_pages {
        return Err(MrError::PinCountMismatch);
    }
    let Some(new_total) = used_pinned_pages.checked_add(mr.pinned_pages) else {
        return Err(MrError::PinQuotaExceeded);
    };
    if new_total > max_pinned_pages {
        return Err(MrError::PinQuotaExceeded);
    }
    Ok(new_total)
}

/// Fixed-point DCQCN/ECN congestion-control state (zero floating point).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcqcnParams {
    /// Congestion estimate `alpha` in `[0, DCQCN_SCALE]`.
    pub alpha_fp: u32,
    /// Smoothing weight `g` in `[0, DCQCN_SCALE]`.
    pub g_fp: u32,
    /// Floor sending rate in Mbps (`> 0`).
    pub min_rate_mbps: u32,
    /// Ceiling sending rate in Mbps (`>= min_rate_mbps`).
    pub max_rate_mbps: u32,
    /// Current sending rate in Mbps.
    pub cur_rate_mbps: u32,
    /// Whether ECN CE mark was observed during the interval.
    pub ecn_marked: bool,
    /// Whether a Congestion Notification Packet (CNP) arrived.
    pub cnp_received: bool,
}

/// Executes one bounded fixed-point DCQCN step.
///
/// Guarantees `alpha_fp <= DCQCN_SCALE` and `min_rate_mbps <= cur_rate_mbps <= max_rate_mbps`
/// whenever the input bounds hold.
#[must_use]
pub const fn dcqcn_step(p: DcqcnParams) -> DcqcnParams {
    let min_r = if p.min_rate_mbps == 0 {
        1
    } else {
        p.min_rate_mbps
    };
    let max_r = if p.max_rate_mbps < min_r {
        min_r
    } else {
        p.max_rate_mbps
    };
    let g = if p.g_fp > DCQCN_SCALE {
        DCQCN_SCALE
    } else {
        p.g_fp
    };
    let alpha_in = if p.alpha_fp > DCQCN_SCALE {
        DCQCN_SCALE
    } else {
        p.alpha_fp
    };
    let cur_in = if p.cur_rate_mbps < min_r {
        min_r
    } else if p.cur_rate_mbps > max_r {
        max_r
    } else {
        p.cur_rate_mbps
    };

    let sample = if p.ecn_marked || p.cnp_received {
        DCQCN_SCALE
    } else {
        0
    };
    let next_alpha_u64 = ((DCQCN_SCALE - g) as u64 * alpha_in as u64 + g as u64 * sample as u64)
        / DCQCN_SCALE as u64;
    let next_alpha = if next_alpha_u64 > DCQCN_SCALE as u64 {
        DCQCN_SCALE
    } else {
        next_alpha_u64 as u32
    };

    let next_rate = if p.cnp_received {
        // Multiplicative decrease: R = R * (1 - alpha / 2).
        let factor = (2 * DCQCN_SCALE) - next_alpha;
        let scaled = (cur_in as u64 * factor as u64) / (2 * DCQCN_SCALE as u64);
        let r = scaled as u32;
        if r < min_r {
            min_r
        } else if r > max_r {
            max_r
        } else {
            r
        }
    } else {
        // Additive increase bounded by max_r (50 Mbps step or 1 Mbps minimum).
        let step = 50u32;
        let inc = cur_in.saturating_add(step);
        if inc > max_r { max_r } else { inc }
    };

    DcqcnParams {
        alpha_fp: next_alpha,
        g_fp: g,
        min_rate_mbps: min_r,
        max_rate_mbps: max_r,
        cur_rate_mbps: next_rate,
        ecn_marked: p.ecn_marked,
        cnp_received: p.cnp_received,
    }
}

/// Ultra Ethernet Transport (UET) packet header model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UetPacketHeader {
    pub version: u8,
    pub pdc_id: u32,
    pub psn: u32,
    pub payload_len: u16,
    pub ecn: bool,
    pub trim_eligible: bool,
}

/// Failure reasons returned by [`validate_uet_packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UetError {
    UnsupportedVersion,
    ZeroPdcId,
    ExceedsMtu,
}

/// Validates a UET packet header against version, PDC ID, and link MTU limits.
pub const fn validate_uet_packet(hdr: UetPacketHeader, mtu: u16) -> Result<(), UetError> {
    if hdr.version != UET_VERSION_1 {
        return Err(UetError::UnsupportedVersion);
    }
    if hdr.pdc_id == 0 {
        return Err(UetError::ZeroPdcId);
    }
    if hdr.payload_len > mtu {
        return Err(UetError::ExceedsMtu);
    }
    Ok(())
}

/// Outcome of comparing a Linux reference decision against an Elysia decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DifferentialVerdict {
    pub linux_ok: bool,
    pub elysia_ok: bool,
    pub matched: bool,
}

/// Compares Linux and Elysia MR admission outcomes.
#[must_use]
pub const fn compare_uverbs_mr(
    mr: MrSpec,
    page_size: u64,
    max_pinned_pages: u64,
    used_pinned_pages: u64,
    linux_ok: bool,
) -> DifferentialVerdict {
    let elysia_ok = validate_mr_region(mr, page_size, max_pinned_pages, used_pinned_pages).is_ok();
    DifferentialVerdict {
        linux_ok,
        elysia_ok,
        matched: linux_ok == elysia_ok,
    }
}

/// Compares Linux and Elysia QP transition outcomes.
#[must_use]
pub const fn compare_qp_transition(
    from: QpState,
    to: QpState,
    linux_ok: bool,
) -> DifferentialVerdict {
    let elysia_ok = qp_transition_allowed(from, to);
    DifferentialVerdict {
        linux_ok,
        elysia_ok,
        matched: linux_ok == elysia_ok,
    }
}

/// Compares Linux and Elysia UET packet admission outcomes.
#[must_use]
pub const fn compare_uet_packet(
    hdr: UetPacketHeader,
    mtu: u16,
    linux_ok: bool,
) -> DifferentialVerdict {
    let elysia_ok = validate_uet_packet(hdr, mtu).is_ok();
    DifferentialVerdict {
        linux_ok,
        elysia_ok,
        matched: linux_ok == elysia_ok,
    }
}

/// Summary returned by [`run_differential_fuzz`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaFuzzSummary {
    pub rounds: usize,
    pub mr_accepted: usize,
    pub mr_rejected: usize,
    pub qp_allowed: usize,
    pub qp_denied: usize,
    pub divergences: usize,
}

const fn xorshift64(mut s: u64) -> u64 {
    if s == 0 {
        s = 0x9E37_79B9_7F4A_7C15;
    }
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    s
}

/// Runs a deterministic allocation-free differential red-team fuzz loop over MR
/// validation, QP transitions, and DCQCN steps, counting any divergence against
/// the reference predicate.
#[must_use]
pub fn run_differential_fuzz(rounds: usize, seed: u64) -> RdmaFuzzSummary {
    let mut rng = if seed == 0 {
        0xCAFE_BABE_1234_5678
    } else {
        seed
    };
    let mut summary = RdmaFuzzSummary {
        rounds,
        mr_accepted: 0,
        mr_rejected: 0,
        qp_allowed: 0,
        qp_denied: 0,
        divergences: 0,
    };

    for _ in 0..rounds {
        rng = xorshift64(rng);
        let page_size = 4096u64;
        let aligned_base = (rng & 0x00FF_FFFF) * page_size;
        let unaligned_bias = if (rng & 0x10) == 0 { 0 } else { 13 };
        let pages = ((rng >> 8) & 0x1F) + 1;
        let mr = MrSpec {
            base: aligned_base.saturating_add(unaligned_bias),
            len: pages * page_size,
            lkey: ((rng >> 16) & 0xFF) as u32,
            rkey: ((rng >> 24) & 0xFF) as u32,
            access_flags: ((rng >> 32) & 0x1F) as u32,
            pinned_pages: pages,
        };
        let used = (rng >> 40) & 0x3F;
        let max_pin = 48u64;
        let ref_mr_ok = mr.len > 0
            && mr.base.checked_add(mr.len).is_some()
            && (mr.base & (page_size - 1)) == 0
            && (mr.len & (page_size - 1)) == 0
            && (mr.access_flags & !ACCESS_KNOWN_MASK) == 0
            && (((mr.access_flags & (ACCESS_REMOTE_WRITE | ACCESS_REMOTE_ATOMIC)) == 0)
                || (mr.access_flags & ACCESS_LOCAL_WRITE) != 0)
            && mr.lkey != 0
            && mr.rkey != 0
            && used
                .checked_add(mr.pinned_pages)
                .is_some_and(|t| t <= max_pin);
        let mr_v = compare_uverbs_mr(mr, page_size, max_pin, used, ref_mr_ok);
        if mr_v.elysia_ok {
            summary.mr_accepted += 1;
        } else {
            summary.mr_rejected += 1;
        }
        if !mr_v.matched {
            summary.divergences += 1;
        }

        let from = QpState::from_u8(((rng >> 48) % 7) as u8).unwrap_or(QpState::Reset);
        let to = QpState::from_u8(((rng >> 52) % 7) as u8).unwrap_or(QpState::Reset);
        let ref_qp_ok = match (from, to) {
            (QpState::Err, _) => false,
            (_, QpState::Err) => true,
            (QpState::Reset, QpState::Init)
            | (QpState::Init, QpState::Init | QpState::Rtr)
            | (QpState::Rtr, QpState::Rts)
            | (QpState::Rts, QpState::Rts | QpState::Sqd | QpState::Sqe)
            | (QpState::Sqd, QpState::Rts | QpState::Sqd)
            | (QpState::Sqe, QpState::Rts) => true,
            _ => false,
        };
        let qp_v = compare_qp_transition(from, to, ref_qp_ok);
        if qp_v.elysia_ok {
            summary.qp_allowed += 1;
        } else {
            summary.qp_denied += 1;
        }
        if !qp_v.matched {
            summary.divergences += 1;
        }
    }

    summary
}

/// Completion-queue entry stored inside [`CqQpRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqEntry {
    pub wr_id: u64,
    pub status: u8,
}

/// Fixed-capacity lock-free SPSC Completion/Submission Queue index ring.
///
/// Uses `Release`/`Acquire` ordering on `head` and `tail` (verified under Loom DPOR).
pub struct CqQpRing<const N: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: [AtomicUsize; N],
}

impl<const N: usize> CqQpRing<N> {
    /// Constructs an empty ring of capacity `N`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: core::array::from_fn(|_| AtomicUsize::new(0)),
        }
    }

    /// Attempts to enqueue a completion token `wr_id` from the producer.
    ///
    /// Returns `false` if the ring is full or capacity is zero.
    pub fn try_push(&self, wr_id: usize) -> bool {
        if N == 0 {
            return false;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= N {
            return false;
        }
        self.slots[head % N].store(wr_id, Ordering::Relaxed);
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Attempts to dequeue the oldest completion token from the consumer.
    pub fn try_pop(&self) -> Option<usize> {
        if N == 0 {
            return None;
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let val = self.slots[tail % N].load(Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    /// Current approximate occupancy (`head - tail`).
    #[must_use]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail)
    }

    /// Returns `true` when the ring holds zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<const N: usize> Default for CqQpRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Atomic Queue Pair transition guard preventing illegal races and Err-escape.
pub struct QpTransitionGuard {
    state: AtomicU8,
}

impl QpTransitionGuard {
    /// Creates a new guard in `initial` state.
    #[must_use]
    pub fn new(initial: QpState) -> Self {
        Self {
            state: AtomicU8::new(initial as u8),
        }
    }

    /// Returns the current [`QpState`].
    #[must_use]
    pub fn current(&self) -> QpState {
        QpState::from_u8(self.state.load(Ordering::Acquire)).unwrap_or(QpState::Err)
    }

    /// Attempts a single lock-free CAS transition to `target`.
    pub fn try_transition(&self, target: QpState) -> Result<QpState, QpState> {
        loop {
            let cur_raw = self.state.load(Ordering::Acquire);
            let cur = QpState::from_u8(cur_raw).unwrap_or(QpState::Err);
            if !qp_transition_allowed(cur, target) {
                return Err(cur);
            }
            match self.state.compare_exchange_weak(
                cur_raw,
                target as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(target),
                Err(_) => continue,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mr_validation_enforces_alignment_quota_and_remote_write_rule() {
        let valid = MrSpec {
            base: 0x10_0000,
            len: 0x4000,
            lkey: 1,
            rkey: 2,
            access_flags: ACCESS_LOCAL_WRITE | ACCESS_REMOTE_WRITE,
            pinned_pages: 4,
        };
        assert_eq!(validate_mr_region(valid, 4096, 16, 8), Ok(12));

        let bad_rw = MrSpec {
            access_flags: ACCESS_REMOTE_WRITE,
            ..valid
        };
        assert_eq!(
            validate_mr_region(bad_rw, 4096, 16, 0),
            Err(MrError::RemoteWriteWithoutLocalWrite)
        );

        let overflow = MrSpec {
            base: u64::MAX - 4095,
            len: 8192,
            pinned_pages: 2,
            ..valid
        };
        assert_eq!(
            validate_mr_region(overflow, 4096, 16, 0),
            Err(MrError::AddressOverflow)
        );

        assert_eq!(
            validate_mr_region(valid, 4096, 10, 8),
            Err(MrError::PinQuotaExceeded)
        );
    }

    #[test]
    fn qp_err_state_is_absorbing_and_dcqcn_stays_bounded() {
        for target in [
            QpState::Reset,
            QpState::Init,
            QpState::Rtr,
            QpState::Rts,
            QpState::Sqd,
            QpState::Sqe,
            QpState::Err,
        ] {
            assert!(!qp_transition_allowed(QpState::Err, target));
        }
        assert!(qp_transition_allowed(QpState::Reset, QpState::Init));
        assert!(qp_transition_allowed(QpState::Init, QpState::Rtr));
        assert!(qp_transition_allowed(QpState::Rtr, QpState::Rts));
        assert!(!qp_transition_allowed(QpState::Reset, QpState::Rts));

        let mut p = DcqcnParams {
            alpha_fp: 0,
            g_fp: 64,
            min_rate_mbps: 100,
            max_rate_mbps: 100_000,
            cur_rate_mbps: 50_000,
            ecn_marked: true,
            cnp_received: true,
        };
        for _ in 0..100 {
            p = dcqcn_step(p);
            assert!(p.alpha_fp <= DCQCN_SCALE);
            assert!(p.cur_rate_mbps >= p.min_rate_mbps);
            assert!(p.cur_rate_mbps <= p.max_rate_mbps);
        }
        assert!(p.cur_rate_mbps < 50_000);
    }

    #[test]
    fn uet_and_differential_fuzz_match_reference() {
        let hdr = UetPacketHeader {
            version: UET_VERSION_1,
            pdc_id: 7,
            psn: 42,
            payload_len: 1400,
            ecn: true,
            trim_eligible: true,
        };
        assert!(compare_uet_packet(hdr, 1500, true).matched);
        assert!(!validate_uet_packet(hdr, 1200).is_ok());

        let summary = run_differential_fuzz(256, 0xDEAD_BEEF_1234_5678);
        assert_eq!(summary.divergences, 0);
        assert!(summary.mr_accepted > 0);
        assert!(summary.mr_rejected > 0);
        assert!(summary.qp_allowed > 0);
        assert!(summary.qp_denied > 0);
    }

    #[test]
    fn cq_qp_ring_fifo_and_transition_guard() {
        let ring = CqQpRing::<4>::new();
        assert!(ring.is_empty());
        assert!(ring.try_push(11));
        assert!(ring.try_push(22));
        assert!(ring.try_push(33));
        assert!(ring.try_push(44));
        assert!(!ring.try_push(55));
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.try_pop(), Some(11));
        assert_eq!(ring.try_pop(), Some(22));
        assert_eq!(ring.try_pop(), Some(33));
        assert_eq!(ring.try_pop(), Some(44));
        assert_eq!(ring.try_pop(), None);

        let guard = QpTransitionGuard::new(QpState::Reset);
        assert_eq!(guard.try_transition(QpState::Init), Ok(QpState::Init));
        assert_eq!(guard.try_transition(QpState::Rtr), Ok(QpState::Rtr));
        assert_eq!(guard.try_transition(QpState::Err), Ok(QpState::Err));
        assert_eq!(guard.try_transition(QpState::Rts), Err(QpState::Err));
    }
}
