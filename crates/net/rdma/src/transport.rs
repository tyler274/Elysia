// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SoftRoCE (`rxe`), RoCEv2 DCQCN/ECN congestion control, and Ultra Ethernet
//! Transport (`UET`) reliable unconnected / multi-path packet delivery (`DAB-183`).
//!
//! Reuses existing `rdma` primitives with zero duplication:
//! - [`crate::loopback`] for `BTH`/`RETH`/`ICRC`, `RoceFrame`, and `PSN` arithmetic.
//! - [`crate::rdma_nvirt_oracle::rdma_oracle`] for fixed-point `dcqcn_step` and
//!   `UetPacketHeader` validation.

extern crate alloc;

use crate::RdmaError;
use crate::loopback::{BTH_SIZE, BthHeader, PSN_MASK, RethHeader, RoceFrame, RoceOpcode, next_psn};
use crate::rdma_nvirt_oracle::rdma_oracle::{
    DCQCN_SCALE, DcqcnParams, UET_VERSION_1, UetError, UetPacketHeader, dcqcn_step,
    validate_uet_packet,
};
use alloc::collections::VecDeque;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// SoftRoCE (rxe) + RoCEv2 ECN/CNP wire helpers
// ---------------------------------------------------------------------------

/// `BTH` byte 4 `FECN` (Forward Explicit Congestion Notification) mask.
pub const BTH_FECN_BIT: u8 = 0x80;
/// `BTH` byte 4 `BECN` (Backward Explicit Congestion Notification) mask.
pub const BTH_BECN_BIT: u8 = 0x40;
/// InfiniBand `RC_CNP` (Congestion Notification Packet) opcode.
pub const ROCE_OPCODE_CNP: u8 = 0x81;
/// Maximum SoftRoCE retry / RNR retry count (`IB` 3-bit retry counter).
pub const MAX_RXE_RETRY: u8 = 7;
/// Maximum packets queued in the SoftRoCE software TX/RX ring.
pub const MAX_RXE_QUEUED: usize = 128;

/// Sets `FECN` and `BECN` bits in wire `BTH` byte 4 without altering any other byte.
///
/// Under InfiniBand Annex A17, `ICRC` masks `BTH` byte 4 to `0xff`, so setting
/// congestion notification bits in transit leaves the packet's `ICRC` invariant.
#[must_use]
pub const fn bth_mark_ecn(mut raw: [u8; BTH_SIZE], fecn: bool, becn: bool) -> [u8; BTH_SIZE] {
    let mut b4 = raw[4] & !(BTH_FECN_BIT | BTH_BECN_BIT);
    if fecn {
        b4 |= BTH_FECN_BIT;
    }
    if becn {
        b4 |= BTH_BECN_BIT;
    }
    raw[4] = b4;
    raw
}

/// Reads `(fecn, becn)` from wire `BTH` byte 4.
#[must_use]
pub const fn bth_read_ecn(raw: [u8; BTH_SIZE]) -> (bool, bool) {
    ((raw[4] & BTH_FECN_BIT) != 0, (raw[4] & BTH_BECN_BIT) != 0)
}

/// A packet carried by [`SoftRoceEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RxePacket {
    /// RoCEv2 frame metadata (`BTH`, optional `RETH`, and `ICRC`).
    pub frame: RoceFrame,
    /// Raw wire `BTH` carrying mutable `FECN`/`BECN` bits (masked out in `ICRC`).
    pub bth_wire: [u8; BTH_SIZE],
    /// Payload bytes.
    pub payload: Vec<u8>,
    /// True if IP/UDP ECN CE mark was observed on the wire.
    pub ecn_ce: bool,
    /// True if this packet represents a Congestion Notification Packet (`CNP`).
    pub is_cnp: bool,
}

impl RxePacket {
    /// Builds a validated SoftRoCE data packet with computed `ICRC`.
    #[must_use]
    pub fn new(
        opcode: RoceOpcode,
        dest_qp: u32,
        psn: u32,
        solicited: bool,
        reth: Option<RethHeader>,
        payload: Vec<u8>,
    ) -> Self {
        let frame = RoceFrame::build(opcode, dest_qp, psn, solicited, reth, &payload);
        let bth_wire = frame.bth.encode();
        Self {
            frame,
            bth_wire,
            payload,
            ecn_ce: false,
            is_cnp: false,
        }
    }

    /// Builds a Congestion Notification Packet targeting `dest_qp`.
    #[must_use]
    pub fn new_cnp(dest_qp: u32, psn: u32) -> Self {
        let bth = BthHeader {
            opcode: RoceOpcode::RcSendOnly,
            solicited: false,
            pad_count: 0,
            pkey: 0xffff,
            dest_qp: dest_qp & PSN_MASK,
            ack_req: false,
            psn: psn & PSN_MASK,
        };
        let mut bth_wire = bth.encode();
        bth_wire[0] = ROCE_OPCODE_CNP;
        bth_wire = bth_mark_ecn(bth_wire, false, true);
        Self {
            frame: RoceFrame {
                bth,
                reth: None,
                icrc: 0,
            },
            bth_wire,
            payload: Vec::new(),
            ecn_ce: false,
            is_cnp: true,
        }
    }

    /// Marks `FECN`/`BECN` and optional ECN CE in transit.
    pub fn mark_congestion(&mut self, fecn: bool, becn: bool, ecn_ce: bool) {
        self.bth_wire = bth_mark_ecn(self.bth_wire, fecn, becn);
        self.ecn_ce |= ecn_ce;
    }

    /// Verifies wire `ICRC` (always skipped for synthetic `CNP` control frames).
    #[must_use]
    pub fn verify(&self) -> bool {
        if self.is_cnp {
            return self.bth_wire[0] == ROCE_OPCODE_CNP;
        }
        let Some(decoded) = BthHeader::decode(self.bth_wire) else {
            return false;
        };
        let frame = RoceFrame {
            bth: decoded,
            reth: self.frame.reth,
            icrc: self.frame.icrc,
        };
        frame.verify_icrc(&self.payload)
    }
}

/// Cumulative counters exposed by [`SoftRoceEngine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxeStats {
    /// Total data packets transmitted.
    pub tx_packets: u64,
    /// Total data packets received and verified.
    pub rx_packets: u64,
    /// Packets dropped due to bad `ICRC` or malformed `BTH`.
    pub icrc_drops: u64,
    /// Out-of-order packets rejected for retransmission.
    pub psn_ooo: u64,
    /// Duplicate packets silently ACKed/dropped.
    pub psn_dup: u64,
    /// `CNP` frames generated upon observing `FECN` / ECN-CE.
    pub cnp_generated: u64,
    /// `CNP` frames processed locally.
    pub cnp_received: u64,
    /// Retransmissions triggered.
    pub retries: u64,
}

/// Pure-safe software RoCEv2 (`rxe`) transport engine with PSN sequencing,
/// ICRC verification, ECN/CNP loopback, and integrated [`DcqcnController`].
#[derive(Clone, Debug)]
pub struct SoftRoceEngine {
    /// Local queue pair number.
    pub local_qpn: u32,
    /// Remote peer queue pair number.
    pub remote_qpn: u32,
    /// Next 24-bit transmit PSN.
    pub tx_psn: u32,
    /// Expected next 24-bit receive PSN.
    pub rx_expected_psn: u32,
    /// Current retry counter (`<= MAX_RXE_RETRY`).
    pub retry_cnt: u8,
    /// Integrated fixed-point DCQCN congestion controller.
    pub dcqcn: DcqcnController,
    /// Outbound packet queue.
    tx_queue: VecDeque<RxePacket>,
    /// Cumulative engine statistics.
    pub stats: RxeStats,
}

impl SoftRoceEngine {
    /// Creates a new SoftRoCE engine bound to `(local_qpn, remote_qpn)`.
    #[must_use]
    pub fn new(local_qpn: u32, remote_qpn: u32, dcqcn_cfg: DcqcnConfig) -> Self {
        Self {
            local_qpn: local_qpn & PSN_MASK,
            remote_qpn: remote_qpn & PSN_MASK,
            tx_psn: 0,
            rx_expected_psn: 0,
            retry_cnt: 0,
            dcqcn: DcqcnController::new(dcqcn_cfg),
            tx_queue: VecDeque::new(),
            stats: RxeStats::default(),
        }
    }

    /// Enqueues a RoCEv2 packet for transmission and advances `tx_psn` mod `2^24`.
    pub fn enqueue_tx(
        &mut self,
        opcode: RoceOpcode,
        solicited: bool,
        reth: Option<RethHeader>,
        payload: Vec<u8>,
    ) -> Result<u32, RdmaError> {
        if self.tx_queue.len() >= MAX_RXE_QUEUED {
            return Err(RdmaError::TableFull);
        }
        let psn = self.tx_psn;
        self.tx_psn = next_psn(psn);
        let pkt = RxePacket::new(opcode, self.remote_qpn, psn, solicited, reth, payload);
        self.tx_queue.push_back(pkt);
        self.stats.tx_packets = self.stats.tx_packets.saturating_add(1);
        Ok(psn)
    }

    /// Pops the oldest queued transmit packet.
    pub fn pop_tx(&mut self) -> Option<RxePacket> {
        self.tx_queue.pop_front()
    }

    /// Current transmit queue occupancy.
    #[must_use]
    pub fn tx_queued(&self) -> usize {
        self.tx_queue.len()
    }

    /// Processes one inbound [`RxePacket`].
    ///
    /// Returns an optional generated `CNP` packet if `FECN` or ECN-CE was marked.
    pub fn receive(
        &mut self,
        pkt: &RxePacket,
        now_us: u64,
    ) -> Result<Option<RxePacket>, RdmaError> {
        if !pkt.verify() {
            self.stats.icrc_drops = self.stats.icrc_drops.saturating_add(1);
            return Err(RdmaError::InvalidArgument);
        }
        if pkt.is_cnp {
            self.stats.cnp_received = self.stats.cnp_received.saturating_add(1);
            self.dcqcn.on_cnp(now_us);
            return Ok(None);
        }
        let psn = pkt.frame.bth.psn & PSN_MASK;
        let diff = psn.wrapping_sub(self.rx_expected_psn) & PSN_MASK;
        if diff == 0 {
            self.rx_expected_psn = next_psn(self.rx_expected_psn);
            self.retry_cnt = 0;
            self.stats.rx_packets = self.stats.rx_packets.saturating_add(1);
            let (fecn, _becn) = bth_read_ecn(pkt.bth_wire);
            let mut cnp = None;
            if fecn || pkt.ecn_ce {
                self.dcqcn.on_ecn_mark();
                self.stats.cnp_generated = self.stats.cnp_generated.saturating_add(1);
                cnp = Some(RxePacket::new_cnp(self.remote_qpn, self.tx_psn));
            }
            Ok(cnp)
        } else if diff < (1 << 23) {
            self.stats.psn_ooo = self.stats.psn_ooo.saturating_add(1);
            Err(RdmaError::InvalidTransition)
        } else {
            self.stats.psn_dup = self.stats.psn_dup.saturating_add(1);
            Ok(None)
        }
    }

    /// Advances the retry counter on NACK/timeout; fails once [`MAX_RXE_RETRY`] is exceeded.
    pub fn record_retry(&mut self) -> Result<u8, RdmaError> {
        if self.retry_cnt >= MAX_RXE_RETRY {
            return Err(RdmaError::Busy);
        }
        self.retry_cnt = self.retry_cnt.saturating_add(1);
        self.stats.retries = self.stats.retries.saturating_add(1);
        Ok(self.retry_cnt)
    }
}

// ---------------------------------------------------------------------------
// Fixed-point RoCEv2 DCQCN / ECN congestion controller
// ---------------------------------------------------------------------------

/// Configuration for [`DcqcnController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcqcnConfig {
    /// Minimum sending rate in Mbps (`> 0`).
    pub min_rate_mbps: u32,
    /// Maximum (line) sending rate in Mbps (`>= min_rate_mbps`).
    pub max_rate_mbps: u32,
    /// Initial sending rate in Mbps (clamped into `[min_rate_mbps, max_rate_mbps]`).
    pub initial_rate_mbps: u32,
    /// EWMA smoothing weight `g` in `[0, DCQCN_SCALE]`.
    pub g_fp: u32,
    /// Minimum interval between rate cuts on CNP arrival (microseconds).
    pub cnp_min_interval_us: u64,
    /// Switch queue depth threshold below which ECN CE is never marked.
    pub ecn_kmin: u32,
    /// Switch queue depth threshold at/above which ECN CE is always marked.
    pub ecn_kmax: u32,
}

impl Default for DcqcnConfig {
    fn default() -> Self {
        Self {
            min_rate_mbps: 100,
            max_rate_mbps: 100_000,
            initial_rate_mbps: 100_000,
            g_fp: 64,
            cnp_min_interval_us: 50,
            ecn_kmin: 16,
            ecn_kmax: 64,
        }
    }
}

/// Phase of the DCQCN rate-recovery state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DcqcnPhase {
    /// Rate is at normal steady-state / capped at line rate.
    Steady,
    /// Fast recovery after a CNP cut.
    FastRecovery,
    /// Additive rate increase phase.
    AdditiveIncrease,
    /// Hyper increase phase after sustained uncongested epochs.
    HyperIncrease,
}

/// Fixed-point DCQCN/ECN controller wrapping [`dcqcn_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcqcnController {
    cfg: DcqcnConfig,
    alpha_fp: u32,
    cur_rate_mbps: u32,
    target_rate_mbps: u32,
    last_cnp_us: Option<u64>,
    clean_epochs: u32,
    ecn_seen_in_epoch: bool,
    /// Current recovery phase.
    pub phase: DcqcnPhase,
    /// Total ECN CE marks observed.
    pub ecn_marks: u64,
    /// Total CNPs accepted (not suppressed by `cnp_min_interval_us`).
    pub cnp_accepted: u64,
    /// Total CNPs suppressed by `cnp_min_interval_us`.
    pub cnp_suppressed: u64,
}

impl DcqcnController {
    /// Creates a new controller with sanitized bounds (`min >= 1`, `max >= min`,
    /// `g <= DCQCN_SCALE`, `min <= cur_rate <= max`).
    #[must_use]
    pub const fn new(raw: DcqcnConfig) -> Self {
        let min_r = if raw.min_rate_mbps == 0 {
            1
        } else {
            raw.min_rate_mbps
        };
        let max_r = if raw.max_rate_mbps < min_r {
            min_r
        } else {
            raw.max_rate_mbps
        };
        let init_r = if raw.initial_rate_mbps < min_r {
            min_r
        } else if raw.initial_rate_mbps > max_r {
            max_r
        } else {
            raw.initial_rate_mbps
        };
        let g_fp = if raw.g_fp > DCQCN_SCALE {
            DCQCN_SCALE
        } else {
            raw.g_fp
        };
        let kmax = if raw.ecn_kmax < raw.ecn_kmin {
            raw.ecn_kmin
        } else {
            raw.ecn_kmax
        };
        let cfg = DcqcnConfig {
            min_rate_mbps: min_r,
            max_rate_mbps: max_r,
            initial_rate_mbps: init_r,
            g_fp,
            cnp_min_interval_us: raw.cnp_min_interval_us,
            ecn_kmin: raw.ecn_kmin,
            ecn_kmax: kmax,
        };
        Self {
            cfg,
            alpha_fp: 0,
            cur_rate_mbps: init_r,
            target_rate_mbps: init_r,
            last_cnp_us: None,
            clean_epochs: 0,
            ecn_seen_in_epoch: false,
            phase: DcqcnPhase::Steady,
            ecn_marks: 0,
            cnp_accepted: 0,
            cnp_suppressed: 0,
        }
    }

    /// Current congestion estimate `alpha` in `[0, DCQCN_SCALE]`.
    #[must_use]
    pub const fn alpha_fp(&self) -> u32 {
        self.alpha_fp
    }

    /// Current sending rate in Mbps (`[min_rate_mbps, max_rate_mbps]`).
    #[must_use]
    pub const fn cur_rate_mbps(&self) -> u32 {
        self.cur_rate_mbps
    }

    /// Target rate recorded on the most recent CNP cut.
    #[must_use]
    pub const fn target_rate_mbps(&self) -> u32 {
        self.target_rate_mbps
    }

    /// Returns the ECN CE marking probability in `[0, DCQCN_SCALE]` for `queue_depth`.
    #[must_use]
    pub const fn ecn_mark_prob_fp(&self, queue_depth: u32) -> u32 {
        if queue_depth < self.cfg.ecn_kmin {
            return 0;
        }
        if queue_depth >= self.cfg.ecn_kmax || self.cfg.ecn_kmax == self.cfg.ecn_kmin {
            return DCQCN_SCALE;
        }
        let num = (queue_depth - self.cfg.ecn_kmin) as u64 * DCQCN_SCALE as u64;
        let den = (self.cfg.ecn_kmax - self.cfg.ecn_kmin) as u64;
        let p = num / den;
        if p > DCQCN_SCALE as u64 {
            DCQCN_SCALE
        } else {
            p as u32
        }
    }

    /// Records an ECN CE mark observed in the current interval.
    pub fn on_ecn_mark(&mut self) {
        self.ecn_seen_in_epoch = true;
        self.ecn_marks = self.ecn_marks.saturating_add(1);
    }

    /// Processes a CNP arrival at timestamp `now_us`, honoring `cnp_min_interval_us`.
    ///
    /// Returns `true` if the rate reduction ran, or `false` if suppressed by cooldown.
    pub fn on_cnp(&mut self, now_us: u64) -> bool {
        if let Some(prev) = self.last_cnp_us
            && now_us.saturating_sub(prev) < self.cfg.cnp_min_interval_us
        {
            self.cnp_suppressed = self.cnp_suppressed.saturating_add(1);
            return false;
        }
        self.last_cnp_us = Some(now_us);
        self.cnp_accepted = self.cnp_accepted.saturating_add(1);
        self.target_rate_mbps = self.cur_rate_mbps;
        let next = dcqcn_step(DcqcnParams {
            alpha_fp: self.alpha_fp,
            g_fp: self.cfg.g_fp,
            min_rate_mbps: self.cfg.min_rate_mbps,
            max_rate_mbps: self.cfg.max_rate_mbps,
            cur_rate_mbps: self.cur_rate_mbps,
            ecn_marked: self.ecn_seen_in_epoch,
            cnp_received: true,
        });
        self.alpha_fp = next.alpha_fp;
        self.cur_rate_mbps = next.cur_rate_mbps;
        self.clean_epochs = 0;
        self.ecn_seen_in_epoch = false;
        self.phase = DcqcnPhase::FastRecovery;
        true
    }

    /// Advances the controller by one timer epoch without a CNP event.
    pub fn on_timer_epoch(&mut self) {
        let next = dcqcn_step(DcqcnParams {
            alpha_fp: self.alpha_fp,
            g_fp: self.cfg.g_fp,
            min_rate_mbps: self.cfg.min_rate_mbps,
            max_rate_mbps: self.cfg.max_rate_mbps,
            cur_rate_mbps: self.cur_rate_mbps,
            ecn_marked: self.ecn_seen_in_epoch,
            cnp_received: false,
        });
        self.alpha_fp = next.alpha_fp;
        if self.ecn_seen_in_epoch {
            self.clean_epochs = 0;
            self.ecn_seen_in_epoch = false;
            self.phase = DcqcnPhase::FastRecovery;
            return;
        }
        self.clean_epochs = self.clean_epochs.saturating_add(1);
        let inc_rate = match self.phase {
            DcqcnPhase::Steady => next.cur_rate_mbps,
            DcqcnPhase::FastRecovery => {
                // Move halfway toward target_rate_mbps on recovery.
                let mid = (self.cur_rate_mbps as u64 + self.target_rate_mbps as u64) / 2;
                let r = mid as u32;
                if self.clean_epochs >= 5 {
                    self.phase = DcqcnPhase::AdditiveIncrease;
                }
                r.max(next.cur_rate_mbps)
            }
            DcqcnPhase::AdditiveIncrease => {
                if self.clean_epochs >= 10 {
                    self.phase = DcqcnPhase::HyperIncrease;
                }
                next.cur_rate_mbps
            }
            DcqcnPhase::HyperIncrease => self.cur_rate_mbps.saturating_add(500),
        };
        let clamped = if inc_rate < self.cfg.min_rate_mbps {
            self.cfg.min_rate_mbps
        } else if inc_rate > self.cfg.max_rate_mbps {
            self.cfg.max_rate_mbps
        } else {
            inc_rate
        };
        self.cur_rate_mbps = clamped;
        if self.cur_rate_mbps == self.cfg.max_rate_mbps {
            self.phase = DcqcnPhase::Steady;
        }
    }
}

// ---------------------------------------------------------------------------
// Ultra Ethernet Transport (UET): Reliable Unconnected & Multi-Path Spraying
// ---------------------------------------------------------------------------

/// Wire size of [`UetDeliveryHdr`] in bytes (big-endian).
pub const UET_DELIVERY_HDR_SIZE: usize = 20;
/// Maximum number of ECMP / entropy subpaths tracked per UET PDC.
pub const MAX_UET_PATHS: usize = 16;
/// Sliding-window width in packets for [`UetReorderWindow`] (fits in a `u64` bitmap).
pub const UET_WINDOW_SIZE: usize = 64;

/// UET `PDS` flag: start of message.
pub const UET_FLAG_SOM: u8 = 1 << 0;
/// UET `PDS` flag: end of message.
pub const UET_FLAG_EOM: u8 = 1 << 1;
/// UET `PDS` flag: explicit congestion notification (`ECN`).
pub const UET_FLAG_ECN: u8 = 1 << 2;
/// UET `PDS` flag: packet is eligible for switch header-only trimming.
pub const UET_FLAG_TRIM_ELIGIBLE: u8 = 1 << 3;
/// UET `PDS` flag: packet was trimmed by a congested switch.
pub const UET_FLAG_TRIMMED: u8 = 1 << 4;
/// UET `PDS` flag: retransmission.
pub const UET_FLAG_RETX: u8 = 1 << 5;
/// UET `PDS` flag: acknowledgment / NACK control frame.
pub const UET_FLAG_ACK: u8 = 1 << 6;
/// All defined UET `PDS` flag bits.
pub const UET_FLAGS_MASK: u8 = 0x7f;

/// UET Packet Delivery Sublayer (`PDS`) delivery mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UetPdsMode {
    /// Reliable Unordered Delivery (`RUD`) for multi-path packet spraying.
    ReliableUnordered = 0,
    /// Reliable Ordered Delivery (`ROD`).
    ReliableOrdered = 1,
    /// Unreliable Ordered Delivery (`UOD`).
    UnreliableOrdered = 2,
    /// Unreliable Datagram (`UD`).
    UnreliableDatagram = 3,
}

impl UetPdsMode {
    /// Decodes a raw mode byte.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ReliableUnordered),
            1 => Some(Self::ReliableOrdered),
            2 => Some(Self::UnreliableOrdered),
            3 => Some(Self::UnreliableDatagram),
            _ => None,
        }
    }

    /// True if this mode guarantees lossless delivery via ACK/retransmit.
    #[must_use]
    pub const fn is_reliable(self) -> bool {
        matches!(self, Self::ReliableUnordered | Self::ReliableOrdered)
    }

    /// True if this mode enforces strict in-order delivery to the upper layer.
    #[must_use]
    pub const fn is_ordered(self) -> bool {
        matches!(self, Self::ReliableOrdered | Self::UnreliableOrdered)
    }
}

/// Compact 20-byte big-endian UET delivery header extending [`UetPacketHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UetDeliveryHdr {
    /// Protocol version (`UET_VERSION_1`).
    pub version: u8,
    /// Packet delivery mode (`RUD`, `ROD`, `UOD`, `UD`).
    pub mode: UetPdsMode,
    /// `UET_FLAG_*` bitmask.
    pub flags: u8,
    /// Multi-path entropy / subpath identifier (`0..MAX_UET_PATHS`).
    pub entropy_path_id: u8,
    /// Packet Delivery Context (`PDC`) identifier (non-zero).
    pub pdc_id: u32,
    /// Message identifier within the PDC.
    pub msg_id: u32,
    /// Packet sequence number within the PDC/message.
    pub psn: u32,
    /// Original payload length in bytes (0 if trimmed to header).
    pub payload_len: u16,
    /// Reserved alignment field (must be 0 on transmit).
    pub reserved: u16,
}

impl UetDeliveryHdr {
    /// Projects into the oracle's [`UetPacketHeader`] for shared admission checking.
    #[must_use]
    pub const fn as_oracle_header(self) -> UetPacketHeader {
        UetPacketHeader {
            version: self.version,
            pdc_id: self.pdc_id,
            psn: self.psn,
            payload_len: self.payload_len,
            ecn: (self.flags & UET_FLAG_ECN) != 0,
            trim_eligible: (self.flags & UET_FLAG_TRIM_ELIGIBLE) != 0,
        }
    }

    /// Validates this header against `mtu`, version, non-zero `pdc_id`, known flags,
    /// and bounded `entropy_path_id` (`< MAX_UET_PATHS`).
    pub const fn validate(self, mtu: u16) -> Result<(), RdmaError> {
        if let Err(err) = validate_uet_packet(self.as_oracle_header(), mtu) {
            return Err(match err {
                UetError::UnsupportedVersion | UetError::ZeroPdcId => RdmaError::InvalidArgument,
                UetError::ExceedsMtu => RdmaError::OutOfBounds,
            });
        }
        if (self.flags & !UET_FLAGS_MASK) != 0 {
            return Err(RdmaError::InvalidArgument);
        }
        if (self.entropy_path_id as usize) >= MAX_UET_PATHS {
            return Err(RdmaError::OutOfBounds);
        }
        Ok(())
    }

    /// Encodes this header into 20 big-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; UET_DELIVERY_HDR_SIZE] {
        let pdc = self.pdc_id.to_be_bytes();
        let msg = self.msg_id.to_be_bytes();
        let psn = self.psn.to_be_bytes();
        let len = self.payload_len.to_be_bytes();
        let res = self.reserved.to_be_bytes();
        [
            self.version,
            self.mode as u8,
            self.flags & UET_FLAGS_MASK,
            self.entropy_path_id,
            pdc[0],
            pdc[1],
            pdc[2],
            pdc[3],
            msg[0],
            msg[1],
            msg[2],
            msg[3],
            psn[0],
            psn[1],
            psn[2],
            psn[3],
            len[0],
            len[1],
            res[0],
            res[1],
        ]
    }

    /// Decodes a 20-byte big-endian wire header, rejecting unknown modes or flags.
    #[must_use]
    pub const fn decode(bytes: [u8; UET_DELIVERY_HDR_SIZE]) -> Option<Self> {
        let Some(mode) = UetPdsMode::from_u8(bytes[1]) else {
            return None;
        };
        if (bytes[2] & !UET_FLAGS_MASK) != 0 {
            return None;
        }
        Some(Self {
            version: bytes[0],
            mode,
            flags: bytes[2],
            entropy_path_id: bytes[3],
            pdc_id: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            msg_id: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            psn: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            payload_len: u16::from_be_bytes([bytes[16], bytes[17]]),
            reserved: u16::from_be_bytes([bytes[18], bytes[19]]),
        })
    }

    /// Returns a trimmed copy of this header (switch header-only packet trim).
    #[must_use]
    pub const fn trimmed(mut self) -> Self {
        self.flags |= UET_FLAG_TRIMMED;
        self.payload_len = 0;
        self
    }

    /// Returns a retransmission copy targeting `new_path_id`.
    #[must_use]
    pub const fn retransmit_on(mut self, new_path_id: u8) -> Self {
        self.flags = (self.flags & !UET_FLAG_TRIMMED) | UET_FLAG_RETX;
        self.entropy_path_id = new_path_id;
        self
    }
}

/// Health state of one ECMP / entropy subpath inside [`UetMultiPathScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UetPathHealth {
    /// Eligible for normal traffic spraying.
    Active,
    /// Congested or experiencing packet trims; deprioritized under `WeightedEcnAvoid`.
    Degraded,
    /// Unreachable; never selected until explicitly recovered.
    Failed,
}

/// Per-path telemetry tracked by [`UetMultiPathScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UetPathState {
    /// Current path health.
    pub health: UetPathHealth,
    /// Smoothed round-trip time in microseconds.
    pub ewma_rtt_us: u32,
    /// Packets currently in flight on this path.
    pub inflight_pkts: u32,
    /// Cumulative ECN CE marks observed on this path.
    pub ecn_count: u32,
    /// Cumulative trimmed packets observed on this path.
    pub trim_count: u32,
    /// Total packets sprayed onto this path.
    pub tx_count: u64,
}

impl Default for UetPathState {
    fn default() -> Self {
        Self {
            health: UetPathHealth::Active,
            ewma_rtt_us: 10,
            inflight_pkts: 0,
            ecn_count: 0,
            trim_count: 0,
            tx_count: 0,
        }
    }
}

/// Multi-path packet-spraying selection policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UetSprayPolicy {
    /// Strict round-robin over healthy paths.
    RoundRobin,
    /// Picks the healthy path with minimum `inflight_pkts`.
    MinInflight,
    /// Prefers `Active` over `Degraded` paths, minimizing `(inflight, ecn_count, ewma_rtt_us)`.
    WeightedEcnAvoid,
}

/// Allocation-free multi-path entropy sprayer for UET Packet Delivery Contexts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UetMultiPathScheduler {
    num_paths: usize,
    cursor: usize,
    policy: UetSprayPolicy,
    paths: [UetPathState; MAX_UET_PATHS],
}

impl UetMultiPathScheduler {
    /// Creates a scheduler managing `num_paths` (`1..=MAX_UET_PATHS`) subpaths.
    pub const fn new(num_paths: usize, policy: UetSprayPolicy) -> Result<Self, RdmaError> {
        if num_paths == 0 || num_paths > MAX_UET_PATHS {
            return Err(RdmaError::InvalidArgument);
        }
        Ok(Self {
            num_paths,
            cursor: 0,
            policy,
            paths: [UetPathState {
                health: UetPathHealth::Active,
                ewma_rtt_us: 10,
                inflight_pkts: 0,
                ecn_count: 0,
                trim_count: 0,
                tx_count: 0,
            }; MAX_UET_PATHS],
        })
    }

    /// Number of configured subpaths.
    #[must_use]
    pub const fn num_paths(&self) -> usize {
        self.num_paths
    }

    /// Reads immutable telemetry for `path_id`.
    #[must_use]
    pub fn path(&self, path_id: usize) -> Option<&UetPathState> {
        if path_id < self.num_paths {
            Some(&self.paths[path_id])
        } else {
            None
        }
    }

    /// Updates health of `path_id`.
    pub fn set_health(&mut self, path_id: usize, health: UetPathHealth) -> Result<(), RdmaError> {
        if path_id >= self.num_paths {
            return Err(RdmaError::OutOfBounds);
        }
        self.paths[path_id].health = health;
        Ok(())
    }

    /// Selects the next non-`Failed` path and accounts one in-flight packet.
    pub fn select_path(&mut self) -> Result<u8, RdmaError> {
        let mut chosen: Option<usize> = None;
        match self.policy {
            UetSprayPolicy::RoundRobin => {
                for step in 0..self.num_paths {
                    let idx = (self.cursor + step) % self.num_paths;
                    if self.paths[idx].health != UetPathHealth::Failed {
                        chosen = Some(idx);
                        self.cursor = (idx + 1) % self.num_paths;
                        break;
                    }
                }
            }
            UetSprayPolicy::MinInflight => {
                let mut best_inflight = u32::MAX;
                for (idx, p) in self.paths.iter().enumerate().take(self.num_paths) {
                    if p.health == UetPathHealth::Failed {
                        continue;
                    }
                    if p.inflight_pkts < best_inflight {
                        best_inflight = p.inflight_pkts;
                        chosen = Some(idx);
                    }
                }
            }
            UetSprayPolicy::WeightedEcnAvoid => {
                let mut best_score = (u8::MAX, u32::MAX, u32::MAX, u32::MAX);
                for (idx, p) in self.paths.iter().enumerate().take(self.num_paths) {
                    let tier = match p.health {
                        UetPathHealth::Active => 0u8,
                        UetPathHealth::Degraded => 1u8,
                        UetPathHealth::Failed => continue,
                    };
                    let score = (tier, p.inflight_pkts, p.ecn_count, p.ewma_rtt_us);
                    if score < best_score {
                        best_score = score;
                        chosen = Some(idx);
                    }
                }
            }
        }
        let Some(idx) = chosen else {
            return Err(RdmaError::Busy);
        };
        let p = &mut self.paths[idx];
        p.inflight_pkts = p.inflight_pkts.saturating_add(1);
        p.tx_count = p.tx_count.saturating_add(1);
        Ok(idx as u8)
    }

    /// Completes one packet on `path_id`, updating EWMA RTT and congestion telemetry.
    pub fn record_completion(
        &mut self,
        path_id: usize,
        rtt_us: u32,
        ecn: bool,
        trimmed: bool,
    ) -> Result<(), RdmaError> {
        if path_id >= self.num_paths {
            return Err(RdmaError::OutOfBounds);
        }
        let p = &mut self.paths[path_id];
        p.inflight_pkts = p.inflight_pkts.saturating_sub(1);
        // EWMA: 7/8 old + 1/8 sample.
        p.ewma_rtt_us = ((p.ewma_rtt_us as u64 * 7 + rtt_us as u64) / 8) as u32;
        if ecn {
            p.ecn_count = p.ecn_count.saturating_add(1);
            if p.health == UetPathHealth::Active {
                p.health = UetPathHealth::Degraded;
            }
        }
        if trimmed {
            p.trim_count = p.trim_count.saturating_add(1);
            p.health = UetPathHealth::Degraded;
        }
        Ok(())
    }
}

/// Outcome of accepting a PSN into [`UetReorderWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UetRxOutcome {
    /// New packet accepted; `advanced` is the count of contiguous in-order PSNs released.
    Accepted {
        /// New cumulative ACK base after contiguous advance.
        new_base: u32,
        /// Number of contiguous packets made ready for `ROD` upper layers.
        advanced: u32,
    },
    /// Duplicate packet already recorded inside the window or below `base`.
    Duplicate,
    /// Packet lies beyond `[base, base + UET_WINDOW_SIZE)`.
    OutOfWindow,
}

/// Allocation-free 64-packet sliding-window tracker for UET `RUD`/`ROD` delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UetReorderWindow {
    base: u32,
    bitmap: u64,
    received_total: u64,
    duplicates: u64,
}

impl UetReorderWindow {
    /// Creates an empty window starting at `initial_psn`.
    #[must_use]
    pub const fn new(initial_psn: u32) -> Self {
        Self {
            base: initial_psn,
            bitmap: 0,
            received_total: 0,
            duplicates: 0,
        }
    }

    /// Cumulative ACK base (oldest unreceived sequence number).
    #[must_use]
    pub const fn base(&self) -> u32 {
        self.base
    }

    /// Raw received-offset bitmap relative to `base`.
    #[must_use]
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// Total unique packets accepted.
    #[must_use]
    pub const fn received_total(&self) -> u64 {
        self.received_total
    }

    /// Total duplicate packets suppressed.
    #[must_use]
    pub const fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Number of out-of-order packets currently buffered above `base`.
    #[must_use]
    pub const fn buffered_count(&self) -> u32 {
        self.bitmap.count_ones()
    }

    /// Inserts `psn`, suppressing duplicates and advancing `base` across contiguous runs.
    pub fn record(&mut self, psn: u32) -> UetRxOutcome {
        let delta = psn.wrapping_sub(self.base);
        if delta >= (1u32 << 31) {
            self.duplicates = self.duplicates.saturating_add(1);
            return UetRxOutcome::Duplicate;
        }
        if delta as usize >= UET_WINDOW_SIZE {
            return UetRxOutcome::OutOfWindow;
        }
        let bit = 1u64 << delta;
        if (self.bitmap & bit) != 0 {
            self.duplicates = self.duplicates.saturating_add(1);
            return UetRxOutcome::Duplicate;
        }
        self.bitmap |= bit;
        self.received_total = self.received_total.saturating_add(1);
        let advanced = self.bitmap.trailing_ones();
        self.bitmap = if advanced >= 64 {
            0
        } else {
            self.bitmap >> advanced
        };
        self.base = self.base.wrapping_add(advanced);
        UetRxOutcome::Accepted {
            new_base: self.base,
            advanced,
        }
    }
}

/// Action requested by [`UetPdc::on_rx`] upon processing a received header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UetRxAction {
    /// Deliver packet to upper layer (`ordered_advance` packets unblocked for `ROD`).
    Deliver {
        /// New cumulative ACK base.
        ack_psn: u32,
        /// Contiguous in-order advance count.
        ordered_advance: u32,
    },
    /// Packet was trimmed; sender must immediately retransmit on an alternate path.
    RequestRetransmit {
        /// Sequence number to retransmit.
        psn: u32,
        /// Alternate path selected for recovery.
        alt_path_id: u8,
    },
    /// Duplicate packet suppressed.
    DropDuplicate,
}

/// UET Packet Delivery Context (`PDC`) combining delivery mode, multi-path spraying,
/// and reliable reorder/trim recovery.
#[derive(Clone, Debug)]
pub struct UetPdc {
    /// Unique non-zero PDC identifier.
    pub pdc_id: u32,
    /// Delivery mode (`RUD`, `ROD`, `UOD`, `UD`).
    pub mode: UetPdsMode,
    /// Link MTU in bytes.
    pub mtu: u16,
    next_tx_psn: u32,
    next_msg_id: u32,
    /// Multi-path scheduler.
    pub scheduler: UetMultiPathScheduler,
    /// Sliding receive window.
    pub rx_window: UetReorderWindow,
    /// Trimmed packet fast-retransmit count.
    pub trims_recovered: u64,
}

impl UetPdc {
    /// Creates a new PDC with non-zero `pdc_id` and `1..=MAX_UET_PATHS` paths.
    pub fn new(
        pdc_id: u32,
        mode: UetPdsMode,
        mtu: u16,
        num_paths: usize,
        policy: UetSprayPolicy,
    ) -> Result<Self, RdmaError> {
        if pdc_id == 0 || mtu == 0 {
            return Err(RdmaError::InvalidArgument);
        }
        let scheduler = UetMultiPathScheduler::new(num_paths, policy)?;
        Ok(Self {
            pdc_id,
            mode,
            mtu,
            next_tx_psn: 0,
            next_msg_id: 1,
            scheduler,
            rx_window: UetReorderWindow::new(0),
            trims_recovered: 0,
        })
    }

    /// Allocates a transmit [`UetDeliveryHdr`] sprayed over a healthy subpath.
    pub fn next_tx_header(
        &mut self,
        payload_len: u16,
        trim_eligible: bool,
        som: bool,
        eom: bool,
    ) -> Result<UetDeliveryHdr, RdmaError> {
        let path_id = self.scheduler.select_path()?;
        let psn = self.next_tx_psn;
        let msg_id = self.next_msg_id;
        let mut flags = 0u8;
        if som {
            flags |= UET_FLAG_SOM;
        }
        if eom {
            flags |= UET_FLAG_EOM;
            self.next_msg_id = self.next_msg_id.wrapping_add(1);
        }
        if trim_eligible {
            flags |= UET_FLAG_TRIM_ELIGIBLE;
        }
        let hdr = UetDeliveryHdr {
            version: UET_VERSION_1,
            mode: self.mode,
            flags,
            entropy_path_id: path_id,
            pdc_id: self.pdc_id,
            msg_id,
            psn,
            payload_len,
            reserved: 0,
        };
        if let Err(err) = hdr.validate(self.mtu) {
            let _ = self
                .scheduler
                .record_completion(path_id as usize, 0, false, false);
            return Err(err);
        }
        self.next_tx_psn = self.next_tx_psn.wrapping_add(1);
        Ok(hdr)
    }

    /// Handles an inbound [`UetDeliveryHdr`], turning trimmed packets into immediate
    /// alternate-path retransmission requests.
    pub fn on_rx(&mut self, hdr: UetDeliveryHdr) -> Result<UetRxAction, RdmaError> {
        if hdr.pdc_id != self.pdc_id {
            return Err(RdmaError::InvalidArgument);
        }
        hdr.validate(self.mtu)?;
        if (hdr.entropy_path_id as usize) >= self.scheduler.num_paths() {
            return Err(RdmaError::OutOfBounds);
        }
        if (hdr.flags & UET_FLAG_TRIMMED) != 0 {
            self.scheduler
                .record_completion(hdr.entropy_path_id as usize, 0, true, true)?;
            let alt = self.scheduler.select_path().unwrap_or(hdr.entropy_path_id);
            self.trims_recovered = self.trims_recovered.saturating_add(1);
            return Ok(UetRxAction::RequestRetransmit {
                psn: hdr.psn,
                alt_path_id: alt,
            });
        }
        let ecn = (hdr.flags & UET_FLAG_ECN) != 0;
        self.scheduler
            .record_completion(hdr.entropy_path_id as usize, 10, ecn, false)?;
        if !self.mode.is_reliable() && !self.mode.is_ordered() {
            return Ok(UetRxAction::Deliver {
                ack_psn: hdr.psn,
                ordered_advance: 1,
            });
        }
        match self.rx_window.record(hdr.psn) {
            UetRxOutcome::Accepted { new_base, advanced } => Ok(UetRxAction::Deliver {
                ack_psn: new_base,
                ordered_advance: advanced,
            }),
            UetRxOutcome::Duplicate => Ok(UetRxAction::DropDuplicate),
            UetRxOutcome::OutOfWindow => Err(RdmaError::OutOfBounds),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn bth_ecn_marking_preserves_icrc() {
        let mut pkt = RxePacket::new(
            RoceOpcode::RcSendOnly,
            7,
            0x00ff_ffff,
            true,
            None,
            alloc::vec![0xaa, 0xbb, 0xcc, 0xdd],
        );
        assert!(pkt.verify());
        assert_eq!(bth_read_ecn(pkt.bth_wire), (false, false));

        pkt.mark_congestion(true, true, true);
        assert_eq!(bth_read_ecn(pkt.bth_wire), (true, true));
        assert!(pkt.verify());

        // Corrupting payload still fails ICRC.
        pkt.payload[0] ^= 0x01;
        assert!(!pkt.verify());
    }

    #[test]
    fn soft_roce_loopback_ecn_cnp_and_dcqcn_rate_control() {
        let cfg = DcqcnConfig {
            min_rate_mbps: 1_000,
            max_rate_mbps: 100_000,
            initial_rate_mbps: 80_000,
            g_fp: 256,
            cnp_min_interval_us: 100,
            ecn_kmin: 10,
            ecn_kmax: 50,
        };
        let mut tx = SoftRoceEngine::new(10, 20, cfg);
        let mut rx = SoftRoceEngine::new(20, 10, cfg);
        assert_eq!(tx.dcqcn.ecn_mark_prob_fp(5), 0);
        assert_eq!(tx.dcqcn.ecn_mark_prob_fp(30), DCQCN_SCALE / 2);
        assert_eq!(tx.dcqcn.ecn_mark_prob_fp(50), DCQCN_SCALE);

        let psn = tx
            .enqueue_tx(RoceOpcode::RcSendOnly, false, None, alloc::vec![1, 2, 3, 4])
            .unwrap();
        assert_eq!(psn, 0);
        let mut frame = tx.pop_tx().unwrap();
        frame.mark_congestion(true, false, true);

        let cnp = rx.receive(&frame, 1000).unwrap().expect("expected CNP");
        assert!(cnp.is_cnp);
        assert_eq!(rx.stats.cnp_generated, 1);

        // Duplicate PSN is suppressed cleanly.
        assert!(rx.receive(&frame, 1010).unwrap().is_none());
        assert_eq!(rx.stats.psn_dup, 1);

        // Deliver CNP back to sender: rate drops, second CNP inside cooldown is suppressed.
        assert!(tx.receive(&cnp, 1000).unwrap().is_none());
        let rate_after_1 = tx.dcqcn.cur_rate_mbps();
        assert!(rate_after_1 < 80_000 && rate_after_1 >= 1_000);
        assert!(tx.receive(&cnp, 1050).unwrap().is_none());
        assert_eq!(tx.dcqcn.cnp_suppressed, 1);
        assert_eq!(tx.dcqcn.cur_rate_mbps(), rate_after_1);

        // Timer epochs recover monotonically without exceeding max_rate.
        for _ in 0..300 {
            tx.dcqcn.on_timer_epoch();
            assert!(tx.dcqcn.cur_rate_mbps() >= cfg.min_rate_mbps);
            assert!(tx.dcqcn.cur_rate_mbps() <= cfg.max_rate_mbps);
        }
        assert_eq!(tx.dcqcn.cur_rate_mbps(), cfg.max_rate_mbps);
    }

    #[test]
    fn soft_roce_retry_limit_enforced() {
        let mut eng = SoftRoceEngine::new(1, 2, DcqcnConfig::default());
        for expected in 1..=MAX_RXE_RETRY {
            assert_eq!(eng.record_retry(), Ok(expected));
        }
        assert_eq!(eng.record_retry(), Err(RdmaError::Busy));
    }

    #[test]
    fn uet_delivery_hdr_roundtrip_and_trim_recovery() {
        let hdr = UetDeliveryHdr {
            version: UET_VERSION_1,
            mode: UetPdsMode::ReliableUnordered,
            flags: UET_FLAG_SOM | UET_FLAG_EOM | UET_FLAG_TRIM_ELIGIBLE,
            entropy_path_id: 2,
            pdc_id: 42,
            msg_id: 9,
            psn: 123,
            payload_len: 1400,
            reserved: 0,
        };
        let wire = hdr.encode();
        let decoded = UetDeliveryHdr::decode(wire).unwrap();
        assert_eq!(decoded, hdr);
        assert!(decoded.validate(1500).is_ok());
        assert!(decoded.validate(1000).is_err());

        // Unknown mode or unknown flag bit rejected.
        let mut bad = wire;
        bad[1] = 0xff;
        assert!(UetDeliveryHdr::decode(bad).is_none());
        let mut bad_flag = wire;
        bad_flag[2] = 0x80;
        assert!(UetDeliveryHdr::decode(bad_flag).is_none());

        let mut pdc = UetPdc::new(
            42,
            UetPdsMode::ReliableUnordered,
            1500,
            4,
            UetSprayPolicy::WeightedEcnAvoid,
        )
        .unwrap();
        pdc.scheduler.set_health(0, UetPathHealth::Failed).unwrap();
        let h1 = pdc.next_tx_header(1200, true, true, false).unwrap();
        assert_ne!(h1.entropy_path_id, 0);
        let h2 = pdc.next_tx_header(1200, true, false, true).unwrap();
        assert_ne!(h2.entropy_path_id, 0);
        assert_ne!(h2.entropy_path_id, h1.entropy_path_id);

        // Simulate out-of-order delivery: h2 arrives first, then h1 closes the gap.
        assert_eq!(
            pdc.on_rx(h2).unwrap(),
            UetRxAction::Deliver {
                ack_psn: 0,
                ordered_advance: 0,
            }
        );
        // Simulate h1 getting trimmed -> immediate alternate-path retransmit request.
        let trimmed = h1.trimmed();
        match pdc.on_rx(trimmed).unwrap() {
            UetRxAction::RequestRetransmit { psn, alt_path_id } => {
                assert_eq!(psn, h1.psn);
                assert_ne!(alt_path_id, 0);
                let retx = h1.retransmit_on(alt_path_id);
                assert_eq!(
                    pdc.on_rx(retx).unwrap(),
                    UetRxAction::Deliver {
                        ack_psn: 2,
                        ordered_advance: 2,
                    }
                );
            }
            other => panic!("expected RequestRetransmit, got {other:?}"),
        }
        assert_eq!(pdc.trims_recovered, 1);
    }

    #[test]
    fn uet_reorder_window_suppresses_duplicates_and_bounds() {
        let mut win = UetReorderWindow::new(10);
        assert_eq!(
            win.record(12),
            UetRxOutcome::Accepted {
                new_base: 10,
                advanced: 0
            }
        );
        assert_eq!(win.record(12), UetRxOutcome::Duplicate);
        assert_eq!(win.record(9), UetRxOutcome::Duplicate);
        assert_eq!(
            win.record(10 + UET_WINDOW_SIZE as u32),
            UetRxOutcome::OutOfWindow
        );
        assert_eq!(
            win.record(11),
            UetRxOutcome::Accepted {
                new_base: 10,
                advanced: 0
            }
        );
        assert_eq!(
            win.record(10),
            UetRxOutcome::Accepted {
                new_base: 13,
                advanced: 3
            }
        );
        assert_eq!(win.buffered_count(), 0);
        assert_eq!(win.received_total(), 3);
        assert_eq!(win.duplicates(), 2);
    }

    #[test]
    fn uet_validate_and_on_rx_reject_unknown_flags_and_oob_path() {
        let mut pdc = UetPdc::new(
            7,
            UetPdsMode::ReliableUnordered,
            1500,
            4,
            UetSprayPolicy::RoundRobin,
        )
        .unwrap();
        let valid = UetDeliveryHdr {
            version: UET_VERSION_1,
            mode: UetPdsMode::ReliableUnordered,
            flags: UET_FLAG_SOM | UET_FLAG_EOM,
            entropy_path_id: 2,
            pdc_id: 7,
            msg_id: 1,
            psn: 0,
            payload_len: 1200,
            reserved: 0,
        };
        assert_eq!(valid.validate(1500), Ok(()));

        let bad_flag = UetDeliveryHdr {
            flags: 0x80,
            ..valid
        };
        assert_eq!(bad_flag.validate(1500), Err(RdmaError::InvalidArgument));
        assert_eq!(pdc.on_rx(bad_flag), Err(RdmaError::InvalidArgument));

        let oob_global = UetDeliveryHdr {
            entropy_path_id: MAX_UET_PATHS as u8,
            ..valid
        };
        assert_eq!(oob_global.validate(1500), Err(RdmaError::OutOfBounds));
        assert_eq!(pdc.on_rx(oob_global), Err(RdmaError::OutOfBounds));

        // Within MAX_UET_PATHS but outside this PDC's configured 4 subpaths.
        let oob_pdc = UetDeliveryHdr {
            entropy_path_id: 4,
            ..valid
        };
        assert_eq!(oob_pdc.validate(1500), Ok(()));
        assert_eq!(pdc.on_rx(oob_pdc), Err(RdmaError::OutOfBounds));

        let over_mtu = UetDeliveryHdr {
            payload_len: 1501,
            ..valid
        };
        assert_eq!(over_mtu.validate(1500), Err(RdmaError::OutOfBounds));
        assert_eq!(pdc.on_rx(over_mtu), Err(RdmaError::OutOfBounds));
    }
}
