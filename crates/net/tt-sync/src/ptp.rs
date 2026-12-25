// SPDX-License-Identifier: MIT
//! IEEE 1588v2 Precision Time Protocol (PTP) codecs, E2E delay/offset math,
//! slew-limited servo, and Best Master Clock Algorithm (BMCA) comparison.

use core::cmp::Ordering;

/// IEEE 1588v2 Ethernet EtherType.
pub const PTP_ETHER_TYPE: u16 = 0x88F7;
/// IEEE 1588v2 protocol version number.
pub const PTP_VERSION_2: u8 = 2;
/// Fixed IEEE 1588v2 common message header length in bytes.
pub const PTP_HEADER_LEN: usize = 34;
/// Standard UDP port for PTP event messages (`Sync`, `Delay_Req`, `Pdelay_*`).
pub const PTP_EVENT_PORT: u16 = 319;
/// Standard UDP port for PTP general messages (`Follow_Up`, `Delay_Resp`, `Announce`).
pub const PTP_GENERAL_PORT: u16 = 320;
/// Nanoseconds per second.
pub const NS_PER_SEC: i128 = 1_000_000_000;

/// Errors returned by PTP codec, measurement, and servo operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtpError {
    /// Input or output buffer is shorter than [`PTP_HEADER_LEN`].
    BufferTooShort,
    /// Unsupported PTP version (expected [`PTP_VERSION_2`]).
    UnsupportedVersion,
    /// Unknown message type nibble.
    InvalidMessageType,
    /// Timestamp nanoseconds field is `>= 1_000_000_000`.
    InvalidTimestamp,
    /// Arithmetic overflow computing delay, offset, or timestamp conversion.
    Overflow,
    /// Measured path delay is negative beyond allowed jitter tolerance.
    NegativePathDelay,
    /// Servo configuration bounds are invalid.
    InvalidConfig,
}

/// IEEE 1588v2 message type identifier (`0..=15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PtpMessageType {
    /// Event: master sync timestamp origin.
    Sync = 0x0,
    /// Event: slave delay request.
    DelayReq = 0x1,
    /// Event: peer delay request.
    PdelayReq = 0x2,
    /// Event: peer delay response.
    PdelayResp = 0x3,
    /// General: two-step precise `Sync` origin timestamp.
    FollowUp = 0x8,
    /// General: master receive timestamp for `Delay_Req`.
    DelayResp = 0x9,
    /// General: two-step peer delay response follow-up.
    PdelayRespFollowUp = 0xA,
    /// General: grandmaster BMCA advertisement.
    Announce = 0xB,
}

impl PtpMessageType {
    /// Parses a raw 4-bit PTP message type nibble.
    pub const fn from_raw(raw: u8) -> Result<Self, PtpError> {
        match raw & 0x0F {
            0x0 => Ok(Self::Sync),
            0x1 => Ok(Self::DelayReq),
            0x2 => Ok(Self::PdelayReq),
            0x3 => Ok(Self::PdelayResp),
            0x8 => Ok(Self::FollowUp),
            0x9 => Ok(Self::DelayResp),
            0xA => Ok(Self::PdelayRespFollowUp),
            0xB => Ok(Self::Announce),
            _ => Err(PtpError::InvalidMessageType),
        }
    }
}

/// IEEE 1588v2 common 34-byte message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpHeader {
    /// Upper 4 bits of byte 0 (transport-specific flags).
    pub transport_specific: u8,
    /// Message type (`0x0..=0xB`).
    pub message_type: PtpMessageType,
    /// Protocol version (always [`PTP_VERSION_2`]).
    pub version: u8,
    /// Total message length in bytes (including this 34-byte header).
    pub message_length: u16,
    /// PTP domain number.
    pub domain_number: u8,
    /// 16-bit header flags field.
    pub flags: u16,
    /// Correction field in scaled nanoseconds (`2^-16 ns`).
    pub correction_field: i64,
    /// 64-bit source clock identity.
    pub clock_identity: [u8; 8],
    /// Source port identifier.
    pub source_port_id: u16,
    /// Per-message sequence identifier.
    pub sequence_id: u16,
    /// Legacy v1 compatibility control field.
    pub control_field: u8,
    /// Log base-2 message interval.
    pub log_message_interval: i8,
}

impl PtpHeader {
    /// Encodes the header into `out[..PTP_HEADER_LEN]` (big-endian network order).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PtpError> {
        if out.len() < PTP_HEADER_LEN {
            return Err(PtpError::BufferTooShort);
        }
        if self.version != PTP_VERSION_2 {
            return Err(PtpError::UnsupportedVersion);
        }
        out[0] = ((self.transport_specific & 0x0F) << 4) | ((self.message_type as u8) & 0x0F);
        out[1] = self.version & 0x0F;
        out[2..4].copy_from_slice(&self.message_length.to_be_bytes());
        out[4] = self.domain_number;
        out[5] = 0; // reserved
        out[6..8].copy_from_slice(&self.flags.to_be_bytes());
        out[8..16].copy_from_slice(&self.correction_field.to_be_bytes());
        out[16..20].copy_from_slice(&0u32.to_be_bytes()); // reserved
        out[20..28].copy_from_slice(&self.clock_identity);
        out[28..30].copy_from_slice(&self.source_port_id.to_be_bytes());
        out[30..32].copy_from_slice(&self.sequence_id.to_be_bytes());
        out[32] = self.control_field;
        out[33] = self.log_message_interval.to_ne_bytes()[0];
        Ok(PTP_HEADER_LEN)
    }

    /// Decodes a 34-byte big-endian IEEE 1588v2 common header.
    pub fn decode(bytes: &[u8]) -> Result<Self, PtpError> {
        if bytes.len() < PTP_HEADER_LEN {
            return Err(PtpError::BufferTooShort);
        }
        let version = bytes[1] & 0x0F;
        if version != PTP_VERSION_2 {
            return Err(PtpError::UnsupportedVersion);
        }
        let message_type = PtpMessageType::from_raw(bytes[0])?;
        let mut clock_identity = [0u8; 8];
        clock_identity.copy_from_slice(&bytes[20..28]);
        Ok(Self {
            transport_specific: bytes[0] >> 4,
            message_type,
            version,
            message_length: u16::from_be_bytes([bytes[2], bytes[3]]),
            domain_number: bytes[4],
            flags: u16::from_be_bytes([bytes[6], bytes[7]]),
            correction_field: i64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            clock_identity,
            source_port_id: u16::from_be_bytes([bytes[28], bytes[29]]),
            sequence_id: u16::from_be_bytes([bytes[30], bytes[31]]),
            control_field: bytes[32],
            log_message_interval: i8::from_ne_bytes([bytes[33]]),
        })
    }
}

/// IEEE 1588v2 80-bit timestamp (`48-bit seconds + 32-bit nanoseconds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpTimestamp {
    /// Upper 16 bits of seconds.
    pub seconds_hi: u16,
    /// Lower 32 bits of seconds.
    pub seconds_lo: u32,
    /// Nanoseconds within the second (`0..1_000_000_000`).
    pub nanos: u32,
}

/// Exact truncating-toward-zero division by 2 for any `i128` without software
/// `__divti3` division.
#[inline]
const fn div2_i128(v: i128) -> i128 {
    let bias = (v >> 127) & 1;
    v.wrapping_add(bias) >> 1
}

impl PtpTimestamp {
    /// Converts the timestamp into signed nanoseconds since epoch.
    pub fn to_ns(self) -> Result<i128, PtpError> {
        if i128::from(self.nanos) >= NS_PER_SEC {
            return Err(PtpError::InvalidTimestamp);
        }
        let secs = (u64::from(self.seconds_hi) << 32) | u64::from(self.seconds_lo);
        i128::from(secs)
            .checked_mul(NS_PER_SEC)
            .and_then(|v| v.checked_add(i128::from(self.nanos)))
            .ok_or(PtpError::Overflow)
    }

    /// Converts signed non-negative nanoseconds into an 80-bit PTP timestamp.
    pub fn from_ns(ns: i128) -> Result<Self, PtpError> {
        if ns < 0 {
            return Err(PtpError::InvalidTimestamp);
        }
        // Fast path: 64-bit hardware division covers 584+ years of timestamps.
        let (secs, rem) = if ns <= i128::from(u64::MAX) {
            let n = ns as u64;
            let q = n / 1_000_000_000;
            let r = n - q * 1_000_000_000;
            (i128::from(q), i128::from(r))
        } else {
            (ns / NS_PER_SEC, ns % NS_PER_SEC)
        };
        if secs > ((1i128 << 48) - 1) {
            return Err(PtpError::Overflow);
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let seconds_hi = ((secs >> 32) & 0xFFFF) as u16;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let seconds_lo = (secs & 0xFFFF_FFFF) as u32;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let nanos = rem as u32;
        Ok(Self {
            seconds_hi,
            seconds_lo,
            nanos,
        })
    }
}

/// Measured mean path delay and clock offset from an IEEE 1588v2 E2E exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockMeasurement {
    /// Slave minus master clock offset in nanoseconds.
    pub offset_ns: i128,
    /// Estimated one-way mean path delay in nanoseconds.
    pub mean_path_delay_ns: i128,
}

/// Computes exact IEEE 1588v2 end-to-end two-step delay and offset:
/// - `delay = ((t4 - t1) - (t3 - t2) - corr_resp_ns) / 2`
/// - `offset = ((t2 - t1) - (t4 - t3) - corr_sync_ns) / 2`
pub fn compute_e2e_offset_delay(
    t1_ns: i128,
    t2_ns: i128,
    t3_ns: i128,
    t4_ns: i128,
    corr_sync_ns: i128,
    corr_resp_ns: i128,
    max_neg_delay_tolerance_ns: i128,
) -> Result<ClockMeasurement, PtpError> {
    let fwd = t2_ns.checked_sub(t1_ns).ok_or(PtpError::Overflow)?;
    let rev = t4_ns.checked_sub(t3_ns).ok_or(PtpError::Overflow)?;
    let round_trip = t4_ns
        .checked_sub(t1_ns)
        .and_then(|v| v.checked_sub(t3_ns.checked_sub(t2_ns)?))
        .and_then(|v| v.checked_sub(corr_resp_ns))
        .ok_or(PtpError::Overflow)?;
    let mean_path_delay_ns = div2_i128(round_trip);
    if max_neg_delay_tolerance_ns >= 0 && mean_path_delay_ns < -max_neg_delay_tolerance_ns {
        return Err(PtpError::NegativePathDelay);
    }
    let offset_num = fwd
        .checked_sub(rev)
        .and_then(|v| v.checked_sub(corr_sync_ns))
        .ok_or(PtpError::Overflow)?;
    Ok(ClockMeasurement {
        offset_ns: div2_i128(offset_num),
        mean_path_delay_ns,
    })
}

/// Clock servo operational state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ServoState {
    /// Initial synchronization before reaching lock threshold.
    Unlocked = 0,
    /// Tracking master within `lock_threshold_ns`.
    Locked = 1,
    /// Temporary holdover when sync messages pause or jitter spikes.
    Holdover = 2,
    /// Faulted due to excessive offset beyond `max_offset_ns`.
    Fault = 3,
}

/// Tuning parameters for [`ClockServo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServoConfig {
    /// Offset magnitude at or below which the clock enters [`ServoState::Locked`].
    pub lock_threshold_ns: i128,
    /// Offset magnitude above which the servo enters [`ServoState::Fault`].
    pub max_offset_ns: i128,
    /// Maximum frequency slew adjustment magnitude in parts per billion (ppb).
    pub max_ppb: i64,
}

/// Deterministic slew-limited PI clock servo (integer-only for `#![no_std]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockServo {
    cfg: ServoConfig,
    state: ServoState,
    integral_ppb: i64,
    last_adj_ppb: i64,
}

impl ClockServo {
    /// Creates a new servo in [`ServoState::Unlocked`].
    pub const fn new(cfg: ServoConfig) -> Result<Self, PtpError> {
        if cfg.lock_threshold_ns <= 0
            || cfg.max_offset_ns <= cfg.lock_threshold_ns
            || cfg.max_ppb <= 0
        {
            return Err(PtpError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            state: ServoState::Unlocked,
            integral_ppb: 0,
            last_adj_ppb: 0,
        })
    }

    /// Returns the current servo state.
    #[must_use]
    pub const fn state(&self) -> ServoState {
        self.state
    }

    /// Returns the last clamped frequency adjustment in ppb.
    #[must_use]
    pub const fn last_adj_ppb(&self) -> i64 {
        self.last_adj_ppb
    }

    /// Applies one offset measurement (`slave - master`, ns) and returns clamped ppb adjustment.
    pub fn update(&mut self, offset_ns: i128) -> (ServoState, i64) {
        let abs_offset = offset_ns.unsigned_abs();
        let max_off = self.cfg.max_offset_ns.unsigned_abs();
        let lock_off = self.cfg.lock_threshold_ns.unsigned_abs();
        if abs_offset > max_off {
            self.state = ServoState::Fault;
            self.last_adj_ppb = 0;
            return (self.state, 0);
        }

        // Negative feedback: positive slave offset slows clock down.
        let p_term = (-offset_ns).clamp(i128::from(-self.cfg.max_ppb), i128::from(self.cfg.max_ppb))
            as i64
            / 2;
        let i_delta = p_term / 4;
        self.integral_ppb = self
            .integral_ppb
            .saturating_add(i_delta)
            .clamp(-self.cfg.max_ppb, self.cfg.max_ppb);
        let adj = p_term
            .saturating_add(self.integral_ppb)
            .clamp(-self.cfg.max_ppb, self.cfg.max_ppb);
        self.last_adj_ppb = adj;
        self.state = if abs_offset <= lock_off {
            ServoState::Locked
        } else {
            ServoState::Unlocked
        };
        (self.state, adj)
    }

    /// Enters [`ServoState::Holdover`] retaining the learned integral drift estimate.
    pub fn enter_holdover(&mut self) {
        if self.state != ServoState::Fault {
            self.state = ServoState::Holdover;
            self.last_adj_ppb = self.integral_ppb;
        }
    }
}

/// IEEE 1588v2 `ClockQuality` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockQuality {
    /// Clock class (lower is better; e.g., `6` = primary GNSS reference).
    pub clock_class: u8,
    /// Clock accuracy code (lower is better).
    pub clock_accuracy: u8,
    /// Offset-scaled log variance (lower is better).
    pub offset_scaled_log_variance: u16,
}

/// Dataset tuple used by the IEEE 1588v2 Best Master Clock Algorithm (BMCA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BmcDataset {
    /// Operator priority 1 (lower wins).
    pub priority1: u8,
    /// Clock quality metrics.
    pub quality: ClockQuality,
    /// Operator priority 2 (lower wins).
    pub priority2: u8,
    /// 64-bit grandmaster identity (lower wins tie-break).
    pub grandmaster_id: u64,
    /// Hops removed from the grandmaster (lower wins topology tie-break).
    pub steps_removed: u16,
}

/// Compares two BMCA datasets; returns [`Ordering::Less`] when `a` is a better master than `b`.
#[must_use]
pub fn compare_bmca(a: &BmcDataset, b: &BmcDataset) -> Ordering {
    a.priority1
        .cmp(&b.priority1)
        .then_with(|| a.quality.clock_class.cmp(&b.quality.clock_class))
        .then_with(|| a.quality.clock_accuracy.cmp(&b.quality.clock_accuracy))
        .then_with(|| {
            a.quality
                .offset_scaled_log_variance
                .cmp(&b.quality.offset_scaled_log_variance)
        })
        .then_with(|| a.priority2.cmp(&b.priority2))
        .then_with(|| a.grandmaster_id.cmp(&b.grandmaster_id))
        .then_with(|| a.steps_removed.cmp(&b.steps_removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptp_header_encode_decode_roundtrip() {
        let hdr = PtpHeader {
            transport_specific: 1,
            message_type: PtpMessageType::Sync,
            version: PTP_VERSION_2,
            message_length: 44,
            domain_number: 24,
            flags: 0x0200,
            correction_field: -12_345,
            clock_identity: [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55],
            source_port_id: 2,
            sequence_id: 77,
            control_field: 0,
            log_message_interval: -3,
        };
        let mut buf = [0u8; PTP_HEADER_LEN];
        assert_eq!(hdr.encode(&mut buf), Ok(PTP_HEADER_LEN));
        assert_eq!(PtpHeader::decode(&buf), Ok(hdr));
        assert_eq!(PtpHeader::decode(&buf[..10]), Err(PtpError::BufferTooShort));
    }

    #[test]
    fn ptp_timestamp_roundtrip_and_e2e_math() {
        let ts = PtpTimestamp {
            seconds_hi: 1,
            seconds_lo: 42,
            nanos: 123_456_789,
        };
        assert_eq!(PtpTimestamp::from_ns(ts.to_ns().unwrap()), Ok(ts));
        assert_eq!(
            (PtpTimestamp {
                seconds_hi: 0,
                seconds_lo: 1,
                nanos: 1_000_000_000
            })
            .to_ns(),
            Err(PtpError::InvalidTimestamp)
        );

        // True delay = 500ns, true offset (slave - master) = +120ns.
        let m = compute_e2e_offset_delay(1_000, 1_620, 2_000, 2_380, 0, 0, 10).unwrap();
        assert_eq!(m.mean_path_delay_ns, 500);
        assert_eq!(m.offset_ns, 120);

        // Verify div2_i128 matches truncating division across sign & boundary values.
        for v in [i128::MIN, i128::MIN + 1, -5, -2, -1, 0, 1, 2, 5, i128::MAX] {
            assert_eq!(div2_i128(v), v / 2, "v={v}");
        }
        // Verify from_ns fast/slow path boundary equivalence.
        for ns in [
            0i128,
            1,
            999_999_999,
            1_000_000_000,
            i128::from(u64::MAX),
            i128::from(u64::MAX) + 1,
        ] {
            let ts = PtpTimestamp::from_ns(ns).unwrap();
            assert_eq!(ts.to_ns().unwrap(), ns);
        }
    }

    #[test]
    fn servo_clamps_locks_holdover_and_faults() {
        let mut servo = ClockServo::new(ServoConfig {
            lock_threshold_ns: 50,
            max_offset_ns: 100_000,
            max_ppb: 500,
        })
        .unwrap();
        let (st1, adj1) = servo.update(10_000);
        assert_eq!(st1, ServoState::Unlocked);
        assert!((-500..=0).contains(&adj1));
        let (st2, _) = servo.update(20);
        assert_eq!(st2, ServoState::Locked);
        servo.enter_holdover();
        assert_eq!(servo.state(), ServoState::Holdover);
        let (st3, adj3) = servo.update(200_000);
        assert_eq!(st3, ServoState::Fault);
        assert_eq!(adj3, 0);
    }

    #[test]
    fn bmca_prefers_lower_priority_and_better_quality() {
        let gnss = BmcDataset {
            priority1: 128,
            quality: ClockQuality {
                clock_class: 6,
                clock_accuracy: 0x20,
                offset_scaled_log_variance: 0x4E5D,
            },
            priority2: 128,
            grandmaster_id: 2,
            steps_removed: 0,
        };
        let local = BmcDataset {
            quality: ClockQuality {
                clock_class: 248,
                ..gnss.quality
            },
            ..gnss
        };
        assert_eq!(compare_bmca(&gnss, &local), Ordering::Less);
        assert_eq!(compare_bmca(&gnss, &gnss), Ordering::Equal);
    }

    #[test]
    #[ignore]
    fn bench_ptp_math() {
        extern crate std;
        let base_ns: i128 = 1_766_666_666_123_456_789;
        let t0 = std::time::Instant::now();
        let mut ns_sum = 0u32;
        for i in 0..500_000i128 {
            let ts = PtpTimestamp::from_ns(core::hint::black_box(base_ns + i * 1_007)).unwrap();
            ns_sum = ns_sum.wrapping_add(core::hint::black_box(ts.nanos));
        }
        let from_ns_us = t0.elapsed().as_micros();

        let t1 = std::time::Instant::now();
        let mut off_sum = 0i128;
        for i in 0..500_000i128 {
            let m = compute_e2e_offset_delay(
                core::hint::black_box(1_000 + i),
                core::hint::black_box(1_620 + i),
                core::hint::black_box(2_000 + i),
                core::hint::black_box(2_380 + i),
                0,
                0,
                100,
            )
            .unwrap();
            off_sum =
                off_sum.wrapping_add(core::hint::black_box(m.offset_ns + m.mean_path_delay_ns));
        }
        let e2e_us = t1.elapsed().as_micros();
        std::println!(
            "BENCH ptp_from_ns_x500k_us={from_ns_us} ptp_e2e_x500k_us={e2e_us} ns_sum={ns_sum} off_sum={off_sum}"
        );
    }
}
