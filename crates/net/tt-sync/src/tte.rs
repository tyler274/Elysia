// SPDX-License-Identifier: MIT
//! SAE AS6802 TTEthernet Protocol Control Frame (PCF) codecs and
//! Fault-Tolerant Midpoint (FTM) compression master.

/// SAE AS6802 TTEthernet PCF Ethernet EtherType.
pub const TTE_ETHER_TYPE: u16 = 0x88D7;
/// Minimal encoded PCF frame payload length (bytes, without Ethernet FCS).
pub const PCF_FRAME_LEN: usize = 32;
/// Fixed magic tag prefixing encoded PCF frames (`"AS68"`).
pub const PCF_MAGIC: [u8; 4] = *b"AS68";

/// Errors returned by PCF codec and compression master operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TteError {
    /// Buffer is shorter than [`PCF_FRAME_LEN`].
    BufferTooShort,
    /// Frame magic prefix or type field is invalid.
    InvalidFrame,
    /// Sender index is out of bounds (`>= N`).
    InvalidSender,
    /// Duplicate sample submitted for the same sender in the current cycle.
    DuplicateSender,
    /// Quorum insufficient for Byzantine fault bound `f` (need `count >= 2f + 1`).
    InsufficientQuorum,
    /// Sample spread exceeds `max_spread_ns` (clique divergence detected).
    CliqueDivergence,
    /// Arithmetic overflow computing midpoint or clock value.
    Overflow,
}

/// SAE AS6802 Protocol Control Frame subtype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PcfType {
    /// Cold-start synchronization trigger.
    ColdStart = 0x01,
    /// Cold-start acknowledgment frame.
    ColdStartAck = 0x02,
    /// Periodic integration / compressed sync frame.
    Integration = 0x04,
}

impl PcfType {
    /// Decodes a raw PCF type byte.
    pub const fn from_raw(raw: u8) -> Result<Self, TteError> {
        match raw {
            0x01 => Ok(Self::ColdStart),
            0x02 => Ok(Self::ColdStartAck),
            0x04 => Ok(Self::Integration),
            _ => Err(TteError::InvalidFrame),
        }
    }
}

/// SAE AS6802 Protocol Control Frame payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcfFrame {
    /// Monotonic integration cycle identifier.
    pub integration_cycle: u32,
    /// Bitmask of participating synchronization masters.
    pub membership_new: u32,
    /// Sync master priority.
    pub sync_priority: u8,
    /// Sync domain identifier.
    pub sync_domain: u8,
    /// Frame subtype.
    pub frame_type: PcfType,
    /// Accumulated transparent clock delay in nanoseconds.
    pub transparent_clock_ns: u64,
    /// Compressed permanence / integration timestamp in nanoseconds.
    pub compression_ns: u64,
}

impl PcfFrame {
    /// Encodes the PCF payload into `out[..PCF_FRAME_LEN]` (big-endian).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, TteError> {
        if out.len() < PCF_FRAME_LEN {
            return Err(TteError::BufferTooShort);
        }
        out[0..4].copy_from_slice(&PCF_MAGIC);
        out[4..8].copy_from_slice(&self.integration_cycle.to_be_bytes());
        out[8..12].copy_from_slice(&self.membership_new.to_be_bytes());
        out[12] = self.sync_priority;
        out[13] = self.sync_domain;
        out[14] = self.frame_type as u8;
        out[15] = 0; // reserved
        out[16..24].copy_from_slice(&self.transparent_clock_ns.to_be_bytes());
        out[24..32].copy_from_slice(&self.compression_ns.to_be_bytes());
        Ok(PCF_FRAME_LEN)
    }

    /// Decodes a 32-byte big-endian PCF payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, TteError> {
        if bytes.len() < PCF_FRAME_LEN {
            return Err(TteError::BufferTooShort);
        }
        if bytes[0..4] != PCF_MAGIC {
            return Err(TteError::InvalidFrame);
        }
        let frame_type = PcfType::from_raw(bytes[14])?;
        Ok(Self {
            integration_cycle: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            membership_new: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            sync_priority: bytes[12],
            sync_domain: bytes[13],
            frame_type,
            transparent_clock_ns: u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            compression_ns: u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
        })
    }
}

/// One sender's arrival timestamp sample fed into the compression master.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArrivalSample {
    /// Sender slot index (`0..N`).
    pub sender_idx: usize,
    /// Local receiver arrival timestamp in nanoseconds.
    pub local_arrival_ns: u64,
    /// Transparent clock delay reported in the sender's PCF frame (ns).
    pub transparent_clock_ns: u64,
}

/// Output produced by [`CompressionMaster::compress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressionResult {
    /// Computed fault-tolerant midpoint (ns).
    pub midpoint_ns: u64,
    /// Spread across trimmed honest samples (`high - low`, ns).
    pub trimmed_spread_ns: u64,
    /// Number of samples included.
    pub sample_count: usize,
    /// Synthesized integration PCF frame ready to broadcast.
    pub pcf: PcfFrame,
}

/// Computes Welch-Lynch / AS6802 Fault-Tolerant Midpoint (FTM) over `samples`:
/// sorts in place, discards the `f` smallest and `f` largest samples, and returns
/// `(midpoint, trimmed_spread)`.
pub fn fault_tolerant_midpoint(samples: &mut [u64], f: usize) -> Result<(u64, u64), TteError> {
    let n = samples.len();
    let min_needed = f
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
        .ok_or(TteError::Overflow)?;
    if n < min_needed {
        return Err(TteError::InsufficientQuorum);
    }
    // Deterministic insertion sort (no_std, zero alloc).
    let mut i = 1usize;
    while i < n {
        let key = samples[i];
        let mut j = i;
        while j > 0 && samples[j - 1] > key {
            samples[j] = samples[j - 1];
            j -= 1;
        }
        samples[j] = key;
        i += 1;
    }
    let lo = samples[f];
    let hi = samples[n - 1 - f];
    let spread = hi - lo;
    let mid = lo + spread / 2;
    Ok((mid, spread))
}

/// Bounded zero-allocation SAE AS6802 Compression Master for `N` sync masters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressionMaster<const N: usize> {
    sync_domain: u8,
    sync_priority: u8,
    fault_bound: usize,
    max_spread_ns: u64,
    cycle: u32,
    membership_mask: u32,
    corrected_ns: [u64; N],
}

impl<const N: usize> CompressionMaster<N> {
    /// Creates a compression master tolerating up to `fault_bound` Byzantine samples.
    #[must_use]
    pub const fn new(
        sync_domain: u8,
        sync_priority: u8,
        fault_bound: usize,
        max_spread_ns: u64,
    ) -> Self {
        Self {
            sync_domain,
            sync_priority,
            fault_bound,
            max_spread_ns,
            cycle: 0,
            membership_mask: 0,
            corrected_ns: [0; N],
        }
    }

    /// Resets per-cycle accumulator state for the next integration cycle.
    pub fn begin_cycle(&mut self, cycle: u32) {
        self.cycle = cycle;
        self.membership_mask = 0;
        self.corrected_ns = [0; N];
    }

    /// Records one sender's arrival sample (`local_arrival_ns - transparent_clock_ns`).
    pub fn record_sample(&mut self, sample: ArrivalSample) -> Result<(), TteError> {
        if sample.sender_idx >= N || sample.sender_idx >= 32 {
            return Err(TteError::InvalidSender);
        }
        let bit = 1u32 << sample.sender_idx;
        if (self.membership_mask & bit) != 0 {
            return Err(TteError::DuplicateSender);
        }
        let corrected = sample
            .local_arrival_ns
            .checked_sub(sample.transparent_clock_ns)
            .ok_or(TteError::Overflow)?;
        self.corrected_ns[sample.sender_idx] = corrected;
        self.membership_mask |= bit;
        Ok(())
    }

    /// Computes FTM across recorded samples and emits a compressed integration PCF frame.
    pub fn compress(&self) -> Result<CompressionResult, TteError> {
        let mut buf = [0u64; N];
        let mut count = 0usize;
        for i in 0..N {
            if i < 32 && (self.membership_mask & (1u32 << i)) != 0 {
                buf[count] = self.corrected_ns[i];
                count += 1;
            }
        }
        let (midpoint_ns, trimmed_spread_ns) =
            fault_tolerant_midpoint(&mut buf[..count], self.fault_bound)?;
        if trimmed_spread_ns > self.max_spread_ns {
            return Err(TteError::CliqueDivergence);
        }
        let pcf = PcfFrame {
            integration_cycle: self.cycle,
            membership_new: self.membership_mask,
            sync_priority: self.sync_priority,
            sync_domain: self.sync_domain,
            frame_type: PcfType::Integration,
            transparent_clock_ns: 0,
            compression_ns: midpoint_ns,
        };
        Ok(CompressionResult {
            midpoint_ns,
            trimmed_spread_ns,
            sample_count: count,
            pcf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcf_encode_decode_roundtrip() {
        let frame = PcfFrame {
            integration_cycle: 42,
            membership_new: 0b1111,
            sync_priority: 3,
            sync_domain: 1,
            frame_type: PcfType::Integration,
            transparent_clock_ns: 250,
            compression_ns: 1_000_500,
        };
        let mut buf = [0u8; PCF_FRAME_LEN];
        assert_eq!(frame.encode(&mut buf), Ok(PCF_FRAME_LEN));
        assert_eq!(PcfFrame::decode(&buf), Ok(frame));
        buf[0] = b'X';
        assert_eq!(PcfFrame::decode(&buf), Err(TteError::InvalidFrame));
    }

    #[test]
    fn compression_master_rejects_byzantine_outlier_and_clique_split() {
        let mut cm: CompressionMaster<4> = CompressionMaster::new(1, 0, 1, 100);
        cm.begin_cycle(7);
        cm.record_sample(ArrivalSample {
            sender_idx: 0,
            local_arrival_ns: 10_010,
            transparent_clock_ns: 10,
        })
        .unwrap();
        cm.record_sample(ArrivalSample {
            sender_idx: 1,
            local_arrival_ns: 10_040,
            transparent_clock_ns: 20,
        })
        .unwrap();
        // Byzantine outlier far above honest cluster!
        cm.record_sample(ArrivalSample {
            sender_idx: 2,
            local_arrival_ns: 9_999_999,
            transparent_clock_ns: 0,
        })
        .unwrap();
        // Byzantine outlier far below honest cluster!
        cm.record_sample(ArrivalSample {
            sender_idx: 3,
            local_arrival_ns: 500,
            transparent_clock_ns: 0,
        })
        .unwrap();

        let res = cm.compress().unwrap();
        assert_eq!(res.sample_count, 4);
        assert_eq!(res.midpoint_ns, 10_010);
        assert_eq!(res.trimmed_spread_ns, 20);
        assert_eq!(res.pcf.membership_new, 0b1111);
        assert_eq!(res.pcf.integration_cycle, 7);

        // Clique divergence when honest pair splits beyond max_spread_ns.
        cm.begin_cycle(8);
        for (idx, t) in [(0, 10_000), (1, 10_500), (2, 10_700), (3, 12_000)] {
            cm.record_sample(ArrivalSample {
                sender_idx: idx,
                local_arrival_ns: t,
                transparent_clock_ns: 0,
            })
            .unwrap();
        }
        assert_eq!(cm.compress(), Err(TteError::CliqueDivergence));
    }
}
