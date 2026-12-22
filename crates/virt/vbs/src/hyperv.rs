//! Hyper-V guest enlightenment policy primitives: `VMBus` ring/GPADL bounds,
//! Integration Services (IC) codecs (`Heartbeat`, `KVP`, `Shutdown`, `TimeSync`,
//! `VSS`), and synthetic Reference TSC page monotonicity verification.

#![forbid(unsafe_code)]

use crate::npt::{PageOwner, ranges_overlap};

/// Standard 4 KiB guest page size used by `VMBus` GPADL descriptors.
pub const HV_PAGE_SIZE: u64 = 4096;

/// Errors returned by Hyper-V enlightenment validation and codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypervError {
    /// GPADL range is empty, overflows, exceeds guest RAM, or overlaps private memory.
    InvalidGpadl,
    /// `VMBus` ring size is not a power of two or an index exceeds ring bounds.
    InvalidRingState,
    /// `VMBus` ring lacks free space for a packet write.
    RingFull,
    /// `VMBus` ring lacks sufficient unread bytes for a packet read.
    RingEmpty,
    /// Integration Service message buffer is truncated or length mismatches.
    MalformedIcMessage,
    /// Unknown or unsupported IC message type.
    UnsupportedIcType,
    /// VSS state transition violated (`Thaw` without `Freeze`, double `Freeze`, etc.).
    InvalidVssTransition,
    /// Reference TSC page sequence is `0` (invalid/updating).
    TscPageInvalid,
    /// Synthetic reference time moved backwards (violates monotonicity).
    TscNonMonotonic,
    /// Integer overflow during scale/offset calculation.
    Overflow,
}

/// Validated `VMBus` Guest Physical Address Descriptor List (GPADL) range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpadlRange {
    /// Starting guest physical frame number (`pfn * 4096` is byte address).
    pub pfn_start: u64,
    /// Number of contiguous 4 KiB pages.
    pub page_count: u64,
}

impl GpadlRange {
    /// Computes `(gpa_start, byte_len)` with checked arithmetic.
    pub const fn to_byte_range(self) -> Result<(u64, u64), HypervError> {
        if self.page_count == 0 {
            return Err(HypervError::InvalidGpadl);
        }
        let start = match self.pfn_start.checked_mul(HV_PAGE_SIZE) {
            Some(v) => v,
            None => return Err(HypervError::InvalidGpadl),
        };
        let len = match self.page_count.checked_mul(HV_PAGE_SIZE) {
            Some(v) => v,
            None => return Err(HypervError::InvalidGpadl),
        };
        if start.checked_add(len).is_none() {
            return Err(HypervError::InvalidGpadl);
        }
        Ok((start, len))
    }

    /// Validates that this GPADL lies strictly inside `[0, guest_ram_end)` and
    /// does not overlap any `VTL1`/L0 protected range.
    pub fn validate(
        self,
        guest_ram_end: u64,
        protected: &[(u64, u64, PageOwner)],
    ) -> Result<(), HypervError> {
        let (start, len) = self.to_byte_range()?;
        let end = start.checked_add(len).ok_or(HypervError::InvalidGpadl)?;
        if end > guest_ram_end {
            return Err(HypervError::InvalidGpadl);
        }
        for &(p_start, p_len, owner) in protected {
            if owner.is_protected_from_vtl0() {
                let hit = ranges_overlap(start, len, p_start, p_len)
                    .map_err(|_| HypervError::InvalidGpadl)?;
                if hit {
                    return Err(HypervError::InvalidGpadl);
                }
            }
        }
        Ok(())
    }
}

/// Pure-safe `VMBus` single-direction ring buffer accounting model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmbusRing {
    /// Total ring capacity in bytes (strict power of two, `>= 4096`).
    pub ring_size: u32,
    /// Producer cursor in `[0, ring_size)`.
    pub write_index: u32,
    /// Consumer cursor in `[0, ring_size)`.
    pub read_index: u32,
    /// Interrupt suppression flag (`0` = notify, `1` = masked).
    pub interrupt_mask: u32,
}

impl VmbusRing {
    /// Constructs an empty ring of power-of-two size `ring_size`.
    pub const fn new(ring_size: u32) -> Result<Self, HypervError> {
        if ring_size < 4096 || !ring_size.is_power_of_two() {
            return Err(HypervError::InvalidRingState);
        }
        Ok(Self {
            ring_size,
            write_index: 0,
            read_index: 0,
            interrupt_mask: 0,
        })
    }

    /// Validates ring invariants (`ring_size` power-of-two, cursors in bounds).
    #[inline]
    pub const fn invariants_hold(&self) -> bool {
        self.ring_size >= 4096
            && self.ring_size.is_power_of_two()
            && self.write_index < self.ring_size
            && self.read_index < self.ring_size
    }

    /// Returns bytes currently queued for the consumer.
    #[inline]
    pub const fn bytes_used(&self) -> Result<u32, HypervError> {
        if !self.invariants_hold() {
            return Err(HypervError::InvalidRingState);
        }
        if self.write_index >= self.read_index {
            Ok(self.write_index - self.read_index)
        } else {
            Ok(self.ring_size - self.read_index + self.write_index)
        }
    }

    /// Returns writable free bytes (retaining 1 sentinel byte to distinguish full vs empty).
    #[inline]
    pub const fn bytes_free(&self) -> Result<u32, HypervError> {
        match self.bytes_used() {
            Ok(used) => Ok(self.ring_size - 1 - used),
            Err(e) => Err(e),
        }
    }

    /// Advances `write_index` by `packet_len` bytes (wrapping modulo `ring_size`).
    pub fn push_bytes(&mut self, packet_len: u32) -> Result<(), HypervError> {
        let free = self.bytes_free()?;
        if packet_len == 0 || packet_len > free {
            return Err(HypervError::RingFull);
        }
        let next = (self.write_index as u64 + packet_len as u64) % (self.ring_size as u64);
        self.write_index = next as u32;
        Ok(())
    }

    /// Advances `read_index` by `packet_len` bytes (wrapping modulo `ring_size`).
    pub fn pop_bytes(&mut self, packet_len: u32) -> Result<(), HypervError> {
        let used = self.bytes_used()?;
        if packet_len == 0 || packet_len > used {
            return Err(HypervError::RingEmpty);
        }
        let next = (self.read_index as u64 + packet_len as u64) % (self.ring_size as u64);
        self.read_index = next as u32;
        Ok(())
    }
}

/// Hyper-V Integration Services (IC) message type discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum IcMsgType {
    /// Framework/message version negotiation.
    Negotiate = 0,
    /// Periodic guest liveness heartbeat.
    Heartbeat = 1,
    /// Key-Value Pair exchange.
    KvpExchange = 2,
    /// Graceful guest shutdown request.
    Shutdown = 3,
    /// Host-to-guest time synchronization sample.
    TimeSync = 4,
    /// Volume Shadow Copy / filesystem freeze-thaw coordination.
    Vss = 5,
}

impl IcMsgType {
    /// Decodes a raw 16-bit IC message type.
    pub const fn from_u16(value: u16) -> Result<Self, HypervError> {
        match value {
            0 => Ok(Self::Negotiate),
            1 => Ok(Self::Heartbeat),
            2 => Ok(Self::KvpExchange),
            3 => Ok(Self::Shutdown),
            4 => Ok(Self::TimeSync),
            5 => Ok(Self::Vss),
            _ => Err(HypervError::UnsupportedIcType),
        }
    }
}

/// Encoded byte length of [`IcHeader`].
pub const IC_HEADER_LEN: usize = 24;

/// Common Hyper-V IC message header (24 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcHeader {
    /// IC framework version (`major << 16 | minor`).
    pub framework_ver: u32,
    /// IC message type.
    pub msg_type: IcMsgType,
    /// Message-specific version (`major << 16 | minor`).
    pub msg_ver: u32,
    /// Payload size following this header (bytes).
    pub msg_size: u16,
    /// NTSTATUS-style status code (`0` = success).
    pub status: u32,
    /// Transaction identifier echoed on reply.
    pub transaction_id: u32,
    /// IC flags bitfield.
    pub flags: u16,
}

impl IcHeader {
    /// Serializes the header into a 24-byte little-endian array.
    pub const fn to_bytes(self) -> [u8; IC_HEADER_LEN] {
        let fv = self.framework_ver.to_le_bytes();
        let mt = (self.msg_type as u16).to_le_bytes();
        let mv = self.msg_ver.to_le_bytes();
        let ms = self.msg_size.to_le_bytes();
        let st = self.status.to_le_bytes();
        let tx = self.transaction_id.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        [
            fv[0], fv[1], fv[2], fv[3], mt[0], mt[1], ms[0], ms[1], mv[0], mv[1], mv[2], mv[3],
            st[0], st[1], st[2], st[3], tx[0], tx[1], tx[2], tx[3], fl[0], fl[1], 0, 0,
        ]
    }

    /// Decodes a 24-byte header, rejecting truncation and unknown message types.
    pub const fn from_bytes(bytes: &[u8]) -> Result<Self, HypervError> {
        if bytes.len() < IC_HEADER_LEN {
            return Err(HypervError::MalformedIcMessage);
        }
        let framework_ver = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let msg_type = match IcMsgType::from_u16(u16::from_le_bytes([bytes[4], bytes[5]])) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        let msg_size = u16::from_le_bytes([bytes[6], bytes[7]]);
        let msg_ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let status = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let transaction_id = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let flags = u16::from_le_bytes([bytes[20], bytes[21]]);
        Ok(Self {
            framework_ver,
            msg_type,
            msg_ver,
            msg_size,
            status,
            transaction_id,
            flags,
        })
    }
}

/// Bounded Hyper-V `KVP` key/value length header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvpExchangeHeader {
    /// Key byte length (max `512`).
    pub key_len: u16,
    /// Value byte length (max `2048`).
    pub value_len: u16,
}

impl KvpExchangeHeader {
    /// Maximum allowed KVP key size.
    pub const MAX_KEY_LEN: u16 = 512;
    /// Maximum allowed KVP value size.
    pub const MAX_VALUE_LEN: u16 = 2048;

    /// Validates key and value sizes against protocol limits.
    pub const fn validate(self) -> Result<(), HypervError> {
        if self.key_len == 0
            || self.key_len > Self::MAX_KEY_LEN
            || self.value_len > Self::MAX_VALUE_LEN
        {
            return Err(HypervError::MalformedIcMessage);
        }
        Ok(())
    }
}

/// Hyper-V `VSS` (filesystem freeze/thaw) operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VssOp {
    /// Check backup readiness.
    Check = 0,
    /// Freeze guest filesystems before host snapshot.
    Freeze = 1,
    /// Thaw guest filesystems after host snapshot.
    Thaw = 2,
}

/// Monotonic Hyper-V `VSS` freeze/thaw state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VssState {
    frozen: bool,
    freeze_count: u64,
}

impl Default for VssState {
    fn default() -> Self {
        Self::new()
    }
}

impl VssState {
    /// Creates an unfrozen `VSS` tracker.
    #[inline]
    pub const fn new() -> Self {
        Self {
            frozen: false,
            freeze_count: 0,
        }
    }

    /// Returns `true` when guest filesystems are currently frozen.
    #[inline]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Returns total completed freeze operations.
    #[inline]
    pub const fn freeze_count(&self) -> u64 {
        self.freeze_count
    }

    /// Applies `op`, rejecting double-`Freeze` and `Thaw` when not frozen.
    pub fn apply(&mut self, op: VssOp) -> Result<(), HypervError> {
        match (self.frozen, op) {
            (_, VssOp::Check) => Ok(()),
            (false, VssOp::Freeze) => {
                self.frozen = true;
                self.freeze_count = self.freeze_count.saturating_add(1);
                Ok(())
            }
            (true, VssOp::Thaw) => {
                self.frozen = false;
                Ok(())
            }
            _ => Err(HypervError::InvalidVssTransition),
        }
    }
}

/// Hyper-V synthetic Reference TSC page (`HV_REFERENCE_TSC_PAGE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefTscPage {
    /// Sequence counter (`0` means page is invalid or updating).
    pub tsc_sequence: u32,
    /// Fixed-point multiplier (`Q0.64`) converting raw TSC ticks to 100 ns units.
    pub tsc_scale: u64,
    /// Signed 100 ns offset added after scaling.
    pub tsc_offset: i64,
}

impl RefTscPage {
    /// Computes reference time in 100 ns units from raw `tsc_now`.
    pub const fn read_reference_time_100ns(self, tsc_now: u64) -> Result<u64, HypervError> {
        if self.tsc_sequence == 0 {
            return Err(HypervError::TscPageInvalid);
        }
        let scaled = ((tsc_now as u128).wrapping_mul(self.tsc_scale as u128) >> 64) as i128;
        let combined = scaled + (self.tsc_offset as i128);
        if combined < 0 || combined > (u64::MAX as i128) {
            return Err(HypervError::Overflow);
        }
        Ok(combined as u64)
    }
}

/// Monotonicity guard wrapping reads from [`RefTscPage`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonotonicRefTsc {
    last_time_100ns: u64,
}

impl MonotonicRefTsc {
    /// Creates a new tracker starting at `0`.
    #[inline]
    pub const fn new() -> Self {
        Self { last_time_100ns: 0 }
    }

    /// Reads `page` at `tsc_now`, rejecting invalid sequence `0` and backward jumps.
    pub fn sample(&mut self, page: RefTscPage, tsc_now: u64) -> Result<u64, HypervError> {
        let now = page.read_reference_time_100ns(tsc_now)?;
        if now < self.last_time_100ns {
            return Err(HypervError::TscNonMonotonic);
        }
        self.last_time_100ns = now;
        Ok(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpadl_and_vmbus_ring_invariants() {
        let protected = [(0x10_0000, 0x4000, PageOwner::Vtl1Private)];
        let good = GpadlRange {
            pfn_start: 0x20,
            page_count: 4,
        };
        assert_eq!(good.validate(0x100_0000, &protected), Ok(()));

        let overlapping = GpadlRange {
            pfn_start: 0x101,
            page_count: 2,
        };
        assert_eq!(
            overlapping.validate(0x100_0000, &protected),
            Err(HypervError::InvalidGpadl)
        );
        let zero = GpadlRange {
            pfn_start: 1,
            page_count: 0,
        };
        assert_eq!(
            zero.validate(0x100_0000, &protected),
            Err(HypervError::InvalidGpadl)
        );

        let mut ring = VmbusRing::new(4096).unwrap();
        assert_eq!(ring.bytes_used(), Ok(0));
        assert_eq!(ring.bytes_free(), Ok(4095));
        ring.push_bytes(3000).unwrap();
        ring.pop_bytes(2500).unwrap();
        ring.push_bytes(2000).unwrap(); // Wraps around ring boundary.
        assert_eq!(ring.bytes_used(), Ok(2500));
        assert_eq!(ring.bytes_free(), Ok(4095 - 2500));
        assert_eq!(ring.push_bytes(2000), Err(HypervError::RingFull));
        assert!(ring.invariants_hold());
    }

    #[test]
    fn ic_headers_kvp_vss_and_ref_tsc() {
        let hdr = IcHeader {
            framework_ver: 0x0003_0000,
            msg_type: IcMsgType::TimeSync,
            msg_ver: 0x0004_0000,
            msg_size: 24,
            status: 0,
            transaction_id: 99,
            flags: 1,
        };
        assert_eq!(IcHeader::from_bytes(&hdr.to_bytes()), Ok(hdr));
        assert_eq!(
            IcHeader::from_bytes(&[0u8; 4]),
            Err(HypervError::MalformedIcMessage)
        );

        assert_eq!(
            KvpExchangeHeader {
                key_len: 16,
                value_len: 64
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            KvpExchangeHeader {
                key_len: 0,
                value_len: 1
            }
            .validate(),
            Err(HypervError::MalformedIcMessage)
        );

        let mut vss = VssState::new();
        assert_eq!(
            vss.apply(VssOp::Thaw),
            Err(HypervError::InvalidVssTransition)
        );
        vss.apply(VssOp::Freeze).unwrap();
        assert_eq!(
            vss.apply(VssOp::Freeze),
            Err(HypervError::InvalidVssTransition)
        );
        vss.apply(VssOp::Thaw).unwrap();
        assert_eq!(vss.freeze_count(), 1);

        let mut tsc = MonotonicRefTsc::new();
        let invalid = RefTscPage {
            tsc_sequence: 0,
            tsc_scale: 1 << 60,
            tsc_offset: 0,
        };
        assert_eq!(tsc.sample(invalid, 100), Err(HypervError::TscPageInvalid));

        let page = RefTscPage {
            tsc_sequence: 1,
            tsc_scale: 1u64 << 32,
            tsc_offset: 100,
        };
        let t1 = tsc.sample(page, 1u64 << 33).unwrap();
        let t2 = tsc.sample(page, 1u64 << 34).unwrap();
        assert!(t2 > t1);
        assert_eq!(
            tsc.sample(page, 1u64 << 32),
            Err(HypervError::TscNonMonotonic)
        );
    }
}
