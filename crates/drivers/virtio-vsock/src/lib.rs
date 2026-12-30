//! Pure-safe `#![no_std]` core for `virtio-vsock` wire headers, credit flow
//! control, and split-ring indexing (`DAB-1586`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod loopback;
pub mod sockaddr;
pub use loopback::*;
pub use sockaddr::*;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Wildcard CID.
pub const VMADDR_CID_ANY: u64 = u32::MAX as u64;
/// Hypervisor reserved CID.
pub const VMADDR_CID_HYPERVISOR: u64 = 0;
/// Local loopback CID.
pub const VMADDR_CID_LOCAL: u64 = 1;
/// Host CID.
pub const VMADDR_CID_HOST: u64 = 2;
/// `virtio-vsock` header wire size in bytes (Virtio 1.2 spec §5.10.6).
pub const VSOCK_HDR_LEN: usize = 44;
/// Stream socket type.
pub const VSOCK_TYPE_STREAM: u16 = 1;
/// Maximum payload bytes per single `virtio-vsock` packet (64 KiB).
pub const MAX_VSOCK_PKT_BYTES: u32 = 65_536;

/// Connection request opcode.
pub const VSOCK_OP_REQUEST: u16 = 1;
/// Connection accept response opcode.
pub const VSOCK_OP_RESPONSE: u16 = 2;
/// Connection reset opcode.
pub const VSOCK_OP_RST: u16 = 3;
/// Half-close shutdown opcode.
pub const VSOCK_OP_SHUTDOWN: u16 = 4;
/// Stream payload read/write opcode.
pub const VSOCK_OP_RW: u16 = 5;
/// Credit update advertisement opcode.
pub const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
/// Explicit credit request opcode.
pub const VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// Minimum valid split virtqueue size.
pub const VSOCK_RING_MIN_SIZE: u16 = 2;
/// Maximum valid split virtqueue size.
pub const VSOCK_RING_MAX_SIZE: u16 = 32_768;

/// Validation error returned by `virtio-vsock` codec and flow-control helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockError {
    /// Input slice is shorter than `VSOCK_HDR_LEN`.
    MalformedHeader,
    /// Socket type is not `VSOCK_TYPE_STREAM`.
    UnsupportedType,
    /// Opcode is not a valid `VSOCK_OP_*` value.
    UnsupportedOpcode,
    /// Payload length exceeds `MAX_VSOCK_PKT_BYTES`.
    PacketTooLarge,
    /// Send length exceeds peer advertised receive window.
    NoCredit,
    /// Ring size is not a power of two within `[2, 32768]`.
    InvalidRingSize,
    /// Ring producer/consumer indices violate capacity bounds.
    RingOverflow,
    /// Latch is permanently faulted.
    Faulted,
}

/// Validates that `op` is a known `virtio-vsock` opcode.
pub const fn is_valid_op(op: u16) -> bool {
    matches!(
        op,
        VSOCK_OP_REQUEST
            | VSOCK_OP_RESPONSE
            | VSOCK_OP_RST
            | VSOCK_OP_SHUTDOWN
            | VSOCK_OP_RW
            | VSOCK_OP_CREDIT_UPDATE
            | VSOCK_OP_CREDIT_REQUEST
    )
}

/// Clean-room 44-byte `virtio-vsock` packet header (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockHdr {
    /// Source CID.
    pub src_cid: u64,
    /// Destination CID.
    pub dst_cid: u64,
    /// Source port.
    pub src_port: u32,
    /// Destination port.
    pub dst_port: u32,
    /// Payload length in bytes.
    pub len: u32,
    /// Socket type (`VSOCK_TYPE_STREAM`).
    pub sock_type: u16,
    /// Opcode (`VSOCK_OP_*`).
    pub op: u16,
    /// Operation-specific flags (e.g. shutdown bits).
    pub flags: u32,
    /// Sender receive buffer allocation in bytes.
    pub buf_alloc: u32,
    /// Sender forwarded byte count.
    pub fwd_cnt: u32,
}

impl VsockHdr {
    /// Encodes header into a 44-byte little-endian buffer after validation.
    pub fn encode(&self) -> Result<[u8; VSOCK_HDR_LEN], VsockError> {
        if self.sock_type != VSOCK_TYPE_STREAM {
            return Err(VsockError::UnsupportedType);
        }
        if !is_valid_op(self.op) {
            return Err(VsockError::UnsupportedOpcode);
        }
        if self.len > MAX_VSOCK_PKT_BYTES {
            return Err(VsockError::PacketTooLarge);
        }
        if self.op != VSOCK_OP_RW && self.len != 0 {
            return Err(VsockError::MalformedHeader);
        }
        let mut out = [0u8; VSOCK_HDR_LEN];
        out[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&self.len.to_le_bytes());
        out[28..30].copy_from_slice(&self.sock_type.to_le_bytes());
        out[30..32].copy_from_slice(&self.op.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 44-byte little-endian `virtio-vsock` header.
    pub fn decode(bytes: &[u8]) -> Result<Self, VsockError> {
        if bytes.len() < VSOCK_HDR_LEN {
            return Err(VsockError::MalformedHeader);
        }
        let hdr = Self {
            src_cid: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            dst_cid: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            src_port: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            dst_port: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            len: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            sock_type: u16::from_le_bytes([bytes[28], bytes[29]]),
            op: u16::from_le_bytes([bytes[30], bytes[31]]),
            flags: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
            buf_alloc: u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            fwd_cnt: u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
        };
        if hdr.sock_type != VSOCK_TYPE_STREAM {
            return Err(VsockError::UnsupportedType);
        }
        if !is_valid_op(hdr.op) {
            return Err(VsockError::UnsupportedOpcode);
        }
        if hdr.len > MAX_VSOCK_PKT_BYTES {
            return Err(VsockError::PacketTooLarge);
        }
        if hdr.op != VSOCK_OP_RW && hdr.len != 0 {
            return Err(VsockError::MalformedHeader);
        }
        Ok(hdr)
    }
}

/// Credit-based flow-control state using wrapping `u32` byte counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockCreditState {
    /// Local receive buffer capacity advertised to peer.
    pub buf_alloc: u32,
    /// Bytes consumed locally and forwarded to socket reader.
    pub fwd_cnt: u32,
    /// Total bytes transmitted to peer.
    pub tx_cnt: u32,
    /// Peer advertised receive buffer capacity.
    pub peer_buf_alloc: u32,
    /// Peer advertised forwarded byte count.
    pub peer_fwd_cnt: u32,
}

impl VsockCreditState {
    /// Initializes credit state with the local receive buffer size.
    pub const fn new(buf_alloc: u32) -> Self {
        Self {
            buf_alloc,
            fwd_cnt: 0,
            tx_cnt: 0,
            peer_buf_alloc: 0,
            peer_fwd_cnt: 0,
        }
    }

    /// Computes available peer send window using saturating subtraction on
    /// in-flight bytes (`tx_cnt.wrapping_sub(peer_fwd_cnt)`).
    pub const fn peer_free_space(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    /// Updates peer credit advertisement from a received packet header.
    pub fn apply_peer_credit(&mut self, peer_buf_alloc: u32, peer_fwd_cnt: u32) {
        self.peer_buf_alloc = peer_buf_alloc;
        self.peer_fwd_cnt = peer_fwd_cnt;
    }

    /// Consumes `len` bytes of peer send credit if available.
    pub fn reserve_tx(&mut self, len: u32) -> Result<(), VsockError> {
        if len > MAX_VSOCK_PKT_BYTES {
            return Err(VsockError::PacketTooLarge);
        }
        if len > self.peer_free_space() {
            return Err(VsockError::NoCredit);
        }
        self.tx_cnt = self.tx_cnt.wrapping_add(len);
        Ok(())
    }

    /// Records `len` bytes consumed locally so credit can be advertised.
    pub fn record_rx_forwarded(&mut self, len: u32) {
        self.fwd_cnt = self.fwd_cnt.wrapping_add(len);
    }
}

/// Pure-safe split-ring index validator for RX/TX/event queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockRing {
    size: u16,
    last_avail_idx: u16,
    used_idx: u16,
}

impl VsockRing {
    /// Creates a ring validator for power-of-two `size` in `[2, 32768]`.
    pub const fn new(size: u16) -> Result<Self, VsockError> {
        if size < VSOCK_RING_MIN_SIZE || size > VSOCK_RING_MAX_SIZE || !size.is_power_of_two() {
            return Err(VsockError::InvalidRingSize);
        }
        Ok(Self {
            size,
            last_avail_idx: 0,
            used_idx: 0,
        })
    }

    /// Configured queue depth.
    pub const fn size(&self) -> u16 {
        self.size
    }

    /// Consumes one available slot if `0 < pending <= size`.
    pub fn pop_avail(&mut self, driver_avail_idx: u16) -> Result<u16, VsockError> {
        let pending = driver_avail_idx.wrapping_sub(self.last_avail_idx);
        if pending == 0 || pending > self.size {
            return Err(VsockError::RingOverflow);
        }
        let slot = self.last_avail_idx & (self.size - 1);
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Ok(slot)
    }

    /// Advances `used_idx` if `0 < in_flight <= size`.
    pub fn push_used(&mut self) -> Result<u16, VsockError> {
        let in_flight = self.last_avail_idx.wrapping_sub(self.used_idx);
        if in_flight == 0 || in_flight > self.size {
            return Err(VsockError::RingOverflow);
        }
        let slot = self.used_idx & (self.size - 1);
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(slot)
    }
}

const VSOCK_LIVE_BIT: u64 = 1 << 0;
const VSOCK_FAULT_BIT: u64 = 1 << 1;
const VSOCK_EPOCH_STEP: u64 = 1 << 2;

/// Single-word lock-free lifecycle latch for a `virtio-vsock` device.
pub struct AtomicVsockLatch {
    word: AtomicU64,
}

impl Default for AtomicVsockLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVsockLatch {
    /// Creates a latch in the initial reset state.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a latch in the initial reset state (Loom constructor).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Marks the device live unless permanently faulted.
    pub fn activate(&self) -> Result<u64, VsockError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & VSOCK_FAULT_BIT) != 0 {
                return Err(VsockError::Faulted);
            }
            if (cur & VSOCK_LIVE_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = (cur.saturating_add(VSOCK_EPOCH_STEP)) | VSOCK_LIVE_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and bumps the epoch.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(VSOCK_EPOCH_STEP) & !VSOCK_LIVE_BIT) | VSOCK_FAULT_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` if permanently faulted.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & VSOCK_FAULT_BIT) != 0
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_vsock_credit_never_exceeds_window() {
        let buf: u32 = kani::any();
        let fwd: u32 = kani::any();
        let tx: u32 = kani::any();
        let req: u32 = kani::any();
        let mut st = VsockCreditState {
            buf_alloc: buf,
            fwd_cnt: 0,
            tx_cnt: tx,
            peer_buf_alloc: buf,
            peer_fwd_cnt: fwd,
        };
        let free = st.peer_free_space();
        if st.reserve_tx(req).is_ok() {
            assert!(req <= free);
            assert!(req <= MAX_VSOCK_PKT_BYTES);
        }
    }

    #[kani::proof]
    fn kani_vsock_hdr_roundtrip() {
        let op: u16 = kani::any();
        let len: u32 = kani::any();
        let hdr = VsockHdr {
            src_cid: VMADDR_CID_HOST,
            dst_cid: 42,
            src_port: 1024,
            dst_port: 2048,
            len,
            sock_type: VSOCK_TYPE_STREAM,
            op,
            flags: 0,
            buf_alloc: 65_536,
            fwd_cnt: 0,
        };
        if let Ok(enc) = hdr.encode() {
            let dec = VsockHdr::decode(&enc).unwrap();
            assert_eq!(dec, hdr);
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_vsock_fault_latch_absorbs() {
        loom::model(|| {
            let latch = Arc::new(AtomicVsockLatch::new());
            let l1 = latch.clone();
            let t1 = thread::spawn(move || {
                let _ = l1.activate();
            });
            let l2 = latch.clone();
            let t2 = thread::spawn(move || {
                let _ = l2.fault();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(latch.is_faulted());
            assert_eq!(latch.activate(), Err(VsockError::Faulted));
        });
    }
}
