//! Pure-safe `#![no_std]` core for `virtio-fs` split virtqueues and FUSE
//! wire headers (`DAB-1586`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum `virtio-fs` mount tag length in bytes (Virtio 1.2 spec §5.11.4).
pub const VIRTIO_FS_MAX_TAG_LEN: usize = 36;
/// Minimum valid split virtqueue size.
pub const VIRTQ_MIN_SIZE: u16 = 2;
/// Maximum valid split virtqueue size.
pub const VIRTQ_MAX_SIZE: u16 = 32_768;
/// Descriptor flag: buffer continues via `next`.
pub const VIRTQ_DESC_F_NEXT: u16 = 1 << 0;
/// Descriptor flag: buffer is device-writable.
pub const VIRTQ_DESC_F_WRITE: u16 = 1 << 1;
/// Descriptor flag: indirect descriptor table (rejected by flat validator).
pub const VIRTQ_DESC_F_INDIRECT: u16 = 1 << 2;
/// Maximum FUSE payload bytes accepted per request/response frame (1 MiB).
pub const MAX_FUSE_PAYLOAD_BYTES: u32 = 1024 * 1024;
/// Encoded `FuseInHeader` wire size in bytes.
pub const FUSE_IN_HEADER_LEN: usize = 40;
/// Encoded `FuseOutHeader` wire size in bytes.
pub const FUSE_OUT_HEADER_LEN: usize = 16;

/// Canonical FUSE opcodes used by `virtio-fs`.
pub const FUSE_LOOKUP: u32 = 1;
/// FUSE `GETATTR` opcode.
pub const FUSE_GETATTR: u32 = 3;
/// FUSE `OPEN` opcode.
pub const FUSE_OPEN: u32 = 14;
/// FUSE `READ` opcode.
pub const FUSE_READ: u32 = 15;
/// FUSE `WRITE` opcode.
pub const FUSE_WRITE: u32 = 16;
/// FUSE `RELEASE` opcode.
pub const FUSE_RELEASE: u32 = 18;
/// FUSE `INIT` opcode.
pub const FUSE_INIT: u32 = 26;
/// FUSE `DESTROY` opcode.
pub const FUSE_DESTROY: u32 = 38;

/// Validation error returned by `virtio-fs` ring and header helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioFsError {
    /// Queue size is zero, not a power of two, or out of `[2, 32768]`.
    InvalidQueueSize,
    /// `avail_idx - last_avail_idx` exceeds queue size.
    RingOverflow,
    /// Descriptor index is out of queue bounds.
    DescriptorOutOfBounds,
    /// Descriptor chain exceeded queue size (loop/cycle detected).
    DescriptorCycle,
    /// Indirect descriptor flag is not allowed in flat validation.
    UnsupportedIndirect,
    /// Guest physical address range overflowed or exceeded guest RAM.
    GpaOutOfRange,
    /// Buffer is too short or malformed for wire header decoding.
    MalformedHeader,
    /// FUSE packet length is smaller than header or exceeds 1 MiB payload cap.
    InvalidLength,
    /// Unsupported FUSE opcode.
    UnsupportedOpcode,
    /// Mount tag is empty, over 36 bytes, or contains forbidden bytes.
    InvalidTag,
    /// Queue latch is already faulted or state transition is invalid.
    QueueFaulted,
    /// Write operation attempted against a read-only `virtio-fs` mount.
    ReadOnly,
    /// Mount option string is malformed or contains unsupported flags.
    InvalidOptions,
}

/// Split virtqueue descriptor (16 bytes, little-endian on wire).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtqDesc {
    /// Guest physical address.
    pub addr: u64,
    /// Buffer length in bytes.
    pub len: u32,
    /// `VIRTQ_DESC_F_*` flags.
    pub flags: u16,
    /// Next descriptor index when `VIRTQ_DESC_F_NEXT` is set.
    pub next: u16,
}

/// Pure-safe split virtqueue index tracker and invariant validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitVirtqueue {
    size: u16,
    last_avail_idx: u16,
    used_idx: u16,
}

impl SplitVirtqueue {
    /// Constructs a new queue tracker after validating power-of-two `size`.
    pub const fn new(size: u16) -> Result<Self, VirtioFsError> {
        if size < VIRTQ_MIN_SIZE || size > VIRTQ_MAX_SIZE || !size.is_power_of_two() {
            return Err(VirtioFsError::InvalidQueueSize);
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

    /// Next expected available ring index.
    pub const fn last_avail_idx(&self) -> u16 {
        self.last_avail_idx
    }

    /// Current used ring index.
    pub const fn used_idx(&self) -> u16 {
        self.used_idx
    }

    /// Computes pending available entries using wrapping `u16` arithmetic.
    pub const fn pending_avail(&self, driver_avail_idx: u16) -> Result<u16, VirtioFsError> {
        let pending = driver_avail_idx.wrapping_sub(self.last_avail_idx);
        if pending > self.size {
            return Err(VirtioFsError::RingOverflow);
        }
        Ok(pending)
    }

    /// Consumes one available entry when `pending > 0`.
    pub fn pop_avail(&mut self, driver_avail_idx: u16) -> Result<u16, VirtioFsError> {
        let pending = self.pending_avail(driver_avail_idx)?;
        if pending == 0 {
            return Err(VirtioFsError::RingOverflow);
        }
        let slot = self.last_avail_idx & (self.size - 1);
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Ok(slot)
    }

    /// Advances `used_idx` after ensuring it cannot overtake `last_avail_idx`.
    pub fn push_used(&mut self) -> Result<u16, VirtioFsError> {
        let in_flight = self.last_avail_idx.wrapping_sub(self.used_idx);
        if in_flight == 0 || in_flight > self.size {
            return Err(VirtioFsError::RingOverflow);
        }
        let slot = self.used_idx & (self.size - 1);
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(slot)
    }

    /// Validates a flat descriptor chain against cycles, flags, and `guest_mem_len`.
    pub fn validate_chain(
        &self,
        table: &[VirtqDesc],
        head: u16,
        guest_mem_len: u64,
    ) -> Result<usize, VirtioFsError> {
        if table.len() < self.size as usize {
            return Err(VirtioFsError::DescriptorOutOfBounds);
        }
        let mut idx = head;
        let mut steps = 0usize;
        let max_steps = self.size as usize;
        loop {
            if idx >= self.size {
                return Err(VirtioFsError::DescriptorOutOfBounds);
            }
            if steps >= max_steps {
                return Err(VirtioFsError::DescriptorCycle);
            }
            let d = table[idx as usize];
            if (d.flags & VIRTQ_DESC_F_INDIRECT) != 0 {
                return Err(VirtioFsError::UnsupportedIndirect);
            }
            let end = d
                .addr
                .checked_add(d.len as u64)
                .ok_or(VirtioFsError::GpaOutOfRange)?;
            if end > guest_mem_len {
                return Err(VirtioFsError::GpaOutOfRange);
            }
            steps += 1;
            if (d.flags & VIRTQ_DESC_F_NEXT) == 0 {
                return Ok(steps);
            }
            idx = d.next;
        }
    }
}

/// Validates a `virtio-fs` mount tag per Virtio 1.2 §5.11.4.
pub fn validate_fs_tag(tag: &[u8]) -> Result<(), VirtioFsError> {
    if tag.is_empty() || tag.len() > VIRTIO_FS_MAX_TAG_LEN {
        return Err(VirtioFsError::InvalidTag);
    }
    for &b in tag {
        if b < 0x20 || b == 0x7F || b == b'/' || b == b'\\' {
            return Err(VirtioFsError::InvalidTag);
        }
    }
    Ok(())
}

/// Validates that a FUSE opcode is in the supported baseline set.
pub const fn is_supported_opcode(opcode: u32) -> bool {
    matches!(
        opcode,
        FUSE_LOOKUP
            | FUSE_GETATTR
            | FUSE_OPEN
            | FUSE_READ
            | FUSE_WRITE
            | FUSE_RELEASE
            | FUSE_INIT
            | FUSE_DESTROY
    )
}

/// Clean-room FUSE request header (40 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuseInHeader {
    /// Total request length including this header.
    pub len: u32,
    /// FUSE opcode (`FUSE_*`).
    pub opcode: u32,
    /// Request unique ID.
    pub unique: u64,
    /// Target inode number.
    pub nodeid: u64,
    /// Caller UID.
    pub uid: u32,
    /// Caller GID.
    pub gid: u32,
    /// Caller PID.
    pub pid: u32,
    /// Padding (must be zero on decode).
    pub padding: u32,
}

impl FuseInHeader {
    /// Encodes header into a 40-byte little-endian frame after validation.
    pub fn encode(&self) -> Result<[u8; FUSE_IN_HEADER_LEN], VirtioFsError> {
        let min_len = FUSE_IN_HEADER_LEN as u32;
        if self.len < min_len || self.len > min_len.saturating_add(MAX_FUSE_PAYLOAD_BYTES) {
            return Err(VirtioFsError::InvalidLength);
        }
        if !is_supported_opcode(self.opcode) {
            return Err(VirtioFsError::UnsupportedOpcode);
        }
        let mut out = [0u8; FUSE_IN_HEADER_LEN];
        out[0..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..8].copy_from_slice(&self.opcode.to_le_bytes());
        out[8..16].copy_from_slice(&self.unique.to_le_bytes());
        out[16..24].copy_from_slice(&self.nodeid.to_le_bytes());
        out[24..28].copy_from_slice(&self.uid.to_le_bytes());
        out[28..32].copy_from_slice(&self.gid.to_le_bytes());
        out[32..36].copy_from_slice(&self.pid.to_le_bytes());
        out[36..40].copy_from_slice(&0u32.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 40-byte little-endian FUSE request header.
    pub fn decode(bytes: &[u8]) -> Result<Self, VirtioFsError> {
        if bytes.len() < FUSE_IN_HEADER_LEN {
            return Err(VirtioFsError::MalformedHeader);
        }
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let opcode = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let unique = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let nodeid = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let uid = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let gid = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let pid = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let padding = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let min_len = FUSE_IN_HEADER_LEN as u32;
        if len < min_len || len > min_len.saturating_add(MAX_FUSE_PAYLOAD_BYTES) {
            return Err(VirtioFsError::InvalidLength);
        }
        if !is_supported_opcode(opcode) {
            return Err(VirtioFsError::UnsupportedOpcode);
        }
        if padding != 0 {
            return Err(VirtioFsError::MalformedHeader);
        }
        Ok(Self {
            len,
            opcode,
            unique,
            nodeid,
            uid,
            gid,
            pid,
            padding,
        })
    }
}

/// Clean-room FUSE response header (16 bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuseOutHeader {
    /// Total response length including this header.
    pub len: u32,
    /// Negative errno on error, `0` on success.
    pub error: i32,
    /// Matching request unique ID.
    pub unique: u64,
}

impl FuseOutHeader {
    /// Encodes a response header into a 16-byte little-endian frame.
    pub fn encode(&self) -> Result<[u8; FUSE_OUT_HEADER_LEN], VirtioFsError> {
        let min_len = FUSE_OUT_HEADER_LEN as u32;
        if self.len < min_len || self.len > min_len.saturating_add(MAX_FUSE_PAYLOAD_BYTES) {
            return Err(VirtioFsError::InvalidLength);
        }
        if self.error > 0 {
            return Err(VirtioFsError::MalformedHeader);
        }
        let mut out = [0u8; FUSE_OUT_HEADER_LEN];
        out[0..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..8].copy_from_slice(&self.error.to_le_bytes());
        out[8..16].copy_from_slice(&self.unique.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 16-byte little-endian FUSE response header.
    pub fn decode(bytes: &[u8]) -> Result<Self, VirtioFsError> {
        if bytes.len() < FUSE_OUT_HEADER_LEN {
            return Err(VirtioFsError::MalformedHeader);
        }
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let error = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let unique = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let min_len = FUSE_OUT_HEADER_LEN as u32;
        if len < min_len || len > min_len.saturating_add(MAX_FUSE_PAYLOAD_BYTES) {
            return Err(VirtioFsError::InvalidLength);
        }
        if error > 0 {
            return Err(VirtioFsError::MalformedHeader);
        }
        Ok(Self { len, error, unique })
    }
}

/// Bit flag indicating the queue latch has transitioned to live state.
const LATCH_LIVE_BIT: u64 = 1 << 0;
/// Absorbing bit flag indicating the queue latch has faulted.
const LATCH_FAULT_BIT: u64 = 1 << 1;
/// Epoch increment unit stored in upper 62 bits.
const LATCH_EPOCH_STEP: u64 = 1 << 2;

/// Single-word lock-free lifecycle latch for a `virtio-fs` queue.
pub struct AtomicQueueLatch {
    word: AtomicU64,
}

impl Default for AtomicQueueLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicQueueLatch {
    /// Creates a latch in the initial reset state (epoch 0).
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a latch in the initial reset state (Loom runtime constructor).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Transitions the queue to live unless already faulted.
    pub fn activate(&self) -> Result<u64, VirtioFsError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULT_BIT) != 0 {
                return Err(VirtioFsError::QueueFaulted);
            }
            if (cur & LATCH_LIVE_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = (cur.saturating_add(LATCH_EPOCH_STEP)) | LATCH_LIVE_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches a permanent fault and bumps the epoch monotonically.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(LATCH_EPOCH_STEP) & !LATCH_LIVE_BIT) | LATCH_FAULT_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` if the fault bit is permanently latched.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & LATCH_FAULT_BIT) != 0
    }

    /// Returns `true` if the queue is live and not faulted.
    pub fn is_live(&self) -> bool {
        let w = self.word.load(Ordering::Acquire);
        (w & LATCH_LIVE_BIT) != 0 && (w & LATCH_FAULT_BIT) == 0
    }
}

/// Returns `true` if `opcode` is permitted when `read_only` is set.
pub const fn authorize_fuse_opcode(opcode: u32, read_only: bool) -> Result<(), VirtioFsError> {
    if !is_supported_opcode(opcode) {
        return Err(VirtioFsError::UnsupportedOpcode);
    }
    if read_only && opcode == FUSE_WRITE {
        return Err(VirtioFsError::ReadOnly);
    }
    Ok(())
}

/// Validated `virtio-fs` mount options (`tag=<name>,ro,nodev,nosuid,noexec`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioFsMountOptions {
    /// Mount tag bytes (null-padded to [`VIRTIO_FS_MAX_TAG_LEN`]).
    pub tag: [u8; VIRTIO_FS_MAX_TAG_LEN],
    /// Effective tag byte length (`1..=36`).
    pub tag_len: usize,
    /// Read-only mount (`ro`).
    pub read_only: bool,
    /// Disallow device nodes (`nodev`).
    pub nodev: bool,
    /// Ignore setuid/setgid bits (`nosuid`).
    pub nosuid: bool,
    /// Disallow execution (`noexec`).
    pub noexec: bool,
}

impl VirtioFsMountOptions {
    /// Returns the validated mount tag slice.
    pub fn tag_bytes(&self) -> &[u8] {
        &self.tag[..self.tag_len]
    }
}

/// Parses and validates comma-separated `virtio-fs` mount options.
///
/// Defaults to read-only (`read_only = true`) unless `rw` is explicitly given.
/// Rejects unknown options, duplicate or missing tags, and invalid tag bytes.
pub fn parse_mount_options(raw: &str) -> Result<VirtioFsMountOptions, VirtioFsError> {
    let mut tag = [0u8; VIRTIO_FS_MAX_TAG_LEN];
    let mut tag_len = 0usize;
    let mut read_only = true;
    let mut nodev = false;
    let mut nosuid = false;
    let mut noexec = false;

    for tok in raw.split(',') {
        let part = tok.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(val) = part.strip_prefix("tag=") {
            if tag_len != 0 {
                return Err(VirtioFsError::InvalidOptions);
            }
            let bytes = val.as_bytes();
            validate_fs_tag(bytes)?;
            tag[..bytes.len()].copy_from_slice(bytes);
            tag_len = bytes.len();
        } else {
            match part {
                "ro" => read_only = true,
                "rw" => read_only = false,
                "nodev" => nodev = true,
                "nosuid" => nosuid = true,
                "noexec" => noexec = true,
                _ => return Err(VirtioFsError::InvalidOptions),
            }
        }
    }
    if tag_len == 0 {
        return Err(VirtioFsError::InvalidTag);
    }
    Ok(VirtioFsMountOptions {
        tag,
        tag_len,
        read_only,
        nodev,
        nosuid,
        noexec,
    })
}

/// Pure-safe `virtio-fs` read-only protocol state enforcing RO and monotonic IDs.
pub struct VirtioFsRoMount {
    opts: VirtioFsMountOptions,
    next_unique: u64,
}

impl VirtioFsRoMount {
    /// Creates a read-only mount state from validated options (forcing `read_only = true`).
    pub const fn new_read_only(mut opts: VirtioFsMountOptions) -> Self {
        opts.read_only = true;
        Self {
            opts,
            next_unique: 1,
        }
    }

    /// Returns the validated mount options.
    pub const fn options(&self) -> &VirtioFsMountOptions {
        &self.opts
    }

    /// Allocates and encodes a validated FUSE request header, rejecting mutating opcodes.
    pub fn build_request(
        &mut self,
        opcode: u32,
        nodeid: u64,
        payload_len: u32,
    ) -> Result<[u8; FUSE_IN_HEADER_LEN], VirtioFsError> {
        authorize_fuse_opcode(opcode, self.opts.read_only)?;
        let total_len = (FUSE_IN_HEADER_LEN as u32)
            .checked_add(payload_len)
            .ok_or(VirtioFsError::InvalidLength)?;
        let unique = self.next_unique;
        self.next_unique = self
            .next_unique
            .checked_add(1)
            .ok_or(VirtioFsError::QueueFaulted)?;
        FuseInHeader {
            len: total_len,
            opcode,
            unique,
            nodeid,
            uid: 0,
            gid: 0,
            pid: 0,
            padding: 0,
        }
        .encode()
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn parse_mount_options_and_ro_mount_enforce_policy() {
        let opts = parse_mount_options("tag=elysian-cache,ro,nodev,nosuid,noexec").unwrap();
        assert_eq!(opts.tag_bytes(), b"elysian-cache");
        assert!(opts.read_only && opts.nodev && opts.nosuid && opts.noexec);

        let mut ro =
            VirtioFsRoMount::new_read_only(parse_mount_options("tag=elysian-cache,rw").unwrap());
        assert!(ro.options().read_only);
        assert_eq!(
            ro.build_request(FUSE_WRITE, 2, 16),
            Err(VirtioFsError::ReadOnly)
        );
        let req1 = ro.build_request(FUSE_LOOKUP, 1, 8).unwrap();
        let req2 = ro.build_request(FUSE_READ, 2, 0).unwrap();
        assert_eq!(FuseInHeader::decode(&req1).unwrap().unique, 1);
        assert_eq!(FuseInHeader::decode(&req2).unwrap().unique, 2);

        assert_eq!(
            parse_mount_options("ro,nodev"),
            Err(VirtioFsError::InvalidTag)
        );
        assert_eq!(
            parse_mount_options("tag=a,tag=b,ro"),
            Err(VirtioFsError::InvalidOptions)
        );
        assert_eq!(
            parse_mount_options("tag=a,bogus"),
            Err(VirtioFsError::InvalidOptions)
        );
        assert_eq!(
            parse_mount_options("tag=bad/slash,ro"),
            Err(VirtioFsError::InvalidTag)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fuse_ro_rejects_write() {
        let opcode: u32 = kani::any();
        let res = authorize_fuse_opcode(opcode, true);
        if opcode == FUSE_WRITE {
            assert_eq!(res, Err(VirtioFsError::ReadOnly));
        } else if is_supported_opcode(opcode) {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(VirtioFsError::UnsupportedOpcode));
        }
    }

    #[kani::proof]
    fn kani_virtq_size_power_of_two() {
        let sz: u16 = kani::any();
        match SplitVirtqueue::new(sz) {
            Ok(q) => {
                assert!(q.size() >= VIRTQ_MIN_SIZE);
                assert!(q.size() <= VIRTQ_MAX_SIZE);
                assert!(q.size().is_power_of_two());
            }
            Err(_) => {
                assert!(sz < VIRTQ_MIN_SIZE || sz > VIRTQ_MAX_SIZE || !sz.is_power_of_two());
            }
        }
    }

    #[kani::proof]
    fn kani_fuse_in_header_roundtrip() {
        let len: u32 = kani::any();
        let opcode: u32 = kani::any();
        let hdr = FuseInHeader {
            len,
            opcode,
            unique: 7,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 42,
            padding: 0,
        };
        if let Ok(enc) = hdr.encode() {
            let dec = FuseInHeader::decode(&enc).unwrap();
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
    fn loom_queue_fault_latch_absorbs() {
        loom::model(|| {
            let latch = Arc::new(AtomicQueueLatch::new());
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
            assert!(!latch.is_live());
            assert_eq!(latch.activate(), Err(VirtioFsError::QueueFaulted));
        });
    }
}
