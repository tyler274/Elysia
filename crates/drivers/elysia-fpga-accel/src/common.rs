//! Shared FPGA accelerator descriptor bounds, poison checks, bounded ring
//! queue, lock-free fallback gate, and backend selection policy.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Required byte alignment for FPGA DMA descriptor payload buffers.
pub const DMA_ALIGN_BYTES: usize = 64;

/// Maximum byte size accepted for a single DMA offload buffer (`64 MiB`).
pub const MAX_OFFLOAD_BYTES: u32 = 64 * 1024 * 1024;

/// Fixed wire size (bytes) of every accelerator descriptor frame.
pub const DESCRIPTOR_BYTES: usize = 64;

/// Maximum supported ring depth across accelerator submission queues.
pub const MAX_RING_DEPTH: usize = 64;

/// PCIe/AXI 32-bit MMIO poison value returned on link loss or unmapped BAR.
pub const POISON_U32: u32 = 0xFFFF_FFFF;

/// PCIe/AXI 64-bit MMIO poison value returned on link loss or unmapped BAR.
pub const POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Accelerator engine families supported by `elysia-fpga-accel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelKind {
    /// `AV1` / `HEVC` encode/decode codec pipeline.
    VideoCodec,
    /// AI vision / Bayer ISP processing pipeline.
    VisionIsp,
    /// AI audio / Voicebox DSP streaming pipeline.
    AudioDsp,
    /// Wire-rate networking / 5-tuple firewall offload.
    NetFirewall,
    /// ZFS / storage `BLAKE3`, `AES-256-GCM`, and `LZ4` acceleration.
    ZfsCrypto,
}

/// Execution backend selected by the fail-closed fallback policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelBackend {
    /// Execute on the hardware FPGA accelerator core.
    Fpga,
    /// Fall back to GPU compute/media engine.
    GpuFallback,
    /// Fall back to host CPU software implementation.
    CpuFallback,
}

/// Observed health state of an FPGA accelerator slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelHealth {
    /// Hardware core is healthy and ready for submission.
    Healthy,
    /// Hardware core is throttled or partially degraded; prefer fallback.
    Degraded,
    /// MMIO/completion poison (`0xFFFF_FFFF`) observed; absorbing fault.
    Poisoned,
    /// No physical FPGA accelerator is present; absorbing until reset.
    Absent,
    /// Hardware watchdog or protocol fault triggered.
    Faulted,
}

/// Typed error returned by descriptor validation, ring ops, and dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelError {
    /// Physical FPGA accelerator is absent.
    DeviceAbsent,
    /// MMIO or completion poison value detected.
    DevicePoisoned,
    /// Submission ring is full.
    RingFull,
    /// Completion ring is empty.
    RingEmpty,
    /// Descriptor magic, version, or reserved bytes invalid.
    InvalidDescriptor,
    /// Buffer address or length violates DMA alignment.
    InvalidAlignment,
    /// Arithmetic overflow computing buffer or surface extent.
    SizeOverflow,
    /// Payload size exceeds the safety cap or output buffer is too small.
    LengthExceeded,
    /// Unsupported video codec or direction.
    UnsupportedCodec,
    /// Unsupported pixel/Bayer format or unknown stage flags.
    UnsupportedFormat,
    /// Unsupported crypto/compression operation or invalid key slot.
    UnsupportedCipher,
    /// Unsupported firewall action or protocol.
    UnsupportedAction,
    /// Invalid dimension, prefix length, port range, or DMA span.
    InvalidRegion,
    /// Completion sequence identifier did not match head descriptor.
    SequenceMismatch,
}

/// Returns `true` iff `val` matches the 32-bit MMIO poison sentinel.
#[inline]
pub const fn is_poison_u32(val: u32) -> bool {
    val == POISON_U32
}

/// Returns `true` iff `val` matches the 64-bit MMIO poison sentinel.
#[inline]
pub const fn is_poison_u64(val: u64) -> bool {
    val == POISON_U64
}

/// Checks a DMA buffer span for non-zero, non-poison, aligned, bounded extent.
#[inline]
pub const fn validate_dma_span(addr: u64, len: u32, max_len: u32) -> Result<(), AccelError> {
    if is_poison_u64(addr) || is_poison_u32(len) {
        return Err(AccelError::DevicePoisoned);
    }
    if addr == 0 || len == 0 {
        return Err(AccelError::InvalidRegion);
    }
    if len > max_len {
        return Err(AccelError::LengthExceeded);
    }
    if !addr.is_multiple_of(DMA_ALIGN_BYTES as u64) {
        return Err(AccelError::InvalidAlignment);
    }
    if addr.checked_add(len as u64).is_none() {
        return Err(AccelError::SizeOverflow);
    }
    Ok(())
}

/// Selects the execution backend for `kind` given current `health` and GPU presence.
///
/// Guarantees fail-closed graceful fallback: whenever `health != Healthy`,
/// work is NEVER routed to `AccelBackend::Fpga`.
#[inline]
pub const fn resolve_dispatch_backend(
    health: AccelHealth,
    kind: AccelKind,
    gpu_available: bool,
) -> AccelBackend {
    match health {
        AccelHealth::Healthy => AccelBackend::Fpga,
        AccelHealth::Degraded
        | AccelHealth::Poisoned
        | AccelHealth::Absent
        | AccelHealth::Faulted => match kind {
            AccelKind::VideoCodec | AccelKind::VisionIsp if gpu_available => {
                AccelBackend::GpuFallback
            }
            _ => AccelBackend::CpuFallback,
        },
    }
}

const GATE_STATE_MASK: u64 = 0x3;
const GATE_EPOCH_STEP: u64 = 4;

const GATE_HEALTHY: u64 = 0;
const GATE_DEGRADED: u64 = 1;
const GATE_POISONED: u64 = 2;
const GATE_ABSENT: u64 = 3;

/// Single-word lock-free accelerator health gate with monotonic generation epoch.
///
/// Once transitioned to `GATE_POISONED` or `GATE_ABSENT`, the gate is absorbing
/// so concurrent submissions can never accidentally re-enable a poisoned slot.
pub struct AtomicAccelGate {
    word: AtomicU64,
}

impl Default for AtomicAccelGate {
    fn default() -> Self {
        Self::new(AccelHealth::Healthy)
    }
}

impl AtomicAccelGate {
    /// Creates a new gate initialized to `initial` health at epoch `0`.
    #[cfg(not(all(test, loom)))]
    pub const fn new(initial: AccelHealth) -> Self {
        Self {
            word: AtomicU64::new(Self::encode_state(initial)),
        }
    }

    /// Creates a new gate initialized to `initial` health at epoch `0`.
    #[cfg(all(test, loom))]
    pub fn new(initial: AccelHealth) -> Self {
        Self {
            word: AtomicU64::new(Self::encode_state(initial)),
        }
    }

    const fn encode_state(health: AccelHealth) -> u64 {
        match health {
            AccelHealth::Healthy => GATE_HEALTHY,
            AccelHealth::Degraded => GATE_DEGRADED,
            AccelHealth::Poisoned | AccelHealth::Faulted => GATE_POISONED,
            AccelHealth::Absent => GATE_ABSENT,
        }
    }

    const fn decode_state(bits: u64) -> AccelHealth {
        match bits & GATE_STATE_MASK {
            GATE_HEALTHY => AccelHealth::Healthy,
            GATE_DEGRADED => AccelHealth::Degraded,
            GATE_POISONED => AccelHealth::Poisoned,
            _ => AccelHealth::Absent,
        }
    }

    /// Lock-free read of the current accelerator health.
    #[inline]
    pub fn health(&self) -> AccelHealth {
        Self::decode_state(self.word.load(Ordering::Acquire))
    }

    /// Lock-free read of the monotonic transition epoch.
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.word.load(Ordering::Acquire) >> 2
    }

    /// Returns `true` iff the gate is in an absorbing fault/absent state.
    #[inline]
    pub fn is_latched_offline(&self) -> bool {
        matches!(self.health(), AccelHealth::Poisoned | AccelHealth::Absent)
    }

    /// Monotonically degrades health toward `target`.
    ///
    /// Absorbing invariant: `Poisoned` and `Absent` can never transition back to
    /// `Healthy` or `Degraded`. Returns the resulting health state.
    pub fn latch_health(&self, target: AccelHealth) -> AccelHealth {
        let target_bits = Self::encode_state(target);
        loop {
            let cur = self.word.load(Ordering::Acquire);
            let cur_state = cur & GATE_STATE_MASK;
            // Absorbing: never leave Poisoned or Absent, and never downgrade severity.
            if cur_state >= target_bits || cur_state >= GATE_POISONED {
                return Self::decode_state(cur_state);
            }
            let next = ((cur & !GATE_STATE_MASK).wrapping_add(GATE_EPOCH_STEP)) | target_bits;
            if self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Self::decode_state(target_bits);
            }
        }
    }
}

/// Bounded fixed-capacity FIFO ring buffer for accelerator descriptors.
pub struct OffloadRing<T: Copy, const N: usize> {
    slots: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T: Copy, const N: usize> OffloadRing<T, N> {
    /// Creates an empty ring buffer (caller must ensure `1 <= N <= MAX_RING_DEPTH`).
    pub const fn new() -> Self {
        const {
            assert!(N >= 1 && N <= MAX_RING_DEPTH && N.is_power_of_two());
        }
        Self {
            slots: [None; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Returns the number of queued descriptors.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` iff no descriptors are currently queued.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` iff the ring is at full capacity.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Enqueues a descriptor at the tail, returning `RingFull` if saturated.
    pub fn push(&mut self, item: T) -> Result<(), AccelError> {
        if self.len >= N {
            return Err(AccelError::RingFull);
        }
        self.slots[self.tail] = Some(item);
        self.tail = (self.tail + 1) & (N - 1);
        self.len += 1;
        Ok(())
    }

    /// Dequeues the oldest descriptor from the head, returning `RingEmpty` if empty.
    pub fn pop(&mut self) -> Result<T, AccelError> {
        if self.len == 0 {
            return Err(AccelError::RingEmpty);
        }
        let item = self.slots[self.head].take().ok_or(AccelError::RingEmpty)?;
        self.head = (self.head + 1) & (N - 1);
        self.len -= 1;
        Ok(item)
    }

    /// Drains all queued descriptors into the provided callback (used on fault fallback).
    pub fn drain_with(&mut self, mut f: impl FnMut(T)) {
        while let Ok(item) = self.pop() {
            f(item);
        }
    }
}

impl<T: Copy, const N: usize> Default for OffloadRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
pub(crate) fn put_u16_le(buf: &mut [u8; DESCRIPTOR_BYTES], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(crate) fn put_u32_le(buf: &mut [u8; DESCRIPTOR_BYTES], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(crate) fn put_u64_le(buf: &mut [u8; DESCRIPTOR_BYTES], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(crate) fn get_u16_le(buf: &[u8; DESCRIPTOR_BYTES], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(crate) fn get_u32_le(buf: &[u8; DESCRIPTOR_BYTES], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) fn get_u64_le(buf: &[u8; DESCRIPTOR_BYTES], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
