//! Coherent AXI-DMA / ACP 64-byte descriptor encoding, bounded ring invariants,
//! and single-word lock-free epoch-tagged [`AtomicRingFence`] enforcing
//! revoke-before-free across partial reconfiguration and resets.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::board::{PhysRange, ZU3EG_DMA_ALIGN, is_dma_range_clear, is_valid_ddr_dma_range};
use crate::pcap::MMIO_POISON_U32;

/// Fixed AXI-DMA scatter-gather hardware descriptor size in bytes.
pub const AXI_DMA_DESC_BYTES: usize = 64;
/// Maximum payload bytes allowed in a single AXI-DMA descriptor (`1 MiB`).
pub const MAX_AXI_DMA_DESC_BYTES: u32 = 1024 * 1024;
/// Maximum supported `AtomicRingFence` epoch tag (28-bit field).
pub const MAX_RING_EPOCH: u32 = 0x0FFF_FFFF;
/// Maximum concurrent in-flight descriptors tracked by `AtomicRingFence`.
pub const MAX_RING_IN_FLIGHT: u32 = 64;

/// Shift for the 4-bit ring phase field inside `AtomicRingFence`.
const PHASE_SHIFT: u32 = 60;
/// Shift for the 28-bit epoch field inside `AtomicRingFence`.
const EPOCH_SHIFT: u32 = 32;
/// Mask for the 28-bit epoch field after shifting right.
const EPOCH_MASK: u64 = 0x0FFF_FFFF;
/// Mask for the 32-bit in-flight descriptor counter.
const IN_FLIGHT_MASK: u64 = 0xFFFF_FFFF;

/// AXI cache coherency attribute for ZU3EG ACP vs HP DMA ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxiCacheAttr {
    /// Hardware-coherent ACP (`ARCACHE`/`AWCACHE = 0b1111`, outer-shareable `AxUSER=1`).
    AcpCoherent,
    /// Non-coherent HP port (`0b0011`); requires explicit cache maintenance.
    HpNonCoherent {
        /// `true` once caller cleaned TX cache lines (or invalidated before RX reuse).
        cache_maint_done: bool,
    },
}

/// Lifecycle phase stored in the top 4 bits of [`AtomicRingFence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RingPhase {
    /// Active and accepting descriptors for the current epoch.
    Active = 0,
    /// Quiescing: no new submissions accepted; waiting for `in_flight == 0`.
    Draining = 1,
    /// Absorbing revoked state: buffers may be reclaimed once `in_flight == 0`.
    Revoked = 2,
}

impl RingPhase {
    const fn from_bits(bits: u64) -> Self {
        match bits & 0xF {
            0 => Self::Active,
            1 => Self::Draining,
            _ => Self::Revoked,
        }
    }
}

/// Fail-closed error returned by AXI-DMA descriptor or ring operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxiDmaError {
    /// Descriptor pointer or buffer address failed alignment/DDR/reserved bounds.
    InvalidAddress,
    /// Buffer length is zero or exceeds [`MAX_AXI_DMA_DESC_BYTES`].
    InvalidLength,
    /// Non-coherent HP descriptor submitted without cache maintenance.
    CacheMaintRequired,
    /// Fence epoch mismatch or ring is draining/revoked.
    FenceRevokedOrStale,
    /// Ring capacity is full or `MAX_RING_IN_FLIGHT` reached.
    RingFull,
    /// Completion slot index is empty or out of bounds.
    InvalidSlot,
    /// Completion status returned `0xFFFF_FFFF` poisoned read.
    MmioPoisoned,
    /// Ring epoch counter reached [`MAX_RING_EPOCH`].
    EpochExhausted,
}

/// Pure scalar validation predicate for a single AXI-DMA descriptor.
#[inline]
pub const fn validate_axi_dma_desc_scalars(
    next_desc: u64,
    buf_addr: u64,
    buf_len: u32,
    cache_attr: AxiCacheAttr,
) -> Result<(), AxiDmaError> {
    if !next_desc.is_multiple_of(ZU3EG_DMA_ALIGN) || !is_valid_ddr_dma_range(next_desc, 64) {
        return Err(AxiDmaError::InvalidAddress);
    }
    if buf_len == 0 || buf_len > MAX_AXI_DMA_DESC_BYTES {
        return Err(AxiDmaError::InvalidLength);
    }
    if !is_valid_ddr_dma_range(buf_addr, buf_len as u64) {
        return Err(AxiDmaError::InvalidAddress);
    }
    if matches!(
        cache_attr,
        AxiCacheAttr::HpNonCoherent {
            cache_maint_done: false
        }
    ) {
        return Err(AxiDmaError::CacheMaintRequired);
    }
    Ok(())
}

/// Pure-safe 64-byte AXI-DMA scatter-gather descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxiDmaDesc {
    /// Physical address of next descriptor (64-byte aligned).
    pub next_desc: u64,
    /// Physical LPDDR4 buffer address (64-byte aligned).
    pub buf_addr: u64,
    /// Payload length in bytes (`1..=MAX_AXI_DMA_DESC_BYTES`).
    pub buf_len: u32,
    /// Hardware control bits (`SOF`/`EOF`).
    pub control: u32,
    /// Hardware completion status bits.
    pub status: u32,
    /// Coherency attribute encoding (`AcpCoherent` vs `HpNonCoherent`).
    pub cache_attr: AxiCacheAttr,
    /// Fence epoch stamped when submitted.
    pub epoch: u32,
}

impl AxiDmaDesc {
    /// Encodes the descriptor into a 64-byte little-endian hardware slot.
    #[must_use]
    pub const fn encode_le(self) -> [u8; AXI_DMA_DESC_BYTES] {
        let mut out = [0u8; AXI_DMA_DESC_BYTES];
        let nd = self.next_desc.to_le_bytes();
        let ba = self.buf_addr.to_le_bytes();
        let bl = self.buf_len.to_le_bytes();
        let ct = self.control.to_le_bytes();
        let st = self.status.to_le_bytes();
        let ep = self.epoch.to_le_bytes();
        let cache_word: u32 = match self.cache_attr {
            AxiCacheAttr::AcpCoherent => 0x0001_000F,
            AxiCacheAttr::HpNonCoherent { cache_maint_done } => {
                if cache_maint_done {
                    0x0000_0103
                } else {
                    0x0000_0003
                }
            }
        };
        let cw = cache_word.to_le_bytes();

        let mut i = 0;
        while i < 8 {
            out[i] = nd[i];
            out[8 + i] = ba[i];
            i += 1;
        }
        let mut j = 0;
        while j < 4 {
            out[24 + j] = bl[j];
            out[28 + j] = ct[j];
            out[32 + j] = st[j];
            out[36 + j] = cw[j];
            out[40 + j] = ep[j];
            j += 1;
        }
        out
    }

    /// Decodes a 64-byte little-endian hardware slot back into [`AxiDmaDesc`].
    #[must_use]
    pub const fn decode_le(raw: &[u8; AXI_DMA_DESC_BYTES]) -> Self {
        let next_desc = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let buf_addr = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let buf_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let control = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let status = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
        let cache_word = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
        let epoch = u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]);
        let cache_attr = if (cache_word & 0x0F) == 0x0F {
            AxiCacheAttr::AcpCoherent
        } else {
            AxiCacheAttr::HpNonCoherent {
                cache_maint_done: (cache_word & 0x0100) != 0,
            }
        };
        Self {
            next_desc,
            buf_addr,
            buf_len,
            control,
            status,
            cache_attr,
            epoch,
        }
    }
}

/// Packs `(phase, epoch, in_flight)` into a single `u64` atomic word.
#[inline]
#[must_use]
pub const fn pack_fence(phase: RingPhase, epoch: u32, in_flight: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT)
        | (((epoch as u64) & EPOCH_MASK) << EPOCH_SHIFT)
        | (in_flight as u64)
}

/// Unpacks a single `u64` atomic word into `(phase, epoch, in_flight)`.
#[inline]
#[must_use]
pub const fn unpack_fence(word: u64) -> (RingPhase, u32, u32) {
    let phase = RingPhase::from_bits(word >> PHASE_SHIFT);
    let epoch = ((word >> EPOCH_SHIFT) & EPOCH_MASK) as u32;
    let in_flight = (word & IN_FLIGHT_MASK) as u32;
    (phase, epoch, in_flight)
}

/// Single-word lock-free epoch-tagged fence preventing buffer reuse or PL
/// reconfiguration while AXI-DMA/ACP descriptors remain in flight.
pub struct AtomicRingFence {
    state: AtomicU64,
}

impl AtomicRingFence {
    /// Creates an active fence at the supplied initial epoch (`<= MAX_RING_EPOCH`).
    #[must_use]
    pub fn new(epoch: u32) -> Self {
        let clamped = epoch.min(MAX_RING_EPOCH);
        Self {
            state: AtomicU64::new(pack_fence(RingPhase::Active, clamped, 0)),
        }
    }

    /// Loads `(phase, epoch, in_flight)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (RingPhase, u32, u32) {
        unpack_fence(self.state.load(Ordering::Acquire))
    }

    /// Attempts to acquire one in-flight slot for `expected_epoch`.
    pub fn try_acquire(&self, expected_epoch: u32) -> Result<(), AxiDmaError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (phase, epoch, in_flight) = unpack_fence(cur);
            if !matches!(phase, RingPhase::Active) || epoch != expected_epoch {
                return Err(AxiDmaError::FenceRevokedOrStale);
            }
            if in_flight >= MAX_RING_IN_FLIGHT {
                return Err(AxiDmaError::RingFull);
            }
            let next = pack_fence(phase, epoch, in_flight + 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Releases one in-flight slot previously acquired for `expected_epoch`.
    pub fn release(&self, expected_epoch: u32) -> Result<u32, AxiDmaError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (phase, epoch, in_flight) = unpack_fence(cur);
            if epoch != expected_epoch || in_flight == 0 {
                return Err(AxiDmaError::FenceRevokedOrStale);
            }
            let remaining = in_flight - 1;
            let next = pack_fence(phase, epoch, remaining);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(remaining),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions the fence into the absorbing [`RingPhase::Revoked`] state.
    pub fn revoke(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (phase, epoch, in_flight) = unpack_fence(cur);
            if matches!(phase, RingPhase::Revoked) {
                return;
            }
            let next = pack_fence(RingPhase::Revoked, epoch, in_flight);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` only once the fence is revoked AND all in-flight DMA
    /// descriptors have drained (`in_flight == 0`), enforcing revoke-before-free.
    #[inline]
    #[must_use]
    pub fn can_reclaim_buffers(&self) -> bool {
        let (phase, _epoch, in_flight) = self.snapshot();
        matches!(phase, RingPhase::Revoked) && in_flight == 0
    }
}

/// Bounded, zero-allocation AXI-DMA descriptor ring (`N` must be a power of two).
pub struct AxiDmaRing<const N: usize> {
    slots: [Option<AxiDmaDesc>; N],
    head: usize,
    tail: usize,
    count: usize,
    epoch: u32,
}

impl<const N: usize> AxiDmaRing<N> {
    /// Creates an empty AXI-DMA ring bound to `epoch`.
    #[must_use]
    pub const fn new(epoch: u32) -> Self {
        Self {
            slots: [None; N],
            head: 0,
            tail: 0,
            count: 0,
            epoch,
        }
    }

    /// Returns the number of queued in-flight descriptors.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when the ring has no queued descriptors.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Validates, acquires a fence slot, and enqueues `desc` into the ring.
    pub fn submit(
        &mut self,
        mut desc: AxiDmaDesc,
        fence: &AtomicRingFence,
        reserved: &[PhysRange],
    ) -> Result<usize, AxiDmaError> {
        if N == 0 || !N.is_power_of_two() || self.count >= N {
            return Err(AxiDmaError::RingFull);
        }
        validate_axi_dma_desc_scalars(
            desc.next_desc,
            desc.buf_addr,
            desc.buf_len,
            desc.cache_attr,
        )?;
        if !is_dma_range_clear(desc.buf_addr, desc.buf_len as u64, reserved)
            || !is_dma_range_clear(desc.next_desc, 64, reserved)
        {
            return Err(AxiDmaError::InvalidAddress);
        }
        fence.try_acquire(self.epoch)?;
        let idx = self.tail;
        desc.epoch = self.epoch;
        self.slots[idx] = Some(desc);
        self.tail = (self.tail + 1) & (N - 1);
        self.count += 1;
        Ok(idx)
    }

    /// Completes the oldest in-flight descriptor, rejects `0xFFFF_FFFF` poison,
    /// and releases its fence slot.
    pub fn complete(
        &mut self,
        hw_status: u32,
        fence: &AtomicRingFence,
    ) -> Result<AxiDmaDesc, AxiDmaError> {
        if self.count == 0 {
            return Err(AxiDmaError::InvalidSlot);
        }
        let idx = self.head;
        let mut desc = self.slots[idx].take().ok_or(AxiDmaError::InvalidSlot)?;
        self.head = (self.head + 1) & (N - 1);
        self.count -= 1;
        fence.release(desc.epoch)?;
        if hw_status == MMIO_POISON_U32 {
            fence.revoke();
            return Err(AxiDmaError::MmioPoisoned);
        }
        desc.status = hw_status;
        Ok(desc)
    }
}
