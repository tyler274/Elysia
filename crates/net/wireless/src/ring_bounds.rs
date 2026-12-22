//! Pure-safe WFDMA descriptor ring queue, MCU command/event quota tracking,
//! and `btmtk` WMT patch chunk bounds validation.
//!
//! No vendor firmware blobs live in this module.

use crate::btmtk::WMT_MAX_PATCH_CHUNK;
use crate::mt7925::{WFDMA_CTRL_DMA_DONE, WFDMA_CTRL_LEN0_MASK, WfdmaDesc, WirelessError};

/// Bounded power-of-two WFDMA TX/RX descriptor ring queue.
///
/// Tracks `total_submitted - total_completed == in_flight() <= N` and enforces
/// non-zero, 4-byte-aligned DMA addresses and `WFDMA_CTRL_LEN0_MASK` length caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WfdmaRingQueue<const N: usize> {
    slots: [WfdmaDesc; N],
    prod: usize,
    cons: usize,
    in_flight: usize,
    total_submitted: u64,
    total_completed: u64,
}

impl<const N: usize> WfdmaRingQueue<N> {
    /// Creates an empty WFDMA ring queue; `N` must be a non-zero power of two.
    pub const fn new() -> Result<Self, WirelessError> {
        if N == 0 || !N.is_power_of_two() {
            return Err(WirelessError::InvalidValue);
        }
        Ok(Self {
            slots: [WfdmaDesc {
                buf0: 0,
                ctrl: WFDMA_CTRL_DMA_DONE,
                buf1: 0,
                info: 0,
            }; N],
            prod: 0,
            cons: 0,
            in_flight: 0,
            total_submitted: 0,
            total_completed: 0,
        })
    }

    /// Number of descriptors currently owned by hardware.
    #[must_use]
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Total ring capacity (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Submits one DMA descriptor into the ring.
    pub fn submit(&mut self, dma_addr: u64, len: u32, info: u32) -> Result<usize, WirelessError> {
        if dma_addr == 0 || (dma_addr & 0x3) != 0 {
            return Err(WirelessError::InvalidValue);
        }
        if len == 0 || len > WFDMA_CTRL_LEN0_MASK {
            return Err(WirelessError::LengthMismatch);
        }
        if self.in_flight >= N {
            return Err(WirelessError::RingFull);
        }
        let idx = self.prod;
        self.slots[idx] = WfdmaDesc {
            buf0: dma_addr as u32,
            ctrl: len & WFDMA_CTRL_LEN0_MASK,
            buf1: (dma_addr >> 32) as u32,
            info,
        };
        self.prod = (self.prod + 1) & (N - 1);
        self.in_flight += 1;
        self.total_submitted = self.total_submitted.saturating_add(1);
        Ok(idx)
    }

    /// Marks slot `idx` as DMA-completed by hardware.
    pub fn mark_dma_done(&mut self, idx: usize) -> Result<(), WirelessError> {
        if idx >= N {
            return Err(WirelessError::InvalidValue);
        }
        self.slots[idx].ctrl |= WFDMA_CTRL_DMA_DONE;
        Ok(())
    }

    /// Reclaims the oldest completed descriptor at `cons`.
    pub fn complete_one(&mut self) -> Result<Option<WfdmaDesc>, WirelessError> {
        if self.in_flight == 0 {
            return Ok(None);
        }
        let desc = self.slots[self.cons];
        if (desc.ctrl & WFDMA_CTRL_DMA_DONE) == 0 {
            return Ok(None);
        }
        self.cons = (self.cons + 1) & (N - 1);
        self.in_flight -= 1;
        self.total_completed = self.total_completed.saturating_add(1);
        Ok(Some(desc))
    }

    /// Returns `true` when indices and cumulative counts agree.
    #[must_use]
    pub const fn conservation_holds(&self) -> bool {
        self.prod < N
            && self.cons < N
            && self.in_flight <= N
            && self.total_submitted >= self.total_completed
            && (self.total_submitted - self.total_completed) == (self.in_flight as u64)
    }
}

/// Bounded in-flight MCU command/event quota tracker for `MT7925` (`14c3:7925` / `0717`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McuCmdQuota {
    max_in_flight: u8,
    in_flight: u8,
    next_seq: u8,
    pending_mask: [bool; 16],
}

impl McuCmdQuota {
    /// Creates a quota tracker supporting `1..=16` concurrent MCU commands.
    pub const fn new(max_in_flight: u8) -> Result<Self, WirelessError> {
        if max_in_flight == 0 || max_in_flight > 16 {
            return Err(WirelessError::InvalidValue);
        }
        Ok(Self {
            max_in_flight,
            in_flight: 0,
            next_seq: 0,
            pending_mask: [false; 16],
        })
    }

    /// Number of commands currently awaiting MCU events.
    #[must_use]
    pub const fn in_flight(&self) -> u8 {
        self.in_flight
    }

    /// Allocates a sequence slot (`0..16`) for an outgoing MCU command.
    pub fn issue(&mut self) -> Result<u8, WirelessError> {
        if self.in_flight >= self.max_in_flight {
            return Err(WirelessError::RingFull);
        }
        let seq = self.next_seq & 0x0F;
        if self.pending_mask[seq as usize] {
            return Err(WirelessError::RingFull);
        }
        self.pending_mask[seq as usize] = true;
        self.next_seq = seq.wrapping_add(1) & 0x0F;
        self.in_flight += 1;
        Ok(seq)
    }

    /// Acknowledges an MCU event carrying sequence ID `seq`.
    pub fn complete(&mut self, seq: u8) -> Result<(), WirelessError> {
        if seq >= 16 || !self.pending_mask[seq as usize] {
            return Err(WirelessError::InvalidStateTransition);
        }
        self.pending_mask[seq as usize] = false;
        self.in_flight -= 1;
        Ok(())
    }
}

/// Validates chunked `btmtk` WMT patch streaming bounds without embedded blobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtPatchChunkGuard {
    total_bytes: u32,
    sent_bytes: u32,
    failed: bool,
}

impl BtPatchChunkGuard {
    /// Begins tracking a patch image with non-zero `total_bytes`.
    pub const fn new(total_bytes: u32) -> Result<Self, WirelessError> {
        if total_bytes == 0 {
            return Err(WirelessError::LengthMismatch);
        }
        Ok(Self {
            total_bytes,
            sent_bytes: 0,
            failed: false,
        })
    }

    /// Total bytes sent so far.
    #[must_use]
    pub const fn sent_bytes(&self) -> u32 {
        self.sent_bytes
    }

    /// Returns `true` only when all bytes were staged without error.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        !self.failed && self.sent_bytes == self.total_bytes
    }

    /// Returns `true` if a chunk violation permanently latched the guard closed.
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        self.failed
    }

    /// Accepts one WMT patch chunk if `1 <= chunk_len <= WMT_MAX_PATCH_CHUNK` and
    /// `sent_bytes + chunk_len <= total_bytes`; otherwise latches `failed`.
    pub fn push_chunk(&mut self, chunk_len: u32) -> Result<u32, WirelessError> {
        if self.failed || chunk_len == 0 || chunk_len > WMT_MAX_PATCH_CHUNK as u32 {
            self.failed = true;
            return Err(WirelessError::LengthMismatch);
        }
        let Some(next) = self.sent_bytes.checked_add(chunk_len) else {
            self.failed = true;
            return Err(WirelessError::LengthMismatch);
        };
        if next > self.total_bytes {
            self.failed = true;
            return Err(WirelessError::LengthMismatch);
        }
        self.sent_bytes = next;
        Ok(self.total_bytes - self.sent_bytes)
    }
}
