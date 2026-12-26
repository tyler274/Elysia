//! AD102 GSP-RM `INIT_DONE` to `nvidia-drm` GEM PRIME `dma-buf` export state
//! machine with `DAB-1213` faulty and malicious hardware safeguards (`DAB-371`).
//!
//! Features:
//! - PCIe BAR/MMIO all-ones poison rejection (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`).
//! - Bounded GSP-RM `INIT_DONE` polling aborting immediately on poison reads.
//! - Copy-once PRIME export descriptor snapshotting (`CWE-367` defense).
//! - Lock-free packed [`AtomicPrimeExportRefcount`] ensuring exports only open
//!   after `INIT_DONE`, refcounts never underflow, and faults permanently dominate.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

use crate::prime::{NvidiaPrimeMeta, PRIME_PAGE_SIZE, PrimeError, validate_meta_and_size};

/// PCIe 32-bit MMIO all-ones poison read (hot-unplug / bus fault).
pub const BAR_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe 64-bit MMIO all-ones poison read (hot-unplug / bus fault).
pub const BAR_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Maximum single PRIME `dma-buf` export size (16 GiB).
pub const MAX_PRIME_EXPORT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Hard ceiling on bounded GSP-RM `INIT_DONE` poll iterations.
pub const AD102_MAX_GSP_INIT_POLLS: u32 = 1024;

/// Phase of the AD102 GSP-RM to PRIME export lifecycle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ad102ExportPhase {
    /// GSP-RM firmware still booting; exports forbidden.
    Booting = 0,
    /// GSP-RM `INIT_DONE` observed; exports may be opened.
    InitDone = 1,
    /// Hardware fault / MMIO poison / timeout permanently latched fail-closed.
    FaultLatched = 2,
}

impl Ad102ExportPhase {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Booting,
            1 => Self::InitDone,
            _ => Self::FaultLatched,
        }
    }
}

/// Errors emitted by AD102 GSP-RM `INIT_DONE` and PRIME export helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ad102ExportError {
    /// All-ones BAR/MMIO poison read observed.
    MmioPoison,
    /// Export attempted before `INIT_DONE` or after `FaultLatched`.
    InvalidPhase,
    /// Export refcount exhausted or underflow prevented.
    RefcountBound,
    /// Backing size, alignment, BAR window, or arithmetic overflow failure.
    InvalidWindow,
    /// Underlying PRIME metadata validation failed.
    Prime(PrimeError),
}

/// Outcome of bounded GSP-RM `INIT_DONE` polling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspInitPollStatus {
    /// `INIT_DONE` status bit observed cleanly.
    Ready,
    /// MMIO all-ones poison read observed.
    Poisoned,
    /// Polling iteration cap exhausted.
    TimedOut,
}

/// Polls an AD102 GSP-RM status register with a hard iteration cap, aborting
/// immediately on `0xFFFF_FFFF` poison reads.
pub fn poll_gsp_init_done_bounded<F>(
    mut read_status: F,
    ready_bit: u32,
    max_iters: u32,
) -> GspInitPollStatus
where
    F: FnMut() -> u32,
{
    let cap = if max_iters > AD102_MAX_GSP_INIT_POLLS {
        AD102_MAX_GSP_INIT_POLLS
    } else {
        max_iters
    };
    let mut i = 0u32;
    while i < cap {
        let val = read_status();
        if val == BAR_POISON_U32 {
            return GspInitPollStatus::Poisoned;
        }
        if (val & ready_bit) == ready_bit && ready_bit != 0 {
            return GspInitPollStatus::Ready;
        }
        i += 1;
    }
    GspInitPollStatus::TimedOut
}

/// Raw PRIME export descriptor read once from untrusted memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimeExportDescRaw {
    /// GEM object handle.
    pub gem_handle: u32,
    /// GPU virtual/BAR address.
    pub gpu_addr: u64,
    /// Backing buffer size in bytes.
    pub size_bytes: u64,
    /// Scanout metadata.
    pub meta: NvidiaPrimeMeta,
}

/// Immutable validated copy-once snapshot of an AD102 PRIME export descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimeExportSnapshot {
    gem_handle: u32,
    gpu_addr: u64,
    size_bytes: u64,
    meta: NvidiaPrimeMeta,
}

impl PrimeExportSnapshot {
    /// Reads the raw descriptor **strictly once**, validates poison values,
    /// BAR aperture containment, page alignment, and PRIME metadata, and freezes
    /// the validated copy against subsequent DMA/memory mutation (`CWE-367`).
    pub fn capture_once<F>(
        read_desc: F,
        bar_base: u64,
        bar_len: u64,
    ) -> Result<Self, Ad102ExportError>
    where
        F: FnOnce() -> Option<PrimeExportDescRaw>,
    {
        if bar_base == BAR_POISON_U64 || bar_len == 0 || bar_len == BAR_POISON_U64 {
            return Err(Ad102ExportError::MmioPoison);
        }
        let bar_end = bar_base
            .checked_add(bar_len)
            .ok_or(Ad102ExportError::InvalidWindow)?;
        let desc = read_desc().ok_or(Ad102ExportError::InvalidWindow)?;
        if desc.gem_handle == 0 || desc.gem_handle == BAR_POISON_U32 {
            return Err(Ad102ExportError::MmioPoison);
        }
        if desc.gpu_addr == BAR_POISON_U64 || desc.size_bytes == BAR_POISON_U64 {
            return Err(Ad102ExportError::MmioPoison);
        }
        if (desc.gpu_addr & (PRIME_PAGE_SIZE - 1)) != 0 {
            return Err(Ad102ExportError::InvalidWindow);
        }
        let end = desc
            .gpu_addr
            .checked_add(desc.size_bytes)
            .ok_or(Ad102ExportError::InvalidWindow)?;
        if desc.gpu_addr < bar_base || end > bar_end {
            return Err(Ad102ExportError::InvalidWindow);
        }
        validate_meta_and_size(desc.size_bytes, MAX_PRIME_EXPORT_BYTES, desc.meta)
            .map_err(Ad102ExportError::Prime)?;

        Ok(Self {
            gem_handle: desc.gem_handle,
            gpu_addr: desc.gpu_addr,
            size_bytes: desc.size_bytes,
            meta: desc.meta,
        })
    }

    /// Validated GEM handle.
    #[must_use]
    pub const fn gem_handle(self) -> u32 {
        self.gem_handle
    }

    /// Validated GPU BAR address.
    #[must_use]
    pub const fn gpu_addr(self) -> u64 {
        self.gpu_addr
    }

    /// Validated byte size.
    #[must_use]
    pub const fn size_bytes(self) -> u64 {
        self.size_bytes
    }

    /// Validated PRIME metadata.
    #[must_use]
    pub const fn meta(self) -> NvidiaPrimeMeta {
        self.meta
    }
}

/// Packed single-word atomic state: low 32 bits = active export count,
/// bits `[39:32]` = [`Ad102ExportPhase`].
pub struct AtomicPrimeExportRefcount {
    state: AtomicU64,
}

const PHASE_SHIFT: u32 = 32;
const COUNT_MASK: u64 = 0xFFFF_FFFF;
const PHASE_MASK: u64 = 0xFF;

const fn pack_state(phase: Ad102ExportPhase, count: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT) | (count as u64)
}

const fn unpack_phase(raw: u64) -> Ad102ExportPhase {
    Ad102ExportPhase::from_u8(((raw >> PHASE_SHIFT) & PHASE_MASK) as u8)
}

const fn unpack_count(raw: u64) -> u32 {
    (raw & COUNT_MASK) as u32
}

impl Default for AtomicPrimeExportRefcount {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicPrimeExportRefcount {
    /// Creates a tracker in [`Ad102ExportPhase::Booting`] with zero active exports.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(pack_state(Ad102ExportPhase::Booting, 0)),
        }
    }

    /// Returns the current `(phase, active_exports)` snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (Ad102ExportPhase, u32) {
        let raw = self.state.load(Ordering::Acquire);
        (unpack_phase(raw), unpack_count(raw))
    }

    /// Marks `INIT_DONE` observed; cannot resurrect [`Ad102ExportPhase::FaultLatched`].
    pub fn mark_init_done(&self) -> Result<(), Ad102ExportError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            match unpack_phase(cur) {
                Ad102ExportPhase::Booting => {
                    let next = pack_state(Ad102ExportPhase::InitDone, unpack_count(cur));
                    match self.state.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Ok(()),
                        Err(actual) => cur = actual,
                    }
                }
                Ad102ExportPhase::InitDone => return Ok(()),
                Ad102ExportPhase::FaultLatched => return Err(Ad102ExportError::InvalidPhase),
            }
        }
    }

    /// Acquires one PRIME export reference; fails closed unless in `InitDone`.
    pub fn acquire_export(&self) -> Result<u32, Ad102ExportError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if unpack_phase(cur) != Ad102ExportPhase::InitDone {
                return Err(Ad102ExportError::InvalidPhase);
            }
            let count = unpack_count(cur);
            let next_count = count
                .checked_add(1)
                .ok_or(Ad102ExportError::RefcountBound)?;
            let next = pack_state(Ad102ExportPhase::InitDone, next_count);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_count),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases one PRIME export reference; prevents underflow and preserves `FaultLatched`.
    pub fn release_export(&self) -> Result<u32, Ad102ExportError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let phase = unpack_phase(cur);
            let count = unpack_count(cur);
            let next_count = count
                .checked_sub(1)
                .ok_or(Ad102ExportError::RefcountBound)?;
            let next = pack_state(phase, next_count);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_count),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Permanently latches [`Ad102ExportPhase::FaultLatched`], preserving active
    /// count so in-flight exports still drain cleanly to zero.
    pub fn latch_fault(&self) -> Ad102ExportPhase {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let next = pack_state(Ad102ExportPhase::FaultLatched, unpack_count(cur));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ad102ExportPhase::FaultLatched,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn poll_init_done_bounds_and_poison() {
        let mut seq = [0u32, 0, 1].into_iter();
        assert_eq!(
            poll_gsp_init_done_bounded(|| seq.next().unwrap_or(0), 1, 8),
            GspInitPollStatus::Ready
        );
        assert_eq!(
            poll_gsp_init_done_bounded(|| BAR_POISON_U32, 1, 8),
            GspInitPollStatus::Poisoned
        );
        let mut calls = 0u32;
        assert_eq!(
            poll_gsp_init_done_bounded(
                || {
                    calls += 1;
                    0
                },
                1,
                AD102_MAX_GSP_INIT_POLLS + 50,
            ),
            GspInitPollStatus::TimedOut
        );
        assert_eq!(calls, AD102_MAX_GSP_INIT_POLLS);
    }

    #[test]
    fn export_snapshot_is_copy_once_and_rejects_poison_or_bar_escape() {
        let mut reads = 0u32;
        let mut raw = PrimeExportDescRaw {
            gem_handle: 7,
            gpu_addr: 0x10_0000,
            size_bytes: 16 * 1024,
            meta: NvidiaPrimeMeta {
                gpu_index: 0,
                width: 64,
                height: 64,
                pitch: 256,
                fourcc: 0,
            },
        };
        let snap = PrimeExportSnapshot::capture_once(
            || {
                reads += 1;
                let v = raw;
                raw.gpu_addr = BAR_POISON_U64;
                raw.gem_handle = BAR_POISON_U32;
                Some(v)
            },
            0x10_0000,
            0x10_0000,
        )
        .unwrap();
        assert_eq!(reads, 1);
        assert_eq!(snap.gem_handle(), 7);
        assert_eq!(snap.gpu_addr(), 0x10_0000);
        assert_eq!(snap.size_bytes(), 16 * 1024);

        assert_eq!(
            PrimeExportSnapshot::capture_once(|| Some(raw), 0x10_0000, 0x10_0000),
            Err(Ad102ExportError::MmioPoison)
        );
        assert_eq!(
            PrimeExportSnapshot::capture_once(|| Some(snap_raw(0x30_0000)), 0x10_0000, 0x10_0000),
            Err(Ad102ExportError::InvalidWindow)
        );
    }

    fn snap_raw(gpu_addr: u64) -> PrimeExportDescRaw {
        PrimeExportDescRaw {
            gem_handle: 1,
            gpu_addr,
            size_bytes: 4096,
            meta: NvidiaPrimeMeta::default(),
        }
    }

    #[test]
    fn atomic_export_refcount_gates_phase_and_drains_after_fault() {
        let rc = AtomicPrimeExportRefcount::new();
        assert_eq!(rc.acquire_export(), Err(Ad102ExportError::InvalidPhase));
        assert_eq!(rc.release_export(), Err(Ad102ExportError::RefcountBound));
        rc.mark_init_done().unwrap();
        assert_eq!(rc.acquire_export(), Ok(1));
        assert_eq!(rc.latch_fault(), Ad102ExportPhase::FaultLatched);
        assert_eq!(rc.acquire_export(), Err(Ad102ExportError::InvalidPhase));
        assert_eq!(rc.mark_init_done(), Err(Ad102ExportError::InvalidPhase));
        assert_eq!(rc.release_export(), Ok(0));
        assert_eq!(rc.snapshot(), (Ad102ExportPhase::FaultLatched, 0));
    }
}
