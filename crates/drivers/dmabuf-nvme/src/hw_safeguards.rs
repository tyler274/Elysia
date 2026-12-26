//! Faulty and malicious hardware safeguards for `dma-buf` <-> `nvme-pci` P2P
//! DMA (`DAB-545`, `DAB-1213`).
//!
//! Covers four safety-critical invariants:
//! 1. PCIe BAR/MMIO poison rejection (`0xFFFF_FFFF`, `0xFFFF_FFFF_FFFF_FFFF`,
//!    and invalid PCI vendor IDs `0x0000` / `0xFFFF`).
//! 2. Copy-once scatter-gather descriptor snapshotting against rogue-device
//!    DMA double-fetch TOCTOU (`CWE-367`), with overflow, alignment, BAR-window,
//!    and pairwise overlap rejection.
//! 3. Strict IOMMU ACS / interrupt-remapping / quarantine P2P isolation gating.
//! 4. Strictly bounded DMA completion polling and a lock-free absorbing poison
//!    latch so hot-unplug / bus faults never spin indefinitely or revert to ready.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::acs_iommu::{
    AcsPortState, AmdViDomainState, P2pRouteDecision, PciBdf, QuarantineRegistry,
    evaluate_p2p_route,
};
use crate::uapi::{DmabufError, NVME_CTRL_PAGE_SIZE};

/// PCIe 32-bit MMIO all-ones poison read (hot-unplug / unsupported request).
pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe 64-bit MMIO all-ones poison read (hot-unplug / unsupported request).
pub const MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// PCIe 16-bit vendor-ID all-ones poison read.
pub const PCI_VENDOR_POISON_U16: u16 = 0xFFFF;
/// Maximum scatter-gather entries captured in one zero-`alloc` snapshot.
pub const MAX_SNAPSHOT_SG_ENTRIES: usize = 16;
/// Hard ceiling on bounded DMA completion polling iterations.
pub const MAX_DMA_POLL_ITERS: u32 = 4096;

/// Rejects an all-ones 32-bit PCIe BAR/MMIO poison read.
pub const fn check_mmio_u32(val: u32) -> Result<u32, DmabufError> {
    if val == MMIO_POISON_U32 {
        Err(DmabufError::NoDev)
    } else {
        Ok(val)
    }
}

/// Rejects an all-ones 64-bit PCIe BAR/MMIO poison read.
pub const fn check_mmio_u64(val: u64) -> Result<u64, DmabufError> {
    if val == MMIO_POISON_U64 {
        Err(DmabufError::NoDev)
    } else {
        Ok(val)
    }
}

/// Rejects invalid (`0x0000`) or hot-unplugged (`0xFFFF`) PCI vendor IDs.
pub const fn check_pci_vendor_u16(vendor_id: u16) -> Result<u16, DmabufError> {
    if vendor_id == 0 || vendor_id == PCI_VENDOR_POISON_U16 {
        Err(DmabufError::NoDev)
    } else {
        Ok(vendor_id)
    }
}

/// Raw scatter-gather descriptor read exactly once from untrusted memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SgDescRaw {
    /// Device DMA address.
    pub dma_addr: u64,
    /// Transfer length in bytes.
    pub byte_len: u32,
    /// Descriptor flags (opaque to validation; captured once).
    pub flags: u32,
}

/// Immutable validated copy-once snapshot of scatter-gather descriptors.
///
/// Private fields prevent callers from mutating or re-fetching raw DMA memory
/// after validation (`CWE-367` defense).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgDescSnapshot {
    entries: [SgDescRaw; MAX_SNAPSHOT_SG_ENTRIES],
    len: usize,
    total_bytes: u64,
    generation: u64,
}

impl SgDescSnapshot {
    /// Reads `count` descriptors **strictly once** via `read_entry`, validates
    /// poison values, alignment, BAR-window containment, total byte bounds, and
    /// pairwise disjointness, and freezes them in an immutable snapshot.
    pub fn capture_once<F>(
        mut read_entry: F,
        count: usize,
        bar_base: u64,
        bar_len: u64,
        max_total_bytes: u64,
        generation: u64,
    ) -> Result<Self, DmabufError>
    where
        F: FnMut(usize) -> Option<SgDescRaw>,
    {
        if count == 0 || count > MAX_SNAPSHOT_SG_ENTRIES {
            return Err(DmabufError::Invalid);
        }
        check_mmio_u64(bar_base)?;
        if bar_len == 0 || bar_len == MMIO_POISON_U64 {
            return Err(DmabufError::NoDev);
        }
        let bar_end = bar_base.checked_add(bar_len).ok_or(DmabufError::Overflow)?;

        let mut entries = [SgDescRaw::default(); MAX_SNAPSHOT_SG_ENTRIES];
        let mut total_bytes: u64 = 0;

        let mut i = 0;
        while i < count {
            // Single fetch per descriptor slot; validation and dispatch both use
            // this local copy exclusively.
            let desc = read_entry(i).ok_or(DmabufError::Invalid)?;
            check_mmio_u64(desc.dma_addr)?;
            check_mmio_u32(desc.byte_len)?;
            if desc.byte_len == 0 {
                return Err(DmabufError::Invalid);
            }
            if (desc.dma_addr & (NVME_CTRL_PAGE_SIZE - 1)) != 0 {
                return Err(DmabufError::Invalid);
            }
            let len_u64 = u64::from(desc.byte_len);
            let end = desc
                .dma_addr
                .checked_add(len_u64)
                .ok_or(DmabufError::Overflow)?;
            if desc.dma_addr < bar_base || end > bar_end {
                return Err(DmabufError::Access);
            }
            let mut j = 0;
            while j < i {
                let prev = entries[j];
                let prev_end = prev.dma_addr + u64::from(prev.byte_len);
                if desc.dma_addr < prev_end && prev.dma_addr < end {
                    return Err(DmabufError::Invalid);
                }
                j += 1;
            }
            total_bytes = total_bytes
                .checked_add(len_u64)
                .ok_or(DmabufError::Overflow)?;
            if total_bytes > max_total_bytes {
                return Err(DmabufError::NoSpace);
            }
            entries[i] = desc;
            i += 1;
        }

        Ok(Self {
            entries,
            len: count,
            total_bytes,
            generation,
        })
    }

    /// Number of validated entries captured in this snapshot.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the snapshot has zero entries (never true for valid snapshots).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Sum of validated byte lengths across all captured descriptors.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Snapshot sequence generation stamped at capture time.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the validated descriptor copy at `index` (never re-reads raw DMA memory).
    #[must_use]
    pub const fn get(&self, index: usize) -> Option<SgDescRaw> {
        if index < self.len {
            Some(self.entries[index])
        } else {
            None
        }
    }
}

/// Request parameters for [`validate_gds_p2p_isolation`].
#[derive(Clone, Copy, Debug)]
pub struct GdsIsolationRequest<'a> {
    /// Source PCIe endpoint (`BDF`).
    pub src: PciBdf,
    /// Destination PCIe endpoint (`BDF`).
    pub dst: PciBdf,
    /// Raw PCI vendor ID read from source config space.
    pub src_vendor_id: u16,
    /// Raw PCI vendor ID read from destination config space.
    pub dst_vendor_id: u16,
    /// Target BAR base address.
    pub bar_base: u64,
    /// Target BAR size in bytes.
    pub bar_len: u64,
    /// ACS state for every switch/root port along the peer-to-peer path.
    pub path_ports: &'a [AcsPortState],
    /// Active `AMD-Vi` IOMMU domain snapshot.
    pub iommu: AmdViDomainState,
    /// Fail closed unless direct peer-to-peer DMA is allowed.
    pub require_direct_p2p: bool,
}

/// Validates PCIe poison status, quarantine registry membership, IOMMU
/// interrupt remapping, and ACS routing for a GDS P2P transfer.
pub fn validate_gds_p2p_isolation(
    req: &GdsIsolationRequest<'_>,
    quarantine: &QuarantineRegistry,
) -> Result<P2pRouteDecision, DmabufError> {
    check_pci_vendor_u16(req.src_vendor_id)?;
    check_pci_vendor_u16(req.dst_vendor_id)?;
    check_mmio_u64(req.bar_base)?;
    if req.bar_len == 0 || req.bar_len == MMIO_POISON_U64 {
        return Err(DmabufError::NoDev);
    }
    let _ = req
        .bar_base
        .checked_add(req.bar_len)
        .ok_or(DmabufError::Overflow)?;

    if quarantine.is_quarantined(req.src) || quarantine.is_quarantined(req.dst) {
        return Err(DmabufError::Access);
    }

    let decision = evaluate_p2p_route(req.src, req.dst, req.path_ports, req.iommu);
    match decision {
        P2pRouteDecision::QuarantineDenied => Err(DmabufError::Access),
        P2pRouteDecision::ForceHostBounce => {
            if req.require_direct_p2p {
                Err(DmabufError::OpNotSupp)
            } else {
                Ok(P2pRouteDecision::ForceHostBounce)
            }
        }
        P2pRouteDecision::AllowDirectP2p => {
            if !req.iommu.int_remapping {
                if req.require_direct_p2p {
                    Err(DmabufError::Access)
                } else {
                    Ok(P2pRouteDecision::ForceHostBounce)
                }
            } else {
                Ok(P2pRouteDecision::AllowDirectP2p)
            }
        }
    }
}

/// Terminal outcome of [`poll_dma_completion_bounded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaPollStatus {
    /// Completion queue entry observed matching the expected phase bit.
    Ready(u32),
    /// MMIO all-ones poison read observed (hot-unplug / PCIe bus fault).
    Poisoned,
    /// Iteration cap exhausted before completion arrived.
    TimedOut,
}

/// Polls an untrusted CQE/status register with a hard iteration cap, aborting
/// immediately on `0xFFFF_FFFF` poison reads.
pub fn poll_dma_completion_bounded<F>(
    mut read_status: F,
    expected_phase: u32,
    max_iters: u32,
) -> DmaPollStatus
where
    F: FnMut() -> u32,
{
    let cap = if max_iters > MAX_DMA_POLL_ITERS {
        MAX_DMA_POLL_ITERS
    } else {
        max_iters
    };
    let mut i: u32 = 0;
    while i < cap {
        let val = read_status();
        if val == MMIO_POISON_U32 {
            return DmaPollStatus::Poisoned;
        }
        if (val & 1) == (expected_phase & 1) {
            return DmaPollStatus::Ready(val);
        }
        i += 1;
    }
    DmaPollStatus::TimedOut
}

/// Monotonic DMA completion state (`Pending -> Completed -> FaultLatched`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaCompletionState {
    /// Transfer still in flight.
    Pending = 0,
    /// Transfer completed cleanly (unless superseded by a fault/poison event).
    Completed = 1,
    /// Hot-unplug, MMIO poison, or timeout permanently latched fail-closed.
    FaultLatched = 2,
}

impl DmaCompletionState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Completed,
            _ => Self::FaultLatched,
        }
    }
}

/// Lock-free completion latch where hardware poison/timeout permanently
/// dominates concurrent completions.
pub struct AtomicDmaCompletionLatch {
    state: AtomicU8,
}

impl Default for AtomicDmaCompletionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDmaCompletionLatch {
    /// Creates a new latch in [`DmaCompletionState::Pending`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(DmaCompletionState::Pending as u8),
        }
    }

    /// Reads the current completion state with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> DmaCompletionState {
        DmaCompletionState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Records a clean completion; cannot clear [`DmaCompletionState::FaultLatched`].
    pub fn record_complete(&self) -> DmaCompletionState {
        let prev = self
            .state
            .fetch_max(DmaCompletionState::Completed as u8, Ordering::AcqRel);
        DmaCompletionState::from_u8(prev.max(DmaCompletionState::Completed as u8))
    }

    /// Records a poison read or poll timeout; permanently latches fail-closed.
    pub fn record_fault(&self) -> DmaCompletionState {
        let prev = self
            .state
            .fetch_max(DmaCompletionState::FaultLatched as u8, Ordering::AcqRel);
        DmaCompletionState::from_u8(prev.max(DmaCompletionState::FaultLatched as u8))
    }

    /// Returns `true` when permanently fault-latched.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        self.state() == DmaCompletionState::FaultLatched
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::acs_iommu::{ACS_REDIRECT_MASK, ACS_SAFE_DIRECT_P2P_MASK};

    #[test]
    fn poison_checks_reject_all_ones_and_zero_vendor() {
        assert_eq!(check_mmio_u32(MMIO_POISON_U32), Err(DmabufError::NoDev));
        assert_eq!(check_mmio_u32(0x1234), Ok(0x1234));
        assert_eq!(check_mmio_u64(MMIO_POISON_U64), Err(DmabufError::NoDev));
        assert_eq!(check_mmio_u64(0x1000), Ok(0x1000));
        assert_eq!(check_pci_vendor_u16(0), Err(DmabufError::NoDev));
        assert_eq!(
            check_pci_vendor_u16(PCI_VENDOR_POISON_U16),
            Err(DmabufError::NoDev)
        );
        assert_eq!(check_pci_vendor_u16(0x10de), Ok(0x10de));
    }

    #[test]
    fn snapshot_reads_each_entry_once_and_blocks_double_fetch() {
        let mut raw = [
            SgDescRaw {
                dma_addr: 0x10_0000,
                byte_len: 4096,
                flags: 1,
            },
            SgDescRaw {
                dma_addr: 0x10_1000,
                byte_len: 8192,
                flags: 2,
            },
        ];
        let mut reads = 0usize;
        let snap = SgDescSnapshot::capture_once(
            |idx| {
                reads += 1;
                let v = raw[idx];
                // Mutate backing memory after read to simulate rogue DMA overwrite.
                raw[idx].dma_addr = 0xDEAD_0000;
                raw[idx].byte_len = MMIO_POISON_U32;
                Some(v)
            },
            2,
            0x10_0000,
            0x10_0000,
            16 * 1024,
            7,
        )
        .unwrap();

        assert_eq!(reads, 2);
        assert_eq!(snap.len(), 2);
        assert_eq!(snap.total_bytes(), 12_288);
        assert_eq!(snap.generation(), 7);
        assert_eq!(snap.get(0).unwrap().dma_addr, 0x10_0000);
        assert_eq!(snap.get(1).unwrap().byte_len, 8192);
        assert!(snap.get(2).is_none());
    }

    #[test]
    fn snapshot_rejects_overlap_unaligned_poison_and_bar_escape() {
        // Overlapping descriptors
        let overlap = [
            SgDescRaw {
                dma_addr: 0x10_0000,
                byte_len: 8192,
                flags: 0,
            },
            SgDescRaw {
                dma_addr: 0x10_1000,
                byte_len: 4096,
                flags: 0,
            },
        ];
        assert_eq!(
            SgDescSnapshot::capture_once(|i| Some(overlap[i]), 2, 0x10_0000, 0x10_0000, 65_536, 1,),
            Err(DmabufError::Invalid)
        );
        // Unaligned DMA address
        assert_eq!(
            SgDescSnapshot::capture_once(
                |_| Some(SgDescRaw {
                    dma_addr: 0x10_0001,
                    byte_len: 4096,
                    flags: 0,
                }),
                1,
                0x10_0000,
                0x10_0000,
                65_536,
                1,
            ),
            Err(DmabufError::Invalid)
        );
        // BAR escape
        assert_eq!(
            SgDescSnapshot::capture_once(
                |_| Some(SgDescRaw {
                    dma_addr: 0x20_0000,
                    byte_len: 4096,
                    flags: 0,
                }),
                1,
                0x10_0000,
                0x10_0000,
                65_536,
                1,
            ),
            Err(DmabufError::Access)
        );
        // Poisoned BAR base
        assert_eq!(
            SgDescSnapshot::capture_once(
                |_| Some(SgDescRaw {
                    dma_addr: 0x10_0000,
                    byte_len: 4096,
                    flags: 0,
                }),
                1,
                MMIO_POISON_U64,
                0x10_0000,
                65_536,
                1,
            ),
            Err(DmabufError::NoDev)
        );
    }

    #[test]
    fn gds_p2p_isolation_checks_vendor_quarantine_and_int_remap() {
        let gpu = PciBdf::new(0, 1, 0, 0).unwrap();
        let nvme = PciBdf::new(0, 4, 0, 0).unwrap();
        let port = AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK | ACS_REDIRECT_MASK,
            ctrl: ACS_SAFE_DIRECT_P2P_MASK,
        };
        let iommu = AmdViDomainState {
            iommu_present: true,
            passthrough: false,
            dma_remapping: true,
            int_remapping: true,
            fault_quarantined: false,
            same_domain: true,
        };
        let mut reg = QuarantineRegistry::new();

        let req = GdsIsolationRequest {
            src: gpu,
            dst: nvme,
            src_vendor_id: 0x10de,
            dst_vendor_id: 0x144d,
            bar_base: 0x1000_0000,
            bar_len: 0x100_0000,
            path_ports: &[port],
            iommu,
            require_direct_p2p: true,
        };
        assert_eq!(
            validate_gds_p2p_isolation(&req, &reg),
            Ok(P2pRouteDecision::AllowDirectP2p)
        );

        // Missing interrupt remapping blocks direct P2P
        let mut no_ir = req;
        no_ir.iommu.int_remapping = false;
        assert_eq!(
            validate_gds_p2p_isolation(&no_ir, &reg),
            Err(DmabufError::Access)
        );
        no_ir.require_direct_p2p = false;
        assert_eq!(
            validate_gds_p2p_isolation(&no_ir, &reg),
            Ok(P2pRouteDecision::ForceHostBounce)
        );

        // Poisoned vendor ID
        let mut bad_vendor = req;
        bad_vendor.src_vendor_id = PCI_VENDOR_POISON_U16;
        assert_eq!(
            validate_gds_p2p_isolation(&bad_vendor, &reg),
            Err(DmabufError::NoDev)
        );

        // Quarantined endpoint
        reg.quarantine(nvme).unwrap();
        let mut allow_bounce = req;
        allow_bounce.require_direct_p2p = false;
        assert_eq!(
            validate_gds_p2p_isolation(&allow_bounce, &reg),
            Err(DmabufError::Access)
        );
    }

    #[test]
    fn bounded_polling_handles_ready_poison_and_timeout() {
        let mut seq = [0u32, 0, 1].into_iter();
        assert_eq!(
            poll_dma_completion_bounded(|| seq.next().unwrap_or(0), 1, 8),
            DmaPollStatus::Ready(1)
        );

        let mut poison = [0u32, MMIO_POISON_U32, 1].into_iter();
        assert_eq!(
            poll_dma_completion_bounded(|| poison.next().unwrap_or(0), 1, 8),
            DmaPollStatus::Poisoned
        );

        let mut calls = 0u32;
        assert_eq!(
            poll_dma_completion_bounded(
                || {
                    calls += 1;
                    0
                },
                1,
                MAX_DMA_POLL_ITERS.saturating_add(100),
            ),
            DmaPollStatus::TimedOut
        );
        assert_eq!(calls, MAX_DMA_POLL_ITERS);
    }

    #[test]
    fn completion_latch_fault_dominates_complete() {
        let latch = AtomicDmaCompletionLatch::new();
        assert_eq!(latch.state(), DmaCompletionState::Pending);
        assert_eq!(latch.record_complete(), DmaCompletionState::Completed);
        assert_eq!(latch.record_fault(), DmaCompletionState::FaultLatched);
        assert!(latch.is_faulted());
        assert_eq!(latch.record_complete(), DmaCompletionState::FaultLatched);
    }
}
