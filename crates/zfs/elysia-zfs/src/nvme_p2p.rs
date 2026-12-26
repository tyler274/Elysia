//! Direct NVMe <-> GPU `dma-buf` P2P extent planner, CoW TXG commit coordinator,
//! and performance model for `elysia-zfs` (`DAB-755`).
//!
//! Bridges ZFS block/extent metadata with `dmabuf-nvme` (`crates/drivers/dmabuf-nvme`):
//! - Fail-closed PCIe ACS / `AMD-Vi` IOMMU route eligibility checks.
//! - Copy-on-Write (CoW) preserving GPU -> NVMe TXG writes: active and snapshotted
//!   extents are never mutated in place; new extents must be physically disjoint
//!   and belong to a strictly greater TXG.
//! - Inline hardware or GPU-compute checksum verification, with transparent
//!   host-bounce fallback for compressed, encrypted, RAIDZ, unaligned, or
//!   offload-less extents.
//! - Loom-checked atomic pin-vs-TXG-commit fence lifecycle ([`P2pPinTxgCoordinator`]).
//! - Fixed-point (`no_std`, zero-float) P2P vs host-bounce latency and bandwidth model.

use crate::flash_geometry::{
    FlashGeometryError, NVME_LEGACY_LBADS, NvmeNamespaceGeometry, physical_lba_ranges_overlap,
    validate_lba_transfer,
};
use crate::sync_prim::{AtomicU64, Ordering};

/// Required NVMe/GPU P2P DMA alignment unit in bytes (`4 KiB`).
pub const NVME_P2P_PAGE_SIZE: u64 = 4096;

/// Size of a single physical sector in bytes (`512 B`).
pub const NVME_P2P_SECTOR_SIZE: u64 = 512;

/// Maximum extents accepted in a single bounded P2P batch plan.
pub const MAX_P2P_EXTENTS: usize = 64;

/// Bit 63: TXG commit has started; new P2P pins are rejected.
const PIN_COMMITTING_BIT: u64 = 1u64 << 63;

/// Bit 62: P2P drain/fence completion has been signaled exactly once.
const PIN_FENCE_DONE_BIT: u64 = 1u64 << 62;

/// Mask isolating active P2P pin count (bits `0..62`).
const PIN_COUNT_MASK: u64 = !(PIN_COMMITTING_BIT | PIN_FENCE_DONE_BIT);

/// Errors returned by the NVMe <-> GPU P2P extent planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pError {
    /// Offset, LBA, or length is not aligned to [`NVME_P2P_PAGE_SIZE`].
    Unaligned,
    /// Extent length is zero.
    EmptyExtent,
    /// Address or length arithmetic overflowed `u64`.
    Overflow,
    /// Attempted in-place mutation of an active or snapshotted extent.
    SnapshotProtected,
    /// CoW destination TXG is not strictly greater than the source extent TXG.
    InvalidTxgOrder,
    /// CoW destination physical range overlaps the protected source extent.
    CowExtentOverlap,
    /// Inline or GPU checksum verification failed.
    ChecksumMismatch,
    /// Batch exceeded [`MAX_P2P_EXTENTS`].
    BatchTooLarge,
}

/// Direction of a direct NVMe <-> GPU `dma-buf` transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pDirection {
    /// Read from NVMe storage directly into GPU VRAM.
    NvmeToGpu,
    /// Write from GPU VRAM directly to NVMe storage.
    GpuToNvme,
}

/// Checksum verification path selected for a direct P2P transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumMode {
    /// Verified inline by NVMe/IOMMU hardware offload.
    InlineHardware,
    /// Verified by a GPU compute shader prior to commit or consumption.
    GpuCompute,
    /// Verified on the host CPU over the bounce buffer.
    HostBounce,
}

/// Reason why a transfer falls back transparently to a host bounce buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BounceReason {
    /// Extent uses ZFS compression (LZ4, ZSTD, ZLE, deflate).
    Compressed,
    /// Extent uses native ZFS encryption (`AES-256-GCM`).
    Encrypted,
    /// Extent requires RAIDZ parity reconstruction or stripe generation.
    Raidz,
    /// PCIe ACS redirect or missing `DT` bit forces detour via host RAM.
    AcsOrIommuBounce,
    /// Missing both inline hardware and GPU checksum offload.
    MissingChecksumOffload,
}

/// Pure-data snapshot of PCIe ACS and `AMD-Vi` IOMMU route eligibility.
///
/// Mirrors `dmabuf-nvme`'s fail-closed `evaluate_p2p_route` contract without
/// introducing a cross-workspace Cargo dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pRouteInput {
    /// Whether `AMD-Vi` hardware IOMMU is present.
    pub iommu_present: bool,
    /// Whether `iommu.passthrough=1` bypasses translation (must fail closed).
    pub passthrough: bool,
    /// Whether DMA remapping page tables are enforced.
    pub dma_remapping: bool,
    /// Whether either endpoint is quarantined after an `IO_PAGE_FAULT`.
    pub fault_quarantined: bool,
    /// Whether every switch/root port has `PCI_ACS_SV | PCI_ACS_TB` enabled.
    pub acs_sv_tb_ok: bool,
    /// Whether every switch/root port has `PCI_ACS_SV | PCI_ACS_TB | PCI_ACS_DT`.
    pub acs_direct_ok: bool,
    /// Whether GPU and NVMe reside inside the same trusted isolation domain.
    pub same_domain: bool,
}

/// Routing decision produced by the fail-closed P2P planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pPlanOutcome {
    /// Direct NVMe <-> GPU P2P DMA with explicit checksum verification mode.
    DirectP2p {
        /// Checksum verification engine enforcing end-to-end integrity.
        checksum_mode: ChecksumMode,
    },
    /// Transparent host-memory bounce path preserving correctness and isolation.
    HostBounce {
        /// Policy or transform reason forcing host bounce.
        reason: BounceReason,
    },
    /// Hard-denied by ACS / `AMD-Vi` quarantine or passthrough policy.
    QuarantineDenied,
}

/// ZFS extent attributes governing P2P eligibility and CoW protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentFlags {
    /// Block is compressed on disk.
    pub compressed: bool,
    /// Block is encrypted on disk.
    pub encrypted: bool,
    /// Block belongs to a RAIDZ parity vdev stripe.
    pub raidz_parity: bool,
    /// Block is referenced by at least one ZFS snapshot.
    pub snapshotted: bool,
    /// Block belongs to the currently mounted active root block pointer tree.
    pub active_root: bool,
    /// Path supports inline hardware checksum offload.
    pub inline_csum_capable: bool,
    /// GPU endpoint supports compute-shader checksum verification.
    pub gpu_csum_capable: bool,
}

/// Physical and logical description of a ZFS extent targeted by P2P I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pExtent {
    /// Logical byte offset inside the dataset/zvol.
    pub logical_offset: u64,
    /// Starting physical LBA (in 512-byte sectors) on `vdev_id`.
    pub physical_lba: u64,
    /// Transfer length in bytes (must be non-zero and 4 KiB-aligned).
    pub len_bytes: u64,
    /// Physical vdev identifier.
    pub vdev_id: u32,
    /// Transaction group in which this extent was born.
    pub txg_born: u64,
    /// Active reference count (clones, snapshots, or pinned readers).
    pub refcount: u32,
    /// Expected checksum digest tag (truncated/folded for descriptor planning).
    pub checksum: u64,
    /// Transform, protection, and offload flags.
    pub flags: ExtentFlags,
}

impl P2pExtent {
    /// Validates non-zero length, 4 KiB alignment, and overflow-free bounds using the
    /// legacy 512-byte sector size (`lbads = 9`).
    pub const fn validate_bounds(&self) -> Result<(), P2pError> {
        self.validate_bounds_with_geometry(NvmeNamespaceGeometry::LEGACY_512)
    }

    /// Validates non-zero length, 4 KiB and namespace `lbads` alignment, and overflow-free
    /// LBA/offset bounds for `geom`.
    pub const fn validate_bounds_with_geometry(
        &self,
        geom: NvmeNamespaceGeometry,
    ) -> Result<(), P2pError> {
        if self.len_bytes == 0 {
            return Err(P2pError::EmptyExtent);
        }
        if !self.logical_offset.is_multiple_of(NVME_P2P_PAGE_SIZE)
            || !self.len_bytes.is_multiple_of(NVME_P2P_PAGE_SIZE)
        {
            return Err(P2pError::Unaligned);
        }
        if self.logical_offset.checked_add(self.len_bytes).is_none() {
            return Err(P2pError::Overflow);
        }
        match validate_lba_transfer(self.physical_lba, self.len_bytes, geom.lbads) {
            Ok(_) => Ok(()),
            Err(FlashGeometryError::EmptyLength) => Err(P2pError::EmptyExtent),
            Err(
                FlashGeometryError::InvalidLbads(_)
                | FlashGeometryError::InvalidAshift(_)
                | FlashGeometryError::InvalidBlockSize(_)
                | FlashGeometryError::UnalignedToLba { .. },
            ) => Err(P2pError::Unaligned),
            Err(FlashGeometryError::Overflow) => Err(P2pError::Overflow),
        }
    }

    /// Returns `true` if in-place mutation of this extent is forbidden.
    #[must_use]
    pub const fn is_cow_protected(&self) -> bool {
        self.flags.snapshotted || self.flags.active_root || self.refcount > 0
    }

    /// Returns the first transform reason forcing a transparent host bounce, if any.
    #[must_use]
    pub const fn transform_bounce_reason(&self) -> Option<BounceReason> {
        if self.flags.compressed {
            Some(BounceReason::Compressed)
        } else if self.flags.encrypted {
            Some(BounceReason::Encrypted)
        } else if self.flags.raidz_parity {
            Some(BounceReason::Raidz)
        } else {
            None
        }
    }
}

/// Checks whether two physical LBA ranges on the same vdev overlap using 512-byte sectors.
#[must_use]
pub const fn physical_ranges_overlap(
    lba_a: u64,
    len_bytes_a: u64,
    lba_b: u64,
    len_bytes_b: u64,
) -> bool {
    physical_lba_ranges_overlap(lba_a, len_bytes_a, lba_b, len_bytes_b, NVME_LEGACY_LBADS)
}

/// Checks whether two physical LBA ranges on the same vdev overlap using dynamic `lbads`.
#[must_use]
pub const fn physical_ranges_overlap_with_lbads(
    lba_a: u64,
    len_bytes_a: u64,
    lba_b: u64,
    len_bytes_b: u64,
    lbads: u8,
) -> bool {
    physical_lba_ranges_overlap(lba_a, len_bytes_a, lba_b, len_bytes_b, lbads)
}

/// Fail-closed PCIe ACS / `AMD-Vi` eligibility evaluator.
#[must_use]
pub const fn evaluate_p2p_route_eligibility(route: P2pRouteInput) -> P2pPlanOutcome {
    if !route.iommu_present || route.passthrough || !route.dma_remapping || route.fault_quarantined
    {
        return P2pPlanOutcome::QuarantineDenied;
    }
    if !route.acs_sv_tb_ok {
        if !route.same_domain {
            return P2pPlanOutcome::QuarantineDenied;
        }
        return P2pPlanOutcome::HostBounce {
            reason: BounceReason::AcsOrIommuBounce,
        };
    }
    if !route.acs_direct_ok {
        return if route.same_domain {
            P2pPlanOutcome::HostBounce {
                reason: BounceReason::AcsOrIommuBounce,
            }
        } else {
            P2pPlanOutcome::QuarantineDenied
        };
    }
    P2pPlanOutcome::DirectP2p {
        checksum_mode: ChecksumMode::InlineHardware,
    }
}

/// Plans a direct NVMe <-> GPU `dma-buf` P2P operation for `extent` using the
/// legacy 512-byte sector size (`lbads = 9`).
///
/// Enforces bounds checking, fail-closed ACS/IOMMU gating, CoW protection on
/// `GpuToNvme` writes, transparent host-bounce fallback for compressed /
/// encrypted / RAIDZ extents, and explicit checksum offload selection.
pub const fn plan_extent_io(
    extent: &P2pExtent,
    dir: P2pDirection,
    route: P2pRouteInput,
) -> Result<P2pPlanOutcome, P2pError> {
    plan_extent_io_with_geometry(extent, dir, route, NvmeNamespaceGeometry::LEGACY_512)
}

/// Plans a direct NVMe <-> GPU `dma-buf` P2P operation for `extent` using explicit
/// namespace geometry (`lbads` / `NPWG`).
pub const fn plan_extent_io_with_geometry(
    extent: &P2pExtent,
    dir: P2pDirection,
    route: P2pRouteInput,
    geom: NvmeNamespaceGeometry,
) -> Result<P2pPlanOutcome, P2pError> {
    if let Err(e) = extent.validate_bounds_with_geometry(geom) {
        return Err(e);
    }
    if matches!(dir, P2pDirection::GpuToNvme) && extent.is_cow_protected() {
        return Err(P2pError::SnapshotProtected);
    }
    match evaluate_p2p_route_eligibility(route) {
        P2pPlanOutcome::QuarantineDenied => return Ok(P2pPlanOutcome::QuarantineDenied),
        P2pPlanOutcome::HostBounce { reason } => return Ok(P2pPlanOutcome::HostBounce { reason }),
        P2pPlanOutcome::DirectP2p { .. } => {}
    }
    if let Some(reason) = extent.transform_bounce_reason() {
        return Ok(P2pPlanOutcome::HostBounce { reason });
    }
    if extent.flags.inline_csum_capable {
        Ok(P2pPlanOutcome::DirectP2p {
            checksum_mode: ChecksumMode::InlineHardware,
        })
    } else if extent.flags.gpu_csum_capable {
        Ok(P2pPlanOutcome::DirectP2p {
            checksum_mode: ChecksumMode::GpuCompute,
        })
    } else {
        Ok(P2pPlanOutcome::HostBounce {
            reason: BounceReason::MissingChecksumOffload,
        })
    }
}

/// Validated Copy-on-Write GPU -> NVMe TXG write plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowWritePlan {
    /// Original protected physical LBA (never written).
    pub old_lba: u64,
    /// Newly allocated disjoint physical LBA.
    pub new_lba: u64,
    /// Transfer length in bytes.
    pub len_bytes: u64,
    /// Target TXG (strictly greater than `active.txg_born`).
    pub new_txg: u64,
    /// Selected route and checksum mode.
    pub route: P2pPlanOutcome,
    /// Checksum tag carried into the new block pointer on TXG commit.
    pub checksum: u64,
}

/// Plans a CoW-preserving GPU -> NVMe write without mutating `active` in place,
/// using the legacy 512-byte sector size (`lbads = 9`).
///
/// Always requires `new_txg > active.txg_born` and a physically non-overlapping
/// destination LBA range `[new_lba, new_lba + len_bytes / 512)`.
pub const fn plan_cow_write_txg(
    active: &P2pExtent,
    new_lba: u64,
    new_txg: u64,
    payload_csum: u64,
    route: P2pRouteInput,
) -> Result<CowWritePlan, P2pError> {
    plan_cow_write_txg_with_geometry(
        active,
        new_lba,
        new_txg,
        payload_csum,
        route,
        NvmeNamespaceGeometry::LEGACY_512,
    )
}

/// Plans a CoW-preserving GPU -> NVMe write without mutating `active` in place,
/// using explicit namespace geometry (`lbads` / `NPWG`).
pub const fn plan_cow_write_txg_with_geometry(
    active: &P2pExtent,
    new_lba: u64,
    new_txg: u64,
    payload_csum: u64,
    route: P2pRouteInput,
    geom: NvmeNamespaceGeometry,
) -> Result<CowWritePlan, P2pError> {
    if let Err(e) = active.validate_bounds_with_geometry(geom) {
        return Err(e);
    }
    if new_txg <= active.txg_born {
        return Err(P2pError::InvalidTxgOrder);
    }
    if let Err(e) = validate_lba_transfer(new_lba, active.len_bytes, geom.lbads) {
        return match e {
            FlashGeometryError::Overflow => Err(P2pError::Overflow),
            FlashGeometryError::EmptyLength => Err(P2pError::EmptyExtent),
            _ => Err(P2pError::Unaligned),
        };
    }
    if physical_lba_ranges_overlap(
        active.physical_lba,
        active.len_bytes,
        new_lba,
        active.len_bytes,
        geom.lbads,
    ) {
        return Err(P2pError::CowExtentOverlap);
    }
    let candidate = P2pExtent {
        logical_offset: active.logical_offset,
        physical_lba: new_lba,
        len_bytes: active.len_bytes,
        vdev_id: active.vdev_id,
        txg_born: new_txg,
        refcount: 0,
        checksum: payload_csum,
        flags: ExtentFlags {
            compressed: active.flags.compressed,
            encrypted: active.flags.encrypted,
            raidz_parity: active.flags.raidz_parity,
            snapshotted: false,
            active_root: false,
            inline_csum_capable: active.flags.inline_csum_capable,
            gpu_csum_capable: active.flags.gpu_csum_capable,
        },
    };
    let chosen =
        match plan_extent_io_with_geometry(&candidate, P2pDirection::GpuToNvme, route, geom) {
            Ok(o) => o,
            Err(e) => return Err(e),
        };
    Ok(CowWritePlan {
        old_lba: active.physical_lba,
        new_lba,
        len_bytes: active.len_bytes,
        new_txg,
        route: chosen,
        checksum: payload_csum,
    })
}

/// Fail-closed checksum verification gate for inline, GPU, or host-bounce paths.
pub const fn verify_p2p_checksum(
    expected: u64,
    observed: u64,
    _mode: ChecksumMode,
) -> Result<(), P2pError> {
    if expected == observed {
        Ok(())
    } else {
        Err(P2pError::ChecksumMismatch)
    }
}

/// Token proving a live P2P pin is held against [`P2pPinTxgCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pPinToken {
    /// Target TXG epoch associated with the pinned operation.
    pub txg: u64,
}

/// Lock-free atomic coordinator gating P2P DMA pins against TXG commit fences.
///
/// Guarantees via `Acquire`/`Release`/`AcqRel` ordering (exhaustively checked
/// under Loom DPOR):
/// - Once [`begin_txg_commit`](Self::begin_txg_commit) runs, no new P2P pin can
///   be acquired.
/// - Exactly **one** caller observes the drain-complete signal (`true`) when
///   active pins reach zero under commit.
#[derive(Debug)]
pub struct P2pPinTxgCoordinator {
    state: AtomicU64,
    txg: u64,
}

impl P2pPinTxgCoordinator {
    /// Creates a new open coordinator for `txg` with zero active pins.
    #[must_use]
    pub fn new(txg: u64) -> Self {
        Self {
            state: AtomicU64::new(0),
            txg,
        }
    }

    /// Attempts to pin this extent for an in-flight P2P transfer.
    /// Returns `None` once TXG commit has started.
    pub fn try_acquire_pin(&self) -> Option<P2pPinToken> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (PIN_COMMITTING_BIT | PIN_FENCE_DONE_BIT)) != 0 {
                return None;
            }
            let count = cur & PIN_COUNT_MASK;
            if count == PIN_COUNT_MASK {
                return None;
            }
            match self.state.compare_exchange_weak(
                cur,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(P2pPinToken { txg: self.txg }),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases a previously acquired [`P2pPinToken`].
    ///
    /// Returns `true` for **exactly one** caller when `PIN_COMMITTING_BIT` is
    /// already set and this drop transitions active pins `1 -> 0` (safe to flip
    /// the uberblock / complete the TXG commit fence).
    pub fn release_pin(&self, _tok: P2pPinToken) -> bool {
        let prev = self.state.fetch_sub(1, Ordering::AcqRel);
        let prev_count = prev & PIN_COUNT_MASK;
        if (prev & PIN_COMMITTING_BIT) != 0 && prev_count == 1 {
            let fence_prev = self.state.fetch_or(PIN_FENCE_DONE_BIT, Ordering::AcqRel);
            return (fence_prev & PIN_FENCE_DONE_BIT) == 0;
        }
        false
    }

    /// Marks the start of TXG commit, permanently rejecting new P2P pins.
    ///
    /// Returns `true` for **exactly one** caller if active pins were already
    /// zero so the TXG fence can complete immediately.
    pub fn begin_txg_commit(&self) -> bool {
        let prev = self.state.fetch_or(PIN_COMMITTING_BIT, Ordering::AcqRel);
        if (prev & PIN_COMMITTING_BIT) == 0 && (prev & PIN_COUNT_MASK) == 0 {
            let fence_prev = self.state.fetch_or(PIN_FENCE_DONE_BIT, Ordering::AcqRel);
            return (fence_prev & PIN_FENCE_DONE_BIT) == 0;
        }
        false
    }

    /// Returns whether the drain-complete fence has been signaled.
    #[must_use]
    pub fn is_fence_done(&self) -> bool {
        (self.state.load(Ordering::Acquire) & PIN_FENCE_DONE_BIT) != 0
    }

    /// Returns the number of currently held P2P pins.
    #[must_use]
    pub fn pin_count(&self) -> u64 {
        self.state.load(Ordering::Acquire) & PIN_COUNT_MASK
    }

    /// Returns whether TXG commit has started.
    #[must_use]
    pub fn is_committing(&self) -> bool {
        (self.state.load(Ordering::Acquire) & PIN_COMMITTING_BIT) != 0
    }
}

/// Parameters for the fixed-point P2P vs host-bounce performance model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pPerfParams {
    /// Payload size in bytes (must be non-zero).
    pub bytes: u64,
    /// Link bandwidth in MiB/s (e.g. PCIe Gen4 x4 ~7877, Gen5 x4 ~15754).
    pub pcie_bw_mib_s: u64,
    /// Host DRAM copy bandwidth in MiB/s.
    pub dram_bw_mib_s: u64,
    /// Fixed NVMe submission + completion latency in nanoseconds.
    pub nvme_base_latency_ns: u64,
    /// Additional P2P doorbell/IOMMU setup overhead in nanoseconds.
    pub p2p_setup_ns: u64,
    /// Host bounce interrupt + double-buffer scheduling overhead in nanoseconds.
    pub bounce_overhead_ns: u64,
}

/// Estimated latency, effective bandwidth, and CPU copy traffic comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pPerfEstimate {
    /// Estimated direct P2P latency in nanoseconds.
    pub p2p_latency_ns: u64,
    /// Estimated host-bounce latency in nanoseconds.
    pub bounce_latency_ns: u64,
    /// Effective direct P2P throughput in MiB/s.
    pub p2p_bandwidth_mib_s: u64,
    /// Effective host-bounce throughput in MiB/s.
    pub bounce_bandwidth_mib_s: u64,
    /// Bytes copied through host CPU/DRAM on the direct P2P path (always `0`).
    pub p2p_cpu_bytes_copied: u64,
    /// Bytes copied through host CPU/DRAM on the bounce path (`2 * bytes`).
    pub bounce_cpu_bytes_copied: u64,
    /// Speedup ratio scaled by `100` (`150` = `1.50x`).
    pub speedup_x100: u64,
}

/// Computes an overflow-safe integer comparison of direct P2P vs host-bounce.
#[must_use]
pub const fn estimate_transfer_perf(p: P2pPerfParams) -> P2pPerfEstimate {
    let pcie_bw = if p.pcie_bw_mib_s == 0 {
        1
    } else {
        p.pcie_bw_mib_s
    };
    let dram_bw = if p.dram_bw_mib_s == 0 {
        1
    } else {
        p.dram_bw_mib_s
    };
    // Approximate ns = bytes * 10^9 / (bw_mib_s * 1_048_576) using saturating u128 math.
    let bytes_u128 = p.bytes as u128;
    let ns_scale = 1_000_000_000u128;
    let mib = 1_048_576u128;
    let pcie_ns = (bytes_u128 * ns_scale) / ((pcie_bw as u128) * mib);
    let dram_copy_ns = (bytes_u128 * 2u128 * ns_scale) / ((dram_bw as u128) * mib);

    let p2p_lat = p
        .nvme_base_latency_ns
        .saturating_add(p.p2p_setup_ns)
        .saturating_add(pcie_ns as u64);
    let bounce_lat = p
        .nvme_base_latency_ns
        .saturating_add(p.bounce_overhead_ns)
        .saturating_add(pcie_ns as u64)
        .saturating_add(dram_copy_ns as u64);

    let p2p_bw = if p2p_lat == 0 {
        0
    } else {
        ((bytes_u128 * ns_scale) / ((p2p_lat as u128) * mib)) as u64
    };
    let bounce_bw = if bounce_lat == 0 {
        0
    } else {
        ((bytes_u128 * ns_scale) / ((bounce_lat as u128) * mib)) as u64
    };
    let speedup_x100 = if p2p_lat == 0 {
        100
    } else {
        (((bounce_lat as u128) * 100u128) / (p2p_lat as u128)) as u64
    };

    P2pPerfEstimate {
        p2p_latency_ns: p2p_lat,
        bounce_latency_ns: bounce_lat,
        p2p_bandwidth_mib_s: p2p_bw,
        bounce_bandwidth_mib_s: bounce_bw,
        p2p_cpu_bytes_copied: 0,
        bounce_cpu_bytes_copied: p.bytes.saturating_mul(2),
        speedup_x100,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn clean_route() -> P2pRouteInput {
        P2pRouteInput {
            iommu_present: true,
            passthrough: false,
            dma_remapping: true,
            fault_quarantined: false,
            acs_sv_tb_ok: true,
            acs_direct_ok: true,
            same_domain: true,
        }
    }

    fn plain_extent(snapshotted: bool) -> P2pExtent {
        P2pExtent {
            logical_offset: 0,
            physical_lba: 1024,
            len_bytes: 64 * 1024,
            vdev_id: 0,
            txg_born: 10,
            refcount: u32::from(snapshotted),
            checksum: 0x1234_5678_9abc_def0,
            flags: ExtentFlags {
                compressed: false,
                encrypted: false,
                raidz_parity: false,
                snapshotted,
                active_root: false,
                inline_csum_capable: true,
                gpu_csum_capable: true,
            },
        }
    }

    #[test]
    fn route_eligibility_and_transform_bounce_fallback() {
        let mut r = clean_route();
        let e = plain_extent(false);
        assert_eq!(
            plan_extent_io(&e, P2pDirection::NvmeToGpu, r),
            Ok(P2pPlanOutcome::DirectP2p {
                checksum_mode: ChecksumMode::InlineHardware,
            })
        );

        // Passthrough fails closed.
        r.passthrough = true;
        assert_eq!(
            plan_extent_io(&e, P2pDirection::NvmeToGpu, r),
            Ok(P2pPlanOutcome::QuarantineDenied)
        );
        r.passthrough = false;

        // Fault quarantine fails closed.
        r.fault_quarantined = true;
        assert_eq!(
            plan_extent_io(&e, P2pDirection::NvmeToGpu, r),
            Ok(P2pPlanOutcome::QuarantineDenied)
        );
        r.fault_quarantined = false;

        // Compressed / encrypted / RAIDZ bounce transparently.
        for (c, enc, rz, expected) in [
            (true, false, false, BounceReason::Compressed),
            (false, true, false, BounceReason::Encrypted),
            (false, false, true, BounceReason::Raidz),
        ] {
            let mut ex = e;
            ex.flags.compressed = c;
            ex.flags.encrypted = enc;
            ex.flags.raidz_parity = rz;
            assert_eq!(
                plan_extent_io(&ex, P2pDirection::NvmeToGpu, r),
                Ok(P2pPlanOutcome::HostBounce { reason: expected })
            );
        }

        // GPU compute checksum fallback when inline offload is absent.
        let mut gpu_csum = e;
        gpu_csum.flags.inline_csum_capable = false;
        assert_eq!(
            plan_extent_io(&gpu_csum, P2pDirection::NvmeToGpu, r),
            Ok(P2pPlanOutcome::DirectP2p {
                checksum_mode: ChecksumMode::GpuCompute,
            })
        );
        gpu_csum.flags.gpu_csum_capable = false;
        assert_eq!(
            plan_extent_io(&gpu_csum, P2pDirection::NvmeToGpu, r),
            Ok(P2pPlanOutcome::HostBounce {
                reason: BounceReason::MissingChecksumOffload,
            })
        );
    }

    #[test]
    fn cow_write_blocks_inplace_snapshot_and_overlap() {
        let r = clean_route();
        let snap = plain_extent(true);

        // Direct in-place write to a snapshotted extent is rejected.
        assert_eq!(
            plan_extent_io(&snap, P2pDirection::GpuToNvme, r),
            Err(P2pError::SnapshotProtected)
        );

        // CoW write with stale TXG or overlapping LBA is rejected.
        assert_eq!(
            plan_cow_write_txg(&snap, 4096, 10, 0xaaaa, r),
            Err(P2pError::InvalidTxgOrder)
        );
        assert_eq!(
            plan_cow_write_txg(&snap, 1024 + 64, 11, 0xaaaa, r),
            Err(P2pError::CowExtentOverlap)
        );

        // Disjoint LBA and strictly newer TXG succeeds.
        let plan = plan_cow_write_txg(&snap, 8192, 11, 0xbbbb, r).expect("valid cow plan");
        assert_eq!(plan.old_lba, 1024);
        assert_eq!(plan.new_lba, 8192);
        assert_eq!(plan.new_txg, 11);
        assert_eq!(
            verify_p2p_checksum(plan.checksum, 0xbbbb, ChecksumMode::InlineHardware),
            Ok(())
        );
        assert_eq!(
            verify_p2p_checksum(plan.checksum, 0xcccc, ChecksumMode::InlineHardware),
            Err(P2pError::ChecksumMismatch)
        );
    }

    #[test]
    fn pin_fence_and_perf_model() {
        let coord = P2pPinTxgCoordinator::new(42);
        let tok = coord.try_acquire_pin().expect("pin open");
        assert_eq!(coord.pin_count(), 1);
        assert!(!coord.begin_txg_commit());
        assert!(coord.is_committing());
        assert!(coord.try_acquire_pin().is_none());
        assert!(coord.release_pin(tok));
        assert!(coord.is_fence_done());

        let perf = estimate_transfer_perf(P2pPerfParams {
            bytes: 16 * 1024 * 1024,
            pcie_bw_mib_s: 12_000,
            dram_bw_mib_s: 40_000,
            nvme_base_latency_ns: 15_000,
            p2p_setup_ns: 2_000,
            bounce_overhead_ns: 12_000,
        });
        assert_eq!(perf.p2p_cpu_bytes_copied, 0);
        assert_eq!(perf.bounce_cpu_bytes_copied, 32 * 1024 * 1024);
        assert!(perf.p2p_latency_ns < perf.bounce_latency_ns);
        assert!(perf.p2p_bandwidth_mib_s > perf.bounce_bandwidth_mib_s);
        assert!(perf.speedup_x100 > 100);
    }

    #[test]
    fn dynamic_lba_geometry_validates_and_detects_cow_overlap() {
        let r = clean_route();
        let g4k = NvmeNamespaceGeometry::NATIVE_4K;
        let g16k = NvmeNamespaceGeometry::new(14, 1).unwrap();
        let snap = plain_extent(true); // 64 KiB = 16 * 4 KiB LBAs = 4 * 16 KiB LBAs.

        // At 4 KiB LBAs, old range is [1024, 1040). LBA 1039 overlaps; 1040 is disjoint.
        assert_eq!(
            plan_cow_write_txg_with_geometry(&snap, 1039, 11, 0xaaaa, r, g4k),
            Err(P2pError::CowExtentOverlap)
        );
        let plan = plan_cow_write_txg_with_geometry(&snap, 1040, 11, 0xbbbb, r, g4k).unwrap();
        assert_eq!(plan.new_lba, 1040);

        // At 16 KiB LBAs, 64 KiB is aligned; a 4 KiB extent must be rejected as Unaligned.
        let mut small = plain_extent(false);
        small.len_bytes = 4096;
        assert_eq!(
            plan_extent_io_with_geometry(&small, P2pDirection::NvmeToGpu, r, g16k),
            Err(P2pError::Unaligned)
        );
        assert!(
            plan_extent_io_with_geometry(&plain_extent(false), P2pDirection::NvmeToGpu, r, g16k)
                .is_ok()
        );
        assert!(physical_ranges_overlap_with_lbads(10, 8192, 11, 4096, 12));
        assert!(!physical_ranges_overlap_with_lbads(10, 4096, 11, 4096, 12));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`kani::assume` proof of extent alignment, overflow safety, and
    /// CoW non-overlap invariants across symbolic inputs.
    #[kani::proof]
    fn kani_nvme_p2p_cow_non_overlap_and_alignment() {
        let old_lba: u64 = kani::any();
        let new_lba: u64 = kani::any();
        let pages: u16 = kani::any();
        let len_bytes = u64::from(pages) * NVME_P2P_PAGE_SIZE;
        let txg_born: u64 = kani::any();
        let new_txg: u64 = kani::any();
        let compressed: bool = kani::any();
        let encrypted: bool = kani::any();
        let raidz_parity: bool = kani::any();
        let passthrough: bool = kani::any();
        let fault_quarantined: bool = kani::any();

        let ext = P2pExtent {
            logical_offset: 0,
            physical_lba: old_lba,
            len_bytes,
            vdev_id: 0,
            txg_born,
            refcount: 1,
            checksum: 0x55aa,
            flags: ExtentFlags {
                compressed,
                encrypted,
                raidz_parity,
                snapshotted: true,
                active_root: false,
                inline_csum_capable: true,
                gpu_csum_capable: true,
            },
        };
        let route = P2pRouteInput {
            iommu_present: true,
            passthrough,
            dma_remapping: true,
            fault_quarantined,
            acs_sv_tb_ok: true,
            acs_direct_ok: true,
            same_domain: true,
        };

        // Direct in-place write to a snapshotted extent is never permitted.
        if ext.validate_bounds().is_ok() {
            assert!(plan_extent_io(&ext, P2pDirection::GpuToNvme, route).is_err());
        }

        // Any accepted CoW write plan guarantees alignment, TXG ordering, non-overlap,
        // fail-closed quarantine, and bounce fallback for transformed extents.
        if let Ok(plan) = plan_cow_write_txg(&ext, new_lba, new_txg, 0x55aa, route) {
            assert!(len_bytes > 0 && len_bytes % NVME_P2P_PAGE_SIZE == 0);
            assert!(new_txg > txg_born);
            assert!(!physical_ranges_overlap(
                old_lba, len_bytes, new_lba, len_bytes
            ));
            if passthrough || fault_quarantined {
                assert!(matches!(plan.route, P2pPlanOutcome::QuarantineDenied));
            } else if compressed || encrypted || raidz_parity {
                assert!(matches!(plan.route, P2pPlanOutcome::HostBounce { .. }));
            } else {
                assert!(matches!(plan.route, P2pPlanOutcome::DirectP2p { .. }));
            }
        }
    }

    /// Zero-`kani::assume` proof of non-vacuity and fail-closed route gating.
    #[kani::proof]
    fn kani_nvme_p2p_route_fail_closed() {
        let iommu_present: bool = kani::any();
        let passthrough: bool = kani::any();
        let dma_remapping: bool = kani::any();
        let fault_quarantined: bool = kani::any();
        let acs_sv_tb_ok: bool = kani::any();
        let acs_direct_ok: bool = kani::any();
        let same_domain: bool = kani::any();

        let route = P2pRouteInput {
            iommu_present,
            passthrough,
            dma_remapping,
            fault_quarantined,
            acs_sv_tb_ok,
            acs_direct_ok,
            same_domain,
        };
        let out = evaluate_p2p_route_eligibility(route);
        if !iommu_present || passthrough || !dma_remapping || fault_quarantined {
            assert!(matches!(out, P2pPlanOutcome::QuarantineDenied));
        }
        if matches!(out, P2pPlanOutcome::DirectP2p { .. }) {
            assert!(iommu_present && !passthrough && dma_remapping && !fault_quarantined);
            assert!(acs_sv_tb_ok && acs_direct_ok);
        }
    }
}
