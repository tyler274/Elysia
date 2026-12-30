//! Bridge between `dmabuf-nvme` (`io_uring` `REQ_DMABUF` / ACS / `AMD-Vi`) and
//! `elysia-zfs` direct NVMe <-> GPU P2P extents (`DAB-755`).
//!
//! Enforces:
//! - Fail-closed PCIe ACS / `AMD-Vi` quarantine checks via [`evaluate_p2p_route`].
//! - CoW protection rejecting writes to snapshotted extents (`DmabufError::Perm`).
//! - Transparent host-bounce routing for compressed, encrypted, RAIDZ, or
//!   checksum-offload-less extents.
//! - Guaranteed DMA reference release on checksum mismatch.
//! - Loom-checked atomic pin-vs-TXG-commit fence ([`ZfsP2pFence`]).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::acs_iommu::{
    AcsPortState, AmdViDomainState, P2pRouteDecision, PciBdf, evaluate_p2p_route,
};
use crate::p2p_fsm::{AtomicMapRef, DmaBufIoCtx, ReqDmabufToken};
use crate::uapi::{DmabufError, NVME_CTRL_PAGE_SIZE};

/// ZFS extent descriptor consumed by the `dmabuf-nvme` P2P bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsExtentSpec {
    /// Logical byte offset within the dataset or zvol (4 KiB-aligned).
    pub logical_offset: u64,
    /// Physical starting LBA in 512-byte sectors.
    pub physical_lba: u64,
    /// Extent length in bytes (non-zero, 4 KiB-aligned).
    pub len_bytes: u64,
    /// Transaction group that allocated this extent.
    pub txg_born: u64,
    /// Extent payload is compressed.
    pub compressed: bool,
    /// Extent payload is encrypted.
    pub encrypted: bool,
    /// Extent resides on a RAIDZ parity stripe.
    pub raidz_parity: bool,
    /// Extent is referenced by a snapshot (must not be written in place).
    pub snapshotted: bool,
    /// Path provides inline hardware checksum verification.
    pub inline_csum_capable: bool,
    /// GPU endpoint provides compute-shader checksum verification.
    pub gpu_csum_capable: bool,
    /// Expected checksum digest tag.
    pub checksum: u64,
}

impl ZfsExtentSpec {
    /// Validates alignment and overflow-free bounds.
    pub const fn validate_bounds(&self) -> Result<(), DmabufError> {
        if self.len_bytes == 0
            || !self.logical_offset.is_multiple_of(NVME_CTRL_PAGE_SIZE)
            || !self.len_bytes.is_multiple_of(NVME_CTRL_PAGE_SIZE)
        {
            return Err(DmabufError::Invalid);
        }
        let sectors = self.len_bytes / 512;
        if self.logical_offset.checked_add(self.len_bytes).is_none()
            || self.physical_lba.checked_add(sectors).is_none()
        {
            return Err(DmabufError::Overflow);
        }
        Ok(())
    }

    /// Returns `true` if a transform or missing checksum offload forces host bounce.
    #[must_use]
    pub const fn requires_host_bounce(&self) -> bool {
        self.compressed
            || self.encrypted
            || self.raidz_parity
            || (!self.inline_csum_capable && !self.gpu_csum_capable)
    }
}

/// Bridge routing decision combining ACS/`AMD-Vi` policy and ZFS extent flags.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZfsBridgeRoute {
    /// Direct GPU <-> NVMe P2P DMA with active checksum verification.
    DirectP2p = 0,
    /// Transparent host bounce buffer required for correctness or isolation.
    HostBounce = 1,
    /// Hard-denied by ACS/`AMD-Vi` quarantine or passthrough policy.
    QuarantineDenied = 2,
}

/// Active P2P transfer ticket pairing a `REQ_DMABUF` reference with ZFS metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsBridgeTicket {
    /// Underlying `dmabuf-nvme` request reference token.
    pub req_token: ReqDmabufToken,
    /// Selected transfer path.
    pub route: ZfsBridgeRoute,
    /// Source extent TXG.
    pub txg_born: u64,
    /// Target physical LBA.
    pub physical_lba: u64,
    /// Length in bytes.
    pub len_bytes: u64,
    /// Expected checksum tag.
    pub checksum: u64,
}

/// Stateless bridge connecting `dmabuf-nvme` and `elysia-zfs` extent policies.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZfsP2pBridge;

impl ZfsP2pBridge {
    /// Computes the combined ACS / `AMD-Vi` + ZFS extent route decision.
    #[must_use]
    pub const fn plan_route(
        src: PciBdf,
        dst: PciBdf,
        path_ports: &[AcsPortState],
        iommu: AmdViDomainState,
        extent: &ZfsExtentSpec,
    ) -> ZfsBridgeRoute {
        match evaluate_p2p_route(src, dst, path_ports, iommu) {
            P2pRouteDecision::QuarantineDenied => ZfsBridgeRoute::QuarantineDenied,
            P2pRouteDecision::ForceHostBounce => ZfsBridgeRoute::HostBounce,
            P2pRouteDecision::AllowDirectP2p => {
                if extent.requires_host_bounce() {
                    ZfsBridgeRoute::HostBounce
                } else {
                    ZfsBridgeRoute::DirectP2p
                }
            }
        }
    }

    /// Acquires a `REQ_DMABUF` transfer ticket for a validated ZFS extent.
    ///
    /// - Rejects `QuarantineDenied` routes with [`DmabufError::Access`].
    /// - Rejects writes (`is_write == true`) to snapshotted extents with
    ///   [`DmabufError::Perm`].
    /// - Rejects unaligned/empty/overflowing extents before touching `ctx`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_zfs_p2p(
        ctx: &mut DmaBufIoCtx,
        ctx_id: usize,
        import_flags: u32,
        src: PciBdf,
        dst: PciBdf,
        path_ports: &[AcsPortState],
        iommu: AmdViDomainState,
        extent: &ZfsExtentSpec,
        is_write: bool,
    ) -> Result<ZfsBridgeTicket, DmabufError> {
        extent.validate_bounds()?;
        if is_write && extent.snapshotted {
            return Err(DmabufError::Perm);
        }
        let route = Self::plan_route(src, dst, path_ports, iommu, extent);
        if route == ZfsBridgeRoute::QuarantineDenied {
            return Err(DmabufError::Access);
        }
        let req_token = ctx.acquire_req(ctx_id, import_flags, 0, extent.len_bytes)?;
        Ok(ZfsBridgeTicket {
            req_token,
            route,
            txg_born: extent.txg_born,
            physical_lba: extent.physical_lba,
            len_bytes: extent.len_bytes,
            checksum: extent.checksum,
        })
    }

    /// Releases the `REQ_DMABUF` reference and verifies the extent checksum.
    ///
    /// Always drops the DMA reference before reporting a checksum mismatch so
    /// in-flight counts can never leak.
    pub fn complete_zfs_p2p(
        ctx: &mut DmaBufIoCtx,
        ticket: ZfsBridgeTicket,
        observed_checksum: u64,
    ) -> Result<bool, DmabufError> {
        let unmapped = ctx.release_req(ticket.req_token)?;
        if observed_checksum != ticket.checksum {
            return Err(DmabufError::Invalid);
        }
        Ok(unmapped)
    }
}

/// Atomic pin-vs-TXG-commit fence built atop [`AtomicMapRef`].
#[derive(Debug)]
pub struct ZfsP2pFence {
    refs: AtomicMapRef,
    committed_txg: AtomicU64,
}

impl ZfsP2pFence {
    /// Creates a new live fence anchored at `initial_txg`.
    #[must_use]
    pub fn new(initial_txg: u64) -> Self {
        Self {
            refs: AtomicMapRef::new(),
            committed_txg: AtomicU64::new(initial_txg),
        }
    }

    /// Attempts to pin the bridge mapping for an operation in `txg`.
    /// Fails closed if `txg <= committed_txg` or invalidation/commit started.
    pub fn try_pin_for_txg(&self, txg: u64) -> bool {
        if txg <= self.committed_txg.load(Ordering::Acquire) {
            return false;
        }
        self.refs.try_get_live()
    }

    /// Releases one active pin; returns `true` for the unique last drainer.
    pub fn unpin_and_check_drain(&self) -> bool {
        self.refs.put()
    }

    /// Begins invalidation/TXG commit drain; returns `true` if already idle.
    pub fn begin_commit_and_check_drain(&self) -> bool {
        self.refs.begin_invalidate()
    }

    /// Monotonically advances `committed_txg` via a lock-free CAS loop.
    pub fn mark_txg_committed(&self, txg: u64) {
        let mut cur = self.committed_txg.load(Ordering::Acquire);
        while txg > cur {
            match self.committed_txg.compare_exchange_weak(
                cur,
                txg,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Reads the latest committed TXG watermark.
    #[must_use]
    pub fn committed_txg(&self) -> u64 {
        self.committed_txg.load(Ordering::Acquire)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::acs_iommu::ACS_SAFE_DIRECT_P2P_MASK;
    use crate::p2p_fsm::DmaBufIoState;
    use crate::uapi::{DmaDirection, IO_REGBUF_IMPORT_ALLOW_DMABUF, SgEntry};

    fn safe_port() -> AcsPortState {
        AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK,
            ctrl: ACS_SAFE_DIRECT_P2P_MASK,
        }
    }

    fn safe_iommu() -> AmdViDomainState {
        AmdViDomainState {
            iommu_present: true,
            passthrough: false,
            dma_remapping: true,
            int_remapping: true,
            fault_quarantined: false,
            same_domain: true,
        }
    }

    fn base_extent(snapshotted: bool) -> ZfsExtentSpec {
        ZfsExtentSpec {
            logical_offset: 0,
            physical_lba: 2048,
            len_bytes: 8192,
            txg_born: 5,
            compressed: false,
            encrypted: false,
            raidz_parity: false,
            snapshotted,
            inline_csum_capable: true,
            gpu_csum_capable: false,
            checksum: 0xdead_beef,
        }
    }

    #[test]
    fn bridge_enforces_acs_cow_bounce_and_releases_on_csum_error() {
        let src = PciBdf::new(0, 1, 0, 0).unwrap();
        let dst = PciBdf::new(0, 2, 0, 0).unwrap();
        let ports = [safe_port()];
        let iommu = safe_iommu();
        let sg = [SgEntry {
            dma_addr: 0x8000_0000,
            len: 8192,
        }];
        let mut ctx = DmaBufIoCtx::new(1, 8192, DmaDirection::Bidirectional);
        ctx.create_map(&sg).unwrap();

        // Direct P2P happy path.
        let ext = base_extent(false);
        let tkt = ZfsP2pBridge::submit_zfs_p2p(
            &mut ctx,
            0,
            IO_REGBUF_IMPORT_ALLOW_DMABUF,
            src,
            dst,
            &ports,
            iommu,
            &ext,
            true,
        )
        .unwrap();
        assert_eq!(tkt.route, ZfsBridgeRoute::DirectP2p);
        assert_eq!(
            ZfsP2pBridge::complete_zfs_p2p(&mut ctx, tkt, 0xdead_beef),
            Ok(false)
        );

        // Snapshot write rejected before acquiring any DMA ref.
        let snap = base_extent(true);
        assert_eq!(
            ZfsP2pBridge::submit_zfs_p2p(
                &mut ctx,
                0,
                IO_REGBUF_IMPORT_ALLOW_DMABUF,
                src,
                dst,
                &ports,
                iommu,
                &snap,
                true,
            ),
            Err(DmabufError::Perm)
        );

        // Encrypted extent transparently bounces.
        let mut enc = ext;
        enc.encrypted = true;
        let tkt2 = ZfsP2pBridge::submit_zfs_p2p(
            &mut ctx,
            0,
            IO_REGBUF_IMPORT_ALLOW_DMABUF,
            src,
            dst,
            &ports,
            iommu,
            &enc,
            false,
        )
        .unwrap();
        assert_eq!(tkt2.route, ZfsBridgeRoute::HostBounce);
        // Checksum mismatch returns Invalid AND still releases the inflight ref.
        assert_eq!(ctx.invalidate_mappings(), Ok(false));
        assert_eq!(
            ZfsP2pBridge::complete_zfs_p2p(&mut ctx, tkt2, 0x1111),
            Err(DmabufError::Invalid)
        );
        assert_eq!(ctx.state, DmaBufIoState::Unmapped);

        // Passthrough IOMMU fails closed with Access.
        let mut pt = iommu;
        pt.passthrough = true;
        assert_eq!(
            ZfsP2pBridge::submit_zfs_p2p(
                &mut ctx,
                0,
                IO_REGBUF_IMPORT_ALLOW_DMABUF,
                src,
                dst,
                &ports,
                pt,
                &ext,
                false,
            ),
            Err(DmabufError::Access)
        );
    }

    #[test]
    fn fence_blocks_stale_txg_and_advances_monotonically() {
        let fence = ZfsP2pFence::new(10);
        assert!(!fence.try_pin_for_txg(10));
        assert!(fence.try_pin_for_txg(11));
        assert!(!fence.begin_commit_and_check_drain());
        assert!(!fence.try_pin_for_txg(12));
        assert!(fence.unpin_and_check_drain());
        fence.mark_txg_committed(12);
        fence.mark_txg_committed(11);
        assert_eq!(fence.committed_txg(), 12);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::acs_iommu::ACS_SAFE_DIRECT_P2P_MASK;

    /// Zero-`kani::assume` proof of ZFS bridge fail-closed routing and bounce fallback.
    #[kani::proof]
    fn kani_zfs_bridge_policy_fail_closed() {
        let compressed: bool = kani::any();
        let encrypted: bool = kani::any();
        let raidz_parity: bool = kani::any();
        let inline_csum: bool = kani::any();
        let gpu_csum: bool = kani::any();
        let passthrough: bool = kani::any();
        let fault_quarantined: bool = kani::any();
        let acs_present: bool = kani::any();

        let src = PciBdf {
            domain: 0,
            bus: 1,
            dev: 0,
            func: 0,
        };
        let dst = PciBdf {
            domain: 0,
            bus: 2,
            dev: 0,
            func: 0,
        };
        let port = AcsPortState {
            acs_present,
            cap: ACS_SAFE_DIRECT_P2P_MASK,
            ctrl: ACS_SAFE_DIRECT_P2P_MASK,
        };
        let iommu = AmdViDomainState {
            iommu_present: true,
            passthrough,
            dma_remapping: true,
            int_remapping: true,
            fault_quarantined,
            same_domain: true,
        };
        let ext = ZfsExtentSpec {
            logical_offset: 0,
            physical_lba: 512,
            len_bytes: NVME_CTRL_PAGE_SIZE,
            txg_born: 1,
            compressed,
            encrypted,
            raidz_parity,
            snapshotted: false,
            inline_csum_capable: inline_csum,
            gpu_csum_capable: gpu_csum,
            checksum: 42,
        };

        let route = ZfsP2pBridge::plan_route(src, dst, &[port], iommu, &ext);
        if passthrough || fault_quarantined {
            assert!(route == ZfsBridgeRoute::QuarantineDenied);
        } else if !acs_present
            || compressed
            || encrypted
            || raidz_parity
            || (!inline_csum && !gpu_csum)
        {
            assert!(route == ZfsBridgeRoute::HostBounce);
        } else {
            assert!(route == ZfsBridgeRoute::DirectP2p);
        }
    }
}
