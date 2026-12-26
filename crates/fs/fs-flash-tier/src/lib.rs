// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared pure-safe `#![no_std]` (`alloc`) cross-pollination core bringing
//! `elysia-zfs` flash geometry, ARC-MGLRU caching, and GPUDirect NVMe P2P
//! streaming traits to `fs-xfs`, `fs-f2fs`, and `fs-bcachefs` (`DAB-1398`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod arc_mglru;
pub mod flash_geometry;
pub mod p2p_stream;
mod sync_prim;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use arc_mglru::{
    ARC_MGLRU_MAX_CAPACITY, ArcMglruCache, ArcMglruStats, AtomicPressureBudget, CacheKey,
    CacheTier, DEFAULT_ARC_MGLRU_PAGE_SIZE, MGLRU_NUM_GENS, PRESSURE_BUDGET_MAX_PAGES,
    is_valid_stats,
};
pub use flash_geometry::{
    DEFAULT_FLASH_ASHIFT, FLASH_ASHIFT_FLOOR, FLASH_ASHIFT_MAX, FLASH_ASHIFT_MIN, FlashError,
    FsBlockPolicy, FsKind, MAX_NPWG_BLOCKS, MMIO_POISON_U8, MMIO_POISON_U16, MMIO_POISON_U32,
    MMIO_POISON_U64, NVME_LEGACY_LBADS, NVME_NATIVE_4K_LBADS, NVME_NSFEAT_OPTPERF,
    NvmeFlashGeometry, ceil_log2_u64,
};
pub use p2p_stream::{
    AtomicP2pEpochFence, BounceReason, ChecksumMode, FlashExtentSource, GpuDmaSink,
    MAX_P2P_ACTIVE_PINS, MAX_P2P_BATCH_EXTENTS, P2P_PAGE_SIZE, P2pDirection, P2pError, P2pExtent,
    P2pPlan, P2pRouteCaps, plan_p2p_extent, validate_cow_extent,
};

#[cfg(test)]
mod tests {
    use super::*;

    struct MockFsAdapter {
        geo: NvmeFlashGeometry,
        epoch: u64,
    }

    impl FlashExtentSource for MockFsAdapter {
        fn flash_geometry(&self) -> NvmeFlashGeometry {
            self.geo
        }

        fn map_p2p_extent(
            &self,
            _object_id: u64,
            byte_offset: u64,
            byte_len: u64,
        ) -> Result<P2pExtent, P2pError> {
            let lba_start = self.geo.checked_bytes_to_lba(byte_offset)?;
            Ok(P2pExtent {
                lba_start,
                byte_len,
                tx_epoch: self.epoch,
                compressed: false,
                encrypted: false,
                snapshotted: false,
                parity_stripe: false,
            })
        }
    }

    struct MockGpuSink {
        caps: P2pRouteCaps,
        submitted: u64,
    }

    impl GpuDmaSink for MockGpuSink {
        fn route_caps(&self) -> P2pRouteCaps {
            self.caps
        }

        fn submit_p2p(&mut self, _ext: P2pExtent, plan: P2pPlan) -> Result<u64, P2pError> {
            self.submitted = self.submitted.saturating_add(plan.transfer_bytes);
            Ok(plan.transfer_bytes)
        }
    }

    #[test]
    fn cross_fs_pipeline_shares_geometry_cache_and_p2p_fence() {
        let geo = NvmeFlashGeometry::from_identify_ns(12, 3, NVME_NSFEAT_OPTPERF).unwrap();
        let src = MockFsAdapter { geo, epoch: 7 };
        let mut sink = MockGpuSink {
            caps: P2pRouteCaps {
                iommu_isolated: true,
                acs_verified: true,
                inline_checksum: true,
                gpu_checksum: false,
                max_transfer_bytes: 1 << 20,
            },
            submitted: 0,
        };

        for kind in [FsKind::Zfs, FsKind::Xfs, FsKind::F2fs, FsKind::Bcachefs] {
            let pol = src.flash_geometry().policy_for(kind).unwrap();
            assert!(pol.write_align_bytes >= 16_384);
        }

        let mut cache = ArcMglruCache::new(8);
        let k = CacheKey {
            fs_id: 2,
            object_id: 99,
            block_index: 4,
        };
        assert!(!cache.access(k, false));
        assert!(cache.access(k, false));
        assert!(is_valid_stats(&cache.stats()));

        let fence = AtomicP2pEpochFence::new();
        assert!(fence.try_pin());
        let ext = src.map_p2p_extent(99, 16_384, 8_192).unwrap();
        let plan = plan_p2p_extent(P2pDirection::NvmeToGpu, ext, geo, sink.route_caps());
        assert!(plan.is_direct_p2p());
        assert_eq!(sink.submit_p2p(ext, plan), Ok(8_192));
        assert!(fence.try_unpin());
        fence.begin_commit();
        assert!(fence.try_complete_drain());
    }
}
