//! Zero-`kani::assume` Kani verification harnesses for `elysia-nv-shim`.

use crate::nv_state::{MIN_BAR0_BYTES, NVIDIA_PCI_VENDOR_ID, NvPciBdf, NvShimDeviceState};
use crate::prime::{
    DMA_BUF_SYNC_VALID_FLAGS_MASK, NvidiaPrimeMeta, PrimeLifecycle, validate_export,
    validate_import, validate_sync_flags,
};
use crate::uvm::{UVM_INIT_FLAGS_VALID_MASK, UVM_VA_ALIGNMENT, UvmSession};

#[kani::proof]
fn nv_uvm_init_deinit_lifecycle() {
    let flags: u64 = kani::any();
    let mut sess: UvmSession<1, 2> = UvmSession::new();
    let res = sess.initialize(flags);
    if (flags & !UVM_INIT_FLAGS_VALID_MASK) == 0 {
        assert!(res.is_ok());
        assert!(sess.is_initialized());
        assert!(sess.initialize(0).is_err());
        sess.deinitialize();
        assert!(!sess.is_initialized());
    } else {
        assert!(res.is_err());
        assert!(!sess.is_initialized());
    }
}

#[kani::proof]
fn nv_uvm_va_range_rejects_overlap_and_overflow() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let mut sess: UvmSession<1, 2> = UvmSession::new();
    let uuid = [1u8; 16];
    assert!(sess.initialize(0).is_ok());
    assert!(sess.register_gpu(uuid).is_ok());
    if sess.map_va_range(base, len, &uuid).is_ok() {
        assert!(len > 0);
        assert_eq!(base & (UVM_VA_ALIGNMENT - 1), 0);
        assert_eq!(len & (UVM_VA_ALIGNMENT - 1), 0);
        assert!(base.checked_add(len).is_some());
        assert!(sess.validate_va_range(base, len));
        // Remapping the exact same range must always be rejected as overlapping.
        assert!(sess.map_va_range(base, len, &uuid).is_err());
    }
}

#[kani::proof]
fn nv_uvm_gpu_register_unique_and_bounded() {
    let b0: u8 = kani::any();
    let mut sess: UvmSession<2, 1> = UvmSession::new();
    assert!(sess.initialize(0).is_ok());
    let mut uuid = [0u8; 16];
    uuid[0] = b0;
    if b0 == 0 {
        assert!(sess.register_gpu(uuid).is_err());
    } else {
        assert_eq!(sess.register_gpu(uuid), Ok(0));
        assert!(sess.register_gpu(uuid).is_err());
        assert_eq!(sess.registered_gpu_count(), 1);
    }
}

#[kani::proof]
fn nv_prime_export_rejects_overflow_and_misaligned() {
    let size: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let pitch: u32 = kani::any();
    let meta = NvidiaPrimeMeta {
        gpu_index: 0,
        width,
        height,
        pitch,
        fourcc: 0,
    };
    if validate_export(1, size, 64 * 1024 * 1024, meta).is_ok() {
        assert!(size > 0);
        assert_eq!(size & 4095, 0);
        assert!(size <= 64 * 1024 * 1024);
        assert_eq!(width == 0, height == 0);
        if width != 0 {
            assert!(pitch >= width);
            assert!((pitch as u64) * (height as u64) <= size);
        }
    }
}

#[kani::proof]
fn nv_prime_import_accepts_only_valid_geometry() {
    let size: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let pitch: u32 = kani::any();
    let meta = NvidiaPrimeMeta {
        gpu_index: 0,
        width,
        height,
        pitch,
        fourcc: 0,
    };
    if validate_import(size, 64 * 1024 * 1024, Some(meta)).is_ok() {
        assert!(size > 0 && (size & 4095) == 0);
        assert_eq!(width == 0, height == 0);
    }
}

#[kani::proof]
fn nv_prime_sync_flags_mask_exact() {
    let flags: u64 = kani::any();
    assert_eq!(
        validate_sync_flags(flags).is_ok(),
        (flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) == 0
    );
}

#[kani::proof]
fn nv_prime_lifecycle_pages_outlive_either_handle() {
    let mut lc = PrimeLifecycle::new_gem();
    assert!(lc.export_fd());
    let close_gem_first: bool = kani::any();
    if close_gem_first {
        assert!(lc.close_gem());
        assert!(lc.pages_alive());
        assert!(lc.close_fd());
        assert!(!lc.pages_alive());
    } else {
        assert!(lc.close_fd());
        assert!(lc.pages_alive());
        assert!(lc.close_gem());
        assert!(!lc.pages_alive());
    }
}

#[kani::proof]
fn nv_shim_state_bar_validation_no_overflow() {
    let bar0_phys: u64 = kani::any();
    let bar0_size: u64 = kani::any();
    let bar1_phys: u64 = kani::any();
    let bar1_size: u64 = kani::any();
    let bdf = NvPciBdf::new(0, 1, 0, 0).unwrap();
    if let Ok(st) = NvShimDeviceState::validate(
        NVIDIA_PCI_VENDOR_ID,
        0x2684,
        bdf,
        bar0_phys,
        bar0_size,
        bar1_phys,
        bar1_size,
    ) {
        assert!(st.bar0.size() >= MIN_BAR0_BYTES);
        assert!(st.bar0.base().checked_add(st.bar0.size()).is_some());
        assert!(st.bar1.base().checked_add(st.bar1.size()).is_some());
    }
}

#[kani::proof]
fn gb202_gsp_rpc_ring_bounds_and_seq_monotonic() {
    use crate::gsp_rpc::{GspRpcError, GspRpcOpcode, GspRpcRing};

    let payload: u32 = kani::any();
    let mut ring: GspRpcRing<2> = GspRpcRing::new(4096);
    assert!(ring.is_empty());
    let r1 = ring.submit(GspRpcOpcode::RmAlloc, payload);
    if let Ok(s1) = r1 {
        assert_eq!(s1, 1);
        assert_eq!(ring.len(), 1);
        assert!(payload <= 4096 - 32);
        assert_eq!((payload + 32) & 3, 0);
        let s2 = ring.submit(GspRpcOpcode::RmControl, 64).unwrap();
        assert_eq!(s2, 2);
        assert!(ring.is_full());
        assert_eq!(
            ring.submit(GspRpcOpcode::RmFree, 16),
            Err(GspRpcError::RingFull)
        );
        assert_eq!(ring.complete(s2, 0), Err(GspRpcError::SequenceMismatch));
        assert_eq!(ring.complete(s1, 0).unwrap().sequence, s1);
        assert_eq!(ring.complete(s2, 0).unwrap().sequence, s2);
        assert!(ring.is_empty());
    }
}

#[kani::proof]
fn gb202_bar_pat_rejects_overlap_and_bad_cache_mode() {
    use crate::bar_pat::{
        BarApertureKind, BarMappingDesc, BarPatError, MIN_BAR_ALIGN_BYTES,
        validate_bar_pair_non_overlapping,
    };
    use linuxkpi::mmio::BarCacheMode;

    let b0_phys: u64 = kani::any();
    let b0_size: u64 = kani::any();
    let b1_phys: u64 = kani::any();
    let b1_size: u64 = kani::any();
    let wc_bar0: bool = kani::any();

    let bar0 = BarMappingDesc {
        kind: BarApertureKind::Bar0Mmio,
        phys_base: b0_phys,
        size_bytes: b0_size,
        cache_mode: if wc_bar0 {
            BarCacheMode::WriteCombining
        } else {
            BarCacheMode::Uncached
        },
        align_bytes: MIN_BAR_ALIGN_BYTES,
    };
    let bar1 = BarMappingDesc {
        kind: BarApertureKind::Bar1Vram,
        phys_base: b1_phys,
        size_bytes: b1_size,
        cache_mode: BarCacheMode::WriteCombining,
        align_bytes: MIN_BAR_ALIGN_BYTES,
    };

    if validate_bar_pair_non_overlapping(&bar0, &bar1).is_ok() {
        assert!(!wc_bar0);
        let e0 = b0_phys + b0_size;
        let e1 = b1_phys + b1_size;
        assert!(e0 <= b1_phys || e1 <= b0_phys);
    }

    // Concrete non-vacuity witness: WriteCombining on BAR0 is always rejected.
    let bad = BarMappingDesc {
        kind: BarApertureKind::Bar0Mmio,
        phys_base: 0xFC00_0000,
        size_bytes: 16 << 20,
        cache_mode: BarCacheMode::WriteCombining,
        align_bytes: MIN_BAR_ALIGN_BYTES,
    };
    assert_eq!(bad.validate(), Err(BarPatError::InvalidCacheMode));
}

#[kani::proof]
fn gb202_firmware_wpr2_bounds_and_non_overlap() {
    use crate::firmware::{
        ELF_MAGIC, FirmwareError, GspFirmwareKind, WPR2_ALIGN_BYTES, Wpr2Layout,
        validate_firmware_image,
    };
    use crate::gsp_rpc::GpuArch;

    let vram: u64 = 24u64 << 30;
    let frts_off: u64 = kani::any();
    let boot_off: u64 = kani::any();
    let layout = Wpr2Layout {
        vram_bytes: vram,
        wpr2_start: 23u64 << 30,
        wpr2_end: (23u64 << 30) + (256 << 20),
        frts_offset: frts_off,
        frts_size: WPR2_ALIGN_BYTES,
        boot_offset: boot_off,
        boot_size: WPR2_ALIGN_BYTES,
        heap_offset: (23u64 << 30) + (128 << 20),
        heap_size: WPR2_ALIGN_BYTES,
    };
    if layout.validate().is_ok() {
        let fe = frts_off + WPR2_ALIGN_BYTES;
        let be = boot_off + WPR2_ALIGN_BYTES;
        assert!(fe <= boot_off || be <= frts_off);
    }

    // Non-vacuity witness: wrong-architecture firmware is rejected.
    let mut elf = [0u8; 64];
    elf[0] = ELF_MAGIC[0];
    elf[1] = ELF_MAGIC[1];
    elf[2] = ELF_MAGIC[2];
    elf[3] = ELF_MAGIC[3];
    elf[4] = 2;
    elf[5] = 1;
    assert_eq!(
        validate_firmware_image(
            GpuArch::Blackwell,
            GspFirmwareKind::Ga10x,
            &elf,
            32,
            8,
            true
        ),
        Err(FirmwareError::ArchMismatch)
    );
}

#[kani::proof]
fn gb202_dmabuf_pool_refcount_leak_free() {
    use crate::dmabuf_pool::DmaBufPool;

    let mut pool: DmaBufPool<1> = DmaBufPool::new(64 << 20);
    let meta = NvidiaPrimeMeta {
        gpu_index: 0,
        width: 0,
        height: 0,
        pitch: 0,
        fourcc: 0,
    };
    let id = pool.alloc_gem(1, 4096, meta).unwrap();
    assert!(pool.export_fd(id).is_ok());
    assert!(pool.import_gem(id).is_ok());
    let close_fd_first: bool = kani::any();
    if close_fd_first {
        assert!(pool.close_fd(id).unwrap());
        assert!(pool.close_gem(id).unwrap());
        assert!(!pool.close_gem(id).unwrap());
    } else {
        assert!(pool.close_gem(id).unwrap());
        assert!(pool.close_fd(id).unwrap());
        assert!(!pool.close_gem(id).unwrap());
    }
    assert_eq!(pool.live_count(), 0);
}

#[kani::proof]
fn nv_os_interface_mmio_rejects_cached_and_overflow() {
    use crate::os_interface::{OsCacheMode, OsMapIoSpaceReq};

    let mode = match kani::any::<u8>() % 3 {
        0 => OsCacheMode::Cached,
        1 => OsCacheMode::Uncached,
        _ => OsCacheMode::WriteCombined,
    };
    let req = OsMapIoSpaceReq {
        phys_base: kani::any(),
        size_bytes: kani::any(),
        cache_mode: mode,
    };
    if req.validate().is_ok() {
        assert!(!matches!(mode, OsCacheMode::Cached));
        assert!(req.phys_base != 0 && req.size_bytes != 0);
        assert_eq!(req.phys_base & 4095, 0);
        assert_eq!(req.size_bytes & 4095, 0);
        assert!(req.phys_base.checked_add(req.size_bytes).is_some());
    }
}

#[kani::proof]
fn nv_os_interface_pci_config_bounds_and_align() {
    use crate::os_interface::{OsPciConfigReq, PCI_ECAM_CONFIG_BYTES};

    let bdf = NvPciBdf::new(0, 1, 0, 0).unwrap();
    let offset: u16 = kani::any();
    let width: u8 = kani::any();
    let req = OsPciConfigReq { bdf, offset, width };
    if req.validate().is_ok() {
        assert!(width == 1 || width == 2 || width == 4);
        assert_eq!(offset & ((width as u16) - 1), 0);
        assert!((offset as u32) + (width as u32) <= PCI_ECAM_CONFIG_BYTES as u32);
    }
}

#[kani::proof]
fn nv_os_interface_alloc_tracker_no_double_free() {
    use crate::os_interface::OsAllocTracker;

    let mut tracker: OsAllocTracker<1> = OsAllocTracker::new();
    let bytes: u64 = kani::any();
    let contig: bool = kani::any();
    if let Ok(handle) = tracker.alloc(bytes, contig) {
        assert!(bytes > 0);
        if contig {
            assert_eq!(bytes & 4095, 0);
        }
        assert_eq!(tracker.live_bytes(), bytes);
        assert!(tracker.free(handle).is_ok());
        assert!(tracker.free(handle).is_err());
        assert!(tracker.is_clean());
    }
}
