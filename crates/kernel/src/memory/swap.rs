//! Thin `#![forbid(unsafe_code)]` kernel swap facade (`DAB-3517`).
#![forbid(unsafe_code)]

use crate::{
    drivers::{
        chrdev::zvol::{ZvolDirectHandle, lookup_zvol_minor, open_zvol_direct, query_zvol_stats},
        timer::uptime,
    },
    memory::{PAGE_ALLOC, fault::FaultResolution, page::ClaimedPage, uaccess::cstr::UserCStr},
    process::ProcVM,
    sched::syscall_ctx::ProcessCtx,
    sync::{OnceLock, SpinLock},
};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::ffi::c_char;
use elysia_lib::{
    arch::paging_arch::SwapPteEntry,
    error::{FsError, KernelError, MapError, Result},
    memory::{
        PAGE_SIZE,
        address::{TUA, VA},
        address_space::{AccessKind, UserAddressSpace},
        proc_vm::vmarea::VMArea,
    },
    proc::caps::CapabilitiesFlags,
};
use elysia_zfs::swap_bypass::{
    AdminOp, SWAP_PAGE_SIZE, SwapBouncePool, SwapBypassController, SwapBypassError,
    SwapBypassStats, SwapExtent, SwapExtentTable, SwapIoDescriptor, SwapIoOp, SwapMempool,
    SwapPinnedGuard, SwapVdevBackend,
};
use elysia_zfs_ioctl::{DevZfsTransportCodec, ZfsIoctlRequest};
use zswap::{
    MAX_SWAP_AREAS, MemoryTelemetry, RleCompressor, SwapAreaError, SwapAreaSpec, SwapAreaTable,
    SwapReclaimPipeline, ZswapConfig, ZswapPool, classify_swap_path,
};

struct SwapKernelState {
    areas: SwapAreaTable,
    pool: ZswapPool<RleCompressor>,
    reclaim: SwapReclaimPipeline,
    bypass: SwapBypassController,
    bounce: Box<SwapBouncePool>,
    scratch: Box<[u8; SWAP_PAGE_SIZE]>,
    pins: [Option<SwapPinnedGuard>; MAX_SWAP_AREAS],
    zvol_backends: [Option<ZvolDirectHandle>; MAX_SWAP_AREAS],
}

struct PinnedZvolVdevBackend<'a> {
    handle: &'a ZvolDirectHandle,
}

impl SwapVdevBackend for PinnedZvolVdevBackend<'_> {
    fn submit_direct<F>(
        &mut self,
        desc: &SwapIoDescriptor,
        buf: &mut [u8; SWAP_PAGE_SIZE],
        on_complete: F,
    ) -> core::result::Result<(), SwapBypassError>
    where
        F: FnOnce(core::result::Result<(), SwapBypassError>),
    {
        if desc.len as usize != SWAP_PAGE_SIZE {
            let err = SwapBypassError::UnalignedAccess;
            on_complete(Err(err));
            return Err(err);
        }
        let Some(zvol_off) = desc.physical_lba.checked_mul(512) else {
            let err = SwapBypassError::Overflow;
            on_complete(Err(err));
            return Err(err);
        };
        let io_res = match desc.op {
            SwapIoOp::Read => self.handle.read_direct_page(zvol_off, buf),
            SwapIoOp::Write => self.handle.write_direct_page(zvol_off, buf),
        };
        let mapped = io_res.map_err(|e| match e {
            KernelError::InUse | KernelError::Fs(FsError::ReadOnlyFilesystem) => {
                SwapBypassError::SwapExtentPinned
            }
            KernelError::NoSpace => SwapBypassError::UnmappedOffset,
            _ => SwapBypassError::InvalidDescriptor,
        });
        on_complete(mapped);
        mapped
    }
}

impl SwapKernelState {
    fn new() -> Self {
        let pool_pages = 1024usize;
        let pool_bytes = pool_pages * PAGE_SIZE;
        Self {
            areas: SwapAreaTable::new(),
            pool: ZswapPool::with_rle(ZswapConfig {
                max_pages: pool_pages,
                max_bytes: pool_bytes,
                reject_incompressible: false,
            }),
            reclaim: SwapReclaimPipeline::with_pool_capacity(pool_bytes as u64)
                .expect("default SwapReclaimPipeline config must be valid"),
            bypass: SwapBypassController {
                extents: SwapExtentTable::new(),
                mempool: SwapMempool::new(),
                stats: Default::default(),
            },
            bounce: Box::new(SwapBouncePool::new()),
            scratch: Box::new([0u8; SWAP_PAGE_SIZE]),
            pins: [None; MAX_SWAP_AREAS],
            zvol_backends: [const { None }; MAX_SWAP_AREAS],
        }
    }
}

static SWAP_STATE: OnceLock<SpinLock<SwapKernelState>> = OnceLock::new();
fn state() -> &'static SpinLock<SwapKernelState> {
    SWAP_STATE.get_or_init(|| SpinLock::new(SwapKernelState::new()))
}
fn map_area_err(err: SwapAreaError) -> KernelError {
    match err {
        SwapAreaError::Busy | SwapAreaError::AlreadyActive => KernelError::Fs(FsError::Busy),
        SwapAreaError::NotFound => KernelError::Fs(FsError::NotFound),
        SwapAreaError::NoSpace => KernelError::NoSpace,
        _ => KernelError::InvalidValue,
    }
}
fn check_cap(ctx: &ProcessCtx) -> Result<()> {
    let creds = ctx.shared().creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}
const fn pool_key(entry: SwapPteEntry) -> u64 {
    ((entry.swap_type as u64) << 46) | entry.offset
}
fn decode_arch_swap(raw: u64) -> Option<SwapPteEntry> {
    #[cfg(target_arch = "x86_64")]
    {
        SwapPteEntry::decode_x86_64(raw)
    }
    #[cfg(target_arch = "aarch64")]
    {
        SwapPteEntry::decode_arm64(raw)
    }
    #[cfg(target_arch = "riscv64")]
    {
        SwapPteEntry::decode_riscv64(raw)
    }
}
pub fn format_proc_swaps() -> Vec<u8> {
    SWAP_STATE.get().map_or_else(
        || SwapAreaTable::new().format_proc_swaps(),
        |s| s.lock_save_irq().areas.format_proc_swaps(),
    )
}
pub fn format_swap_bypass_status(w: &mut impl core::fmt::Write) -> core::fmt::Result {
    let (active, stats) = SWAP_STATE
        .get()
        .map_or((0u8, SwapBypassStats::default()), |s| {
            (1u8, s.lock_save_irq().bypass.stats)
        });
    writeln!(
        w,
        "swap_bypass: active={} reads={} writes={} alloc_count={} txg_wait_count={} arc_alloc_count={} zil_commit_count={}",
        active,
        stats.reads,
        stats.writes,
        stats.alloc_count,
        stats.txg_wait_count,
        stats.arc_alloc_count,
        stats.zil_commit_count,
    )
}
pub fn check_zfs_admin_op(raw_envelope: &[u8]) -> Result<()> {
    let Some(lock) = SWAP_STATE.get() else {
        return Ok(());
    };
    let Ok((_, req)) = DevZfsTransportCodec::decode_request(raw_envelope) else {
        return Ok(());
    };
    let (target, op) = match &req {
        ZfsIoctlRequest::Snapshot(r) => (r.dataset_name.as_str(), AdminOp::ZfsSnapshot),
        ZfsIoctlRequest::Destroy(name) => (name.as_str(), AdminOp::ZfsDestroy),
        ZfsIoctlRequest::PoolDestroy(r) => (r.pool_name.as_str(), AdminOp::ZfsDestroy),
        ZfsIoctlRequest::Rollback(r) => (r.snap_name.as_str(), AdminOp::ZfsDestroy),
        ZfsIoctlRequest::Rename(r) => (r.src_name.as_str(), AdminOp::ZfsDestroy),
        _ => return Ok(()),
    };
    let st = lock.lock_save_irq();
    if st.areas.is_zfs_dataset_pinned(target) && st.bypass.check_admin_op_all(op).is_err() {
        return Err(FsError::Busy.into());
    }
    Ok(())
}
pub async fn sys_swapon(ctx: &ProcessCtx, path_ptr: TUA<c_char>, _flags: i32) -> Result<usize> {
    check_cap(ctx)?;
    let mut buf = [0u8; 256];
    let path = UserCStr::from_ptr(path_ptr)
        .copy_from_user(&mut buf)
        .await?;
    let (kind, zfs_dataset) = classify_swap_path(path);
    let (total_pages, zvol_handle) = if zfs_dataset.is_some() {
        let Some(minor) = lookup_zvol_minor(path) else {
            return Err(FsError::NotFound.into());
        };
        let stats = query_zvol_stats(minor)?;
        if stats.readonly {
            return Err(FsError::ReadOnlyFilesystem.into());
        }
        let handle = open_zvol_direct(minor)?;
        (stats.volsize / (PAGE_SIZE as u64), Some(handle))
    } else {
        (65_536, None)
    };
    let spec = SwapAreaSpec {
        path: String::from(path),
        kind,
        total_pages,
        priority: -1,
        zfs_dataset: zfs_dataset.clone(),
    };
    let mut st = state().lock_save_irq();
    let swap_type = st.areas.swapon(spec).map_err(map_area_err)?;
    if let Some(handle) = zvol_handle {
        let vdev_id = u32::try_from(handle.minor()).unwrap_or(0);
        let Some(len_bytes) = total_pages.checked_mul(PAGE_SIZE as u64) else {
            let _ = st.areas.swapoff(path);
            drop(st);
            drop(handle);
            return Err(KernelError::InvalidValue);
        };
        let Some(swap_offset) = ((swap_type as u64) << 46).checked_mul(PAGE_SIZE as u64) else {
            let _ = st.areas.swapoff(path);
            drop(st);
            drop(handle);
            return Err(KernelError::InvalidValue);
        };
        let ext = SwapExtent {
            swap_offset,
            len: len_bytes,
            vdev_id,
            physical_lba: 0,
            pin_count: 0,
        };
        let slot = match st.bypass.extents.insert(ext) {
            Ok(s) => s,
            Err(_) => {
                let _ = st.areas.swapoff(path);
                drop(st);
                drop(handle);
                return Err(KernelError::NoSpace);
            }
        };
        let guard = match st.bypass.extents.pin(slot) {
            Ok(g) => g,
            Err(_) => {
                let _ = st.bypass.extents.remove(slot);
                let _ = st.areas.swapoff(path);
                drop(st);
                drop(handle);
                return Err(FsError::Busy.into());
            }
        };
        st.pins[usize::from(swap_type)] = Some(guard);
        st.zvol_backends[usize::from(swap_type)] = Some(handle);
    }
    Ok(0)
}
pub async fn sys_swapoff(ctx: &ProcessCtx, path_ptr: TUA<c_char>) -> Result<usize> {
    check_cap(ctx)?;
    let mut buf = [0u8; 256];
    let path = UserCStr::from_ptr(path_ptr)
        .copy_from_user(&mut buf)
        .await?;
    let old_handle = {
        let mut st = state().lock_save_irq();
        let removed = st.areas.swapoff(path).map_err(map_area_err)?;
        if let Some(guard) = st.pins[usize::from(removed.swap_type)].take() {
            let slot = guard.slot;
            let _ = st.bypass.extents.unpin(guard);
            let _ = st.bypass.extents.remove(slot);
        }
        st.zvol_backends[usize::from(removed.swap_type)].take()
    };
    drop(old_handle);
    Ok(0)
}
pub fn release_swap_pte(raw: u64) {
    let Some(entry) = decode_arch_swap(raw) else {
        return;
    };
    if let Some(lock) = SWAP_STATE.get() {
        let mut st = lock.lock_save_irq();
        let key = pool_key(entry);
        st.reclaim.release_tracked_key(key);
        let _ = st.pool.free(key);
        let _ = st.areas.free_slot(entry.swap_type, entry.offset);
    }
}
pub fn maybe_trigger_low_watermark_reclaim() {
    let Some(lock) = SWAP_STATE.get() else {
        return;
    };
    let Some(pa) = PAGE_ALLOC.get() else {
        return;
    };
    let (total_pages, free_pages) = (pa.total_pages(), pa.free_pages());
    let mut st = lock.lock_save_irq();
    if !st.reclaim.should_reclaim(total_pages, free_pages) {
        return;
    }
    let zswap_pages = st.pool.stats().slab.allocated_pages as u64;
    let swap_backing_free_pages = (0..MAX_SWAP_AREAS)
        .filter_map(|i| st.areas.get(i as u8))
        .fold(0u64, |acc, e| acc.saturating_add(e.free_pages()));
    let telemetry = MemoryTelemetry {
        total_pages: total_pages as u64,
        free_pages: free_pages as u64,
        arc_pages: 0,
        arc_clean_pages: 0,
        anon_cold_pages: 0,
        zswap_pages,
        zswap_max_pages: 1024,
        swap_backing_free_pages,
    };
    let now_ms = uptime().as_millis() as u64;
    let Ok(plan) = st.reclaim.evaluate_and_plan(telemetry, now_ms) else {
        return;
    };
    for key in plan.writeback_keys {
        let loaded = {
            let SwapKernelState { pool, scratch, .. } = &mut *st;
            pool.load(key, &mut **scratch).is_ok()
        };
        if loaded && let Some(byte_off) = key.checked_mul(PAGE_SIZE as u64) {
            let SwapKernelState {
                bypass,
                bounce,
                scratch,
                zvol_backends,
                ..
            } = &mut *st;
            let Some(Some(handle)) = zvol_backends.get((key >> 46) as usize) else {
                continue;
            };
            let mut backend = PinnedZvolVdevBackend { handle };
            let _ = bypass.submit_direct_io_with_backend(
                SwapIoOp::Write,
                byte_off,
                bounce,
                Some(&**scratch),
                &mut backend,
            );
        }
    }
    st.scratch.fill(0);
}
pub fn try_handle_swap_fault(
    proc_vm: &Arc<SpinLock<ProcVM>>,
    page_va: VA,
    access_kind: AccessKind,
    raw_pte: u64,
    vma: VMArea,
) -> Result<Option<FaultResolution>> {
    let Some(entry) = decode_arch_swap(raw_pte) else {
        return Ok(None);
    };
    let proc_vm = proc_vm.clone();
    Ok(Some(FaultResolution::Deferred(Box::new(async move {
        let mut new_page = ClaimedPage::alloc_zeroed()?;
        let loaded = state()
            .lock_save_irq()
            .pool
            .load(pool_key(entry), new_page.as_slice_mut());
        if loaded.is_err() {
            return Err(FsError::Io.into());
        }
        let mut vm = proc_vm.lock_save_irq();
        let still_valid = vm
            .find_vma_for_fault(page_va, access_kind)
            .is_some_and(|v| *v == vma);
        if !still_valid || vm.mm_mut().address_space_mut().read_pte_raw(page_va) != Some(raw_pte) {
            return Ok(());
        }
        let _ = vm.mm_mut().address_space_mut().clear_swap_pte(page_va)?;
        match vm.mm_mut().address_space_mut().map_page(
            new_page.pa().to_pfn(),
            page_va,
            vma.permissions().into(),
        ) {
            Ok(()) => {
                new_page.leak();
                let mut st = state().lock_save_irq();
                let key = pool_key(entry);
                st.reclaim.release_tracked_key(key);
                let _ = st.pool.free(key);
                let _ = st.areas.free_slot(entry.swap_type, entry.offset);
                Ok(())
            }
            Err(KernelError::MappingError(MapError::AlreadyMapped)) => Ok(()),
            Err(e) => {
                let _ = vm
                    .mm_mut()
                    .address_space_mut()
                    .restore_swap_pte(page_va, raw_pte);
                Err(e)
            }
        }
    }))))
}
