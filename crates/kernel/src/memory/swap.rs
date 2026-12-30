//! Thin `#![forbid(unsafe_code)]` kernel swap facade (`DAB-3517`).
#![forbid(unsafe_code)]

use crate::{
    memory::{fault::FaultResolution, page::ClaimedPage, uaccess::cstr::UserCStr},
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
    AdminOp, SwapBypassController, SwapExtent, SwapExtentTable, SwapMempool, SwapPinnedGuard,
};
use elysia_zfs_ioctl::{DevZfsTransportCodec, ZfsIoctlRequest};
use zswap::{
    AnonSwapMeta, MAX_SWAP_AREAS, RleCompressor, SwapAreaError, SwapAreaSpec, SwapAreaTable,
    ZswapConfig, ZswapPool, anon_page_swappable, classify_swap_path,
};

struct SwapKernelState {
    areas: SwapAreaTable,
    pool: ZswapPool<RleCompressor>,
    bypass: SwapBypassController,
    pins: [Option<SwapPinnedGuard>; MAX_SWAP_AREAS],
}

impl SwapKernelState {
    fn new() -> Self {
        Self {
            areas: SwapAreaTable::new(),
            pool: ZswapPool::with_rle(ZswapConfig {
                max_pages: 1024,
                max_bytes: 1024 * PAGE_SIZE,
                reject_incompressible: false,
            }),
            bypass: SwapBypassController {
                extents: SwapExtentTable::new(),
                mempool: SwapMempool::new(),
                stats: Default::default(),
            },
            pins: [None; MAX_SWAP_AREAS],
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
pub fn encode_arch_swap(entry: SwapPteEntry) -> Result<u64> {
    #[cfg(target_arch = "x86_64")]
    let res = entry.encode_x86_64();
    #[cfg(target_arch = "aarch64")]
    let res = entry.encode_arm64();
    #[cfg(target_arch = "riscv64")]
    let res = entry.encode_riscv64();
    res.map_err(|_| KernelError::InvalidValue)
}
pub fn can_swap_vma_page(vma: &VMArea, mlocked: bool) -> bool {
    let meta = AnonSwapMeta {
        sensitivity: None,
        vma_name: Some(vma.name()),
        mlocked,
        is_hard_rt: false,
        is_dma_pinned: false,
        is_vtl1_private: false,
    };
    anon_page_swappable(meta).is_ok()
}
pub fn format_proc_swaps() -> Vec<u8> {
    SWAP_STATE.get().map_or_else(
        || SwapAreaTable::new().format_proc_swaps(),
        |s| s.lock_save_irq().areas.format_proc_swaps(),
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
    let spec = SwapAreaSpec {
        path: String::from(path),
        kind,
        total_pages: 65_536,
        priority: -1,
        zfs_dataset: zfs_dataset.clone(),
    };
    let mut st = state().lock_save_irq();
    let swap_type = st.areas.swapon(spec).map_err(map_area_err)?;
    if zfs_dataset.is_some() {
        let ext = SwapExtent {
            swap_offset: (swap_type as u64) * 65_536 * (PAGE_SIZE as u64),
            len: 65_536 * (PAGE_SIZE as u64),
            vdev_id: 0,
            physical_lba: 0,
            pin_count: 0,
        };
        let slot = match st.bypass.extents.insert(ext) {
            Ok(s) => s,
            Err(_) => {
                let _ = st.areas.swapoff(path);
                return Err(KernelError::NoSpace);
            }
        };
        let guard = match st.bypass.extents.pin(slot) {
            Ok(g) => g,
            Err(_) => {
                let _ = st.bypass.extents.remove(slot);
                let _ = st.areas.swapoff(path);
                return Err(FsError::Busy.into());
            }
        };
        st.pins[usize::from(swap_type)] = Some(guard);
    }
    Ok(0)
}
pub async fn sys_swapoff(ctx: &ProcessCtx, path_ptr: TUA<c_char>) -> Result<usize> {
    check_cap(ctx)?;
    let mut buf = [0u8; 256];
    let path = UserCStr::from_ptr(path_ptr)
        .copy_from_user(&mut buf)
        .await?;
    let mut st = state().lock_save_irq();
    let removed = st.areas.swapoff(path).map_err(map_area_err)?;
    if let Some(guard) = st.pins[usize::from(removed.swap_type)].take() {
        let slot = guard.slot;
        let _ = st.bypass.extents.unpin(guard);
        let _ = st.bypass.extents.remove(slot);
    }
    Ok(0)
}
pub fn release_swap_pte(raw: u64) {
    let Some(entry) = decode_arch_swap(raw) else {
        return;
    };
    if let Some(lock) = SWAP_STATE.get() {
        let mut st = lock.lock_save_irq();
        let _ = st.pool.free(pool_key(entry));
        let _ = st.areas.free_slot(entry.swap_type, entry.offset);
    }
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
                let _ = st.pool.free(pool_key(entry));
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
