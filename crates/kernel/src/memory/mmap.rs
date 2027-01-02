use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{
    memory::{
        memfd_secret::{MEMFD_SECRET_ANON_NAME, MEMFD_SECRET_VMA_NAME, map_secret_err},
        shared_anon::SharedAnon,
        shared_file::{SharedFileBacking, get_or_create_shared_file_backing},
    },
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use elysia_lib::pkru::SecretPagePolicy;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    memory::{
        address::VA,
        mseal_xom::{PkeyAllocator, XomError, check_mseal_flags, validate_xom_pkey_request},
        page::PageFrame,
        proc_vm::{
            memory_map::{AddressRequest, RemapDestination},
            shared_writeback::{
                shared_file_flush_needed_for_mmap, shared_file_flush_needed_for_mprotect,
                shared_file_overlap_range,
            },
            vmarea::{VMAPermissions, VMAreaKind, VMSharedMapping},
        },
        region::VirtMemoryRegion,
    },
};

use security::{
    SecurityError,
    lockdown::{LockdownVerdict, evaluate_pkey_mprotect_lockdown},
    mitigations::{MitigationPolicy, PROT_EXEC, PROT_READ, PROT_WRITE},
    pinsyscalls::{MAP_STACK, StackKind, StackVma},
};

const MAP_SHARED: u64 = 0x0001;
const MAP_PRIVATE: u64 = 0x0002;
const MAP_FIXED: u64 = 0x0010;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;
const MAP_ANON: u64 = 0x0020;
const MAP_ANONYMOUS: u64 = 0x0020;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

const ANON_STACK_VMA_NAME: &str = "[anon:stack]";

#[inline]
fn mmap_security_policy() -> MitigationPolicy {
    #[cfg(target_arch = "x86_64")]
    {
        security::pke_cet::mmap_policy_for_hw(
            crate::arch::x86_64::cpu_ops::active_cr4_features(),
            crate::arch::x86_64::cpu_ops::active_xcr0(),
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        MitigationPolicy::nx_only()
    }
}

fn security_err_to_kernel(err: SecurityError) -> KernelError {
    match err {
        SecurityError::Efault => KernelError::Fault,
        SecurityError::Einval => KernelError::InvalidValue,
        SecurityError::Eperm => KernelError::NotPermitted,
    }
}

fn is_stack_vma_name(name: &str) -> bool {
    name == "[stack]" || name == ANON_STACK_VMA_NAME
}

/// Determines the minimal address that user-space is allowed to specify for
/// MAP_FIXED{,_NOREPLACE}.
static MMAP_MIN_ADDR: AtomicUsize = AtomicUsize::new(0x1000);

fn prot_to_perms(prot: u64) -> VMAPermissions {
    VMAPermissions {
        read: (prot & PROT_READ) != 0,
        write: (prot & PROT_WRITE) != 0,
        execute: (prot & PROT_EXEC) != 0,
    }
}

/// Handles the `mmap` system call.
///
/// # Arguments
/// The raw arguments from the syscall registers, corresponding to mmap(2).
///
/// # Returns
/// A `Result` containing the starting address of the new mapping on success,
/// or a `KernelError` on failure.
pub async fn sys_mmap(
    ctx: &ProcessCtx,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: Fd,
    offset: u64,
) -> Result<usize> {
    if len == 0 {
        return Err(KernelError::InvalidValue);
    }

    let mapping_kind = flags & (MAP_SHARED | MAP_PRIVATE);
    if mapping_kind == 0 || mapping_kind == (MAP_SHARED | MAP_PRIVATE) {
        return Err(KernelError::InvalidValue);
    }

    let is_shared = (flags & MAP_SHARED) != 0;
    let is_anon = (flags & (MAP_ANON | MAP_ANONYMOUS)) != 0;

    // `MAP_FIXED` and `MAP_FIXED_NOREPLACE` are mutually exclusive.
    if (flags & MAP_FIXED) != 0 && (flags & MAP_FIXED_NOREPLACE) != 0 {
        return Err(KernelError::InvalidValue);
    }

    // Enforce NX stack protection policy on `MAP_STACK` mappings.
    mmap_security_policy()
        .check_mmap_prot(flags, prot)
        .map_err(security_err_to_kernel)?;

    let addr = VA::from_value(addr as usize);

    // If `MAP_FIXED` or `MAP_FIXED_NOREPLACE` is specified, the address must be
    // page-aligned and > MMAP_MIN_ADDR.
    if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0
        && (!addr.is_page_aligned() || addr < VA::from_value(MMAP_MIN_ADDR.load(Ordering::SeqCst)))
    {
        return Err(KernelError::InvalidValue);
    }

    let permissions = prot_to_perms(prot);

    let requested_len = len as usize;

    // Validate fixed `MAP_STACK` mappings against canonical user stack bounds.
    if (flags & MAP_STACK) != 0 && (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0 {
        let page_size = elysia_lib::memory::PAGE_SIZE;
        let aligned_len = requested_len
            .checked_add(page_size - 1)
            .map(|n| n & !(page_size - 1))
            .ok_or(KernelError::NoMemory)?;
        StackVma::new_with_flags(
            addr.value() as u64,
            aligned_len as u64,
            0,
            StackKind::ThreadStack,
            flags,
        )
        .map_err(|_| KernelError::InvalidValue)?;
    }

    let (kind, name) = if is_anon {
        if offset != 0 {
            return Err(KernelError::InvalidValue);
        }
        let kind = if is_shared {
            VMAreaKind::SharedAnon(VMSharedMapping::new(Arc::new(SharedAnon::new())))
        } else {
            VMAreaKind::Anon
        };
        let name = if (flags & MAP_STACK) != 0 {
            String::from(ANON_STACK_VMA_NAME)
        } else {
            String::new()
        };
        (kind, name)
    } else {
        // File-backed mapping: require a valid fd and use the provided offset.
        if !(offset as usize).is_multiple_of(elysia_lib::memory::PAGE_SIZE) {
            return Err(KernelError::InvalidValue);
        }

        // Any file mapping needs `MMAP_R`, even `PROT_NONE`, as FreeBSD's
        // `CAP_MMAP` does.
        let file = {
            let _fds_arc = ctx.shared().fd_table.shared();
            let fds = _fds_arc.lock_save_irq();
            fds.rights(fd)?
                .check_mmap(
                    true,
                    prot & PROT_WRITE != 0,
                    prot & PROT_EXEC != 0,
                    is_shared,
                )
                .map_err(crate::process::capsicum::errno)?;
            fds.get(fd).ok_or(KernelError::BadFd)?
        };

        if is_shared {
            let (is_secret, memfd_backing, dev_backing, open_flags, file_inode, file_path) = {
                let mut guard = file.lock().await;
                let is_secret = guard.0.anonymous_name() == Some(MEMFD_SECRET_ANON_NAME);
                let open_flags = guard.1.flags;
                let memfd_backing = guard.0.as_memfd().map(|memfd| {
                    let seals = memfd.get_seals();
                    let write_sealed = (seals
                        & (crate::fs::memfd::F_SEAL_WRITE | crate::fs::memfd::F_SEAL_FUTURE_WRITE))
                        != 0;
                    (memfd.backing(), write_sealed)
                });
                let dev_backing = if memfd_backing.is_none() {
                    usize::try_from(len)
                        .ok()
                        .and_then(|map_len| guard.0.mmap_shared(offset, map_len))
                } else {
                    None
                };
                (
                    is_secret,
                    memfd_backing,
                    dev_backing,
                    open_flags,
                    file.inode(),
                    file.path().map(|x| x.as_str().to_string()),
                )
            };
            if is_secret {
                SecretPagePolicy::sealed_non_swappable()
                    .validate_mmap(prot, flags)
                    .map_err(map_secret_err)?;
                return Err(KernelError::NotPermitted);
            }

            let writable = open_flags.intersects(
                elysia_lib::fs::OpenFlags::O_RDWR | elysia_lib::fs::OpenFlags::O_WRONLY,
            );
            // `mprotect` must not make a mapping writable that `mmap` would
            // have refused writable, so record whether writes are allowed.
            let shared_mapping = |backing, offset, may_write: bool| {
                let mapping = VMSharedMapping::new_at_offset(backing, offset);
                VMAreaKind::SharedAnon(if may_write {
                    mapping
                } else {
                    mapping.deny_write()
                })
            };
            if let Some((backing, write_sealed)) = memfd_backing {
                if write_sealed && (prot & PROT_WRITE) != 0 {
                    return Err(KernelError::NotPermitted);
                }
                (
                    shared_mapping(backing, offset as usize, !write_sealed),
                    String::from("/memfd:anon"),
                )
            } else if let Some(dev_res) = dev_backing {
                let (backing, sub_offset) = dev_res?;
                if (prot & PROT_WRITE) != 0 && !writable {
                    return Err(KernelError::NotPermitted);
                }
                (
                    shared_mapping(backing, sub_offset as usize, writable),
                    file_path.unwrap_or_else(|| String::from("/dev/dri/card0")),
                )
            } else {
                if (prot & PROT_WRITE) != 0 && !writable {
                    return Err(KernelError::NotPermitted);
                }
                let inode = file_inode.ok_or(KernelError::BadFd)?;
                if (prot & PROT_EXEC) != 0 && crate::fs::VFS.is_noexec_fs(inode.id().fs_id()) {
                    return Err(KernelError::NotPermitted);
                }
                if matches!(
                    inode.getattr().await?.file_type,
                    elysia_lib::fs::FileType::CharDevice(_)
                ) {
                    return Err(KernelError::NotSupported);
                }
                let backing = get_or_create_shared_file_backing(inode);
                (
                    shared_mapping(backing, offset as usize, writable),
                    file_path.unwrap_or_default(),
                )
            }
        } else {
            let (device_mapped, is_secret) = {
                let mut guard = file.lock().await;
                let is_secret = guard.0.anonymous_name() == Some(MEMFD_SECRET_ANON_NAME);
                (guard.0.mmap_shared(0, 0).is_some(), is_secret)
            };
            if device_mapped {
                return Err(KernelError::InvalidValue);
            }
            if is_secret {
                SecretPagePolicy::sealed_non_swappable()
                    .validate_mmap(prot, flags)
                    .map_err(map_secret_err)?;
            }
            let inode = file.inode().ok_or(KernelError::BadFd)?;
            if (prot & PROT_EXEC) != 0 && crate::fs::VFS.is_noexec_fs(inode.id().fs_id()) {
                return Err(KernelError::NotPermitted);
            }
            match inode.getattr().await?.file_type {
                elysia_lib::fs::FileType::CharDevice(desc)
                    if desc.major == crate::drivers::ReservedMajors::Zero as u64
                        && desc.minor == 0 =>
                {
                    // Linux `MAP_PRIVATE` on `/dev/zero` backs the VMA with
                    // truly anonymous zero-filled pages (independent per fault,
                    // never touching the character device).
                    (VMAreaKind::Anon, String::new())
                }
                elysia_lib::fs::FileType::CharDevice(_) => {
                    return Err(KernelError::NotSupported);
                }
                _ => {
                    let name = if is_secret {
                        String::from(MEMFD_SECRET_VMA_NAME)
                    } else {
                        file.path()
                            .map(|x| x.as_str().to_string())
                            .unwrap_or_default()
                    };

                    (VMAreaKind::new_file(inode, offset, len), name)
                }
            }
        }
    };

    let address_request = if addr.is_null() {
        AddressRequest::Any
    } else if (flags & MAP_FIXED_NOREPLACE) != 0 {
        AddressRequest::Fixed {
            address: addr,
            permit_overlap: false,
        }
    } else if (flags & MAP_FIXED) != 0 {
        // MAP_FIXED: Map at this exact address, destroying any existing
        // mappings in that range.
        AddressRequest::Fixed {
            address: addr,
            permit_overlap: true,
        }
    } else {
        // No MAP_FIXED flags: The provided address is just a hint.
        AddressRequest::Hint(addr)
    };

    // Lock the task and call the core memory manager to perform the mapping.
    let proc_vm = ctx.shared().vm.shared_vm();
    if shared_file_flush_needed_for_mmap((flags & MAP_FIXED) != 0, requested_len)
        && let Some(aligned_len) = requested_len
            .checked_add(elysia_lib::memory::PAGE_SIZE - 1)
            .map(|n| n & !(elysia_lib::memory::PAGE_SIZE - 1))
        && addr.value().checked_add(aligned_len).is_some()
    {
        let aligned = VirtMemoryRegion::new(addr, aligned_len);
        if let Err(err) = sync_shared_file_vmas(&proc_vm, aligned).await {
            log::warn!("mmap(MAP_FIXED): MAP_SHARED writeback failed: {err:?}");
        }
    }
    let (new_mapping_addr, pages) = proc_vm.lock_save_irq().mm_mut().mmap_replacing(
        address_request,
        requested_len,
        permissions,
        kind,
        name,
    )?;
    free_unmapped_pages(pages)?;

    Ok(new_mapping_addr.value())
}

fn free_unmapped_pages(pages: Vec<PageFrame>) -> Result<()> {
    if pages.is_empty() {
        return Ok(());
    }

    // Each unmapped frame owns one reference, even if other processes share it.
    let allocator = crate::memory::PAGE_ALLOC
        .get()
        .ok_or(KernelError::NoMemory)?;

    for p in pages {
        // SAFETY: unmapping transfers this page-table reference to us.
        let tmp = unsafe { allocator.alloc_from_region(p.as_phys_range()) };
        drop(tmp);
    }

    Ok(())
}

pub async fn sys_munmap(ctx: &ProcessCtx, addr: VA, len: usize) -> Result<usize> {
    let region = VirtMemoryRegion::new(addr, len);
    let proc_vm = ctx.shared().vm.shared_vm();
    // Refuse before unregistering userfaultfd ranges or writing back, so a
    // sealed range is left exactly as it was.
    if addr.is_page_aligned() && len > 0 && addr.value().checked_add(len).is_some() {
        proc_vm
            .lock_save_irq()
            .mm()
            .ensure_unsealed(region.align_to_page_boundary())?;
    }
    if len > 0
        && let Some(end) = addr.value().checked_add(len)
    {
        super::userfaultfd::unregister_range(Arc::as_ptr(&proc_vm) as usize, addr.value(), end);
    }
    if let Err(err) = sync_shared_file_vmas(&proc_vm, region).await {
        log::warn!("munmap: MAP_SHARED writeback failed: {err:?}");
    }
    let pages = proc_vm.lock_save_irq().mm_mut().munmap(region)?;
    free_unmapped_pages(pages)?;
    Ok(0)
}

const MS_ASYNC: u64 = 1;
const MS_INVALIDATE: u64 = 2;
const MS_SYNC: u64 = 4;

pub async fn sys_msync(ctx: &ProcessCtx, addr: VA, len: usize, flags: u64) -> Result<usize> {
    if !addr.is_page_aligned() || (flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0 {
        return Err(KernelError::InvalidValue);
    }
    if (flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0 {
        return Err(KernelError::InvalidValue);
    }
    if len == 0 {
        return Ok(0);
    }
    let region = VirtMemoryRegion::new(addr, len);
    let proc_vm = ctx.shared().vm.shared_vm();
    sync_shared_file_vmas(&proc_vm, region).await?;
    Ok(0)
}

fn collect_shared_file_targets(
    vm: &crate::process::ProcVM,
    req: Option<(usize, usize)>,
) -> Vec<(Arc<SharedFileBacking>, usize, usize)> {
    vm.mm()
        .iter_vmas()
        .filter_map(|vma| {
            if !vma.permissions().write {
                return None;
            }
            let VMAreaKind::SharedAnon(mapping) = vma.kind() else {
                return None;
            };
            let sf = mapping
                .backing()
                .as_any()
                .and_then(|a| a.downcast_ref::<SharedFileBacking>())?;
            let (file_start, len) = shared_file_overlap_range(
                req,
                vma.region.start_address().value(),
                vma.region.end_address().value(),
                mapping.offset(),
            )?;
            Some((sf.arc_self(), file_start, len))
        })
        .collect()
}

async fn flush_shared_file_targets(
    targets: Vec<(Arc<SharedFileBacking>, usize, usize)>,
) -> Result<()> {
    let mut first_err = None;
    for (backing, start_off, len) in targets {
        if let Err(err) = backing.sync_range(start_off, len).await
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub(crate) async fn sync_all_shared_file_vmas(
    proc_vm: &Arc<crate::sync::SpinLock<crate::process::ProcVM>>,
) -> Result<()> {
    let targets = {
        let vm = proc_vm.lock_save_irq();
        collect_shared_file_targets(&vm, None)
    };
    flush_shared_file_targets(targets).await
}

async fn sync_shared_file_vmas(
    proc_vm: &Arc<crate::sync::SpinLock<crate::process::ProcVM>>,
    region: VirtMemoryRegion,
) -> Result<()> {
    let targets = {
        let vm = proc_vm.lock_save_irq();
        collect_shared_file_targets(
            &vm,
            Some((region.start_address().value(), region.end_address().value())),
        )
    };
    flush_shared_file_targets(targets).await
}

pub async fn sys_mremap(
    ctx: &ProcessCtx,
    old_addr: VA,
    old_len: usize,
    new_len: usize,
    flags: u64,
    new_addr: VA,
) -> Result<usize> {
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return Err(KernelError::InvalidValue);
    }

    if old_len == 0 {
        // Linux only allows this special case for shareable mappings, which elysia does not support yet.
        return Err(KernelError::InvalidValue);
    }

    if new_len == 0 || !old_addr.is_page_aligned() {
        return Err(KernelError::InvalidValue);
    }

    if (flags & MREMAP_DONTUNMAP) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let destination = if (flags & MREMAP_FIXED) != 0 {
        if (flags & MREMAP_MAYMOVE) == 0 || !new_addr.is_page_aligned() {
            return Err(KernelError::InvalidValue);
        }

        let old_region = VirtMemoryRegion::new(old_addr, old_len).align_to_page_boundary();
        let new_region = VirtMemoryRegion::new(new_addr, new_len).align_to_page_boundary();

        if old_region.overlaps(new_region) {
            return Err(KernelError::InvalidValue);
        }

        RemapDestination::Fixed(new_addr)
    } else if (flags & MREMAP_MAYMOVE) != 0 {
        RemapDestination::MayMove
    } else {
        RemapDestination::InPlaceOnly
    };

    let proc_vm = ctx.shared().vm.shared_vm();
    let (new_mapping_addr, pages_to_free) =
        proc_vm
            .lock_save_irq()
            .mm_mut()
            .mremap(old_addr, old_len, new_len, destination)?;

    free_unmapped_pages(pages_to_free)?;

    Ok(new_mapping_addr.value())
}

const MADV_NORMAL: i32 = 0;
const MADV_RANDOM: i32 = 1;
const MADV_SEQUENTIAL: i32 = 2;
const MADV_WILLNEED: i32 = 3;
const MADV_DONTNEED: i32 = 4;
const MADV_FREE: i32 = 8;
const MADV_DONTFORK: i32 = 10;
const MADV_DOFORK: i32 = 11;
const MADV_HUGEPAGE: i32 = 14;
const MADV_NOHUGEPAGE: i32 = 15;
const MADV_REMOVE: i32 = 9;
const MADV_DONTDUMP: i32 = 16;
const MADV_DODUMP: i32 = 17;
const MADV_WIPEONFORK: i32 = 18;
const MADV_DONTNEED_LOCKED: i32 = 24;

/// Process-global protection-key pool (`1..=15`) wired to `pkey_alloc(2)` /
/// `pkey_free(2)` when hardware PKU is enabled.
static KERNEL_PKEY_POOL: PkeyAllocator = PkeyAllocator::new();

fn xom_err_to_kernel(err: XomError) -> KernelError {
    match err {
        XomError::InvalidKey | XomError::KeyNotAllocated | XomError::XomRequiresKey => {
            KernelError::InvalidValue
        }
        XomError::KeysExhausted => KernelError::NoSpace,
        XomError::WxViolation => KernelError::NotPermitted,
    }
}

/// Handles `mseal(2)`, which permanently seals the mappings in a range.
pub fn sys_mseal(ctx: &ProcessCtx, addr: VA, len: usize, flags: u64) -> Result<usize> {
    check_mseal_flags(flags).map_err(|_| KernelError::InvalidValue)?;

    ctx.shared()
        .vm
        .shared_vm()
        .lock_save_irq()
        .mm_mut()
        .mseal(addr, len)?;

    Ok(0)
}

pub async fn sys_mprotect(ctx: &ProcessCtx, addr: VA, len: usize, prot: u64) -> Result<usize> {
    sys_mprotect_impl(ctx, addr, len, prot, None).await
}

/// Handles `pkey_mprotect(2)`, holding a single `proc_vm` lock across
/// `mseal(2)` / `memfd_secret(2)` immutability, key validation, `NX` stack
/// policy, `W^X`, `XOM`, and `noexec` checks to eliminate lock-drop TOCTOU.
pub async fn sys_pkey_mprotect(
    ctx: &ProcessCtx,
    addr: VA,
    len: usize,
    prot: u64,
    pkey: i32,
) -> Result<usize> {
    sys_mprotect_impl(ctx, addr, len, prot, Some(pkey)).await
}

fn lockdown_err_to_kernel(verdict: LockdownVerdict) -> Result<usize> {
    match verdict {
        LockdownVerdict::Allow => Ok(0),
        LockdownVerdict::DenySigAbrt
        | LockdownVerdict::DenySigSegv
        | LockdownVerdict::DenyEperm => Err(KernelError::NotPermitted),
        LockdownVerdict::DenyEinval => Err(KernelError::InvalidValue),
    }
}

async fn sys_mprotect_impl(
    ctx: &ProcessCtx,
    addr: VA,
    len: usize,
    prot: u64,
    pkey: Option<i32>,
) -> Result<usize> {
    let perms = prot_to_perms(prot);
    let region = VirtMemoryRegion::new(addr, len);
    let proc_vm = ctx.shared().vm.shared_vm();
    let mut flushed = false;
    loop {
        // Scope `vm_guard` strictly inside a block so the `!Send`
        // `SpinLockIrqGuard` cannot be captured across `.await` below.
        let flush_targets = {
            let mut vm_guard = proc_vm.lock_save_irq();
            // Like Linux, a sealed range gives `EPERM` before any other check; also
            // forbid upgrading stack VMAs (`[stack]` / `[anon:stack]`) to `PROT_EXEC`.
            let checked_range =
                addr.is_page_aligned() && len > 0 && addr.value().checked_add(len).is_some();
            let (is_sealed, is_stack, is_secret) = if checked_range {
                let aligned = region.align_to_page_boundary();
                let sealed = vm_guard.mm().ensure_unsealed(aligned).is_err();
                let stack = vm_guard
                    .mm()
                    .iter_vmas()
                    .any(|vma| vma.region().overlaps(aligned) && is_stack_vma_name(vma.name()));
                let secret = vm_guard.mm().iter_vmas().any(|vma| {
                    vma.region().overlaps(aligned) && vma.name() == MEMFD_SECRET_VMA_NAME
                });
                (sealed, stack, secret)
            } else {
                (false, false, false)
            };
            let policy = mmap_security_policy();
            if let Some(requested_pkey) = pkey {
                let key_allocated = u8::try_from(requested_pkey)
                    .is_ok_and(|k| k == 0 || KERNEL_PKEY_POOL.is_allocated(k));
                let verdict = evaluate_pkey_mprotect_lockdown(
                    policy,
                    prot,
                    requested_pkey,
                    is_sealed,
                    is_stack,
                    is_secret,
                    key_allocated,
                );
                lockdown_err_to_kernel(verdict)?;
                let validated_key = requested_pkey as u8;
                let _is_xom =
                    validate_xom_pkey_request(prot, validated_key).map_err(xom_err_to_kernel)?;
            } else {
                if is_secret {
                    SecretPagePolicy::sealed_non_swappable()
                        .check_mprotect(prot)
                        .map_err(map_secret_err)?;
                }
                policy
                    .check_mprotect(prot, is_sealed, is_stack)
                    .map_err(security_err_to_kernel)?;
            }
            // Like Linux, a shared mapping whose backing was not opened for writing
            // cannot be upgraded to writable.
            if perms.write && len > 0 && vm_guard.mm().iter_vmas().any(|vma| {
                vma.region().overlaps(region)
                    && matches!(vma.kind(), VMAreaKind::SharedAnon(shared) if !shared.may_write())
            }) {
                return Err(FsError::PermissionDenied.into());
            }
            if perms.execute && len > 0 {
                for vma in vm_guard.mm().iter_vmas() {
                    if !vma.region().overlaps(region) {
                        continue;
                    }
                    let is_noexec = match vma.kind() {
                        VMAreaKind::File(fm) => crate::fs::VFS.is_noexec_fs(fm.file().id().fs_id()),
                        VMAreaKind::SharedAnon(shared) => shared
                            .backing()
                            .as_any()
                            .and_then(|any| any.downcast_ref::<SharedFileBacking>())
                            .is_some_and(|backing| crate::fs::VFS.is_noexec_fs(backing.fs_id())),
                        VMAreaKind::Anon => false,
                    };
                    if is_noexec {
                        return Err(KernelError::NotPermitted);
                    }
                }
            }
            if !flushed
                && checked_range
                && shared_file_flush_needed_for_mprotect(true, perms.write, true)
            {
                let targets = collect_shared_file_targets(
                    &vm_guard,
                    Some((region.start_address().value(), region.end_address().value())),
                );
                if !targets.is_empty() {
                    targets
                } else {
                    vm_guard.mm_mut().mprotect(region, perms)?;
                    return Ok(0);
                }
            } else {
                vm_guard.mm_mut().mprotect(region, perms)?;
                return Ok(0);
            }
        };
        if let Err(err) = flush_shared_file_targets(flush_targets).await {
            log::warn!("mprotect: MAP_SHARED writeback failed: {err:?}");
        }
        flushed = true;
    }
}

/// Handles `pkey_alloc(2)`. Validates `flags == 0` and known `init_val` bits;
/// allocates a non-zero key (`1..=15`) from [`KERNEL_PKEY_POOL`] when hardware
/// PKU protection keys are enabled, or returns `ENOSPC` otherwise.
pub fn sys_pkey_alloc(flags: u64, init_val: u64) -> Result<usize> {
    let _ = security::mitigations::validate_pkey_alloc(flags, init_val)
        .map_err(security_err_to_kernel)?;
    if !mmap_security_policy().enable_pku {
        return Err(KernelError::NoSpace);
    }
    let key = KERNEL_PKEY_POOL.alloc_key().map_err(xom_err_to_kernel)?;
    Ok(usize::from(key))
}

/// Handles `pkey_free(2)`. Rejects default key `0`, out-of-range keys, and
/// keys not currently allocated in [`KERNEL_PKEY_POOL`].
pub fn sys_pkey_free(pkey: i32) -> Result<usize> {
    let key = security::mitigations::validate_pkey(pkey).map_err(security_err_to_kernel)?;
    if !mmap_security_policy().enable_pku {
        if key == 0 {
            return Err(KernelError::InvalidValue);
        }
        return Ok(0);
    }
    KERNEL_PKEY_POOL.free_key(key).map_err(xom_err_to_kernel)?;
    Ok(0)
}

pub async fn sys_madvise(ctx: &ProcessCtx, addr: VA, len: usize, advice: i32) -> Result<usize> {
    if !addr.is_page_aligned() {
        return Err(KernelError::InvalidValue);
    }

    // Advice that can discard page contents is refused on sealed private
    // anonymous read-only memory, as Linux `mseal(2)` does.
    if matches!(
        advice,
        MADV_DONTNEED
            | MADV_FREE
            | MADV_REMOVE
            | MADV_DONTFORK
            | MADV_WIPEONFORK
            | MADV_DONTNEED_LOCKED
    ) && len > 0
    {
        addr.value().checked_add(len).ok_or(KernelError::NoMemory)?;
        let region = VirtMemoryRegion::new(addr, len).align_to_page_boundary();
        ctx.shared()
            .vm
            .shared_vm()
            .lock_save_irq()
            .mm()
            .ensure_discardable(region)?;
    }

    match advice {
        MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_FREE | MADV_DONTFORK
        | MADV_DOFORK | MADV_HUGEPAGE | MADV_NOHUGEPAGE | MADV_DONTDUMP | MADV_DODUMP => Ok(0),
        MADV_DONTNEED => {
            if len == 0 {
                return Ok(0);
            }
            let region = VirtMemoryRegion::new(addr, len);
            let proc_vm = ctx.shared().vm.shared_vm();
            let pages = proc_vm.lock_save_irq().mm_mut().madvise_dontneed(region)?;
            free_unmapped_pages(pages)?;
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

/// Validates and records `mlockall(2)` flags on the calling process VM.
pub fn sys_mlockall(ctx: &ProcessCtx, flags: i32) -> Result<usize> {
    elysia_lib::memory::proc_vm::validate_mlockall_flags(flags)?;
    ctx.shared()
        .vm
        .shared_vm()
        .lock_save_irq()
        .set_mlockall_flags(flags);
    Ok(0)
}

/// Clears any active `mlockall(2)` flags on the calling process VM.
pub fn sys_munlockall(ctx: &ProcessCtx) -> Result<usize> {
    ctx.shared()
        .vm
        .shared_vm()
        .lock_save_irq()
        .set_mlockall_flags(0);
    Ok(0)
}
