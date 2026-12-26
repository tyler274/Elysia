//! `memfd_secret(2)` kernel facade (syscall `447`) backed by
//! [`elysia_lib::pkru::SecretPagePolicy`] (zero `unsafe`).
//!
//! Secret backing files are private-only, non-executable, barred from
//! `MAP_STACK`, non-swappable, forbidden from `userfaultfd(2)`, sealed against
//! `mprotect(2)` changes, and explicitly zeroized before release on `Drop`.

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use async_trait::async_trait;
use core::sync::atomic::{AtomicU64, Ordering};
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::attr::{FileAttr, FilePermissions};
use elysia_lib::fs::{FileType, Inode, InodeId, OpenFlags};
use elysia_lib::memory::PAGE_SIZE;
use elysia_lib::memory::address::UA;
use elysia_lib::memory::asi_secret::{
    AtomicSecretQuota, MAX_MEMFD_SECRET_GLOBAL_PAGES, secret_page_count,
};
use elysia_lib::pkru::{SecretMappingError, SecretPagePolicy};

use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::SpinLock;

/// Anonymous file name identifying a `memfd_secret(2)` descriptor.
pub const MEMFD_SECRET_ANON_NAME: &str = "anon_inode:[memfd_secret]";
/// VMA name attached to private `memfd_secret(2)` mappings.
pub const MEMFD_SECRET_VMA_NAME: &str = "[anon:secret]";

const MEMFD_SECRET_FS_ID: u64 = 0x6d65_6d73_6563;
const SCRUB_CHUNK_SIZE: usize = 512;
static NEXT_SECRET_INO: AtomicU64 = AtomicU64::new(1);
static GLOBAL_SECRET_QUOTA: AtomicSecretQuota =
    AtomicSecretQuota::new(MAX_MEMFD_SECRET_GLOBAL_PAGES);

/// Maps a [`SecretMappingError`] into the matching [`KernelError`].
pub fn map_secret_err(err: SecretMappingError) -> KernelError {
    match err {
        SecretMappingError::InvalidFlags | SecretMappingError::SizeLimitExceeded => {
            KernelError::InvalidValue
        }
        SecretMappingError::SharedMappingForbidden
        | SecretMappingError::ExecForbidden
        | SecretMappingError::StackMappingForbidden
        | SecretMappingError::SwapForbidden
        | SecretMappingError::UffdForbidden
        | SecretMappingError::Sealed => KernelError::NotPermitted,
    }
}

fn scrub_backing_range(backing: &SharedAnon, start: usize, end: usize) {
    let _ = scrub_backing_range_checked(backing, start, end);
}

fn scrub_backing_range_checked(backing: &SharedAnon, start: usize, end: usize) -> Result<()> {
    if end <= start {
        return Ok(());
    }
    let zeros = [0u8; SCRUB_CHUNK_SIZE];
    let mut off = start;
    while off < end {
        let chunk = (end - off).min(SCRUB_CHUNK_SIZE);
        backing.write_at(off, &zeros[..chunk])?;
        off += chunk;
    }
    Ok(())
}

/// Per-inode metadata guarded by a single [`SpinLock`] so `truncate`,
/// `read_at`, `getattr`, and `MemfdSecretInode::drop` serialize size,
/// backing-page scrub/truncate, and `GLOBAL_SECRET_QUOTA` updates.
///
/// Lock order: `SecretSizeState` is always acquired before `SharedAnon::pages`.
struct SecretSizeState {
    size: usize,
    reserved_pages: u32,
    dropped: bool,
}

impl SecretSizeState {
    const fn new() -> Self {
        Self {
            size: 0,
            reserved_pages: 0,
            dropped: false,
        }
    }
}

fn apply_truncate_locked(
    state: &mut SecretSizeState,
    backing: &SharedAnon,
    quota: &AtomicSecretQuota,
    new_size: usize,
) -> Result<()> {
    if state.dropped {
        return Err(KernelError::InvalidValue);
    }
    let cur_size = state.size;
    let cur_pages = state.reserved_pages;
    let target_pages = secret_page_count(new_size).map_err(|_| KernelError::InvalidValue)?;
    if new_size < cur_size {
        scrub_backing_range_checked(backing, new_size, cur_size)?;
        backing.truncate(new_size);
        if target_pages < cur_pages {
            let delta = cur_pages - target_pages;
            state.reserved_pages = target_pages;
            let _ = quota.release_pages(delta);
        }
    } else if new_size > cur_size {
        let reserved_delta = target_pages.saturating_sub(cur_pages);
        if reserved_delta > 0 {
            quota
                .reserve_pages(reserved_delta)
                .map_err(|_| KernelError::NoMemory)?;
        }
        let gap = new_size - cur_size;
        let zeros = [0u8; SCRUB_CHUNK_SIZE];
        let mut off = cur_size;
        let mut rem = gap;
        while rem > 0 {
            let chunk = rem.min(SCRUB_CHUNK_SIZE);
            if let Err(err) = backing.write_at(off, &zeros[..chunk]) {
                backing.truncate(cur_size);
                if reserved_delta > 0 {
                    let _ = quota.release_pages(reserved_delta);
                }
                return Err(err);
            }
            off += chunk;
            rem -= chunk;
        }
        if reserved_delta > 0 {
            state.reserved_pages = target_pages;
        }
    }
    state.size = new_size;
    Ok(())
}

fn release_secret_inode_locked(
    state: &SpinLock<SecretSizeState>,
    backing: &SharedAnon,
    quota: &AtomicSecretQuota,
) {
    let mut guard = state.lock_save_irq();
    // Scrub only when the last fd/VMA reference to the secret inode drops
    // so `close(fd)` after `mmap` does not wipe live private mappings.
    let size = core::mem::replace(&mut guard.size, 0);
    scrub_backing_range(backing, 0, size);
    backing.truncate(0);
    let pages = core::mem::replace(&mut guard.reserved_pages, 0);
    guard.dropped = true;
    if pages > 0 {
        let _ = quota.release_pages(pages);
    }
}

struct MemfdSecretInode {
    id: InodeId,
    backing: Arc<SharedAnon>,
    state: Arc<SpinLock<SecretSizeState>>,
}

impl Drop for MemfdSecretInode {
    fn drop(&mut self) {
        release_secret_inode_locked(&self.state, &self.backing, &GLOBAL_SECRET_QUOTA);
    }
}

#[async_trait]
impl Inode for MemfdSecretInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let state = self.state.lock_save_irq();
        let size = state.size;
        let offset = offset as usize;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = (size - offset).min(buf.len());
        self.backing.read_at(offset, &mut buf[..n]);
        Ok(n)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let size = self.state.lock_save_irq().size as u64;
        Ok(FileAttr {
            id: self.id,
            size,
            block_size: PAGE_SIZE as u32,
            blocks: size.div_ceil(512),
            file_type: FileType::File,
            nlinks: 1,
            permissions: FilePermissions::S_IRUSR | FilePermissions::S_IWUSR,
            ..Default::default()
        })
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct MemfdSecret {
    backing: Arc<SharedAnon>,
    state: Arc<SpinLock<SecretSizeState>>,
    _policy: SecretPagePolicy,
}

impl MemfdSecret {
    fn new(policy: SecretPagePolicy) -> (Self, Arc<dyn Inode>) {
        let backing = Arc::new(SharedAnon::new());
        let state = Arc::new(SpinLock::new(SecretSizeState::new()));
        let ino = NEXT_SECRET_INO.fetch_add(1, Ordering::Relaxed);
        let inode: Arc<dyn Inode> = Arc::new(MemfdSecretInode {
            id: InodeId::from_fsid_and_inodeid(MEMFD_SECRET_FS_ID, ino),
            backing: backing.clone(),
            state: state.clone(),
        });
        (
            Self {
                backing,
                state,
                _policy: policy,
            },
            inode,
        )
    }
}

#[async_trait]
impl FileOps for MemfdSecret {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some(MEMFD_SECRET_ANON_NAME)
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        // Like Linux `memfd_secret(2)`, secret descriptors are mmap-only.
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn truncate(&mut self, _ctx: &FileCtx, new_size: usize) -> Result<()> {
        self._policy
            .validate_truncate(new_size)
            .map_err(map_secret_err)?;
        let mut state = self.state.lock_save_irq();
        apply_truncate_locked(&mut state, &self.backing, &GLOBAL_SECRET_QUOTA, new_size)
    }
}

/// Handles `memfd_secret(2)` (Linux syscall `447` / `0x1bf` on x86_64 & aarch64).
pub fn sys_memfd_secret(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    let cloexec = SecretPagePolicy::validate_create_flags(flags).map_err(map_secret_err)?;
    let policy = SecretPagePolicy::sealed_non_swappable();
    let (secret, inode) = MemfdSecret::new(policy);
    let mut open_file = OpenFile::new(Box::new(secret), OpenFlags::O_RDWR);
    open_file.set_inode(inode);
    let fd_flags = if cloexec {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    Ok(ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(Arc::new(open_file), fd_flags)?
        .as_raw() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysia_macros::ktest;

    #[ktest]
    fn memfd_secret_truncate_and_drop_preserve_quota_invariant() {
        let quota = AtomicSecretQuota::new(4);
        let backing = SharedAnon::new();
        let state = SpinLock::new(SecretSizeState::new());

        {
            let mut guard = state.lock_save_irq();
            apply_truncate_locked(&mut guard, &backing, &quota, 2 * PAGE_SIZE).unwrap();
            assert_eq!(guard.size, 2 * PAGE_SIZE);
            assert_eq!(guard.reserved_pages, 2);
            assert_eq!(quota.live_pages(), 2);

            // Exceeding the quota must fail closed without mutating state.
            assert_eq!(
                apply_truncate_locked(&mut guard, &backing, &quota, 5 * PAGE_SIZE),
                Err(KernelError::NoMemory)
            );
            assert_eq!(guard.size, 2 * PAGE_SIZE);
            assert_eq!(guard.reserved_pages, 2);
            assert_eq!(quota.live_pages(), 2);

            // Shrinking releases only the delta.
            apply_truncate_locked(&mut guard, &backing, &quota, PAGE_SIZE).unwrap();
            assert_eq!(guard.size, PAGE_SIZE);
            assert_eq!(guard.reserved_pages, 1);
            assert_eq!(quota.live_pages(), 1);
        }

        // Dropping releases the exact remaining pages and marks the inode dropped.
        release_secret_inode_locked(&state, &backing, &quota);
        assert_eq!(quota.live_pages(), 0);
        // Repeating drop must be idempotent (zero double-release).
        release_secret_inode_locked(&state, &backing, &quota);
        assert_eq!(quota.live_pages(), 0);

        // Any late truncate serialized after drop must fail closed with zero quota drift.
        let mut guard = state.lock_save_irq();
        assert!(guard.dropped);
        assert_eq!(
            apply_truncate_locked(&mut guard, &backing, &quota, PAGE_SIZE),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(guard.size, 0);
        assert_eq!(guard.reserved_pages, 0);
        assert_eq!(quota.live_pages(), 0);
    }
}
