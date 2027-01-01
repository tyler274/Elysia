//! In-memory temporary filesystem (tmpfs).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    borrow::ToOwned,
    boxed::Box,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::time::Duration;
use core::{
    cmp::min,
    marker::PhantomData,
    sync::atomic::{AtomicU64, Ordering},
};
use elysia_core::{
    CpuOps,
    error::{FsError, KernelError, Result},
};
use memory::{
    PAGE_SIZE, address::AddressTranslator, allocators::phys::PageAllocGetter,
    claimed_page::ClaimedPage,
};
use sync::spinlock::SpinLockIrq;
use vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
    casefold::{CaseSensitivity, CasefoldLookupResult, lookup_entry_casefold},
    path::Path,
    pathbuf::PathBuf,
};

const BLOCK_SZ: usize = PAGE_SIZE;

// Upper bound on sparse regular file pages in tmpfs (256 MiB at 4 KiB pages)
// so large runtime files (e.g. journald's 8 MiB system.journal) succeed
// while capping runaway allocations.
const MAX_BLOCKS: usize = 65_536;
const MAX_SZ: usize = BLOCK_SZ * MAX_BLOCKS;

struct TmpFsRegInner<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    blocks: Vec<ClaimedPage<C, G, T>>,
    size: usize,
    quota: Option<Arc<mount::AtomicRamfsQuota>>,
}

impl<C, G, T> Drop for TmpFsRegInner<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn drop(&mut self) {
        if let Some(q) = &self.quota {
            q.free_bytes(self.blocks.len() as u64 * BLOCK_SZ as u64);
        }
    }
}

impl<C, G, T> TmpFsRegInner<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn ensure_block(&mut self, block_idx: usize) -> Result<&mut ClaimedPage<C, G, T>> {
        if block_idx >= MAX_BLOCKS {
            return Err(FsError::OutOfBounds.into());
        }
        // Ensure no discontinuity. If we write to block 5, blocks 0-4 must exist.
        // We allocate and push up to and including the target block_idx.
        while self.blocks.len() <= block_idx {
            if let Some(q) = &self.quota {
                q.try_alloc_bytes(BLOCK_SZ as u64)
                    .map_err(|_| KernelError::NoSpace)?;
            }
            match ClaimedPage::<C, G, T>::alloc_zeroed() {
                Ok(new_page) => self.blocks.push(new_page),
                Err(err) => {
                    if let Some(q) = &self.quota {
                        q.free_bytes(BLOCK_SZ as u64);
                    }
                    return Err(err);
                }
            }
        }

        Ok(&mut self.blocks[block_idx])
    }
}

struct TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    id: InodeId,
    attr: SpinLockIrq<FileAttr, C>,
    inner: SpinLockIrq<TmpFsRegInner<C, G, T>, C>,
}

impl<C, G, T> TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn new(
        id: InodeId,
        permissions: FilePermissions,
        quota: Option<Arc<mount::AtomicRamfsQuota>>,
    ) -> Result<Self> {
        Ok(Self {
            id,
            attr: SpinLockIrq::new(FileAttr {
                id,
                file_type: FileType::File,
                size: 0,
                nlinks: 1,
                permissions,
                ..Default::default()
            }),
            inner: SpinLockIrq::new(TmpFsRegInner {
                blocks: Vec::new(),
                size: 0,
                quota,
            }),
        })
    }

    fn offset_to_block_locus(offset: usize) -> (usize, usize) {
        (offset / BLOCK_SZ, offset % BLOCK_SZ)
    }
}

#[async_trait]
impl<C, G, T> Inode for TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Ok(mut cur_offset) = usize::try_from(offset) else {
            return Ok(0);
        };
        let inner = self.inner.lock_save_irq();

        if cur_offset >= inner.size {
            return Ok(0);
        }

        let mut bytes_to_read = min(inner.size - cur_offset, buf.len());
        let mut total_read = 0;

        while bytes_to_read > 0 {
            let (blk_idx, blk_offset) = Self::offset_to_block_locus(cur_offset);

            // Check if this block is actually allocated (sparse file protection).
            if let Some(block) = inner.blocks.get(blk_idx) {
                let bytes_in_block = BLOCK_SZ - blk_offset;
                let chunk_len = min(bytes_to_read, bytes_in_block);

                buf[total_read..total_read + chunk_len]
                    .copy_from_slice(&block.as_slice()[blk_offset..blk_offset + chunk_len]);

                cur_offset += chunk_len;
                total_read += chunk_len;
                bytes_to_read -= chunk_len;
            } else {
                // POSIX sparse hole: reads past unallocated blocks up to `size` return zeros.
                let bytes_in_block = BLOCK_SZ - blk_offset;
                let chunk_len = min(bytes_to_read, bytes_in_block);

                buf[total_read..total_read + chunk_len].fill(0);

                cur_offset += chunk_len;
                total_read += chunk_len;
                bytes_to_read -= chunk_len;
            }
        }

        Ok(total_read)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let Ok(mut cur_offset) = usize::try_from(offset) else {
            return Err(FsError::OutOfBounds.into());
        };
        if cur_offset >= MAX_SZ {
            return Err(FsError::OutOfBounds.into());
        }

        let mut inner = self.inner.lock_save_irq();

        // Calculate how much we can write without exceeding MAX_SZ
        let available_space = MAX_SZ.saturating_sub(cur_offset);
        let mut bytes_to_write = min(buf.len(), available_space);

        if bytes_to_write == 0 {
            return Ok(0);
        }

        let mut total_written = 0;

        while bytes_to_write > 0 {
            let (blk_idx, blk_offset) = Self::offset_to_block_locus(cur_offset);

            // Ensure the block exists
            let block = inner.ensure_block(blk_idx)?;

            let bytes_in_block = BLOCK_SZ - blk_offset;
            let chunk_len = min(bytes_to_write, bytes_in_block);

            block.as_slice_mut()[blk_offset..blk_offset + chunk_len]
                .copy_from_slice(&buf[total_written..total_written + chunk_len]);

            cur_offset += chunk_len;
            total_written += chunk_len;
            bytes_to_write -= chunk_len;
        }

        // Update file size if we extended it
        if cur_offset > inner.size {
            inner.size = cur_offset;
        }
        self.attr.lock_save_irq().size = inner.size as _;

        Ok(total_written)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let mut inner = self.inner.lock_save_irq();
        let new_size = usize::try_from(size).map_err(|_| FsError::OutOfBounds)?;

        if new_size > MAX_SZ {
            return Err(FsError::OutOfBounds.into());
        }

        // Handle Expansion
        if new_size > inner.size {
            // We just update the size. The holes are implicitly zeroed by
            // read_at logic, and write_at will fill them with zeroed pages when
            // touched.
            inner.size = new_size;
            self.attr.lock_save_irq().size = size;
            return Ok(());
        }

        // 2. Handle Shrinking
        if new_size < inner.size {
            // Calculate number of blocks required for the new size.
            let new_blk_count = new_size.div_ceil(BLOCK_SZ);

            // Drop excess ClaimedPage entries to return frames to the allocator.
            let old_blk_count = inner.blocks.len();
            inner.blocks.truncate(new_blk_count);
            if old_blk_count > new_blk_count
                && let Some(q) = &inner.quota
            {
                q.free_bytes((old_blk_count - new_blk_count) as u64 * BLOCK_SZ as u64);
            }

            // Zero out trailing data in the last retained page. This is POSIX
            // behavior: bytes past the new EOF must appear as zero if we extend
            // the file later.
            if new_blk_count > 0 && inner.blocks.len() == new_blk_count {
                let offset_in_block = new_size % BLOCK_SZ;
                if offset_in_block > 0 {
                    inner.blocks[new_blk_count - 1].as_slice_mut()[offset_in_block..].fill(0);
                }
            }

            inner.size = new_size;
        }
        self.attr.lock_save_irq().size = inner.size as _;

        Ok(())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attr.lock_save_irq().clone();
        attr.id = self.id;
        attr.blocks = (self.inner.lock_save_irq().blocks.len() as u64)
            .saturating_mul((BLOCK_SZ / 512) as u64);
        Ok(attr)
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        let new_size = usize::try_from(attr.size).map_err(|_| FsError::OutOfBounds)?;
        if new_size > MAX_SZ {
            return Err(FsError::OutOfBounds.into());
        }
        self.inner.lock_save_irq().size = new_size;
        *self.attr.lock_save_irq() = attr;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct TmpFsDirEnt {
    cookie: u64,
    name: String,
    id: InodeId,
    kind: FileType,
    inode: Arc<dyn Inode>,
}

struct TmpFsDirEntries {
    items: Vec<TmpFsDirEnt>,
    next_cookie: u64,
}

impl TmpFsDirEntries {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            next_cookie: 1,
        }
    }

    fn has_cookie_room(&self) -> bool {
        self.next_cookie < u64::MAX
    }

    fn alloc_cookie(&mut self) -> u64 {
        let cookie = self.next_cookie;
        self.next_cookie = cookie.checked_add(1).expect("dir cookie checked above");
        cookie
    }

    fn push_entry(&mut self, name: String, id: InodeId, kind: FileType, inode: Arc<dyn Inode>) {
        let cookie = self.alloc_cookie();
        self.items.push(TmpFsDirEnt {
            cookie,
            name,
            id,
            kind,
            inode,
        });
    }
}

fn find_dir_entry_idx(
    mode: CaseSensitivity,
    entries: &[TmpFsDirEnt],
    name: &str,
) -> Result<Option<usize>> {
    if mode == CaseSensitivity::Sensitive {
        return Ok(entries.iter().position(|e| e.name == name));
    }
    let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_bytes()).collect();
    match lookup_entry_casefold(mode, name.as_bytes(), &names) {
        CasefoldLookupResult::Exact(idx) | CasefoldLookupResult::FoldedMatch(idx) => Ok(Some(idx)),
        CasefoldLookupResult::NotFound => Ok(None),
        CasefoldLookupResult::AmbiguousCollision => Err(FsError::AlreadyExists.into()),
    }
}

struct TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    entries: SpinLockIrq<TmpFsDirEntries, C>,
    attrs: SpinLockIrq<FileAttr, C>,
    case_sensitivity: SpinLockIrq<CaseSensitivity, C>,
    id: u64,
    fs_id: u64,
    fs: Weak<TmpFs<C, G, T>>,
    this: Weak<Self>,
    parent: SpinLockIrq<Weak<Self>, C>,
}

struct TmpFsDirReader<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    inode: Arc<TmpFsDirInode<C, G, T>>,
    cursor: u64,
}

#[async_trait]
impl<C, G, T> DirStream for TmpFsDirReader<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        let guard = self.inode.entries.lock_save_irq();
        if let Some(entry) = guard
            .items
            .iter()
            .filter(|e| e.cookie > self.cursor)
            .min_by_key(|e| e.cookie)
        {
            self.cursor = entry.cookie;
            Ok(Some(Dirent {
                id: entry.id,
                name: entry.name.clone(),
                file_type: entry.kind,
                offset: entry.cookie,
            }))
        } else {
            Ok(None)
        }
    }
}

#[async_trait]
impl<C, G, T> Inode for TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn id(&self) -> vfs::InodeId {
        InodeId::from_fsid_and_inodeid(self.fs_id, self.id)
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return self
                .this
                .upgrade()
                .map(|n| n as Arc<dyn Inode>)
                .ok_or_else(|| FsError::InvalidFs.into());
        }
        if name == ".." {
            return self
                .parent
                .lock_save_irq()
                .upgrade()
                .or_else(|| self.this.upgrade())
                .map(|n| n as Arc<dyn Inode>)
                .ok_or_else(|| FsError::InvalidFs.into());
        }
        let mode = *self.case_sensitivity.lock_save_irq();
        let entries = self.entries.lock_save_irq();
        match find_dir_entry_idx(mode, &entries.items, name)? {
            Some(idx) => Ok(entries.items[idx].inode.clone()),
            None => Err(FsError::NotFound.into()),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attrs.lock_save_irq().clone();
        attr.id = self.id();
        Ok(attr)
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        *self.attrs.lock_save_irq() = attr;
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        Ok(Box::new(TmpFsDirReader {
            inode: self.this.upgrade().unwrap(),
            cursor: start_offset,
        }))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        mode: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let mut entries = self.entries.lock_save_irq();

        if find_dir_entry_idx(case_mode, &entries.items, name)?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }
        if !entries.has_cookie_room() {
            return Err(FsError::OutOfBounds.into());
        }

        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        if let Some(q) = &fs.quota {
            q.try_alloc_inode().map_err(|_| KernelError::NoSpace)?;
        }
        let new_id = fs.alloc_inode_id();
        let inode_id = InodeId::from_fsid_and_inodeid(fs.id(), new_id);

        let inode: Arc<dyn Inode> = match file_type {
            FileType::File => match TmpFsReg::<C, G, T>::new(inode_id, mode, fs.quota.clone()) {
                Ok(reg) => Arc::new(reg),
                Err(err) => {
                    if let Some(q) = &fs.quota {
                        q.free_inode();
                    }
                    return Err(err);
                }
            },
            FileType::Directory => {
                let dir = TmpFsDirInode::<C, G, T>::new(new_id, self.fs_id, self.fs.clone(), mode);
                *dir.parent.lock_save_irq() = self.this.clone();
                *dir.case_sensitivity.lock_save_irq() = case_mode;
                dir
            }
            FileType::Socket => Arc::new(TmpFsSocketInode::<C>::new(inode_id, mode)),
            _ => {
                if let Some(q) = &fs.quota {
                    q.free_inode();
                }
                return Err(KernelError::NotSupported);
            }
        };

        entries.push_entry(name.to_string(), inode_id, file_type, inode.clone());

        Ok(inode)
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let removed_inode = {
            let mut entries = self.entries.lock_save_irq();
            let index = find_dir_entry_idx(case_mode, &entries.items, name)?;

            if let Some(idx) = index {
                entries.items.remove(idx).inode
            } else {
                return Err(FsError::NotFound.into());
            }
        };

        release_removed_inode(&self.fs, &removed_inode).await;
        Ok(())
    }

    async fn link(&self, name: &str, inode: Arc<dyn Inode>) -> Result<()> {
        if inode.id().fs_id() != self.id().fs_id() {
            return Err(FsError::CrossDevice.into());
        }
        let case_mode = *self.case_sensitivity.lock_save_irq();
        {
            let entries = self.entries.lock_save_irq();
            if find_dir_entry_idx(case_mode, &entries.items, name)?.is_some() {
                return Err(FsError::AlreadyExists.into());
            }
            if !entries.has_cookie_room() {
                return Err(FsError::OutOfBounds.into());
            }
        }

        let orig_attr = inode.getattr().await?;
        let kind = orig_attr.file_type;
        let next_links = orig_attr
            .nlinks
            .checked_add(1)
            .ok_or(FsError::OutOfBounds)?;
        let mut updated_attr = orig_attr.clone();
        updated_attr.nlinks = next_links;
        inode.setattr(updated_attr).await?;

        let inserted = {
            let mut entries = self.entries.lock_save_irq();
            if find_dir_entry_idx(case_mode, &entries.items, name)?.is_some() {
                Err(FsError::AlreadyExists.into())
            } else if !entries.has_cookie_room() {
                Err(FsError::OutOfBounds.into())
            } else {
                entries.push_entry(name.to_string(), inode.id(), kind, Arc::clone(&inode));
                Ok(())
            }
        };

        if let Err(err) = inserted {
            let _ = inode.setattr(orig_attr).await;
            return Err(err);
        }

        Ok(())
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let mut entries = self.entries.lock_save_irq();

        if find_dir_entry_idx(case_mode, &entries.items, name)?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }
        if !entries.has_cookie_room() {
            return Err(FsError::OutOfBounds.into());
        }

        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        if let Some(q) = &fs.quota {
            q.try_alloc_inode().map_err(|_| KernelError::NoSpace)?;
        }
        let new_id = fs.alloc_inode_id();
        let inode_id = InodeId::from_fsid_and_inodeid(fs.id(), new_id);

        let inode = Arc::new(TmpFsSymlinkInode::<C>::new(inode_id, target.to_owned())?);

        entries.push_entry(name.to_string(), inode.id(), FileType::Symlink, inode);

        Ok(())
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        if old_parent.id().fs_id() != self.id().fs_id() {
            return Err(FsError::CrossDevice.into());
        }
        if old_name == new_name && old_parent.id() == self.id() {
            return Ok(());
        }

        let old_parent = Arc::downcast::<TmpFsDirInode<C, G, T>>(old_parent)
            .map_err(|_| FsError::CrossDevice)?;

        let new_name = new_name.to_owned();
        if old_parent.id() == self.id() {
            let replaced = {
                let case_mode = *self.case_sensitivity.lock_save_irq();
                let mut entries = self.entries.lock_save_irq();
                let target_idx = find_dir_entry_idx(case_mode, &entries.items, &new_name)?;
                if no_replace && target_idx.is_some() {
                    return Err(FsError::AlreadyExists.into());
                }

                let source_idx = find_dir_entry_idx(case_mode, &entries.items, old_name)?
                    .ok_or(FsError::NotFound)?;

                if let Some(target_idx) = target_idx
                    && target_idx != source_idx
                {
                    validate_rename_replace(
                        entries.items[source_idx].kind,
                        &entries.items[target_idx],
                    )?;
                    entries.items[source_idx].name = new_name;
                    Some(entries.items.remove(target_idx).inode)
                } else {
                    entries.items[source_idx].name = new_name;
                    None
                }
            };
            if let Some(removed_inode) = replaced {
                release_removed_inode(&self.fs, &removed_inode).await;
            }

            return Ok(());
        }

        // Snapshot casefold modes before taking nested entry locks to preserve
        // strict lock ordering (case_sensitivity -> entries never inverted).
        let old_case_mode = *old_parent.case_sensitivity.lock_save_irq();
        let new_case_mode = *self.case_sensitivity.lock_save_irq();

        let (moved_dir, replaced) = {
            // prevent deadlocks
            let (mut lock1, mut lock2) = if old_parent.id().inode_id() > self.id().inode_id() {
                (
                    old_parent.entries.lock_save_irq(),
                    self.entries.lock_save_irq(),
                )
            } else {
                (
                    self.entries.lock_save_irq(),
                    old_parent.entries.lock_save_irq(),
                )
            };

            let (old_parent, new_parent) = if old_parent.id().inode_id() > self.id().inode_id() {
                (&mut lock1, &mut lock2)
            } else {
                (&mut lock2, &mut lock1)
            };

            let target_idx = find_dir_entry_idx(new_case_mode, &new_parent.items, &new_name)?;
            if no_replace && target_idx.is_some() {
                return Err(FsError::AlreadyExists.into());
            }
            let source_idx = find_dir_entry_idx(old_case_mode, &old_parent.items, old_name)?
                .ok_or(FsError::NotFound)?;
            if !new_parent.has_cookie_room() {
                return Err(FsError::OutOfBounds.into());
            }
            let replaced = if let Some(target_idx) = target_idx {
                validate_rename_replace(
                    old_parent.items[source_idx].kind,
                    &new_parent.items[target_idx],
                )?;
                Some(new_parent.items.remove(target_idx).inode)
            } else {
                None
            };

            let mut entry = old_parent.items.remove(source_idx);
            entry.name = new_name;
            entry.cookie = new_parent.alloc_cookie();
            let moved_dir = if entry.kind == FileType::Directory {
                Arc::downcast::<TmpFsDirInode<C, G, T>>(entry.inode.clone()).ok()
            } else {
                None
            };
            new_parent.items.push(entry);
            (moved_dir, replaced)
        };
        if let Some(dir) = moved_dir {
            *dir.parent.lock_save_irq() = self.this.clone();
        }
        if let Some(removed_inode) = replaced {
            release_removed_inode(&self.fs, &removed_inode).await;
        }

        Ok(())
    }

    async fn exchange(
        &self,
        first_name: &str,
        second_parent: Arc<dyn Inode>,
        second_name: &str,
    ) -> Result<()> {
        if first_name == second_name && self.id().inode_id() == second_parent.id().inode_id() {
            return Ok(());
        }

        let second_parent = Arc::downcast::<TmpFsDirInode<C, G, T>>(second_parent)
            .map_err(|_| FsError::CrossDevice)?;

        if self.id().inode_id() == second_parent.id().inode_id() {
            let case_mode = *self.case_sensitivity.lock_save_irq();
            let mut entries = self.entries.lock_save_irq();
            let first = find_dir_entry_idx(case_mode, &entries.items, first_name)?;
            let second = find_dir_entry_idx(case_mode, &entries.items, second_name)?;
            if let Some(first) = first
                && let Some(second) = second
            {
                if first != second {
                    entries.items[first].name = second_name.to_owned();
                    entries.items[second].name = first_name.to_owned();
                }
                return Ok(());
            } else {
                return Err(FsError::NotFound.into());
            }
        }

        let first_case_mode = *self.case_sensitivity.lock_save_irq();
        let second_case_mode = *second_parent.case_sensitivity.lock_save_irq();

        // prevent deadlocks
        let second_parent_id = second_parent.id().inode_id();
        let second_parent_weak = second_parent.this.clone();
        let (mut lock1, mut lock2) = if self.id().inode_id() > second_parent_id {
            (
                self.entries.lock_save_irq(),
                second_parent.entries.lock_save_irq(),
            )
        } else {
            (
                second_parent.entries.lock_save_irq(),
                self.entries.lock_save_irq(),
            )
        };

        let (first_parent, second_parent) = if self.id().inode_id() > second_parent.id().inode_id()
        {
            (&mut lock1, &mut lock2)
        } else {
            (&mut lock2, &mut lock1)
        };

        let first = find_dir_entry_idx(first_case_mode, &first_parent.items, first_name)?;
        let second = find_dir_entry_idx(second_case_mode, &second_parent.items, second_name)?;
        if let Some(first) = first
            && let Some(second) = second
        {
            if !first_parent.has_cookie_room() || !second_parent.has_cookie_room() {
                return Err(FsError::OutOfBounds.into());
            }
            let mut first = first_parent.items.remove(first);
            let mut second = second_parent.items.remove(second);
            let first_dir = (first.kind == FileType::Directory)
                .then(|| first.inode.clone())
                .and_then(|n| Arc::downcast::<TmpFsDirInode<C, G, T>>(n).ok());
            let second_dir = (second.kind == FileType::Directory)
                .then(|| second.inode.clone())
                .and_then(|n| Arc::downcast::<TmpFsDirInode<C, G, T>>(n).ok());
            let (first_new_parent, second_new_parent) = (second_parent_weak, self.this.clone());
            second.cookie = first_parent.alloc_cookie();
            first.cookie = second_parent.alloc_cookie();
            first_parent.items.push(second);
            second_parent.items.push(first);
            drop(lock1);
            drop(lock2);
            if let Some(dir) = first_dir {
                *dir.parent.lock_save_irq() = first_new_parent;
            }
            if let Some(dir) = second_dir {
                *dir.parent.lock_save_irq() = second_new_parent;
            }
            Ok(())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        *self.case_sensitivity.lock_save_irq()
    }

    fn set_case_sensitivity(&self, mode: CaseSensitivity) -> Result<()> {
        let mut case_mode = self.case_sensitivity.lock_save_irq();
        if *case_mode == mode {
            return Ok(());
        }
        // Match Linux ext4/f2fs: toggling casefold requires an empty directory.
        if !self.entries.lock_save_irq().items.is_empty() {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        *case_mode = mode;
        Ok(())
    }

    fn dir_is_empty(&self) -> Result<bool> {
        Ok(self.entries.lock_save_irq().items.is_empty())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<C, G, T> TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    pub fn new(
        id: u64,
        fs_id: u64,
        fs: Weak<TmpFs<C, G, T>>,
        permissions: FilePermissions,
    ) -> Arc<Self> {
        Self::new_with_owner(id, fs_id, fs, permissions, 0, 0)
    }

    fn new_with_owner(
        id: u64,
        fs_id: u64,
        fs: Weak<TmpFs<C, G, T>>,
        permissions: FilePermissions,
        uid: u32,
        gid: u32,
    ) -> Arc<Self> {
        let inode_id = InodeId::from_fsid_and_inodeid(fs_id, id);
        Arc::new_cyclic(|weak_this| Self {
            entries: SpinLockIrq::new(TmpFsDirEntries::new()),
            attrs: SpinLockIrq::new(FileAttr {
                id: inode_id,
                size: 0,
                file_type: FileType::Directory,
                block_size: BLOCK_SZ as _,
                permissions,
                uid: u64::from(uid).into(),
                gid: u64::from(gid).into(),
                ..Default::default()
            }),
            case_sensitivity: SpinLockIrq::new(CaseSensitivity::Sensitive),
            id,
            fs_id,
            fs,
            this: weak_this.clone(),
            parent: SpinLockIrq::new(weak_this.clone()),
        })
    }
}

struct TmpFsSymlinkInode<C: CpuOps> {
    id: InodeId,
    target: PathBuf,
    attr: SpinLockIrq<FileAttr, C>,
    xattr: SpinLockIrq<Vec<(String, Vec<u8>)>, C>,
}

#[async_trait]
impl<C: CpuOps> Inode for TmpFsSymlinkInode<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attr.lock_save_irq().clone();
        attr.id = self.id;
        Ok(attr)
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        *self.attr.lock_save_irq() = attr;
        Ok(())
    }

    async fn readlink(&self) -> Result<PathBuf> {
        Ok(self.target.clone())
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let guard = self.xattr.lock_save_irq();
        if let Some((_, value)) = guard.iter().find(|(key, _)| key == name) {
            Ok(value.clone())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    async fn removexattr(&self, _name: &str) -> Result<()> {
        let mut guard = self.xattr.lock_save_irq();
        if let Some(pos) = guard.iter().position(|(key, _)| key == _name) {
            guard.remove(pos);
            Ok(())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let guard = self.xattr.lock_save_irq();
        Ok(guard.iter().map(|(key, _)| key.clone()).collect())
    }

    async fn setxattr(&self, name: &str, buf: &[u8], create: bool, replace: bool) -> Result<()> {
        let mut guard = self.xattr.lock_save_irq();

        if let Some((_, value)) = guard.iter_mut().find(|(key, _)| key == name) {
            if create {
                return Err(FsError::AlreadyExists.into());
            }
            *value = buf.to_vec();
            Ok(())
        } else {
            if replace {
                return Err(FsError::NotFound.into());
            }
            guard.push((name.to_owned(), buf.to_vec()));
            Ok(())
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<C: CpuOps> TmpFsSymlinkInode<C> {
    fn new(id: InodeId, target: PathBuf) -> Result<Self> {
        Ok(Self {
            id,
            target,
            attr: SpinLockIrq::new(FileAttr {
                id,
                file_type: FileType::Symlink,
                permissions: FilePermissions::from_bits_retain(0o777),
                size: 0,
                nlinks: 1,
                ..Default::default()
            }),
            xattr: SpinLockIrq::new(Vec::new()),
        })
    }
}

struct TmpFsSocketInode<C: CpuOps> {
    id: InodeId,
    attr: SpinLockIrq<FileAttr, C>,
}

impl<C: CpuOps> TmpFsSocketInode<C> {
    fn new(id: InodeId, mode: FilePermissions) -> Self {
        Self {
            id,
            attr: SpinLockIrq::new(FileAttr {
                id,
                file_type: FileType::Socket,
                permissions: mode,
                nlinks: 1,
                ..Default::default()
            }),
        }
    }
}

#[async_trait]
impl<C: CpuOps> Inode for TmpFsSocketInode<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attr.lock_save_irq().clone();
        attr.id = self.id;
        Ok(attr)
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        *self.attr.lock_save_irq() = attr;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Default POSIX mode for a newly mounted `tmpfs` root directory (`drwxrwxrwt`).
pub const TMPFS_DEFAULT_ROOT_MODE: u16 = 0o1777;

/// Parsed Linux `tmpfs` mount options applied at mount time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmpFsMountOptions {
    /// Root directory permission bits (masked to `0o7777`).
    pub mode: u16,
    /// Root directory owner user ID.
    pub uid: u32,
    /// Root directory owner group ID.
    pub gid: u32,
    /// Optional filesystem byte limit (`size=`).
    pub max_bytes: Option<u64>,
    /// Optional filesystem inode limit (`nr_inodes=`).
    pub max_inodes: Option<u64>,
}

impl Default for TmpFsMountOptions {
    fn default() -> Self {
        Self {
            mode: TMPFS_DEFAULT_ROOT_MODE,
            uid: 0,
            gid: 0,
            max_bytes: None,
            max_inodes: None,
        }
    }
}

fn parse_tmpfs_mode(val: &str) -> Option<u16> {
    let s = val
        .strip_prefix("0o")
        .or_else(|| val.strip_prefix("0O"))
        .unwrap_or(val);
    let parsed = u16::from_str_radix(s, 8).ok()?;
    Some(parsed & 0o7777)
}

fn parse_tmpfs_size(val: &str) -> Option<u64> {
    if val.is_empty() || val.ends_with('%') {
        return None;
    }
    let (digits, mult) = match val.as_bytes().last().copied()? {
        b'k' | b'K' => (&val[..val.len() - 1], 1024u64),
        b'm' | b'M' => (&val[..val.len() - 1], 1024u64 * 1024),
        b'g' | b'G' => (&val[..val.len() - 1], 1024u64 * 1024 * 1024),
        _ => (val, 1u64),
    };
    let n = digits.parse::<u64>().ok()?;
    if n == 0 {
        return None;
    }
    n.checked_mul(mult)
}

/// Parses comma-separated Linux `tmpfs` mount options.
///
/// Supports `mode=`, `uid=`, `gid=`, `size=` (bytes or `k`/`K`/`m`/`M`/`g`/`G`,
/// tolerating percentage values without failing), and `nr_inodes=`. Harmless
/// Linux mount flags and unknown options are ignored so mounts remain compatible.
#[must_use]
pub fn parse_tmpfs_mount_options(options: &str) -> TmpFsMountOptions {
    let mut opts = TmpFsMountOptions::default();
    for raw in options.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((key, val)) = token.split_once('=') {
            let key = key.trim();
            let val = val.trim();
            match key {
                "mode" => {
                    if let Some(mode) = parse_tmpfs_mode(val) {
                        opts.mode = mode;
                    }
                }
                "uid" => {
                    if let Ok(uid) = val.parse::<u32>() {
                        opts.uid = uid;
                    }
                }
                "gid" => {
                    if let Ok(gid) = val.parse::<u32>() {
                        opts.gid = gid;
                    }
                }
                "size" => {
                    if let Some(bytes) = parse_tmpfs_size(val) {
                        opts.max_bytes = Some(bytes);
                    }
                }
                "nr_inodes" => {
                    if let Some(inodes) = val.parse::<u64>().ok().filter(|&n| n > 0) {
                        opts.max_inodes = Some(inodes);
                    }
                }
                _ => {}
            }
        }
    }
    opts
}

/// An in-memory temporary filesystem backed by page allocations.
pub struct TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    id: u64,
    magic: u64,
    quota: Option<Arc<mount::AtomicRamfsQuota>>,
    next_inode_id: AtomicU64,
    root: Arc<TmpFsDirInode<C, G, T>>,
    pg_allocator: PhantomData<G>,
    _phantom: PhantomData<T>,
}

impl<C, G, T> TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    /// Creates a new tmpfs instance with the given filesystem ID.
    pub fn new(fs_id: u64) -> Arc<Self> {
        Self::new_inner(fs_id, 0x0102_1994, None, TmpFsMountOptions::default())
    }

    /// Creates a new tmpfs instance configured with parsed [`TmpFsMountOptions`].
    pub fn new_with_options(fs_id: u64, opts: TmpFsMountOptions) -> Arc<Self> {
        let quota = if opts.max_bytes.is_some() || opts.max_inodes.is_some() {
            Some(Arc::new(mount::AtomicRamfsQuota::new(
                opts.max_bytes.unwrap_or(u64::MAX),
                opts.max_inodes.unwrap_or(u64::MAX),
            )))
        } else {
            None
        };
        Self::new_inner(fs_id, 0x0102_1994, quota, opts)
    }

    /// Creates a bounded quota-capped `ramfs` instance enforcing `max_bytes`
    /// and `max_inodes` via [`mount::AtomicRamfsQuota`].
    pub fn new_ramfs(fs_id: u64, max_bytes: u64, max_inodes: u64) -> Arc<Self> {
        Self::new_inner(
            fs_id,
            mount::RAMFS_MAGIC,
            Some(Arc::new(mount::AtomicRamfsQuota::new(
                max_bytes, max_inodes,
            ))),
            TmpFsMountOptions::default(),
        )
    }

    fn new_inner(
        fs_id: u64,
        magic: u64,
        quota: Option<Arc<mount::AtomicRamfsQuota>>,
        opts: TmpFsMountOptions,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_fs| {
            let root = TmpFsDirInode::new_with_owner(
                1,
                fs_id,
                weak_fs.clone(),
                FilePermissions::from_bits_truncate(opts.mode),
                opts.uid,
                opts.gid,
            );

            Self {
                id: fs_id,
                magic,
                quota,
                next_inode_id: AtomicU64::new(2),
                root,
                pg_allocator: PhantomData,
                _phantom: PhantomData,
            }
        })
    }

    /// Allocates the next unique inode ID for this filesystem.
    pub fn alloc_inode_id(&self) -> u64 {
        self.next_inode_id.fetch_add(1, Ordering::Relaxed)
    }
}

#[async_trait]
impl<C, G, T> Filesystem for TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn magic(&self) -> u64 {
        self.magic
    }

    async fn statfs(&self) -> Result<vfs::stats::FilesystemStats> {
        let pa = G::global_page_alloc();
        let (total_pages, free_pages) = (pa.total_pages() as u64, pa.free_pages() as u64);
        let (blocks, blocks_free, files, files_free) = if let Some(q) = &self.quota {
            let (max_b, free_b) = if q.max_bytes() == u64::MAX {
                (total_pages, free_pages)
            } else {
                let mb = q.max_bytes() / (PAGE_SIZE as u64);
                let ub = q.used_bytes().div_ceil(PAGE_SIZE as u64);
                (mb, mb.saturating_sub(ub).min(free_pages))
            };
            let (max_i, free_i) = if q.max_inodes() == u64::MAX {
                let used_i = self.next_inode_id.load(Ordering::Relaxed);
                let mi = total_pages.max(used_i);
                (mi, mi.saturating_sub(used_i))
            } else {
                let mi = q.max_inodes();
                (mi, mi.saturating_sub(q.used_inodes()))
            };
            (max_b, free_b, max_i, free_i)
        } else {
            let used_i = self.next_inode_id.load(Ordering::Relaxed);
            let max_i = total_pages.max(used_i);
            (total_pages, free_pages, max_i, max_i.saturating_sub(used_i))
        };
        Ok(vfs::stats::FilesystemStats {
            magic: self.magic,
            block_size: PAGE_SIZE as u64,
            blocks,
            blocks_free,
            blocks_available: blocks_free,
            files,
            files_free,
            id: self.id,
            name_length: 255,
            fragment_size: PAGE_SIZE as u64,
            flags: vfs::stats::ST_VALID,
        })
    }
}

/// Computes the updated link count and whether an inode quota slot should be
/// freed after removing one directory entry referencing the inode.
///
/// Frees the slot only on the `1 -> 0` transition so hardlinks keep their
/// quota reservation until the final link disappears and an already-zero link
/// count never double-frees.
pub(crate) const fn unlink_nlinks_transition(nlinks: u32) -> (u32, bool) {
    match nlinks {
        0 => (0, false),
        1 => (0, true),
        n => (n - 1, false),
    }
}

fn decrement_nlinks_in_place<C, G, T>(inode: &Arc<dyn Inode>) -> Option<bool>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    let any = inode.as_any();
    let should_free = if let Some(reg) = any.downcast_ref::<TmpFsReg<C, G, T>>() {
        let mut attr = reg.attr.lock_save_irq();
        let (next, free) = unlink_nlinks_transition(attr.nlinks);
        attr.nlinks = next;
        free
    } else if let Some(dir) = any.downcast_ref::<TmpFsDirInode<C, G, T>>() {
        let mut attr = dir.attrs.lock_save_irq();
        let (next, free) = unlink_nlinks_transition(attr.nlinks);
        attr.nlinks = next;
        free
    } else if let Some(sym) = any.downcast_ref::<TmpFsSymlinkInode<C>>() {
        let mut attr = sym.attr.lock_save_irq();
        let (next, free) = unlink_nlinks_transition(attr.nlinks);
        attr.nlinks = next;
        free
    } else if let Some(sock) = any.downcast_ref::<TmpFsSocketInode<C>>() {
        let mut attr = sock.attr.lock_save_irq();
        let (next, free) = unlink_nlinks_transition(attr.nlinks);
        attr.nlinks = next;
        free
    } else {
        return None;
    };
    Some(should_free)
}

async fn release_removed_inode<C, G, T>(
    fs_ref: &Weak<TmpFs<C, G, T>>,
    removed_inode: &Arc<dyn Inode>,
) where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    let should_free = match decrement_nlinks_in_place::<C, G, T>(removed_inode) {
        Some(free) => free,
        None => match removed_inode.getattr().await {
            Ok(mut attr) => {
                let (next, free) = unlink_nlinks_transition(attr.nlinks);
                attr.nlinks = next;
                let _ = removed_inode.setattr(attr).await;
                free
            }
            Err(_) => false,
        },
    };
    if should_free
        && let Some(fs) = fs_ref.upgrade()
        && let Some(q) = &fs.quota
    {
        q.free_inode();
    }
}

fn validate_rename_replace(source_kind: FileType, target: &TmpFsDirEnt) -> Result<()> {
    if target.kind == FileType::Directory {
        if !target.inode.dir_is_empty()? {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        if source_kind != FileType::Directory {
            return Err(FsError::IsADirectory.into());
        }
    } else if source_kind == FileType::Directory {
        return Err(FsError::NotADirectory.into());
    }
    Ok(())
}

#[cfg(any(test, kani))]
mod vfs_policy;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use elysia_core::test::MockCpuOps;
    use memory::allocators::phys::FrameAllocator;
    use memory::allocators::phys::tests::TestFixture;
    use memory::{PAGE_SIZE, address::IdentityTranslator};
    use std::sync::Arc;
    use sync::once_lock::OnceLock;
    use vfs::{FileType, InodeId, attr::FilePermissions};

    static PG_ALLOC: OnceLock<FrameAllocator<MockCpuOps>, MockCpuOps> = OnceLock::new();

    struct TmpFsPgAllocGetter {}

    impl PageAllocGetter<MockCpuOps> for TmpFsPgAllocGetter {
        fn global_page_alloc() -> &'static FrameAllocator<MockCpuOps> {
            PG_ALLOC.get().expect("Test not initalised")
        }
    }

    /// The `TmpFs` instantiation used throughout these tests.
    type TestTmpFs = TmpFs<MockCpuOps, TmpFsPgAllocGetter, IdentityTranslator>;

    /// The regular-file inode type matching [`TestTmpFs`].
    type TestTmpFsReg = TmpFsReg<MockCpuOps, TmpFsPgAllocGetter, IdentityTranslator>;

    /// Initializes the global allocator for the test suite.
    fn init_allocator() {
        PG_ALLOC.get_or_init(|| {
            // Allocate 32MB for the test heap to ensure we don't run out during large file tests
            TestFixture::new(&[(0, 32 * 1024 * 1024)], &[]).leak_allocator()
        });
    }

    /// Creates a fresh Filesystem and a detached regular file for isolated file testing.
    fn setup_env() -> (Arc<TestTmpFs>, TestTmpFsReg) {
        init_allocator();
        let fs = TmpFs::new(0);
        let reg = TmpFsReg::new(
            InodeId::from_fsid_and_inodeid(0, 1024),
            FilePermissions::all(),
            None,
        )
        .unwrap();
        (fs, reg)
    }

    /// Creates just the Filesystem to test directory hierarchies.
    fn setup_fs() -> Arc<TestTmpFs> {
        init_allocator();
        TmpFs::new(1)
    }

    #[tokio::test]
    async fn vfs_symlink_budget_on_tmpfs() {
        use elysia_core::error::syscall_error::{ELOOP, kern_err_to_syscall};

        // A single directory keeps the walk independent of kernel mount state.
        async fn walk(root: &dyn Inode, first: &str) -> Result<InodeId> {
            let mut node = root.lookup(first).await?;
            let mut used = 0;
            while node.getattr().await?.file_type == FileType::Symlink {
                used = vfs_policy::charge_link(used, true, true).ok_or(FsError::Loop)?;
                node = root.lookup(node.readlink().await?.as_str()).await?;
            }
            Ok(node.id())
        }

        let fs = TestTmpFs::new(1);
        let root = fs.root_inode().await.unwrap();
        let end = root
            .create("0", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        for i in 1..=41 {
            root.symlink(&i.to_string(), Path::new(&(i - 1).to_string()))
                .await
                .unwrap();
        }
        root.symlink("loop", Path::new("loop")).await.unwrap();
        let sym_attr = root.lookup("1").await.unwrap().getattr().await.unwrap();
        assert_eq!(sym_attr.file_type, FileType::Symlink);
        assert_eq!(sym_attr.permissions.bits(), 0o777);
        assert_eq!(walk(&*root, "40").await.unwrap(), end.id());
        for first in ["41", "loop"] {
            let err = walk(&*root, first).await.unwrap_err();
            assert_eq!(kern_err_to_syscall(err), ELOOP);
        }
    }

    #[tokio::test]
    async fn vfs_should_remove_suid_on_tmpfs() {
        let (_, reg) = setup_env();
        for (mode, cap, expected) in [
            (0o6757, false, 0o0757),
            (0o6747, false, 0o2747),
            (0o6757, true, 0o6757),
        ] {
            let mut attr = reg.getattr().await.unwrap();
            attr.permissions = FilePermissions::from_bits_retain(mode);
            reg.setattr(attr).await.unwrap();
            assert_eq!(reg.write_at(0, b"x").await.unwrap(), 1);
            let mut attr = reg.getattr().await.unwrap();
            // The syscall, not tmpfs, supplies CAP_FSETID and updates permissions.
            let out = vfs_policy::after_write(
                attr.permissions.bits(),
                attr.file_type == FileType::File,
                cap,
            );
            attr.permissions = FilePermissions::from_bits_retain(out);
            reg.setattr(attr).await.unwrap();
            assert_eq!(reg.getattr().await.unwrap().permissions.bits(), expected);
        }
    }

    #[tokio::test]
    async fn test_simple_read_write() {
        let (_, reg) = setup_env();
        let data = b"Hello, Kernel!";
        let mut buf = vec![0u8; 100];

        let written = reg.write_at(0, data).await.expect("Write failed");
        assert_eq!(written, data.len());

        let read = reg.read_at(0, &mut buf).await.expect("Read failed");
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        let attr = reg.getattr().await.expect("Getattr failed");
        assert_eq!(attr.size, data.len() as u64);
    }

    #[tokio::test]
    async fn test_write_across_page_boundary() {
        let (_, reg) = setup_env();

        let data_len = 5000;
        let data: Vec<u8> = (0..data_len).map(|i| (i % 255) as u8).collect();

        let written = reg.write_at(0, &data).await.expect("Write failed");
        assert_eq!(written, data_len);

        let mut buf = vec![0u8; data_len];
        let read = reg.read_at(0, &mut buf).await.expect("Read failed");
        assert_eq!(read, data_len);
        assert_eq!(buf, data);
    }

    #[tokio::test]
    async fn test_sparse_write_and_read() {
        let (_, reg) = setup_env();

        // Write at offset 5000 (Allocates Block 1, leaves Block 0 unallocated/sparse)
        let data = b"Sparse";
        reg.write_at(5000, data).await.expect("Write failed");

        let mut buf = vec![0u8; 10];
        let read = reg.read_at(0, &mut buf).await.expect("Read hole failed");
        assert_eq!(read, 10);
        assert_eq!(buf, vec![0u8; 10], "Sparse region should be zeroed");

        let read = reg.read_at(5000, &mut buf).await.expect("Read data failed");
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 5000 + data.len() as u64);
    }

    #[tokio::test]
    async fn test_write_append() {
        let (_, reg) = setup_env();

        reg.write_at(0, b"Hello").await.unwrap();
        reg.write_at(5, b" World").await.unwrap();

        let mut buf = vec![0u8; 20];
        let read = reg.read_at(0, &mut buf).await.unwrap();
        assert_eq!(&buf[..read], b"Hello World");
    }

    #[tokio::test]
    async fn test_write_out_of_bounds() {
        let (_, reg) = setup_env();

        let res = reg.write_at(MAX_SZ as u64, b"X").await;

        assert!(res.is_err(), "Should fail to write beyond MAX_SZ");
    }

    #[tokio::test]
    async fn test_truncate_large_sparse_file_for_journald() {
        let (_, reg) = setup_env();
        let eight_mib = 8 * 1024 * 1024u64;
        reg.truncate(eight_mib)
            .await
            .expect("8 MiB sparse tmpfs truncate must succeed");
        assert_eq!(reg.getattr().await.unwrap().size, eight_mib);
        assert!(reg.truncate(MAX_SZ as u64 + 1).await.is_err());
    }

    #[tokio::test]
    async fn test_truncate() {
        let (_, reg) = setup_env();

        reg.write_at(0, b"1234567890").await.unwrap();

        reg.truncate(5).await.expect("Truncate down failed");
        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 5);

        reg.truncate(10).await.expect("Truncate up failed");
        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 10);

        let mut buf = vec![0u8; 10];
        let read = reg.read_at(0, &mut buf).await.unwrap();
        assert_eq!(read, 10);
        // "12345" + 5 zeros
        assert_eq!(&buf[..5], b"12345");
        assert_eq!(&buf[5..], &[0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn test_dir_create_and_lookup() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create a file
        let file_inode = root
            .create(
                "test_file.txt",
                FileType::File,
                FilePermissions::from_bits_retain(0),
                None,
            )
            .await
            .expect("Create failed");

        // Lookup
        let found = root.lookup("test_file.txt").await.expect("Lookup failed");
        assert_eq!(found.id(), file_inode.id());

        // Lookup non-existent
        let err = root.lookup("ghost.txt").await;
        assert!(err.is_err()); // Should be NotFound
    }

    #[tokio::test]
    async fn test_dir_create_duplicate() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        root.create(
            "dup",
            FileType::File,
            FilePermissions::from_bits_retain(0),
            None,
        )
        .await
        .unwrap();

        let res = root
            .create("dup", FileType::File, FilePermissions::empty(), None)
            .await;
        assert!(res.is_err(), "Should not allow duplicate file creation");
    }

    #[tokio::test]
    async fn test_dir_subdirectories() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create /subdir
        let subdir = root
            .create(
                "subdir",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();

        // Create /subdir/inner
        let inner = subdir
            .create("inner", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        // Verify hierarchy
        let found_subdir = root.lookup("subdir").await.unwrap();
        let found_inner = found_subdir.lookup("inner").await.unwrap();
        assert_eq!(found_inner.id(), inner.id());
    }

    #[tokio::test]
    async fn test_readdir() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create files in "random" order
        root.create("c.txt", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        root.create("a.txt", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        root.create("b.dir", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();

        let mut dir_stream = root.readdir(0).await.expect("Readdir failed");

        let mut names = Vec::new();
        while let Some(dent) = dir_stream.next_entry().await.unwrap() {
            names.push(dent.name);
        }

        names.sort_unstable();
        assert_eq!(names, ["a.txt", "b.dir", "c.txt"]);
    }

    #[tokio::test]
    async fn test_inode_id_uniqueness() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        let f1 = root
            .create("f1", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        let f2 = root
            .create("f2", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        assert_ne!(f1.id(), f2.id());
        assert_ne!(f1.id(), root.id());
        let a1 = f1.getattr().await.unwrap();
        let a2 = f2.getattr().await.unwrap();
        let ar = root.getattr().await.unwrap();
        assert_eq!(a1.id, f1.id());
        assert_eq!(a2.id, f2.id());
        assert_eq!(ar.id, root.id());
        assert_ne!(a1.id, a2.id);
        assert_ne!(a1.id, ar.id);
        root.symlink("s1", Path::new("f1")).await.unwrap();
        let sym = root.lookup("s1").await.unwrap();
        let asym = sym.getattr().await.unwrap();
        assert_eq!(asym.id, sym.id());
        assert_ne!(asym.id, a1.id);
    }

    #[tokio::test]
    async fn test_rename_cross_dir_overwrite_and_nonempty_dir() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        let d1 = root
            .create("d1", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        let d2 = root
            .create("d2", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        let ned = root
            .create("ned", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();

        let src = d1
            .create("src", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        src.write_at(0, b"NEW").await.unwrap();

        let dst = d2
            .create("dst", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        dst.write_at(0, b"OLD").await.unwrap();

        ned.create("child", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        // Cross-dir overwrite of a regular file over a regular file must succeed.
        d2.rename_from(d1.clone(), "src", "dst", false)
            .await
            .unwrap();
        let renamed = d2.lookup("dst").await.unwrap();
        let mut buf = [0u8; 3];
        assert_eq!(renamed.read_at(0, &mut buf).await.unwrap(), 3);
        assert_eq!(&buf, b"NEW");

        // Overwriting a non-empty directory must fail with DirectoryNotEmpty.
        let err = root
            .rename_from(root.clone(), "d2", "ned", false)
            .await
            .unwrap_err();
        assert!(matches!(err, KernelError::Fs(FsError::DirectoryNotEmpty)));
    }

    #[tokio::test]
    async fn test_truncate_multiblock_and_sparse_shrink() {
        let (_, reg) = setup_env();

        // Allocate 3 blocks and write across all of them.
        let data = vec![0x5Au8; BLOCK_SZ * 2 + 128];
        assert_eq!(reg.write_at(0, &data).await.unwrap(), data.len());
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 3);

        // Shrink into the middle of block 1; block 2 is dropped and tail of block 1 is zeroed.
        reg.truncate((BLOCK_SZ + 64) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        reg.truncate((BLOCK_SZ * 2) as u64).await.unwrap();
        let mut tail = [0xFFu8; 64];
        assert_eq!(
            reg.read_at((BLOCK_SZ + 64) as u64, &mut tail)
                .await
                .unwrap(),
            64
        );
        assert!(tail.iter().all(|&b| b == 0));

        // Sparse expand beyond allocated blocks, then shrink back while still sparse.
        reg.truncate((BLOCK_SZ * 5) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        reg.truncate((BLOCK_SZ * 4 + 10) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        assert_eq!(
            reg.getattr().await.unwrap().size,
            (BLOCK_SZ * 4 + 10) as u64
        );

        // Truncate to zero releases every block cleanly.
        reg.truncate(0).await.unwrap();
        assert!(reg.inner.lock_save_irq().blocks.is_empty());
        assert_eq!(reg.read_at(0, &mut tail).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_casefold_cross_dir_rename_and_exchange() {
        let (fs, _) = setup_env();
        let root = fs.root_inode().await.unwrap();
        let src = root
            .create("src", FileType::Directory, FilePermissions::all(), None)
            .await
            .unwrap();
        let dst = root
            .create("dst", FileType::Directory, FilePermissions::all(), None)
            .await
            .unwrap();
        src.set_case_sensitivity(CaseSensitivity::Insensitive)
            .unwrap();
        dst.set_case_sensitivity(CaseSensitivity::Mixed).unwrap();

        src.create("Config.Ini", FileType::File, FilePermissions::all(), None)
            .await
            .unwrap();
        dst.create("config.ini", FileType::File, FilePermissions::all(), None)
            .await
            .unwrap();

        // Cross-dir RENAME_NOREPLACE must detect folded collision in dst.
        assert!(matches!(
            dst.rename_from(Arc::clone(&src), "CONFIG.INI", "CONFIG.INI", true)
                .await,
            Err(KernelError::Fs(FsError::AlreadyExists))
        ));

        // Cross-dir rename resolves source via src's casefold mode and replaces
        // dst's unique folded match without creating duplicates.
        dst.rename_from(Arc::clone(&src), "config.ini", "CONFIG.INI", false)
            .await
            .unwrap();
        assert!(src.lookup("Config.Ini").await.is_err());
        assert!(dst.lookup("config.ini").await.is_ok());

        // Same-dir exchange respects casefold and treats same-entry fold as no-op.
        dst.create("Other.Txt", FileType::File, FilePermissions::all(), None)
            .await
            .unwrap();
        dst.exchange("CONFIG.INI", Arc::clone(&dst), "other.txt")
            .await
            .unwrap();
        assert!(dst.lookup("config.ini").await.is_ok());
        assert!(dst.lookup("other.txt").await.is_ok());
    }

    #[tokio::test]
    async fn test_casefold_directory_ops_and_guards() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();
        assert_eq!(root.case_sensitivity(), CaseSensitivity::Sensitive);

        let dir = root
            .create(
                "WinePrefix",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        dir.set_case_sensitivity(CaseSensitivity::Mixed).unwrap();
        assert_eq!(dir.case_sensitivity(), CaseSensitivity::Mixed);

        // Child directory inherits parent casefold mode.
        let sub = dir
            .create(
                "Drive_C",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(sub.case_sensitivity(), CaseSensitivity::Mixed);
        assert!(dir.lookup("drive_c").await.is_ok());

        // Case-preserving create + case-insensitive lookup + collision rejection.
        let f = sub
            .create(
                "Kernel32.DLL",
                FileType::File,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        f.write_at(0, b"PE").await.unwrap();
        let found = sub.lookup("kernel32.dll").await.unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(found.read_at(0, &mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"PE");

        let dup = sub
            .create(
                "KERNEL32.dll",
                FileType::File,
                FilePermissions::empty(),
                None,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(dup, KernelError::Fs(FsError::AlreadyExists)));

        // Non-empty directory cannot disable casefold.
        let err = sub
            .set_case_sensitivity(CaseSensitivity::Sensitive)
            .unwrap_err();
        assert!(matches!(err, KernelError::Fs(FsError::DirectoryNotEmpty)));

        // Case-insensitive unlink empties directory and allows toggling back.
        sub.unlink("kernel32.DLL").await.unwrap();
        sub.set_case_sensitivity(CaseSensitivity::Sensitive)
            .unwrap();
        assert_eq!(sub.case_sensitivity(), CaseSensitivity::Sensitive);
    }

    #[tokio::test]
    async fn setattr_rejects_oversized_and_link_preserves_nlinks_on_exists() {
        let (fs, reg) = setup_env();
        let mut bad = reg.getattr().await.unwrap();
        bad.size = (MAX_SZ as u64) + 1;
        assert!(matches!(
            reg.setattr(bad.clone()).await,
            Err(KernelError::Fs(FsError::OutOfBounds))
        ));
        bad.size = u64::MAX;
        assert!(matches!(
            reg.setattr(bad.clone()).await,
            Err(KernelError::Fs(FsError::OutOfBounds))
        ));
        assert_eq!(reg.getattr().await.unwrap().size, 0);

        let root = fs.root_inode().await.unwrap();
        let f = root
            .create("orig", FileType::File, FilePermissions::all(), None)
            .await
            .unwrap();
        let before = f.getattr().await.unwrap().nlinks;
        assert!(matches!(
            root.link("orig", Arc::clone(&f)).await,
            Err(KernelError::Fs(FsError::AlreadyExists))
        ));
        assert_eq!(f.getattr().await.unwrap().nlinks, before);
    }

    #[tokio::test]
    async fn ramfs_enforces_byte_and_inode_quotas() {
        init_allocator();
        let fs = TestTmpFs::new_ramfs(42, BLOCK_SZ as u64 * 2, 2);
        assert_eq!(fs.magic(), mount::RAMFS_MAGIC);
        let root = fs.root_inode().await.expect("root");
        let f1 = root
            .create(
                "k1",
                FileType::File,
                FilePermissions::from_bits_retain(0o600),
                None,
            )
            .await
            .expect("create k1");
        let f2 = root
            .create(
                "k2",
                FileType::File,
                FilePermissions::from_bits_retain(0o600),
                None,
            )
            .await
            .expect("create k2");
        assert!(matches!(
            root.create(
                "k3",
                FileType::File,
                FilePermissions::from_bits_retain(0o600),
                None
            )
            .await,
            Err(KernelError::NoSpace)
        ));
        let page = vec![0x5Au8; BLOCK_SZ];
        assert_eq!(f1.write_at(0, &page).await.expect("blk0"), BLOCK_SZ);
        assert_eq!(
            f1.write_at(BLOCK_SZ as u64, &page).await.expect("blk1"),
            BLOCK_SZ
        );
        assert!(matches!(
            f2.write_at(0, &page).await,
            Err(KernelError::NoSpace)
        ));
        f1.truncate(BLOCK_SZ as u64).await.expect("shrink f1");
        assert_eq!(
            f2.write_at(0, &page).await.expect("f2 fits after shrink"),
            BLOCK_SZ
        );
        root.unlink("k2").await.expect("unlink k2");
        assert!(
            root.create(
                "k3",
                FileType::File,
                FilePermissions::from_bits_retain(0o600),
                None
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn dir_inode_id_survives_fs_drop() {
        init_allocator();
        let fs = TestTmpFs::new(42);
        let root = fs.root_inode().await.expect("root");
        let sub = root
            .create(
                "sub",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("create sub");
        let root_id = root.id();
        let sub_id = sub.id();
        drop(fs);
        assert_eq!(root.id(), root_id);
        assert_eq!(sub.id(), sub_id);
        assert_eq!(root_id.fs_id(), 42);
        assert_eq!(sub_id.fs_id(), 42);
    }

    #[tokio::test]
    async fn socket_inode_create_chmod_and_unlink() {
        init_allocator();
        let fs = TestTmpFs::new(77);
        let root = fs.root_inode().await.expect("root");
        let sock = root
            .create(
                "socket",
                FileType::Socket,
                FilePermissions::from_bits_retain(0o660),
                None,
            )
            .await
            .expect("create socket");
        let mut attr = sock.getattr().await.expect("getattr");
        assert_eq!(attr.file_type, FileType::Socket);
        assert_eq!(attr.permissions.bits(), 0o660);
        attr.permissions = FilePermissions::from_bits_retain(0o777);
        sock.setattr(attr).await.expect("chmod socket");
        assert_eq!(
            sock.getattr().await.expect("getattr2").permissions.bits(),
            0o777
        );
        root.unlink("socket").await.expect("unlink socket");
        assert!(matches!(
            root.lookup("socket").await,
            Err(KernelError::Fs(FsError::NotFound))
        ));
    }

    #[tokio::test]
    async fn statfs_reports_pages_and_quota() {
        init_allocator();
        let fs = TestTmpFs::new(88);
        let st = fs.statfs().await.expect("statfs");
        assert_eq!(st.block_size, PAGE_SIZE as u64);
        assert!(st.blocks > 0);
        assert!(st.blocks_free <= st.blocks);
        assert!(st.files_free > 0);
        assert_eq!(st.flags, vfs::stats::ST_VALID);
        let qfs = TestTmpFs::new_ramfs(89, 16 * PAGE_SIZE as u64, 10);
        let qst = qfs.statfs().await.expect("quota statfs");
        assert_eq!(qst.blocks, 16);
        assert_eq!(qst.files, 10);
        assert_eq!(qst.files_free, 10);
    }

    #[tokio::test]
    async fn lookup_dot_and_dotdot_follow_parent_across_rename() {
        init_allocator();
        let fs = TestTmpFs::new(90);
        let root = fs.root_inode().await.expect("root");
        assert_eq!(root.lookup(".").await.expect("root .").id(), root.id());
        assert_eq!(root.lookup("..").await.expect("root ..").id(), root.id());
        let mode = FilePermissions::from_bits_retain(0o755);
        let run = root
            .create("run", FileType::Directory, mode, None)
            .await
            .expect("run");
        let other = root
            .create("other", FileType::Directory, mode, None)
            .await
            .expect("other");
        let dbus = run
            .create("dbus", FileType::Directory, mode, None)
            .await
            .expect("dbus");
        assert_eq!(dbus.lookup(".").await.expect("dbus .").id(), dbus.id());
        assert_eq!(dbus.lookup("..").await.expect("dbus ..").id(), run.id());
        other
            .rename_from(run.clone(), "dbus", "dbus-moved", false)
            .await
            .expect("rename");
        assert_eq!(
            dbus.lookup("..").await.expect("moved dbus ..").id(),
            other.id()
        );
        assert_eq!(other.lookup("..").await.expect("other ..").id(), root.id());

        // Exercise exchange() across both inode-ID orderings (`self.id < second.id`
        // and `self.id > second.id`) and verify both swapped directories update `..`.
        let dir_a = run
            .create("dir_a", FileType::Directory, mode, None)
            .await
            .expect("dir_a");
        let dir_b = other
            .create("dir_b", FileType::Directory, mode, None)
            .await
            .expect("dir_b");
        assert!(run.id().inode_id() < other.id().inode_id());
        run.exchange("dir_a", other.clone(), "dir_b")
            .await
            .expect("exchange asc");
        assert_eq!(
            dir_a.lookup("..").await.expect("dir_a .. asc").id(),
            other.id()
        );
        assert_eq!(
            dir_b.lookup("..").await.expect("dir_b .. asc").id(),
            run.id()
        );
        other
            .exchange("dir_a", run.clone(), "dir_b")
            .await
            .expect("exchange desc");
        assert_eq!(
            dir_a.lookup("..").await.expect("dir_a .. desc").id(),
            run.id()
        );
        assert_eq!(
            dir_b.lookup("..").await.expect("dir_b .. desc").id(),
            other.id()
        );
    }

    #[test]
    fn parse_tmpfs_mount_options_handles_standard_and_unknown_flags() {
        assert_eq!(
            parse_tmpfs_mount_options(""),
            TmpFsMountOptions {
                mode: 0o1777,
                uid: 0,
                gid: 0,
                max_bytes: None,
                max_inodes: None,
            }
        );
        assert_eq!(
            parse_tmpfs_mount_options("mode=0700,uid=1000,gid=100"),
            TmpFsMountOptions {
                mode: 0o700,
                uid: 1000,
                gid: 100,
                max_bytes: None,
                max_inodes: None,
            }
        );
        assert_eq!(parse_tmpfs_mount_options("mode=755").mode, 0o755);
        assert_eq!(parse_tmpfs_mount_options("mode=0o750").mode, 0o750);
        assert_eq!(parse_tmpfs_mount_options("mode=0O711").mode, 0o711);
        assert_eq!(
            parse_tmpfs_mount_options("mode=0700,mode=invalid").mode,
            0o700
        );
        assert_eq!(
            parse_tmpfs_mount_options("size=64m").max_bytes,
            Some(64 * 1024 * 1024)
        );
        assert_eq!(
            parse_tmpfs_mount_options("size=128K").max_bytes,
            Some(128 * 1024)
        );
        assert_eq!(
            parse_tmpfs_mount_options("size=2G").max_bytes,
            Some(2 * 1024 * 1024 * 1024)
        );
        assert_eq!(parse_tmpfs_mount_options("size=4096").max_bytes, Some(4096));
        assert_eq!(parse_tmpfs_mount_options("size=50%").max_bytes, None);
        assert_eq!(parse_tmpfs_mount_options("size=0").max_bytes, None);
        assert_eq!(
            parse_tmpfs_mount_options("size=18446744073709551615g").max_bytes,
            None
        );
        assert_eq!(
            parse_tmpfs_mount_options("nr_inodes=256").max_inodes,
            Some(256)
        );
        assert_eq!(parse_tmpfs_mount_options("nr_inodes=0").max_inodes, None);
        assert_eq!(
            parse_tmpfs_mount_options(
                "noswap,huge=advise,mpol=default,seclabel,nodev,nosuid,noexec,strictatime,relatime,unknown_opt=foo,mode=0755,uid=42,gid=43,size=50%"
            ),
            TmpFsMountOptions {
                mode: 0o755,
                uid: 42,
                gid: 43,
                max_bytes: None,
                max_inodes: None,
            }
        );
    }

    #[tokio::test]
    async fn root_mode_and_mount_options_apply_to_root_inode() {
        init_allocator();
        let default_fs = TestTmpFs::new(91);
        let default_root = default_fs.root_inode().await.expect("default root");
        let default_attr = default_root.getattr().await.expect("default getattr");
        assert_eq!(default_attr.permissions.bits(), 0o1777);
        assert_eq!(u32::from(default_attr.uid), 0);
        assert_eq!(u32::from(default_attr.gid), 0);

        let opts = parse_tmpfs_mount_options("mode=0700,uid=1000,gid=100,size=64m");
        let fs = TestTmpFs::new_with_options(92, opts);
        let root = fs.root_inode().await.expect("opts root");
        let attr = root.getattr().await.expect("opts getattr");
        assert_eq!(attr.permissions.bits(), 0o700);
        assert_eq!(u32::from(attr.uid), 1000);
        assert_eq!(u32::from(attr.gid), 100);
        let st = fs.statfs().await.expect("opts statfs");
        assert_eq!(st.blocks, (64 * 1024 * 1024) / (PAGE_SIZE as u64));
        assert!(st.files > 0 && st.files < u64::MAX);
    }

    #[tokio::test]
    async fn readdir_batch_read_while_unlinking_leaves_zero_entries() {
        init_allocator();
        let fs = TestTmpFs::new(93);
        let root = fs.root_inode().await.expect("root");
        let dir = root
            .create(
                "batch_dir",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("create dir");
        let file_mode = FilePermissions::from_bits_retain(0o644);
        for i in 0..24 {
            let name = alloc::format!("file_{i:02}");
            dir.create(&name, FileType::File, file_mode, None)
                .await
                .expect("create file");
        }

        // Verify past-EOF cursor returns None immediately.
        let mut eof_stream = dir.readdir(u64::MAX).await.expect("eof readdir");
        assert!(eof_stream.next_entry().await.expect("eof next").is_none());

        // Read in batches of 5, unlinking every returned entry before resuming
        // from the last Dirent::offset cookie.
        let mut cursor = 0u64;
        let mut unlinked = Vec::new();
        loop {
            let mut stream = dir.readdir(cursor).await.expect("batch readdir");
            let mut batch = Vec::new();
            while batch.len() < 5 {
                let Some(dent) = stream.next_entry().await.expect("next entry") else {
                    break;
                };
                assert!(dent.offset > cursor);
                cursor = dent.offset;
                batch.push(dent.name);
            }
            if batch.is_empty() {
                break;
            }
            for name in batch {
                dir.unlink(&name).await.expect("unlink entry");
                unlinked.push(name);
            }
        }

        assert_eq!(unlinked.len(), 24);
        assert!(dir.dir_is_empty().expect("dir_is_empty"));
        root.unlink("batch_dir").await.expect("unlink empty dir");

        // Verify cookie monotonicity across unlink + re-create so an in-flight
        // cursor never replays or skips a newly created file.
        let dir2 = root
            .create(
                "cookie_dir",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("create dir2");
        dir2.create("a", FileType::File, file_mode, None)
            .await
            .expect("create a");
        dir2.create("b", FileType::File, file_mode, None)
            .await
            .expect("create b");
        let mut s = dir2.readdir(0).await.expect("readdir dir2");
        let first = s.next_entry().await.expect("first").expect("some first");
        assert_eq!(first.name, "a");
        dir2.unlink("a").await.expect("unlink a");
        dir2.unlink("b").await.expect("unlink b");
        dir2.create("c", FileType::File, file_mode, None)
            .await
            .expect("create c");
        let second = s.next_entry().await.expect("second").expect("some second");
        assert_eq!(second.name, "c");
        assert!(second.offset > first.offset);
        assert!(s.next_entry().await.expect("done").is_none());
        dir2.unlink("c").await.expect("unlink c");
        root.unlink("cookie_dir").await.expect("unlink dir2");
    }

    #[test]
    fn unlink_nlinks_transition_edges() {
        assert_eq!(unlink_nlinks_transition(0), (0, false));
        assert_eq!(unlink_nlinks_transition(1), (0, true));
        assert_eq!(unlink_nlinks_transition(2), (1, false));
        assert_eq!(unlink_nlinks_transition(u32::MAX), (u32::MAX - 1, false));
    }

    #[tokio::test]
    async fn rename_replace_releases_inode_quota_same_and_cross_dir() {
        init_allocator();
        let file_mode = FilePermissions::from_bits_retain(0o600);
        let dir_mode = FilePermissions::from_bits_retain(0o755);

        // Same-dir rename replace frees target inode quota slot.
        let fs = TestTmpFs::new_ramfs(51, BLOCK_SZ as u64 * 4, 2);
        let root = fs.root_inode().await.expect("root");
        let a = root
            .create("a", FileType::File, file_mode, None)
            .await
            .expect("create a");
        let b = root
            .create("b", FileType::File, file_mode, None)
            .await
            .expect("create b");
        assert!(matches!(
            root.create("full", FileType::File, file_mode, None).await,
            Err(KernelError::NoSpace)
        ));
        root.rename_from(root.clone(), "a", "b", false)
            .await
            .expect("same-dir replace");
        assert_eq!(b.getattr().await.expect("b attr").nlinks, 0);
        assert_eq!(a.getattr().await.expect("a attr").nlinks, 1);
        assert_eq!(fs.statfs().await.expect("statfs").files_free, 1);
        let _c = root
            .create("c", FileType::File, file_mode, None)
            .await
            .expect("slot reclaimed after same-dir replace");
        assert_eq!(fs.statfs().await.expect("statfs full").files_free, 0);

        // Replacing a hardlink keeps its inode quota slot until the last link is removed.
        root.link("b_link", a.clone()).await.expect("link b_link");
        assert_eq!(a.getattr().await.expect("a nlinks 2").nlinks, 2);
        root.rename_from(root.clone(), "c", "b", false)
            .await
            .expect("replace hardlink");
        assert_eq!(a.getattr().await.expect("a nlinks 1").nlinks, 1);
        assert_eq!(fs.statfs().await.expect("statfs hardlink").files_free, 0);
        assert!(matches!(
            root.create("d", FileType::File, file_mode, None).await,
            Err(KernelError::NoSpace)
        ));
        root.unlink("b_link").await.expect("unlink b_link");
        assert_eq!(a.getattr().await.expect("a nlinks 0").nlinks, 0);
        assert_eq!(
            fs.statfs().await.expect("statfs after unlink").files_free,
            1
        );
        root.unlink("b").await.expect("unlink b");
        assert_eq!(fs.statfs().await.expect("statfs empty").files_free, 2);

        // Replacing an empty directory also releases its inode quota slot.
        let rd1 = root
            .create("rd1", FileType::Directory, dir_mode, None)
            .await
            .expect("rd1");
        let rd2 = root
            .create("rd2", FileType::Directory, dir_mode, None)
            .await
            .expect("rd2");
        root.rename_from(root.clone(), "rd1", "rd2", false)
            .await
            .expect("replace dir");
        assert_eq!(rd2.getattr().await.expect("rd2 attr").nlinks, 0);
        assert_eq!(rd1.getattr().await.expect("rd1 attr").nlinks, 1);
        assert_eq!(fs.statfs().await.expect("statfs dir replace").files_free, 1);

        // Same-dir casefold self-rename (`target_idx == source_idx`) must not
        // decrement nlinks or free quota.
        root.unlink("rd2").await.expect("unlink rd2");
        let ci = root
            .create("ci", FileType::Directory, dir_mode, None)
            .await
            .expect("ci");
        ci.set_case_sensitivity(CaseSensitivity::CaseInsensitive)
            .expect("casefold");
        let f = ci
            .create("foo", FileType::File, file_mode, None)
            .await
            .expect("create foo");
        ci.rename_from(ci.clone(), "foo", "FOO", false)
            .await
            .expect("casefold self rename");
        assert_eq!(f.getattr().await.expect("f attr after self").nlinks, 1);
        assert_eq!(fs.statfs().await.expect("statfs ci self").files_free, 0);

        // Cross-dir rename replace frees destination inode quota slot.
        let xfs = TestTmpFs::new_ramfs(52, BLOCK_SZ as u64 * 4, 4);
        let xroot = xfs.root_inode().await.expect("xroot");
        let d1 = xroot
            .create("d1", FileType::Directory, dir_mode, None)
            .await
            .expect("d1");
        let d2 = xroot
            .create("d2", FileType::Directory, dir_mode, None)
            .await
            .expect("d2");
        let _src = d1
            .create("src", FileType::File, file_mode, None)
            .await
            .expect("src");
        let dst = d2
            .create("dst", FileType::File, file_mode, None)
            .await
            .expect("dst");
        assert_eq!(xfs.statfs().await.expect("xfs full").files_free, 0);
        assert!(matches!(
            d1.create("blocked", FileType::File, file_mode, None).await,
            Err(KernelError::NoSpace)
        ));
        d2.rename_from(d1.clone(), "src", "dst", false)
            .await
            .expect("cross-dir replace");
        assert_eq!(dst.getattr().await.expect("dst attr").nlinks, 0);
        assert_eq!(xfs.statfs().await.expect("xfs reclaimed").files_free, 1);
        d1.create("after", FileType::File, file_mode, None)
            .await
            .expect("slot reclaimed after cross-dir replace");
        assert_eq!(xfs.statfs().await.expect("xfs full again").files_free, 0);
    }
}
