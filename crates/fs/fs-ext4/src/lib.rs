//! EXT4 Filesystem Driver

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(dead_code)]
#![allow(unused_variables)]
#![allow(unused_imports)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::error::Error;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ops::{Deref, DerefMut};
use core::time::Duration;
use elysia_core::error::FsError;
use elysia_core::{
    CpuOps,
    error::{KernelError, Result},
};
use ext4plus::prelude::{
    AsyncIterator, Dir, DirEntryName, Ext4, Ext4Error, Ext4Read, Ext4Write, File, FollowSymlinks,
    Inode as ExtInode, InodeCreationOptions, InodeFlags, InodeMode, Metadata,
    PathBuf as ExtPathBuf, ReadDir, read_at, write_at,
};
use log::error;
use proc::ids::{Gid, Uid};
use sync::mutex::Mutex;
use sync::spinlock::SpinLockIrq;
use vfs::casefold::{CaseSensitivity, CasefoldLookupResult, lookup_entry_casefold};
use vfs::path::Path;
use vfs::pathbuf::PathBuf;
use vfs::{DirStream, Dirent};
use vfs::{
    FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
    blk::buffer::BlockBuffer,
};

mod cache;
#[cfg(test)]
mod dentry_cache_purple_team;
mod disk;
mod extent;
mod orphan;
#[cfg(test)]
mod tests;
use cache::{DentryCache, DentryCacheEntry, InodeCache};
use disk::DiskLayout;

/// Maximum number of retry attempts after a transient [`KernelError::TimedOut`]
/// on idempotent block-buffer I/O.
const EXT4_IO_TIMEOUT_RETRIES: u32 = 3;

// BlockBuffer performs sector read/modify/write. Serialize those writes even
// for distinct inodes, which may occupy the same device sector.
struct Ext4Device<CPU: CpuOps> {
    buffer: BlockBuffer<CPU>,
    fs_bytes: u64,
    writes: Mutex<(), CPU>,
}

impl<CPU: CpuOps> Ext4Device<CPU> {
    async fn read_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
        if !extent::fits(offset, bytes.len() as u64, self.fs_bytes) {
            return Err(FsError::InvalidFs.into());
        }
        let mut attempt = 0u32;
        loop {
            match self.buffer.read_at(offset, bytes).await {
                Err(KernelError::TimedOut) if attempt < EXT4_IO_TIMEOUT_RETRIES => {
                    attempt += 1;
                }
                res => return res,
            }
        }
    }

    async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<()> {
        if !extent::fits(offset, bytes.len() as u64, self.fs_bytes) {
            return Err(FsError::InvalidFs.into());
        }
        let _write = self.writes.lock().await;
        let mut attempt = 0u32;
        loop {
            match self.buffer.write_at(offset, bytes).await {
                Err(KernelError::TimedOut) if attempt < EXT4_IO_TIMEOUT_RETRIES => {
                    attempt += 1;
                }
                res => return res,
            }
        }
    }
}

#[async_trait]
impl<CPU: CpuOps + Send + Sync> Ext4Read for Ext4Device<CPU> {
    async fn read(
        &self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> core::result::Result<(), Box<dyn Error + Send + Sync + 'static>> {
        Ok(self.read_at(start_byte, dst).await?)
    }
}

#[async_trait]
impl<CPU: CpuOps + Send + Sync> Ext4Write for Ext4Device<CPU> {
    async fn write(
        &self,
        start_byte: u64,
        src: &[u8],
    ) -> core::result::Result<(), Box<dyn Error + Send + Sync + 'static>> {
        Ok(self.write_at(start_byte, src).await?)
    }
}

fn ext4_err(err: Ext4Error) -> KernelError {
    match err {
        Ext4Error::NotFound => KernelError::Fs(FsError::NotFound),
        Ext4Error::NotADirectory => KernelError::Fs(FsError::NotADirectory),
        Ext4Error::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        Ext4Error::NoSpace => KernelError::NoSpace,
        Ext4Error::Corrupt(c) => {
            error!("Corrupt EXT4 filesystem: {c}, likely a bug");
            KernelError::Fs(FsError::InvalidFs)
        }
        Ext4Error::Io(io_err) => {
            if let Some(kerr) = io_err.downcast_ref::<KernelError>() {
                kerr.clone()
            } else {
                error!("Unmapped EXT4 I/O error: {io_err:?}");
                KernelError::Other("EXT4 I/O error")
            }
        }
        e => {
            error!("Unmapped EXT4 error: {e:?}");
            KernelError::Other("EXT4 error")
        }
    }
}

fn ext4_file_type(ft: ext4plus::FileType) -> FileType {
    match ft {
        ext4plus::FileType::BlockDevice => todo!(),
        ext4plus::FileType::CharacterDevice => todo!(),
        ext4plus::FileType::Directory => FileType::Directory,
        ext4plus::FileType::Fifo => FileType::Fifo,
        ext4plus::FileType::Regular => FileType::File,
        ext4plus::FileType::Socket => FileType::Socket,
        ext4plus::FileType::Symlink => FileType::Symlink,
    }
}

fn ext4_attr(meta: Metadata) -> FileAttr {
    FileAttr {
        size: meta.size_in_bytes,
        blocks: meta.size_in_bytes.div_ceil(512),
        file_type: ext4_file_type(meta.file_type),
        permissions: FilePermissions::from_bits_truncate(meta.mode.bits()),
        uid: Uid::new(meta.uid),
        gid: Gid::new(meta.gid),
        atime: meta.atime,
        ctime: meta.ctime,
        mtime: meta.mtime,
        nlinks: meta.links_count as u32,
        ..Default::default()
    }
}

/// Wraps an ext4 directory iterator to produce VFS [`Dirent`] entries using
/// stable logical byte offsets so concurrent unlinks never shift surviving
/// entries across `getdents64` batches.
pub struct ReadDirWrapper {
    inner: ReadDir,
    fs_id: u64,
}

impl ReadDirWrapper {
    /// Creates a new `ReadDirWrapper` backed by an offset-positioned [`ReadDir`].
    pub fn new(inner: ReadDir, fs_id: u64) -> Self {
        Self { inner, fs_id }
    }
}

#[async_trait]
impl DirStream for ReadDirWrapper {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        match self.inner.next().await {
            Some(entry) => {
                let entry = entry.map_err(ext4_err)?;
                let offset = self.inner.next_byte_offset();
                Ok(Some(Dirent {
                    id: InodeId::from_fsid_and_inodeid(self.fs_id, entry.inode.get() as u64),
                    name: String::from_utf8_lossy(entry.file_name().as_ref()).into_owned(),
                    file_type: ext4_file_type(entry.file_type().map_err(ext4_err)?),
                    offset,
                }))
            }
            None => Ok(None),
        }
    }
}

struct LockedReadDirWrapper<CPU: CpuOps> {
    inner: ReadDirWrapper,
    fs_ref: Weak<Ext4Filesystem<CPU>>,
}

#[async_trait]
impl<CPU> DirStream for LockedReadDirWrapper<CPU>
where
    CPU: CpuOps + Send + Sync,
{
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let _namespace = fs.namespace.lock().await;
        self.inner.next_entry().await
    }
}

enum InodeInner {
    Regular(File),
    Directory(Dir),
    Other(ExtInode),
}

impl InodeInner {
    async fn new(inode: ExtInode, fs: &Ext4) -> Self {
        match inode.file_type() {
            ext4plus::FileType::Regular => {
                InodeInner::Regular(File::open_inode(fs, inode).unwrap())
            }
            ext4plus::FileType::Directory => {
                InodeInner::Directory(Dir::open_inode(fs, inode).unwrap())
            }
            _ => InodeInner::Other(inode),
        }
    }
}

impl Deref for InodeInner {
    type Target = ExtInode;

    fn deref(&self) -> &Self::Target {
        match self {
            InodeInner::Regular(f) => f.inode(),
            InodeInner::Directory(d) => d.inode(),
            InodeInner::Other(i) => i,
        }
    }
}

impl DerefMut for InodeInner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            InodeInner::Regular(f) => f.inode_mut(),
            InodeInner::Directory(d) => d.inode_mut(),
            InodeInner::Other(i) => i,
        }
    }
}

/// An inode within an ext4 filesystem.
pub struct Ext4Inode<CPU: CpuOps> {
    fs_ref: Weak<Ext4Filesystem<CPU>>,
    id: NonZeroU32,
    inner: Arc<Mutex<InodeInner, CPU>>,
    path: ExtPathBuf,
}

#[async_trait]
impl<CPU> Inode for Ext4Inode<CPU>
where
    CPU: CpuOps + Send + Sync,
{
    fn id(&self) -> InodeId {
        let fs = self.fs_ref.upgrade().unwrap();
        InodeId::from_fsid_and_inodeid(fs.id(), self.id.get() as u64)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inner = self.inner.lock().await;
        // Must be a regular file.
        if inner.file_type() != ext4plus::FileType::Regular {
            return Err(KernelError::NotSupported);
        }

        let file_size = inner.size_in_bytes();

        // Past EOF = nothing to read.
        if offset >= file_size {
            return Ok(0);
        }

        // Do not read past the end of the file.
        let to_read = core::cmp::min(buf.len() as u64, file_size - offset) as usize;

        let fs = self.fs_ref.upgrade().unwrap();
        let mut file = File::open_inode(&fs.inner, inner.clone()).map_err(ext4_err)?;

        file.seek_to(offset).await.map_err(ext4_err)?;

        // `ext4plus::File::read_bytes` may return fewer bytes than requested
        // if the read crosses a block boundary. Loop until we've filled
        // `to_read` bytes or hit EOF.
        let mut total_read = 0;
        while total_read < to_read {
            let bytes_read = file
                .read_bytes(&mut buf[total_read..to_read])
                .await
                .map_err(ext4_err)?;
            if bytes_read == 0 {
                break; // EOF
            }
            total_read += bytes_read;
        }

        Ok(total_read)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let fs = self.fs_ref.upgrade().unwrap();
        // Serialize block-bitmap / extent allocation across concurrent writers
        // on distinct inodes while preserving `namespace -> inode` lock order.
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        // Must be a regular file.
        if inner.file_type() != ext4plus::FileType::Regular {
            return Err(KernelError::NotSupported);
        }

        let total_written = write_at(&fs.inner, &mut inner, buf, offset)
            .await
            .map_err(ext4_err)?;

        Ok(total_written)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        if inner.file_type() != ext4plus::FileType::Regular {
            return Err(KernelError::NotSupported);
        }
        // The library frees whole blocks but leaves the retained EOF block's
        // tail unchanged. Clear it before shrinking, without allocating holes.
        if size < inner.size_in_bytes() && !size.is_multiple_of(fs.disk.block_size) {
            let end = size
                .checked_add(fs.disk.block_size - size % fs.disk.block_size)
                .ok_or(KernelError::TooLarge)?;
            let mut view = inner.clone();
            view.set_size_in_bytes(end);
            let mut tail = vec![0; (end - size) as usize];
            let read = read_at(&fs.inner, &view, &mut tail, size)
                .await
                .map_err(ext4_err)?;
            if read != tail.len() {
                return Err(KernelError::Other("short truncate tail read"));
            }
            if tail.iter().any(|&byte| byte != 0) {
                tail.fill(0);
                if write_at(&fs.inner, &mut inner, &tail, size)
                    .await
                    .map_err(ext4_err)?
                    != tail.len()
                {
                    return Err(KernelError::Other("short truncate tail write"));
                }
            }
        }
        let mut file = File::open_inode(&fs.inner, inner.clone()).map_err(ext4_err)?;
        file.truncate(size).await.map_err(ext4_err)?;
        *inner = InodeInner::Regular(file);
        Ok(())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let inner = self.inner.lock().await;
        let mut attrs: FileAttr = ext4_attr(inner.metadata());
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;

        attrs.id = InodeId::from_fsid_and_inodeid(fs.id(), self.id.get() as u64);

        Ok(attrs)
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        // Serialize inode-table RMW against create/mkdir/unlink on sibling inodes
        // sharing the same 4 KiB inode-table block (`namespace -> inode`).
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        // chmod changes permission bits, never the existing inode's file type.
        let permission_mask = FilePermissions::all().bits();
        let mode =
            (inner.mode().bits() & !permission_mask) | (attr.permissions.bits() & permission_mask);
        inner
            .set_mode(InodeMode::from_bits_retain(mode))
            .map_err(ext4_err)?;
        inner.set_atime(attr.atime);
        inner.set_ctime(attr.ctime);
        inner.set_mtime(attr.mtime);
        inner.set_gid(attr.gid.into());
        inner.set_uid(attr.uid.into());
        inner.set_links_count(attr.nlinks as u16);
        if let Some(dtime) = fs.disk.lookup_orphan_dtime(&fs.dev, self.id).await? {
            inner.set_dtime_val(dtime);
        }
        inner.write(&fs.inner).await.map_err(ext4_err)?;
        Ok(())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let inner = self.inner.lock().await;
        let mode = fs.case_mode(self.id);
        let cacheable = mode == CaseSensitivity::Sensitive && !matches!(name, "." | "..");
        let child_inode = match &*inner {
            InodeInner::Directory(d) => {
                if cacheable {
                    let cached = fs.dentry_cache.lock_save_irq().get(self.id, name);
                    match cached {
                        Some(DentryCacheEntry::Negative) => {
                            return Err(FsError::NotFound.into());
                        }
                        Some(DentryCacheEntry::Hit { id, tag }) => {
                            if let Some(child_inner) = fs.shared_inode_by_id(id, tag).await? {
                                return Ok(Arc::new(Ext4Inode::<CPU> {
                                    fs_ref: self.fs_ref.clone(),
                                    id,
                                    inner: child_inner,
                                    path: self.path.join(name),
                                }));
                            }
                            fs.dentry_cache.lock_save_irq().invalidate(self.id, name);
                        }
                        None => {}
                    }
                }
                let resolved = if mode != CaseSensitivity::Sensitive && !matches!(name, "." | "..")
                {
                    match fs.resolve_casefold_entry(d, self.id, mode, name).await? {
                        Some(actual) => actual,
                        None => return Err(FsError::NotFound.into()),
                    }
                } else {
                    name.to_string()
                };
                let entry_name = DirEntryName::try_from(resolved.as_bytes())
                    .map_err(|_| FsError::InvalidInput)?;
                match d.get_entry(entry_name).await {
                    Ok(inode) => {
                        if cacheable {
                            let tag = Ext4Filesystem::<CPU>::inode_cache_tag(&inode);
                            fs.dentry_cache.lock_save_irq().insert(
                                self.id,
                                name,
                                DentryCacheEntry::Hit {
                                    id: inode.index,
                                    tag,
                                },
                            );
                        }
                        inode
                    }
                    Err(Ext4Error::NotFound) => {
                        if cacheable {
                            fs.dentry_cache.lock_save_irq().insert(
                                self.id,
                                name,
                                DentryCacheEntry::Negative,
                            );
                        }
                        return Err(FsError::NotFound.into());
                    }
                    Err(err) => return Err(ext4_err(err)),
                }
            }
            _ => return Err(KernelError::NotSupported),
        };
        let child_path = self.path.join(name);
        let child_id = child_inode.index;
        let child_inner = fs
            .shared_inode_inner(InodeInner::new(child_inode, &fs.inner).await)
            .await?;
        Ok(Arc::new(Ext4Inode::<CPU> {
            fs_ref: self.fs_ref.clone(),
            id: child_id,
            inner: child_inner,
            path: child_path,
        }))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        let inner_dir = match &mut *inner {
            InodeInner::Directory(d) => d,
            _ => return Err(KernelError::NotSupported),
        };
        let mode = fs.case_mode(self.id);
        let entry_name = Ext4Filesystem::<CPU>::entry_name(name)?;
        if mode != CaseSensitivity::Sensitive {
            if fs
                .resolve_casefold_entry(inner_dir, self.id, mode, name)
                .await?
                .is_some()
            {
                return Err(FsError::AlreadyExists.into());
            }
        } else {
            match inner_dir.get_entry(entry_name).await {
                Ok(_) => return Err(FsError::AlreadyExists.into()),
                Err(Ext4Error::NotFound) => (),
                Err(error) => return Err(ext4_err(error)),
            }
        }
        let mut new_inode = if matches!(file_type, FileType::File) {
            let inode = fs
                .inner
                .create_inode(InodeCreationOptions {
                    file_type: ext4plus::FileType::Regular,
                    mode: InodeMode::S_IFREG | InodeMode::from_bits(permissions.bits()).unwrap(),
                    uid: 0,
                    gid: 0,
                    time: time.unwrap_or_default(),
                    flags: InodeFlags::empty(),
                })
                .await
                .map_err(ext4_err)?;
            match File::open_inode(&fs.inner, inode.clone()) {
                Ok(file) => InodeInner::Regular(file),
                Err(error) => {
                    let _ = fs.inner.delete_unlinked_inode(inode).await;
                    return Err(ext4_err(error));
                }
            }
        } else if matches!(file_type, FileType::Directory) {
            // Dir::link accounts for the child's ".." link to this parent.
            let inode = fs
                .inner
                .create_inode(InodeCreationOptions {
                    file_type: ext4plus::FileType::Directory,
                    mode: InodeMode::S_IFDIR | InodeMode::from_bits(permissions.bits()).unwrap(),
                    uid: 0,
                    gid: 0,
                    time: Default::default(),
                    flags: InodeFlags::empty(),
                })
                .await
                .map_err(ext4_err)?;
            let id = inode.index;
            let dir = match Dir::init(fs.inner.clone(), inode, self.id).await {
                Ok(dir) => dir,
                Err(error) => {
                    if let Ok(disk_inode) = ExtInode::read(&fs.inner, id).await {
                        let _ = fs.inner.delete_unlinked_inode(disk_inode).await;
                    }
                    return Err(ext4_err(error));
                }
            };
            InodeInner::Directory(dir)
        } else if matches!(file_type, FileType::Socket) {
            let inode = fs
                .inner
                .create_inode(InodeCreationOptions {
                    file_type: ext4plus::FileType::Socket,
                    mode: InodeMode::S_IFSOCK | InodeMode::from_bits(permissions.bits()).unwrap(),
                    uid: 0,
                    gid: 0,
                    time: time.unwrap_or_default(),
                    flags: InodeFlags::empty(),
                })
                .await
                .map_err(ext4_err)?;
            let id = inode.index;
            if let Err(error) = fs.disk.clear_socket_extents(&fs.dev, id).await {
                let _ = fs.inner.delete_unlinked_inode(inode).await;
                return Err(error);
            }
            let clean = match ExtInode::read(&fs.inner, id).await {
                Ok(clean) => clean,
                Err(error) => {
                    let _ = fs.inner.delete_unlinked_inode(inode).await;
                    return Err(ext4_err(error));
                }
            };
            InodeInner::Other(clean)
        } else {
            return Err(KernelError::NotSupported);
        };
        let link_res = inner_dir.link(entry_name, new_inode.deref_mut()).await;
        fs.dentry_cache.lock_save_irq().invalidate(self.id, name);
        if let Err(error) = link_res {
            fs.cleanup_unlinked_if_absent(inner_dir, entry_name, new_inode.deref().clone())
                .await;
            return Err(ext4_err(error));
        }
        fs.set_dir_empty(self.id, false);
        if matches!(file_type, FileType::Directory) {
            fs.init_dir_case_state(new_inode.index, mode, true);
        }
        let new_path = self.path.join(name);
        let new_inode_id = new_inode.index;
        // Always replace any live entry for a reused inode number so a newly
        // created directory/file never inherits a still-open unlinked wrapper.
        let new_inode_inner = fs.insert_fresh_inode_inner(new_inode).await;
        Ok(Arc::new(Ext4Inode::<CPU> {
            fs_ref: self.fs_ref.clone(),
            id: new_inode_id,
            inner: new_inode_inner,
            path: new_path,
        }))
    }

    async fn link(&self, name: &str, inode: Arc<dyn Inode>) -> Result<()> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        if inode.id().fs_id() != fs.id() {
            return Err(KernelError::Fs(FsError::CrossDevice));
        }
        if inode.id() == self.id() {
            return Err(KernelError::Fs(FsError::IsADirectory));
        }
        let mut inner = self.inner.lock().await;
        let inner_dir = match &mut *inner {
            InodeInner::Directory(d) => d,
            _ => return Err(KernelError::NotSupported),
        };
        let mut other_inode = inode
            .as_any()
            .downcast_ref::<Ext4Inode<CPU>>()
            .ok_or(FsError::CrossDevice)?
            .inner
            .lock()
            .await;
        if other_inode.file_type() == ext4plus::FileType::Directory {
            return Err(KernelError::Fs(FsError::IsADirectory));
        }
        let mode = fs.case_mode(self.id);
        let entry_name = Ext4Filesystem::<CPU>::entry_name(name)?;
        if mode != CaseSensitivity::Sensitive
            && fs
                .resolve_casefold_entry(inner_dir, self.id, mode, name)
                .await?
                .is_some()
        {
            return Err(FsError::AlreadyExists.into());
        }
        let link_res = inner_dir.link(entry_name, &mut other_inode).await;
        fs.dentry_cache.lock_save_irq().invalidate(self.id, name);
        link_res.map_err(ext4_err)?;
        fs.set_dir_empty(self.id, false);
        Ok(())
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        let inner_dir = match &mut *inner {
            InodeInner::Directory(d) => d,
            _ => return Err(KernelError::NotSupported),
        };
        fs.unlink_locked(inner_dir, name).await
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let inner = self.inner.lock().await;
        if inner.file_type() != ext4plus::FileType::Directory {
            return Err(KernelError::NotSupported);
        }
        let fs = self.fs_ref.upgrade().unwrap();
        Ok(Box::new(LockedReadDirWrapper {
            inner: ReadDirWrapper::new(
                ReadDir::new_at_offset(fs.inner.clone(), &inner, self.path.clone(), start_offset)
                    .map_err(ext4_err)?,
                fs.id(),
            ),
            fs_ref: self.fs_ref.clone(),
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let inner = self.inner.lock().await;
        if inner.file_type() != ext4plus::FileType::Symlink {
            return Err(FsError::InvalidInput.into());
        }
        let size = inner.size_in_bytes();
        if size == 0 {
            return Err(FsError::InvalidInput.into());
        }
        let fs = self.fs_ref.upgrade().unwrap();
        match inner.symlink_target(&fs.inner).await {
            Ok(target) => {
                let target_str = target.to_str().map_err(|_| KernelError::InvalidValue)?;
                Ok(PathBuf::from(target_str))
            }
            Err(Ext4Error::Corrupt(_)) if size == 60 => {
                if let Some(target) = fs.disk.read_fast_symlink_60(&fs.dev, self.id).await? {
                    return Ok(target);
                }
                Err(FsError::InvalidFs.into())
            }
            Err(err) => Err(ext4_err(err)),
        }
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        if old_parent.id().fs_id() != self.id().fs_id() {
            return Err(KernelError::Fs(FsError::CrossDevice));
        }
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let old_parent = old_parent
            .as_any()
            .downcast_ref::<Ext4Inode<CPU>>()
            .ok_or(FsError::CrossDevice)?;
        let mut inner = self.inner.lock().await;
        let inner_dir = match &mut *inner {
            InodeInner::Directory(d) => d,
            _ => return Err(KernelError::NotSupported),
        };
        if old_parent.id == self.id {
            // Both wrappers share one mutex and one directory object.
            fs.rename_locked(None, inner_dir, old_name, new_name, no_replace)
                .await
        } else {
            // namespace serializes multi-inode operations, so opposing moves
            // cannot acquire these directory locks in opposite orders.
            let mut old_inner = old_parent.inner.lock().await;
            let InodeInner::Directory(old_dir) = &mut *old_inner else {
                return Err(KernelError::Fs(FsError::NotADirectory));
            };
            fs.rename_locked(Some(old_dir), inner_dir, old_name, new_name, no_replace)
                .await
        }
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        let fs = self.fs_ref.upgrade().unwrap();
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        let inner_dir = match &mut *inner {
            InodeInner::Directory(d) => d,
            _ => return Err(KernelError::NotSupported),
        };
        let entry = Ext4Filesystem::<CPU>::entry_name(name)?;
        let mode = fs.case_mode(self.id);
        if mode != CaseSensitivity::Sensitive {
            if fs
                .resolve_casefold_entry(inner_dir, self.id, mode, name)
                .await?
                .is_some()
            {
                return Err(FsError::AlreadyExists.into());
            }
        } else {
            match inner_dir.get_entry(entry).await {
                Ok(_) => return Err(FsError::AlreadyExists.into()),
                Err(Ext4Error::NotFound) => (),
                Err(error) => return Err(ext4_err(error)),
            }
        }
        if target.as_str().len() == 60 {
            // ext4 fast symlinks must leave a byte for the terminator. The
            // library's creation threshold includes 60, unlike its reader.
            let mut inode = fs
                .inner
                .create_inode(InodeCreationOptions {
                    file_type: ext4plus::FileType::Regular,
                    mode: InodeMode::S_IFREG | InodeMode::from_bits_truncate(0o777),
                    uid: 0,
                    gid: 0,
                    time: Duration::ZERO,
                    flags: InodeFlags::empty(),
                })
                .await
                .map_err(ext4_err)?;
            match write_at(&fs.inner, &mut inode, target.as_str().as_bytes(), 0).await {
                Ok(60) => (),
                Ok(_) => {
                    let _ = fs.inner.delete_unlinked_inode(inode).await;
                    return Err(KernelError::Other("short symlink write"));
                }
                Err(error) => {
                    let _ = fs.inner.delete_unlinked_inode(inode).await;
                    return Err(ext4_err(error));
                }
            }
            if let Err(error) =
                inode.set_mode(InodeMode::S_IFLNK | InodeMode::from_bits_truncate(0o777))
            {
                let _ = fs.inner.delete_unlinked_inode(inode).await;
                return Err(ext4_err(error));
            }
            if let Err(error) = inode.write(&fs.inner).await {
                let _ = fs.inner.delete_unlinked_inode(inode).await;
                return Err(ext4_err(error));
            }
            let link_res = inner_dir.link(entry, &mut inode).await;
            fs.dentry_cache.lock_save_irq().invalidate(self.id, name);
            if let Err(error) = link_res {
                fs.cleanup_unlinked_if_absent(inner_dir, entry, inode).await;
                return Err(ext4_err(error));
            }
            fs.inode_cache.lock().await.remove(inode.index);
            fs.set_dir_empty(self.id, false);
            return Ok(());
        }
        let sym_res = fs
            .inner
            .symlink(
                inner_dir,
                entry,
                ExtPathBuf::new(target.as_str().as_bytes()),
                0,
                0,
                Duration::from_secs(0),
            )
            .await;
        fs.dentry_cache.lock_save_irq().invalidate(self.id, name);
        let sym = sym_res.map_err(ext4_err)?;
        fs.inode_cache.lock().await.remove(sym.index);
        fs.set_dir_empty(self.id, false);
        Ok(())
    }

    async fn sync(&self) -> Result<()> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        if let Some(dtime) = fs.disk.lookup_orphan_dtime(&fs.dev, self.id).await? {
            inner.set_dtime_val(dtime);
        }
        inner.write(&fs.inner).await.map_err(ext4_err)?;
        Ok(())
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        self.fs_ref
            .upgrade()
            .map(|fs| fs.case_mode(self.id))
            .unwrap_or(CaseSensitivity::Sensitive)
    }

    fn set_case_sensitivity(&self, mode: CaseSensitivity) -> Result<()> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let mut states = fs.case_states.lock_save_irq();
        let entry = states
            .entry(self.id)
            .or_insert((CaseSensitivity::Sensitive, None));
        if entry.0 == mode {
            return Ok(());
        }
        // Match Linux ext4/f2fs: toggling casefold requires a verified empty directory.
        if entry.1 != Some(true) {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        entry.0 = mode;
        fs.dentry_cache.lock_save_irq().invalidate_dir(self.id);
        Ok(())
    }

    fn dir_is_empty(&self) -> Result<bool> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let states = fs.case_states.lock_save_irq();
        match states.get(&self.id).and_then(|s| s.1) {
            Some(empty) => Ok(empty),
            None => Err(KernelError::NotSupported),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let inner = self.inner.lock().await;
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        Ok(inner
            .get_xattr(&fs.inner, name)
            .await
            .map_err(ext4_err)?
            .ok_or(FsError::NotFound)?)
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let inner = self.inner.lock().await;
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let mut xattrs = vec![];
        for attr in inner.list_xattrs(&fs.inner).await.map_err(ext4_err)? {
            let str_attr = String::from_utf8_lossy(&attr).to_string();
            xattrs.push(str_attr);
        }
        Ok(xattrs)
    }

    async fn setxattr(&self, name: &str, buf: &[u8], create: bool, replace: bool) -> Result<()> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        if inner
            .get_xattr(&fs.inner, name)
            .await
            .map_err(ext4_err)?
            .is_some()
        {
            if create {
                return Err(KernelError::Fs(FsError::AlreadyExists));
            }
        } else {
            if replace {
                return Err(KernelError::Fs(FsError::NotFound));
            }
        }
        inner
            .set_xattr(&fs.inner, name, buf)
            .await
            .map_err(ext4_err)?;
        Ok(())
    }

    async fn removexattr(&self, name: &str) -> Result<()> {
        let fs = self.fs_ref.upgrade().ok_or(FsError::InvalidFs)?;
        let _namespace = fs.namespace.lock().await;
        let mut inner = self.inner.lock().await;
        inner
            .remove_xattr(&fs.inner, name)
            .await
            .map_err(ext4_err)?;
        Ok(())
    }
}

/// An EXT4 filesystem instance.
///
/// Lock order: namespace, directory inode(s), child inode, inode cache, dentry cache.
/// Cache guards are never held while awaiting an inode lock. `dentry_cache` is
/// a leaf lock. Single-inode data/attribute operations do not take namespace,
/// keeping file I/O parallel.
pub struct Ext4Filesystem<CPU: CpuOps> {
    inner: Ext4,
    id: u64,
    this: Weak<Ext4Filesystem<CPU>>,
    namespace: Mutex<(), CPU>,
    inode_cache: Mutex<InodeCache<Mutex<InodeInner, CPU>>, CPU>,
    dentry_cache: SpinLockIrq<DentryCache, CPU>,
    dev: Arc<Ext4Device<CPU>>,
    disk: DiskLayout,
    case_states: SpinLockIrq<BTreeMap<NonZeroU32, (CaseSensitivity, Option<bool>)>, CPU>,
    _phantom_data: PhantomData<CPU>,
}

impl<CPU> Ext4Filesystem<CPU>
where
    CPU: CpuOps + Send + Sync,
{
    fn case_mode(&self, dir_id: NonZeroU32) -> CaseSensitivity {
        self.case_states
            .lock_save_irq()
            .get(&dir_id)
            .map(|s| s.0)
            .unwrap_or(CaseSensitivity::Sensitive)
    }

    fn set_dir_empty(&self, dir_id: NonZeroU32, empty: bool) {
        let mut states = self.case_states.lock_save_irq();
        let entry = states
            .entry(dir_id)
            .or_insert((CaseSensitivity::Sensitive, Some(empty)));
        entry.1 = Some(empty);
    }

    fn init_dir_case_state(&self, dir_id: NonZeroU32, mode: CaseSensitivity, empty: bool) {
        self.case_states
            .lock_save_irq()
            .insert(dir_id, (mode, Some(empty)));
    }

    async fn resolve_casefold_entry(
        &self,
        dir: &Dir,
        dir_id: NonZeroU32,
        mode: CaseSensitivity,
        target: &str,
    ) -> Result<Option<String>> {
        let mut iter = dir.read_dir().map_err(ext4_err)?;
        let mut names = Vec::new();
        while let Some(entry) = iter.next().await {
            let entry = entry.map_err(ext4_err)?;
            let entry_name = entry.file_name();
            let s = entry_name.as_str().map_err(|_| FsError::InvalidInput)?;
            if !matches!(s, "." | "..") {
                names.push(s.to_string());
            }
        }
        self.set_dir_empty(dir_id, names.is_empty());
        let refs: Vec<&[u8]> = names.iter().map(|s| s.as_bytes()).collect();
        match lookup_entry_casefold(mode, target.as_bytes(), &refs) {
            CasefoldLookupResult::Exact(idx) | CasefoldLookupResult::FoldedMatch(idx) => {
                Ok(Some(names.swap_remove(idx)))
            }
            CasefoldLookupResult::NotFound => Ok(None),
            CasefoldLookupResult::AmbiguousCollision => Err(FsError::AlreadyExists.into()),
        }
    }
    fn inode_cache_tag(inode: &ExtInode) -> u64 {
        let type_code = match inode.file_type() {
            ext4plus::FileType::Regular => 1u64,
            ext4plus::FileType::Directory => 2,
            ext4plus::FileType::CharacterDevice => 3,
            ext4plus::FileType::BlockDevice => 4,
            ext4plus::FileType::Fifo => 5,
            ext4plus::FileType::Socket => 6,
            ext4plus::FileType::Symlink => 7,
        };
        (type_code << 32) | u64::from(inode.generation())
    }

    // Caller holds namespace. Unconditionally replaces any prior cached entry
    // for a freshly allocated inode number (even if an old unlinked handle is
    // still held open).
    async fn insert_fresh_inode_inner(&self, inner: InodeInner) -> Arc<Mutex<InodeInner, CPU>> {
        let inode_id = inner.index;
        let tag = Self::inode_cache_tag(&inner);
        self.inode_cache
            .lock()
            .await
            .insert_fresh(inode_id, tag, Mutex::new(inner))
    }

    // Caller holds namespace. Resolves a cached positive dentry while verifying
    // its `(file_type, generation)` tag, performing at most one `ExtInode::read`
    // on an `InodeCache` miss.
    async fn shared_inode_by_id(
        &self,
        inode_id: NonZeroU32,
        expected_tag: u64,
    ) -> Result<Option<Arc<Mutex<InodeInner, CPU>>>> {
        if let Some(existing) = self.inode_cache.lock().await.get(inode_id, expected_tag) {
            return Ok(Some(existing));
        }
        let fresh = match ExtInode::read(&self.inner, inode_id).await {
            Ok(inode) => inode,
            Err(Ext4Error::NotFound) => return Ok(None),
            Err(err) => return Err(ext4_err(err)),
        };
        let fresh_tag = Self::inode_cache_tag(&fresh);
        if fresh_tag != expected_tag {
            return Ok(None);
        }
        let inner = InodeInner::new(fresh, &self.inner).await;
        Ok(Some(self.inode_cache.lock().await.get_or_insert_with(
            inode_id,
            fresh_tag,
            || Mutex::new(inner),
        )))
    }

    // Caller holds namespace. On a cache miss or identity-tag mismatch, refresh
    // the inode after checking the cache: a writer could have closed the last
    // handle since the parent's get_entry read its snapshot. No new writer can
    // open it during this reload.
    async fn shared_inode_inner(&self, inner: InodeInner) -> Result<Arc<Mutex<InodeInner, CPU>>> {
        let inode_id = inner.index;
        let tag = Self::inode_cache_tag(&inner);
        if let Some(existing) = self.inode_cache.lock().await.get(inode_id, tag) {
            return Ok(existing);
        }
        let fresh = ExtInode::read(&self.inner, inode_id)
            .await
            .map_err(ext4_err)?;
        let fresh_tag = Self::inode_cache_tag(&fresh);
        let inner = InodeInner::new(fresh, &self.inner).await;
        Ok(self
            .inode_cache
            .lock()
            .await
            .get_or_insert_with(inode_id, fresh_tag, || Mutex::new(inner)))
    }

    // Caller holds namespace and parent. Keep the child locked from selecting
    // its authoritative inode through disk mutation and cache publication.
    async fn unlink_locked(&self, parent: &mut Dir, name: &str) -> Result<()> {
        let _ = Self::entry_name(name)?;
        let parent_id = parent.inode().index;
        let mode = self.case_mode(parent_id);
        let resolved = if mode != CaseSensitivity::Sensitive {
            match self
                .resolve_casefold_entry(parent, parent_id, mode, name)
                .await?
            {
                Some(actual) => actual,
                None => return Err(FsError::NotFound.into()),
            }
        } else {
            name.to_string()
        };
        let entry = Self::entry_name(&resolved)?;
        let snapshot = parent.get_entry(entry).await.map_err(ext4_err)?;
        if snapshot.index == parent.inode().index {
            return Err(FsError::InvalidInput.into());
        }
        let id = snapshot.index;
        let child = self
            .shared_inode_inner(InodeInner::new(snapshot, &self.inner).await)
            .await?;
        let mut child = child.lock().await;
        let is_dir = child.file_type() == ext4plus::FileType::Directory;
        if is_dir {
            let mut entries = Dir::open_inode(&self.inner, child.clone())
                .map_err(ext4_err)?
                .read_dir()
                .map_err(ext4_err)?;
            while let Some(entry) = entries.next().await {
                let entry = entry.map_err(ext4_err)?;
                if !matches!(entry.file_name().as_ref(), b"." | b"..") {
                    return Err(FsError::DirectoryNotEmpty.into());
                }
            }
        }
        let mut to_unlink = child.clone();
        let mut saved = None;
        let mut orphan_prev = None;
        if is_dir || child.links_count() == 1 {
            orphan_prev = self.disk.find_orphan_predecessor(&self.dev, id).await?;
        }
        if is_dir {
            // rmdir removes both the parent name and the child's "." link.
            to_unlink.set_links_count(1);
        } else if child.file_type() == ext4plus::FileType::Symlink
            && child.links_count() == 1
            && child.fs_blocks(&self.inner).map_err(ext4_err)? == 0
        {
            child.write(&self.inner).await.map_err(ext4_err)?;
            let original = self.disk.clear_inline_target(&self.dev, id).await?;
            to_unlink = match ExtInode::read(&self.inner, id).await {
                Ok(inode) => inode,
                Err(error) => {
                    original.restore(&self.dev).await?;
                    return Err(ext4_err(error));
                }
            };
            saved = Some(original);
        }
        if saved.is_none()
            && (is_dir || child.links_count() == 1)
            && self.disk.read_last_orphan(&self.dev).await? != 0
        {
            let disk_dtime = self.disk.read_inode_dtime(&self.dev, id).await?;
            to_unlink.set_dtime_val(disk_dtime);
        }
        let unlink_res = parent.unlink(entry, to_unlink).await;
        self.dentry_cache
            .lock_save_irq()
            .invalidate(parent_id, &resolved);
        let remaining = match unlink_res {
            Ok(remaining) => remaining,
            Err(error) => {
                // If removal failed before deleting the name, keep its target
                // intact. Never restore an inode after the name was removed:
                // allocation/freeing may already have progressed.
                if let Some(original) = saved
                    && parent
                        .get_entry(entry)
                        .await
                        .is_ok_and(|inode| inode.index == id)
                {
                    original.restore(&self.dev).await?;
                }
                return Err(ext4_err(error));
            }
        };
        if is_dir {
            let links = parent.inode().links_count().saturating_sub(1);
            parent.inode_mut().set_links_count(links);
            parent
                .inode_mut()
                .write(&self.inner)
                .await
                .map_err(ext4_err)?;
        }
        if let Some(inode) = remaining {
            *child = InodeInner::new(inode, &self.inner).await;
        } else {
            child.set_links_count(0);
            if is_dir {
                self.case_states.lock_save_irq().remove(&id);
                self.dentry_cache.lock_save_irq().invalidate_dir(id);
            }
            // Evict before releasing namespace: a reused inode number must not
            // be associated with an older, still-open wrapper. Also evict any
            // orphan predecessor whose on-disk i_dtime was rewritten by ext4plus.
            let mut cache = self.inode_cache.lock().await;
            cache.remove(id);
            if let Some(prev_id) = orphan_prev {
                cache.remove(prev_id);
            }
        }
        Ok(())
    }

    async fn cleanup_unlinked_if_absent(
        &self,
        parent: &Dir,
        entry_name: DirEntryName<'_>,
        inode: ExtInode,
    ) {
        let linked = matches!(
            parent.get_entry(entry_name).await,
            Ok(existing) if existing.index == inode.index
        );
        if !linked {
            let _ = self.inner.delete_unlinked_inode(inode).await;
        }
    }

    fn entry_name(name: &str) -> Result<DirEntryName<'_>> {
        if name == "." || name == ".." {
            return Err(FsError::InvalidInput.into());
        }
        DirEntryName::try_from(name).map_err(|_| FsError::InvalidInput.into())
    }

    // None means source and destination are the very same directory.
    async fn rename_locked(
        &self,
        mut old_dir: Option<&mut Dir>,
        new_dir: &mut Dir,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let _ = Self::entry_name(old_name)?;
        let new_entry = Self::entry_name(new_name)?;
        let new_dir_id = new_dir.inode().index;
        let old_dir_id = old_dir
            .as_deref()
            .map(|d| d.inode().index)
            .unwrap_or(new_dir_id);
        let old_mode = self.case_mode(old_dir_id);
        let new_mode = self.case_mode(new_dir_id);

        let resolved_old = if old_mode != CaseSensitivity::Sensitive {
            let src_dir = old_dir.as_deref().unwrap_or(new_dir);
            match self
                .resolve_casefold_entry(src_dir, old_dir_id, old_mode, old_name)
                .await?
            {
                Some(actual) => actual,
                None => return Err(FsError::NotFound.into()),
            }
        } else {
            old_name.to_string()
        };
        let old_entry = Self::entry_name(&resolved_old)?;
        let source = old_dir
            .as_deref()
            .unwrap_or(new_dir)
            .get_entry(old_entry)
            .await
            .map_err(ext4_err)?;
        let resolved_target = if new_mode != CaseSensitivity::Sensitive {
            self.resolve_casefold_entry(new_dir, new_dir_id, new_mode, new_name)
                .await?
        } else {
            match new_dir.get_entry(new_entry).await {
                Ok(_) => Some(new_name.to_string()),
                Err(Ext4Error::NotFound) => None,
                Err(e) => return Err(ext4_err(e)),
            }
        };
        let target = match resolved_target.as_deref() {
            Some(tname) => {
                let tent = Self::entry_name(tname)?;
                Some(new_dir.get_entry(tent).await.map_err(ext4_err)?)
            }
            None => None,
        };
        if no_replace && target.is_some() {
            return Err(FsError::AlreadyExists.into());
        }
        if target
            .as_ref()
            .is_some_and(|inode| inode.index == source.index)
        {
            return Ok(());
        }

        // Reject moving a directory into itself or a descendant. Walk inode
        // numbers rather than wrapper paths, which can be stale after rename.
        if source.file_type() == ext4plus::FileType::Directory {
            let mut ancestor = new_dir.inode().clone();
            loop {
                if ancestor.index == source.index {
                    return Err(FsError::InvalidInput.into());
                }
                let index = ancestor.index;
                ancestor = Dir::open_inode(&self.inner, ancestor)
                    .map_err(ext4_err)?
                    .get_entry(DirEntryName::try_from("..").unwrap())
                    .await
                    .map_err(ext4_err)?;
                if ancestor.index == index {
                    break;
                }
            }
        }
        if let Some(target) = target {
            let source_is_dir = source.file_type() == ext4plus::FileType::Directory;
            let target_is_dir = target.file_type() == ext4plus::FileType::Directory;
            if source_is_dir != target_is_dir {
                return Err(if target_is_dir {
                    FsError::IsADirectory
                } else {
                    FsError::NotADirectory
                }
                .into());
            }
            if target_is_dir {
                let mut entries = Dir::open_inode(&self.inner, target)
                    .map_err(ext4_err)?
                    .read_dir()
                    .map_err(ext4_err)?;
                while let Some(entry) = entries.next().await {
                    let entry = entry.map_err(ext4_err)?;
                    if !matches!(entry.file_name().as_ref(), b"." | b"..") {
                        return Err(FsError::DirectoryNotEmpty.into());
                    }
                }
            }
            self.unlink_locked(new_dir, resolved_target.as_deref().unwrap_or(new_name))
                .await?;
        }
        let child = self
            .shared_inode_inner(InodeInner::new(source, &self.inner).await)
            .await?;
        let mut child = child.lock().await;
        let is_dir = child.file_type() == ext4plus::FileType::Directory;
        let child_links = child.links_count();
        let parent_links = new_dir.inode().links_count();
        // Link first so unlink cannot free the source inode. Both parents and
        // the shared child stay locked until the final metadata is published.
        let link_res = new_dir.link(new_entry, &mut child).await;
        self.dentry_cache
            .lock_save_irq()
            .invalidate(new_dir_id, new_name);
        if let Err(error) = link_res {
            // Dir::link updates link counts before inserting the directory
            // entry. Undo those counts if insertion failed.
            child.set_links_count(child_links);
            child.write(&self.inner).await.map_err(ext4_err)?;
            if is_dir {
                new_dir.inode_mut().set_links_count(parent_links);
                new_dir
                    .inode_mut()
                    .write(&self.inner)
                    .await
                    .map_err(ext4_err)?;
            }
            return Err(ext4_err(error));
        }
        let source_dir = old_dir.as_deref_mut().unwrap_or(new_dir);
        let unlink_res = source_dir.unlink(old_entry, child.clone()).await;
        self.dentry_cache
            .lock_save_irq()
            .invalidate(old_dir_id, &resolved_old);
        let remaining = match unlink_res {
            Ok(remaining) => remaining.ok_or(FsError::InvalidFs)?,
            Err(error) => {
                let inode = new_dir
                    .unlink(new_entry, child.clone())
                    .await
                    .map_err(ext4_err)?
                    .ok_or(FsError::InvalidFs)?;
                *child = InodeInner::new(inode, &self.inner).await;
                if is_dir {
                    new_dir.inode_mut().set_links_count(parent_links);
                    new_dir
                        .inode_mut()
                        .write(&self.inner)
                        .await
                        .map_err(ext4_err)?;
                }
                return Err(ext4_err(error));
            }
        };
        *child = InodeInner::new(remaining, &self.inner).await;
        if is_dir {
            let old_parent_id = source_dir.inode().index;
            let old_links = source_dir.inode().links_count().saturating_sub(1);
            source_dir.inode_mut().set_links_count(old_links);
            source_dir
                .inode_mut()
                .write(&self.inner)
                .await
                .map_err(ext4_err)?;
            // The same-parent case just undoes Dir::link's parent increment.
            if old_dir.is_some() {
                self.disk
                    .reparent(
                        &self.dev,
                        &self.inner,
                        &mut child,
                        old_parent_id,
                        new_dir.inode().index,
                    )
                    .await?;
            }
        }
        self.set_dir_empty(new_dir_id, false);
        Ok(())
    }

    /// Construct a new EXT4 filesystem instance.
    pub async fn new(dev: BlockBuffer<CPU>, id: u64) -> Result<Arc<Self>> {
        // Bound all extent-derived I/O, including ext4plus's mount-time reads.
        let disk = DiskLayout::load(&dev).await?;
        let dev_arc = Arc::new(Ext4Device {
            buffer: dev,
            fs_bytes: disk.fs_bytes,
            writes: Mutex::new(()),
        });
        // Repair any corrupted on-disk orphan list strictly before ext4plus
        // loads s_last_orphan into its in-memory AtomicU32.
        let _ = disk.sanitize_orphan_list(&dev_arc).await?;
        let inner =
            Ext4::load_with_writer(Box::new(dev_arc.clone()), Some(Box::new(dev_arc.clone())))
                .await
                .map_err(ext4_err)?;
        Ok(Arc::new_cyclic(|weak| Self {
            inner,
            id,
            this: weak.clone(),
            namespace: Mutex::new(()),
            inode_cache: Mutex::new(InodeCache::new()),
            dentry_cache: SpinLockIrq::new(DentryCache::new()),
            dev: dev_arc,
            disk,
            case_states: SpinLockIrq::new(BTreeMap::new()),
            _phantom_data: PhantomData,
        }))
    }
}

#[async_trait]
impl<CPU> Filesystem for Ext4Filesystem<CPU>
where
    CPU: CpuOps + Send + Sync,
{
    fn id(&self) -> u64 {
        self.id
    }

    fn magic(&self) -> u64 {
        // TODO: retrieve magic from superblock instead of hardcoding
        0xef53 // EXT4 magic number
    }

    /// Returns the root inode of the mounted EXT4 filesystem.
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let _namespace = self.namespace.lock().await;
        let root = self.inner.read_root_inode().await.map_err(ext4_err)?;
        let root_id = root.index;
        let root_inner = self
            .shared_inode_inner(InodeInner::new(root, &self.inner).await)
            .await?;
        Ok(Arc::new(Ext4Inode::<CPU> {
            fs_ref: self.this.clone(),
            id: root_id,
            inner: root_inner,
            path: ExtPathBuf::new("/"),
        }))
    }

    /// Flushes any dirty data to the underlying block device.  The current
    /// stub implementation simply forwards the request to `BlockBuffer::sync`.
    async fn sync(&self) -> Result<()> {
        self.dev.buffer.sync().await?;
        Ok(())
    }

    async fn statfs(&self) -> Result<vfs::stats::FilesystemStats> {
        self.disk.read_statfs(&self.dev.buffer).await
    }
}

#[cfg(test)]
mod concurrency_tests {
    use super::*;
    use elysia_core::test::MockCpuOps;
    use std::{fs, os::unix::fs::FileExt, process::Command};
    use vfs::BlockDevice;

    struct ImgDev(fs::File);

    #[async_trait]
    impl BlockDevice for ImgDev {
        async fn read(&self, block: u64, bytes: &mut [u8]) -> Result<()> {
            self.0
                .read_exact_at(bytes, block * 512)
                .map_err(|_| KernelError::Other("image read"))
        }

        async fn write(&self, block: u64, bytes: &[u8]) -> Result<()> {
            self.0
                .write_all_at(bytes, block * 512)
                .map_err(|_| KernelError::Other("image write"))
        }

        fn block_size(&self) -> usize {
            512
        }

        async fn sync(&self) -> Result<()> {
            self.0
                .sync_all()
                .map_err(|_| KernelError::Other("image sync"))
        }
    }

    fn run_cmd(command: &mut Command, allowed: &[i32]) {
        let output = command
            .output()
            .expect("install e2fsprogs to run this ignored test");
        assert!(
            allowed.contains(&output.status.code().unwrap_or(-1)),
            "{command:?}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    #[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
    async fn concurrent_create_dir_and_setattr_preserve_inode_table_block() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/ext4-tests")
            .join(format!("concurrent-setattr-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let image = base.join("ext4-race.img");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&image)
            .unwrap();
        file.set_len(8 * 1024 * 1024).unwrap();
        drop(file);
        run_cmd(
            Command::new("mkfs.ext4")
                .args([
                    "-q",
                    "-F",
                    "-t",
                    "ext4",
                    "-b",
                    "4096",
                    "-I",
                    "256",
                    "-O",
                    "metadata_csum,metadata_csum_seed",
                ])
                .arg(&image),
            &[0],
        );

        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let ext4_fs =
            Ext4Filesystem::new(BlockBuffer::<MockCpuOps>::new(Box::new(ImgDev(opened))), 1)
                .await
                .unwrap();
        let root = ext4_fs.root_inode().await.unwrap();
        let dir_mode = FilePermissions::from_bits_truncate(0o755);
        let file_mode = FilePermissions::from_bits_truncate(0o644);

        let sibling_a = root
            .create("sib-a", FileType::File, file_mode, None)
            .await
            .unwrap();
        let sibling_b = root
            .create("sib-b", FileType::File, file_mode, None)
            .await
            .unwrap();

        let create_dirs = async {
            let mut dirs = Vec::new();
            for i in 0..8usize {
                let d = root
                    .create(&format!("dir-{i}"), FileType::Directory, dir_mode, None)
                    .await
                    .unwrap();
                dirs.push(d);
            }
            dirs
        };
        let churn_a = async {
            for step in 0..8u32 {
                let mut attr = sibling_a.getattr().await.unwrap();
                let mode = if step.is_multiple_of(2) { 0o640 } else { 0o600 };
                attr.permissions = FilePermissions::from_bits_truncate(mode);
                sibling_a.setattr(attr).await.unwrap();
                sibling_a.sync().await.unwrap();
            }
        };
        let churn_b = async {
            for step in 0..8u32 {
                let mut attr = sibling_b.getattr().await.unwrap();
                let mode = if step.is_multiple_of(2) { 0o644 } else { 0o660 };
                attr.permissions = FilePermissions::from_bits_truncate(mode);
                sibling_b.setattr(attr).await.unwrap();
                sibling_b.sync().await.unwrap();
            }
        };

        let (dirs, (), ()) = tokio::join!(create_dirs, churn_a, churn_b);
        for (i, d) in dirs.iter().enumerate() {
            let attr = d.getattr().await.unwrap();
            assert_eq!(attr.file_type, FileType::Directory, "dir-{i}");
            assert_eq!(attr.permissions.bits(), 0o755, "dir-{i}");
            let looked = root.lookup(&format!("dir-{i}")).await.unwrap();
            let mut stream = looked.readdir(0).await.unwrap();
            assert!(stream.next_entry().await.unwrap().is_some(), "dir-{i}");
        }
        assert_eq!(sibling_a.getattr().await.unwrap().file_type, FileType::File);
        assert_eq!(sibling_a.getattr().await.unwrap().permissions.bits(), 0o600);
        assert_eq!(sibling_b.getattr().await.unwrap().file_type, FileType::File);
        assert_eq!(sibling_b.getattr().await.unwrap().permissions.bits(), 0o660);

        drop(dirs);
        drop(sibling_a);
        drop(sibling_b);
        drop(root);
        ext4_fs.sync().await.unwrap();
        drop(ext4_fs);

        run_cmd(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    #[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
    async fn readdir_batch_read_while_unlinking_leaves_zero_entries() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/ext4-tests")
            .join(format!("readdir-unlink-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let image = base.join("ext4-readdir.img");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&image)
            .unwrap();
        file.set_len(8 * 1024 * 1024).unwrap();
        drop(file);
        run_cmd(
            Command::new("mkfs.ext4")
                .args([
                    "-q",
                    "-F",
                    "-t",
                    "ext4",
                    "-b",
                    "4096",
                    "-I",
                    "256",
                    "-O",
                    "metadata_csum,metadata_csum_seed",
                ])
                .arg(&image),
            &[0],
        );

        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let ext4_fs =
            Ext4Filesystem::new(BlockBuffer::<MockCpuOps>::new(Box::new(ImgDev(opened))), 1)
                .await
                .unwrap();
        let root = ext4_fs.root_inode().await.unwrap();
        let dir_mode = FilePermissions::from_bits_truncate(0o755);
        let file_mode = FilePermissions::from_bits_truncate(0o644);
        let dir = root
            .create("features", FileType::Directory, dir_mode, None)
            .await
            .unwrap();

        // Long names guarantee multiple 4 KiB directory blocks.
        const COUNT: usize = 250;
        for i in 0..COUNT {
            dir.create(
                &format!("gen_SvgFilterElement_{i:04}.rs"),
                FileType::File,
                file_mode,
                None,
            )
            .await
            .unwrap();
        }

        let mut cursor = 0u64;
        let mut unlinked = 0usize;
        loop {
            let mut stream = dir.readdir(cursor).await.unwrap();
            let mut batch = Vec::new();
            for _ in 0..7 {
                match stream.next_entry().await.unwrap() {
                    Some(entry) => {
                        cursor = entry.offset;
                        batch.push(entry.name);
                    }
                    None => break,
                }
            }
            drop(stream);
            if batch.is_empty() {
                break;
            }
            for name in batch {
                if name != "." && name != ".." {
                    dir.unlink(&name).await.unwrap();
                    unlinked += 1;
                }
            }
        }
        assert_eq!(unlinked, COUNT);
        root.unlink("features").await.unwrap();

        drop(dir);
        drop(root);
        ext4_fs.sync().await.unwrap();
        drop(ext4_fs);

        run_cmd(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
        let _ = fs::remove_dir_all(&base);
    }
}
