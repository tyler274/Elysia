//! Pure-safe read/write F2FS VFS driver backed by [`fs_f2fs`].
//!
//! Bridges Elysia's asynchronous [`BlockDevice`] trait to [`fs_f2fs::F2fs`]
//! via an in-memory block cache populated during mount and flushed cleanly to
//! the underlying device on [`Filesystem::sync`] / [`Inode::sync`].

#![forbid(unsafe_code)]

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{any::Any, time::Duration};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
        attr::{FileAttr, FilePermissions},
        casefold::CaseSensitivity,
        path::Path,
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
    proc::ids::{Gid, Uid},
};
use fs_f2fs::{
    BlockDev, F2FS_BLKSIZE, F2FS_CASEFOLD_FL, F2FS_FT_DIR, F2FS_FT_SYMLINK, F2FS_SUPER_MAGIC, F2fs,
    F2fsError, MemBlockDev,
};
use log::warn;

use crate::{
    drivers::Driver,
    fs::FilesystemDriver,
    sync::{Mutex, SpinLock},
};

/// Maximum block-device image size buffered in kernel heap memory (64 MiB).
const MAX_F2FS_MIRROR_BYTES: u64 = 64 * 1024 * 1024;

/// Maps [`F2fsError`] into [`KernelError`].
fn map_f2fs_err(err: F2fsError) -> KernelError {
    match err {
        F2fsError::NotFound => FsError::NotFound.into(),
        F2fsError::AlreadyExists => FsError::AlreadyExists.into(),
        F2fsError::IsDirectory => FsError::IsADirectory.into(),
        F2fsError::NotADirectory => FsError::NotADirectory.into(),
        F2fsError::DirectoryNotEmpty => FsError::DirectoryNotEmpty.into(),
        F2fsError::ReadOnly => FsError::ReadOnlyFilesystem.into(),
        F2fsError::NoSpace => KernelError::NoMemory,
        F2fsError::Unsupported => KernelError::NotSupported,
        _ => KernelError::InvalidValue,
    }
}

fn f2fs_ftype_to_vfs(ftype: u8) -> FileType {
    match ftype {
        F2FS_FT_DIR => FileType::Directory,
        F2FS_FT_SYMLINK => FileType::Symlink,
        _ => FileType::File,
    }
}

fn split_xattr_name(name: &str) -> Result<(u8, &[u8])> {
    let (idx, rest) = if let Some(rest) = name.strip_prefix("user.") {
        (1, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (4, rest)
    } else if let Some(rest) = name.strip_prefix("security.") {
        (6, rest)
    } else {
        return Err(KernelError::NotSupported);
    };
    if rest.is_empty() {
        return Err(KernelError::InvalidValue);
    }
    Ok((idx, rest.as_bytes()))
}

fn join_xattr_name(name_index: u8, name: &[u8]) -> Option<String> {
    let prefix = match name_index {
        1 => "user.",
        4 => "trusted.",
        6 => "security.",
        _ => return None,
    };
    let tail = core::str::from_utf8(name).ok()?;
    Some(format!("{prefix}{tail}"))
}

/// Sync-compatible wrapper recording dirty blocks to write back to the async [`BlockDevice`].
struct StagedBlockDev {
    inner: MemBlockDev,
    dirty_blocks: BTreeMap<u64, ()>,
}

impl StagedBlockDev {
    async fn load_from(dev: &dyn BlockDevice) -> Result<Self> {
        let dev_blk_sz = dev.block_size();
        if dev_blk_sz == 0 || dev_blk_sz > F2FS_BLKSIZE || !F2FS_BLKSIZE.is_multiple_of(dev_blk_sz)
        {
            return Err(KernelError::InvalidValue);
        }
        let total_bytes = dev.size_bytes().ok_or(KernelError::InvalidValue)?;
        if total_bytes > MAX_F2FS_MIRROR_BYTES {
            return Err(KernelError::NotSupported);
        }
        let f2fs_blocks = total_bytes / (F2FS_BLKSIZE as u64);
        if f2fs_blocks == 0 {
            return Err(KernelError::InvalidValue);
        }
        let byte_len = f2fs_blocks
            .checked_mul(F2FS_BLKSIZE as u64)
            .ok_or(KernelError::InvalidValue)?;
        let mut raw = vec![0u8; usize::try_from(byte_len).map_err(|_| KernelError::InvalidValue)?];
        let mut off = 0usize;
        while off < raw.len() {
            let chunk = (raw.len() - off).min(F2FS_BLKSIZE);
            let lba = (off as u64) / (dev_blk_sz as u64);
            dev.read(lba, &mut raw[off..off + chunk]).await?;
            off += chunk;
        }
        let inner = MemBlockDev::from_bytes(raw).map_err(map_f2fs_err)?;
        Ok(Self {
            inner,
            dirty_blocks: BTreeMap::new(),
        })
    }

    fn take_dirty_blocks(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.dirty_blocks)
            .into_keys()
            .collect()
    }

    fn requeue_dirty(&mut self, blocks: &[u64]) {
        for &blk in blocks {
            self.dirty_blocks.insert(blk, ());
        }
    }
}

impl BlockDev for StagedBlockDev {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_block(&self, blkaddr: u64, out: &mut [u8; F2FS_BLKSIZE]) -> fs_f2fs::Result<()> {
        self.inner.read_block(blkaddr, out)
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; F2FS_BLKSIZE]) -> fs_f2fs::Result<()> {
        self.inner.write_block(blkaddr, data)?;
        self.dirty_blocks.insert(blkaddr, ());
        Ok(())
    }

    fn flush(&mut self) -> fs_f2fs::Result<()> {
        self.inner.flush()
    }

    fn discard(&mut self, start_blk: u64, len_blks: u64) -> fs_f2fs::Result<()> {
        self.inner.discard(start_blk, len_blks)
    }
}

/// Filesystem driver registering `"f2fs"` with the kernel driver manager.
pub struct F2fsFsDriver;

impl F2fsFsDriver {
    /// Creates a new read/write F2FS filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for F2fsFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for F2fsFsDriver {
    fn name(&self) -> &'static str {
        "f2fs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for F2fsFsDriver {
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount f2fs with no block device");
            return Err(KernelError::InvalidValue);
        };
        let fs = F2fsFilesystem::mount(dev, fs_id).await?;
        Ok(Arc::new(fs))
    }
}

/// Mounted read/write F2FS filesystem instance.
#[derive(Clone)]
pub struct F2fsFilesystem {
    dev: Arc<dyn BlockDevice>,
    inner: Arc<SpinLock<F2fs<StagedBlockDev>>>,
    /// Serializes async write-back flushes (lock order: `flush_lock` -> `inner`).
    flush_lock: Arc<Mutex<()>>,
    fs_id: u64,
}

impl F2fsFilesystem {
    /// Mounts an F2FS volume from `dev` and runs roll-forward recovery if unclean.
    pub async fn mount(dev: Box<dyn BlockDevice>, fs_id: u64) -> Result<Self> {
        let dev: Arc<dyn BlockDevice> = Arc::from(dev);
        let staged = StagedBlockDev::load_from(&*dev).await?;
        let fs = F2fs::mount(staged, false).map_err(map_f2fs_err)?;
        Ok(Self {
            dev,
            inner: Arc::new(SpinLock::new(fs)),
            flush_lock: Arc::new(Mutex::new(())),
            fs_id,
        })
    }

    async fn flush_dirty(&self) -> Result<()> {
        let _flush_guard = self.flush_lock.lock().await;
        let dev_blk_sz = self.dev.block_size() as u64;
        if dev_blk_sz == 0
            || dev_blk_sz > F2FS_BLKSIZE as u64
            || !(F2FS_BLKSIZE as u64).is_multiple_of(dev_blk_sz)
        {
            return Err(KernelError::InvalidValue);
        }
        let dirty = {
            let mut guard = self.inner.lock_save_irq();
            guard.sync_checkpoint(false).map_err(map_f2fs_err)?;
            guard.dev_mut().take_dirty_blocks()
        };
        let mut buf = [0u8; F2FS_BLKSIZE];
        for (idx, &blk) in dirty.iter().enumerate() {
            let read_res = {
                let guard = self.inner.lock_save_irq();
                guard.dev().read_block(blk, &mut buf)
            };
            if let Err(err) = read_res {
                self.inner
                    .lock_save_irq()
                    .dev_mut()
                    .requeue_dirty(&dirty[idx..]);
                return Err(map_f2fs_err(err));
            }
            let Some(byte_off) = blk.checked_mul(F2FS_BLKSIZE as u64) else {
                self.inner
                    .lock_save_irq()
                    .dev_mut()
                    .requeue_dirty(&dirty[idx..]);
                return Err(KernelError::InvalidValue);
            };
            let lba = byte_off / dev_blk_sz;
            if let Err(err) = self.dev.write(lba, &buf).await {
                self.inner
                    .lock_save_irq()
                    .dev_mut()
                    .requeue_dirty(&dirty[idx..]);
                return Err(err);
            }
        }
        if let Err(err) = self.dev.sync().await {
            self.inner.lock_save_irq().dev_mut().requeue_dirty(&dirty);
            return Err(err);
        }
        Ok(())
    }

    fn make_inode(&self, ino: u32) -> Arc<dyn Inode> {
        Arc::new(F2fsVfsInode {
            fs: self.clone(),
            ino,
        })
    }
}

#[async_trait]
impl Filesystem for F2fsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let root_ino = self.inner.lock_save_irq().root_ino();
        Ok(self.make_inode(root_ino))
    }

    fn id(&self) -> u64 {
        self.fs_id
    }

    fn magic(&self) -> u64 {
        u64::from(F2FS_SUPER_MAGIC)
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let st = self.inner.lock_save_irq().statfs();
        Ok(FilesystemStats {
            magic: u64::from(F2FS_SUPER_MAGIC),
            block_size: st.block_size,
            blocks: st.blocks,
            blocks_free: st.blocks_free,
            blocks_available: st.blocks_free,
            files: st.files,
            files_free: st.files_free,
            id: self.fs_id,
            name_length: st.name_length,
            fragment_size: st.block_size,
            flags: 0,
        })
    }

    async fn sync(&self) -> Result<()> {
        self.flush_dirty().await
    }
}

struct F2fsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for F2fsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some(entry) = self.entries.get(self.idx) {
            self.idx += 1;
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }
}

/// VFS inode handle for a mounted RW F2FS filesystem.
pub struct F2fsVfsInode {
    fs: F2fsFilesystem,
    ino: u32,
}

#[async_trait]
impl Inode for F2fsVfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.fs_id, u64::from(self.ino))
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.fs
            .inner
            .lock_save_irq()
            .read_at(self.ino, offset, buf)
            .map_err(map_f2fs_err)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        self.fs
            .inner
            .lock_save_irq()
            .write_at(self.ino, offset, buf)
            .map_err(map_f2fs_err)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .truncate(self.ino, size)
            .map_err(map_f2fs_err)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let node = self
            .fs
            .inner
            .lock_save_irq()
            .load_inode(self.ino)
            .map_err(map_f2fs_err)?;
        Ok(FileAttr {
            id: self.id(),
            size: node.size(),
            blocks: node.blocks(),
            block_size: F2FS_BLKSIZE as u32,
            permissions: FilePermissions::from_bits_retain(node.mode() & 0o7777),
            file_type: f2fs_ftype_to_vfs(node.ftype()),
            nlinks: node.links(),
            uid: Uid::new(node.uid()),
            gid: Gid::new(node.gid()),
            atime: Duration::from_secs(node.atime()),
            mtime: Duration::from_secs(node.mtime()),
            ctime: Duration::from_secs(node.ctime()),
            ..Default::default()
        })
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let (idx, key) = split_xattr_name(name)?;
        self.fs
            .inner
            .lock_save_irq()
            .get_xattr(self.ino, idx, key)
            .map_err(map_f2fs_err)
    }

    async fn setxattr(&self, name: &str, buf: &[u8], create: bool, replace: bool) -> Result<()> {
        if create && replace {
            return Err(KernelError::InvalidValue);
        }
        let (idx, key) = split_xattr_name(name)?;
        let mut guard = self.fs.inner.lock_save_irq();
        if create || replace {
            let exists = match guard.get_xattr(self.ino, idx, key) {
                Ok(_) => true,
                Err(F2fsError::NotFound) => false,
                Err(err) => return Err(map_f2fs_err(err)),
            };
            if create && exists {
                return Err(FsError::AlreadyExists.into());
            }
            if replace && !exists {
                return Err(FsError::NotFound.into());
            }
        }
        guard
            .set_xattr(self.ino, idx, key, buf)
            .map_err(map_f2fs_err)
    }

    async fn removexattr(&self, name: &str) -> Result<()> {
        let (idx, key) = split_xattr_name(name)?;
        self.fs
            .inner
            .lock_save_irq()
            .remove_xattr(self.ino, idx, key)
            .map_err(map_f2fs_err)
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let entries = self
            .fs
            .inner
            .lock_save_irq()
            .list_xattrs(self.ino)
            .map_err(map_f2fs_err)?;
        Ok(entries
            .into_iter()
            .filter_map(|e| join_xattr_name(e.name_index, &e.name))
            .collect())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let (child_ino, _) = self
            .fs
            .inner
            .lock_save_irq()
            .lookup(self.ino, name)
            .map_err(map_f2fs_err)?;
        Ok(self.fs.make_inode(child_ino))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let mode = permissions.bits();
        let child_ino = match file_type {
            FileType::Directory => self
                .fs
                .inner
                .lock_save_irq()
                .mkdir(self.ino, name, mode)
                .map_err(map_f2fs_err)?,
            FileType::File => self
                .fs
                .inner
                .lock_save_irq()
                .create_file(self.ino, name, mode)
                .map_err(map_f2fs_err)?,
            _ => return Err(KernelError::NotSupported),
        };
        Ok(self.fs.make_inode(child_ino))
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let mut guard = self.fs.inner.lock_save_irq();
        let (child_ino, ftype) = guard.lookup(self.ino, name).map_err(map_f2fs_err)?;
        let _ = child_ino;
        if ftype == F2FS_FT_DIR {
            guard.rmdir(self.ino, name).map_err(map_f2fs_err)
        } else {
            guard.unlink(self.ino, name).map_err(map_f2fs_err)
        }
    }

    async fn link(&self, name: &str, inode: Arc<dyn Inode>) -> Result<()> {
        let Some(other) = inode.as_any().downcast_ref::<Self>() else {
            return Err(KernelError::InvalidValue);
        };
        if other.fs.fs_id != self.fs.fs_id {
            return Err(FsError::InvalidInput.into());
        }
        self.fs
            .inner
            .lock_save_irq()
            .link(self.ino, name, other.ino)
            .map_err(map_f2fs_err)
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .symlink(self.ino, name, target.as_str())
            .map_err(map_f2fs_err)?;
        Ok(())
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let Some(old_dir) = old_parent.as_any().downcast_ref::<Self>() else {
            return Err(KernelError::InvalidValue);
        };
        if old_dir.fs.fs_id != self.fs.fs_id {
            return Err(FsError::InvalidInput.into());
        }
        let mut guard = self.fs.inner.lock_save_irq();
        if no_replace && guard.lookup(self.ino, new_name).is_ok() {
            return Err(FsError::AlreadyExists.into());
        }
        guard
            .rename(old_dir.ino, old_name, self.ino, new_name)
            .map_err(map_f2fs_err)
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        let guard = self.fs.inner.lock_save_irq();
        if let Ok(node) = guard.load_inode(self.ino)
            && guard.sb.has_casefold()
            && (node.flags() & F2FS_CASEFOLD_FL) != 0
        {
            CaseSensitivity::Insensitive
        } else {
            CaseSensitivity::Sensitive
        }
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = self
            .fs
            .inner
            .lock_save_irq()
            .readdir(self.ino)
            .map_err(map_f2fs_err)?;
        let start = usize::try_from(start_offset).unwrap_or(entries.len());
        let out: Vec<Dirent> = entries
            .into_iter()
            .enumerate()
            .skip(start)
            .map(|(idx, e)| {
                Dirent::new(
                    e.name,
                    InodeId::from_fsid_and_inodeid(self.fs.fs_id, u64::from(e.ino)),
                    f2fs_ftype_to_vfs(e.file_type),
                    idx as u64,
                )
            })
            .collect();
        Ok(Box::new(F2fsDirStream {
            entries: out,
            idx: 0,
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let s = self
            .fs
            .inner
            .lock_save_irq()
            .readlink(self.ino)
            .map_err(map_f2fs_err)?;
        Ok(PathBuf::from(s))
    }

    async fn sync(&self) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .fsync(self.ino)
            .map_err(map_f2fs_err)?;
        self.fs.flush_dirty().await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
