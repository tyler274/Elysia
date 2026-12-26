//! Pure-safe read/write bcachefs VFS driver backed by [`fs_bcachefs`].
//!
//! Bridges Elysia's asynchronous [`BlockDevice`] trait to [`fs_bcachefs::Bcachefs`]
//! via a bounded in-memory staging buffer (`MAX_BCACHEFS_MIRROR_BYTES = 64 MiB`)
//! with async flush serialization (`flush_lock -> inner`) and dirty block retry.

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
use fs_bcachefs::{
    BCH_BLKSIZE, BCH_FT_DIR, BCH_FT_SYMLINK, BCH_SB_MAGIC, Bcachefs, BchError, BlockDev,
    MemBlockDev,
};
use log::warn;

use crate::{
    drivers::Driver,
    fs::FilesystemDriver,
    sync::{Mutex, SpinLock},
};

/// Maximum block-device image size buffered in kernel heap memory (64 MiB).
const MAX_BCACHEFS_MIRROR_BYTES: u64 = 64 * 1024 * 1024;
/// Linux `statfs` magic constant for bcachefs (`0xca451a4e`).
const BCACHEFS_STATFS_MAGIC: u64 = 0xca45_1a4e;

/// Maps [`BchError`] into [`KernelError`].
fn map_bch_err(err: BchError) -> KernelError {
    match err {
        BchError::NotFound => FsError::NotFound.into(),
        BchError::AlreadyExists => FsError::AlreadyExists.into(),
        BchError::IsDirectory => FsError::IsADirectory.into(),
        BchError::NotADirectory => FsError::NotADirectory.into(),
        BchError::DirectoryNotEmpty => FsError::DirectoryNotEmpty.into(),
        BchError::ReadOnly => FsError::ReadOnlyFilesystem.into(),
        BchError::NoSpace => KernelError::NoMemory,
        BchError::Unsupported => KernelError::NotSupported,
        _ => KernelError::InvalidValue,
    }
}

fn bch_ftype_to_vfs(ftype: u8) -> FileType {
    match ftype {
        BCH_FT_DIR => FileType::Directory,
        BCH_FT_SYMLINK => FileType::Symlink,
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

/// Sync-compatible wrapper recording dirty block numbers for async write-back.
struct StagedBlockDev {
    inner: MemBlockDev,
    dirty_blocks: BTreeMap<u64, ()>,
}

impl StagedBlockDev {
    async fn load_from(dev: &dyn BlockDevice) -> Result<Self> {
        let dev_blk_sz = dev.block_size();
        if dev_blk_sz == 0 || dev_blk_sz > BCH_BLKSIZE || !BCH_BLKSIZE.is_multiple_of(dev_blk_sz) {
            return Err(KernelError::InvalidValue);
        }
        let total_bytes = dev.size_bytes().ok_or(KernelError::InvalidValue)?;
        if total_bytes > MAX_BCACHEFS_MIRROR_BYTES {
            return Err(KernelError::NotSupported);
        }
        let bch_blocks = total_bytes / (BCH_BLKSIZE as u64);
        if bch_blocks == 0 {
            return Err(KernelError::InvalidValue);
        }
        let byte_len = bch_blocks
            .checked_mul(BCH_BLKSIZE as u64)
            .ok_or(KernelError::InvalidValue)?;
        let mut raw = vec![0u8; usize::try_from(byte_len).map_err(|_| KernelError::InvalidValue)?];
        let mut off = 0usize;
        while off < raw.len() {
            let chunk = (raw.len() - off).min(BCH_BLKSIZE);
            let lba = (off as u64) / (dev_blk_sz as u64);
            dev.read(lba, &mut raw[off..off + chunk]).await?;
            off += chunk;
        }
        let inner = MemBlockDev::from_bytes(raw).map_err(map_bch_err)?;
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

    fn read_block(&self, blkaddr: u64, out: &mut [u8; BCH_BLKSIZE]) -> fs_bcachefs::Result<()> {
        self.inner.read_block(blkaddr, out)
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; BCH_BLKSIZE]) -> fs_bcachefs::Result<()> {
        self.inner.write_block(blkaddr, data)?;
        self.dirty_blocks.insert(blkaddr, ());
        Ok(())
    }

    fn flush(&mut self) -> fs_bcachefs::Result<()> {
        self.inner.flush()
    }

    fn discard(&mut self, start_blk: u64, len_blks: u64) -> fs_bcachefs::Result<()> {
        self.inner.discard(start_blk, len_blks)
    }
}

/// Filesystem driver registering `"bcachefs"` with the kernel driver manager.
pub struct BcachefsFsDriver;

impl BcachefsFsDriver {
    /// Creates a new read/write bcachefs filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for BcachefsFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for BcachefsFsDriver {
    fn name(&self) -> &'static str {
        "bcachefs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for BcachefsFsDriver {
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount bcachefs with no block device");
            return Err(KernelError::InvalidValue);
        };
        let fs = BcachefsFilesystem::mount(dev, fs_id).await?;
        Ok(Arc::new(fs))
    }
}

/// Mounted read/write bcachefs filesystem instance.
#[derive(Clone)]
pub struct BcachefsFilesystem {
    dev: Arc<dyn BlockDevice>,
    inner: Arc<SpinLock<Bcachefs<StagedBlockDev>>>,
    /// Serializes async write-back flushes (lock order: `flush_lock` -> `inner`).
    flush_lock: Arc<Mutex<()>>,
    fs_id: u64,
}

impl BcachefsFilesystem {
    /// Mounts a bcachefs volume from `dev`.
    pub async fn mount(dev: Box<dyn BlockDevice>, fs_id: u64) -> Result<Self> {
        let dev: Arc<dyn BlockDevice> = Arc::from(dev);
        let staged = StagedBlockDev::load_from(&*dev).await?;
        let fs = Bcachefs::mount(staged, false).map_err(map_bch_err)?;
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
            || dev_blk_sz > BCH_BLKSIZE as u64
            || !(BCH_BLKSIZE as u64).is_multiple_of(dev_blk_sz)
        {
            return Err(KernelError::InvalidValue);
        }
        let dirty = {
            let mut guard = self.inner.lock_save_irq();
            guard.sync_checkpoint(false).map_err(map_bch_err)?;
            guard.dev_mut().take_dirty_blocks()
        };
        let mut buf = [0u8; BCH_BLKSIZE];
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
                return Err(map_bch_err(err));
            }
            let Some(byte_off) = blk.checked_mul(BCH_BLKSIZE as u64) else {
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

    fn make_inode(&self, ino: u64) -> Arc<dyn Inode> {
        Arc::new(BcachefsVfsInode {
            fs: self.clone(),
            ino,
        })
    }
}

#[async_trait]
impl Filesystem for BcachefsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let root_ino = self.inner.lock_save_irq().root_ino();
        Ok(self.make_inode(root_ino))
    }

    fn id(&self) -> u64 {
        self.fs_id
    }

    fn magic(&self) -> u64 {
        let _ = BCH_SB_MAGIC;
        BCACHEFS_STATFS_MAGIC
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let st = self.inner.lock_save_irq().statfs();
        Ok(FilesystemStats {
            magic: BCACHEFS_STATFS_MAGIC,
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

struct BcachefsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for BcachefsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some(entry) = self.entries.get(self.idx) {
            self.idx += 1;
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }
}

/// VFS inode handle for a mounted RW bcachefs filesystem.
pub struct BcachefsVfsInode {
    fs: BcachefsFilesystem,
    ino: u64,
}

#[async_trait]
impl Inode for BcachefsVfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.fs_id, self.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.fs
            .inner
            .lock_save_irq()
            .read_at(self.ino, offset, buf)
            .map_err(map_bch_err)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        self.fs
            .inner
            .lock_save_irq()
            .write_at(self.ino, offset, buf)
            .map_err(map_bch_err)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .truncate(self.ino, size)
            .map_err(map_bch_err)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let node = self
            .fs
            .inner
            .lock_save_irq()
            .load_inode(self.ino)
            .map_err(map_bch_err)?;
        Ok(FileAttr {
            id: self.id(),
            size: node.size,
            blocks: node.blocks,
            block_size: BCH_BLKSIZE as u32,
            permissions: FilePermissions::from_bits_retain(node.mode & 0o7777),
            file_type: bch_ftype_to_vfs(node.ftype()),
            nlinks: node.nlinks,
            uid: Uid::new(node.uid),
            gid: Gid::new(node.gid),
            atime: Duration::from_secs(node.atime),
            mtime: Duration::from_secs(node.mtime),
            ctime: Duration::from_secs(node.ctime),
            ..Default::default()
        })
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let (idx, key) = split_xattr_name(name)?;
        self.fs
            .inner
            .lock_save_irq()
            .get_xattr(self.ino, idx, key)
            .map_err(map_bch_err)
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
                Err(BchError::NotFound) => false,
                Err(err) => return Err(map_bch_err(err)),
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
            .map_err(map_bch_err)
    }

    async fn removexattr(&self, name: &str) -> Result<()> {
        let (idx, key) = split_xattr_name(name)?;
        self.fs
            .inner
            .lock_save_irq()
            .remove_xattr(self.ino, idx, key)
            .map_err(map_bch_err)
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let entries = self
            .fs
            .inner
            .lock_save_irq()
            .list_xattrs(self.ino)
            .map_err(map_bch_err)?;
        Ok(entries
            .into_iter()
            .filter_map(|(idx, k, _)| join_xattr_name(idx, &k))
            .collect())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let (child_ino, _) = self
            .fs
            .inner
            .lock_save_irq()
            .lookup(self.ino, name)
            .map_err(map_bch_err)?;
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
                .map_err(map_bch_err)?,
            FileType::File => self
                .fs
                .inner
                .lock_save_irq()
                .create_file(self.ino, name, mode)
                .map_err(map_bch_err)?,
            _ => return Err(KernelError::NotSupported),
        };
        Ok(self.fs.make_inode(child_ino))
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let mut guard = self.fs.inner.lock_save_irq();
        let (_child_ino, ftype) = guard.lookup(self.ino, name).map_err(map_bch_err)?;
        if ftype == BCH_FT_DIR {
            guard.rmdir(self.ino, name).map_err(map_bch_err)
        } else {
            guard.unlink(self.ino, name).map_err(map_bch_err)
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
            .map_err(map_bch_err)
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .symlink(self.ino, name, target.as_str())
            .map_err(map_bch_err)?;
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
            .map_err(map_bch_err)
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        if let Ok(node) = self.fs.inner.lock_save_irq().load_inode(self.ino)
            && node.casefold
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
            .map_err(map_bch_err)?;
        let start = usize::try_from(start_offset).unwrap_or(entries.len());
        let out: Vec<Dirent> = entries
            .into_iter()
            .enumerate()
            .skip(start)
            .map(|(idx, e)| {
                Dirent::new(
                    e.name,
                    InodeId::from_fsid_and_inodeid(self.fs.fs_id, e.ino),
                    bch_ftype_to_vfs(e.file_type),
                    idx as u64,
                )
            })
            .collect();
        Ok(Box::new(BcachefsDirStream {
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
            .map_err(map_bch_err)?;
        Ok(PathBuf::from(s))
    }

    async fn sync(&self) -> Result<()> {
        self.fs
            .inner
            .lock_save_irq()
            .fsync(self.ino)
            .map_err(map_bch_err)?;
        self.fs.flush_dirty().await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
