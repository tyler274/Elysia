//! Pure-safe read/write XFS VFS driver backed by [`fs_xfs::disk_fs::DiskXfs`]
//! (with read-only fallback to [`dm_crypt::xfs`] for XFS v4 or `rmapbt`/`reflink` images).
//!
//! For RW-compatible XFS v5 volumes, all mutating VFS operations (`write_at`,
//! `truncate`, `create`, `unlink`, `symlink`, `rename_from`, `setattr`, `setxattr`,
//! `removexattr`, `sync`) run through [`fs_xfs::disk_fs::DiskXfs`] over a
//! dirty-tracking block mirror, drop the [`SpinLock`] before any `.await`, and
//! persist modified block ranges back to the underlying [`BlockDevice`].

#![forbid(unsafe_code)]

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{any::Any, time::Duration};
use dm_crypt::{
    BlockDirIter, SfDirIter, XFS_BTREE_MAXLEVELS, XFS_DIR2_LEAF_OFFSET, XFS_SB_FEAT_INCOMPAT_FTYPE,
    XFS_SB_MAGIC, XfsBmbtBlock, XfsBmdrRoot, XfsError, XfsInoFormat, XfsInode, XfsSuperblock,
    fsblock_to_byte_offset, inode_to_byte_offset, lookup_extent_in_fork,
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
        attr::{FileAttr, FilePermissions},
        path::Path,
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
    proc::ids::{Gid, Uid},
};
use fs_xfs::{
    XfsError as RwXfsError,
    block_dev::XfsBlockDevice,
    dir::FileType as RwFileType,
    disk_fs::{DiskInodeAttr, DiskXfs},
};
use log::warn;

use crate::{
    drivers::Driver,
    fs::FilesystemDriver,
    sync::{Mutex, SpinLock},
};

/// Maximum backing device size mirrored synchronously for RW XFS v5 mounts (`64 MiB`).
const MAX_RW_XFS_MIRROR_BYTES: u64 = 64 * 1024 * 1024;

/// Maps [`RwXfsError`] from `fs-xfs` into [`KernelError`].
fn map_rw_xfs_err(err: RwXfsError) -> KernelError {
    match err {
        RwXfsError::NotFound => FsError::NotFound.into(),
        RwXfsError::AlreadyExists => FsError::AlreadyExists.into(),
        RwXfsError::NotEmpty => FsError::DirectoryNotEmpty.into(),
        RwXfsError::InvalidFileType => FsError::NotADirectory.into(),
        RwXfsError::NoSpace => KernelError::NoSpace,
        RwXfsError::UnsupportedVersion => FsError::ReadOnlyFilesystem.into(),
        RwXfsError::BufferTooShort
        | RwXfsError::BadMagic
        | RwXfsError::BadCrc
        | RwXfsError::InvalidGeometry
        | RwXfsError::ExtentOverlap
        | RwXfsError::ConservationViolation
        | RwXfsError::InvalidName
        | RwXfsError::Overflow
        | RwXfsError::InvalidLogRecord => KernelError::InvalidValue,
    }
}

fn rw_ftype_to_vfs(ft: RwFileType) -> FileType {
    match ft {
        RwFileType::Regular => FileType::File,
        RwFileType::Directory => FileType::Directory,
        RwFileType::Symlink => FileType::Symlink,
    }
}

fn rw_attr_to_vfs(fs_id: u64, block_size: u32, attr: DiskInodeAttr) -> FileAttr {
    FileAttr {
        id: InodeId::from_fsid_and_inodeid(fs_id, attr.ino),
        size: attr.size,
        blocks: attr.nblocks,
        block_size,
        permissions: FilePermissions::from_bits_retain(attr.mode & 0o7777),
        file_type: rw_ftype_to_vfs(attr.ftype),
        nlinks: attr.nlink,
        uid: Uid::new(attr.uid),
        gid: Gid::new(attr.gid),
        atime: Duration::from_secs(u64::try_from(attr.atime_sec).unwrap_or(0)),
        mtime: Duration::from_secs(u64::try_from(attr.mtime_sec).unwrap_or(0)),
        ctime: Duration::from_secs(u64::try_from(attr.ctime_sec).unwrap_or(0)),
        ..Default::default()
    }
}

/// Dirty-tracking in-memory block mirror for synchronous `fs_xfs::DiskXfs` ops.
struct DirtyMirrorDev {
    data: Vec<u8>,
    dev_blk_size: usize,
    dirty_blocks: Vec<u64>,
}

impl DirtyMirrorDev {
    fn new(data: Vec<u8>, dev_blk_size: usize) -> Self {
        Self {
            data,
            dev_blk_size,
            dirty_blocks: Vec::new(),
        }
    }

    fn drain_dirty_chunks(&mut self) -> Vec<(u64, Vec<u8>)> {
        if self.dirty_blocks.is_empty() {
            return Vec::new();
        }
        self.dirty_blocks.sort_unstable();
        self.dirty_blocks.dedup();
        let bs = self.dev_blk_size;
        let mut out = Vec::with_capacity(self.dirty_blocks.len());
        for blk in self.dirty_blocks.drain(..) {
            let start = match usize::try_from(blk.saturating_mul(bs as u64)) {
                Ok(s) if s + bs <= self.data.len() => s,
                _ => continue,
            };
            out.push((blk, self.data[start..start + bs].to_vec()));
        }
        out
    }

    fn requeue_dirty_block(&mut self, blk: u64) {
        self.dirty_blocks.push(blk);
    }
}

impl XfsBlockDevice for DirtyMirrorDev {
    fn size_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), RwXfsError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(RwXfsError::Overflow)?;
        if end > self.size_bytes() {
            return Err(RwXfsError::InvalidGeometry);
        }
        let s = usize::try_from(offset).map_err(|_| RwXfsError::Overflow)?;
        let e = usize::try_from(end).map_err(|_| RwXfsError::Overflow)?;
        out.copy_from_slice(&self.data[s..e]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> core::result::Result<(), RwXfsError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(RwXfsError::Overflow)?;
        if end > self.size_bytes() {
            return Err(RwXfsError::InvalidGeometry);
        }
        let s = usize::try_from(offset).map_err(|_| RwXfsError::Overflow)?;
        let e = usize::try_from(end).map_err(|_| RwXfsError::Overflow)?;
        self.data[s..e].copy_from_slice(data);
        let bs = self.dev_blk_size as u64;
        let first_blk = offset / bs;
        let last_blk = end.div_ceil(bs);
        for blk in first_blk..last_blk {
            self.dirty_blocks.push(blk);
        }
        Ok(())
    }

    fn flush(&mut self) -> core::result::Result<(), RwXfsError> {
        Ok(())
    }
}

/// Shared RW XFS v5 backend state guarded by an async flush mutex and a short-lived [`SpinLock`].
///
/// Lock order: `flush_lock` (outer async mutex) -> `inner` (inner short-lived `SpinLock`).
struct RwXfsBackend {
    dev: Arc<dyn BlockDevice>,
    fs_id: u64,
    root_ino: u64,
    block_size: u32,
    flush_lock: Mutex<()>,
    inner: SpinLock<DiskXfs<DirtyMirrorDev>>,
}

impl RwXfsBackend {
    /// Serializes dirty-chunk extraction, block-device writes, and sync under `flush_lock`.
    ///
    /// Draining strictly after acquiring `flush_lock` prevents stale-block overwrites
    /// between concurrent writers. On write or sync error, any unpersisted block numbers
    /// are re-queued so a later `sync()` retries them.
    async fn flush_dirty(&self) -> Result<()> {
        let _flush_guard = self.flush_lock.lock().await;
        let chunks = {
            let mut guard = self.inner.lock_save_irq();
            let _ = guard.fsync().map_err(map_rw_xfs_err)?;
            guard.dirty_drain_mut().drain_dirty_chunks()
        };
        if chunks.is_empty() {
            return Ok(());
        }
        for (idx, (blk, buf)) in chunks.iter().enumerate() {
            if let Err(err) = self.dev.write(*blk, buf).await {
                let mut guard = self.inner.lock_save_irq();
                let dev = guard.dirty_drain_mut();
                for (rem_blk, _) in &chunks[idx..] {
                    dev.requeue_dirty_block(*rem_blk);
                }
                return Err(err);
            }
        }
        if let Err(err) = self.dev.sync().await {
            let mut guard = self.inner.lock_save_irq();
            let dev = guard.dirty_drain_mut();
            for (blk, _) in &chunks {
                dev.requeue_dirty_block(*blk);
            }
            return Err(err);
        }
        Ok(())
    }
}

/// Maps [`XfsError`] into [`KernelError`].
fn map_xfs_err(err: XfsError) -> KernelError {
    match err {
        XfsError::BufferTooShort
        | XfsError::InvalidMagic
        | XfsError::UnsupportedVersion
        | XfsError::InvalidSectorSize
        | XfsError::InvalidBlockSize
        | XfsError::InvalidGeometry
        | XfsError::InvalidAgGeometry
        | XfsError::InvalidCounters
        | XfsError::InvalidBtree
        | XfsError::InvalidAgfl
        | XfsError::ChecksumMismatch
        | XfsError::UuidMismatch
        | XfsError::BoundsOverflow => KernelError::InvalidValue,
    }
}

/// Filesystem driver registering `"xfs"` with the kernel driver manager.
pub struct XfsFsDriver;

impl XfsFsDriver {
    /// Creates a new read-only XFS filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for XfsFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for XfsFsDriver {
    fn name(&self) -> &'static str {
        "xfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for XfsFsDriver {
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount xfs with no block device");
            return Err(KernelError::InvalidValue);
        };
        let dev: Arc<dyn BlockDevice> = Arc::from(dev);
        let blk_sz = dev.block_size();
        if blk_sz == 0 {
            return Err(KernelError::InvalidValue);
        }
        // Prefer RW XFS v5 mount via `fs-xfs::DiskXfs` when device size fits the mirror cap.
        if let Some(size_bytes) = dev.size_bytes()
            && (512..=MAX_RW_XFS_MIRROR_BYTES).contains(&size_bytes)
            && size_bytes.is_multiple_of(blk_sz as u64)
        {
            let mut img = vec![0u8; size_bytes as usize];
            if dev.read(0, &mut img).await.is_ok() {
                let mirror = DirtyMirrorDev::new(img, blk_sz);
                if let Ok(disk_fs) = DiskXfs::mount(mirror)
                    && !disk_fs.is_read_only()
                    && disk_fs.fsck_invariants().is_ok()
                {
                    let root_ino = disk_fs.superblock().rootino;
                    let block_size = disk_fs.superblock().blocksize;
                    let backend = Arc::new(RwXfsBackend {
                        dev: dev.clone(),
                        fs_id,
                        root_ino,
                        block_size,
                        flush_lock: Mutex::new(()),
                        inner: SpinLock::new(disk_fs),
                    });
                    return Ok(Arc::new(XfsRwFilesystem { backend }));
                }
            }
        }
        let fs = XfsFilesystem::mount_arc(dev, fs_id).await?;
        Ok(Arc::new(fs))
    }
}

/// Mounted read-only XFS filesystem instance.
pub struct XfsFilesystem {
    dev: Arc<dyn BlockDevice>,
    sb: XfsSuperblock,
    fs_id: u64,
}

impl XfsFilesystem {
    /// Reads and validates the XFS superblock at byte offset `0`.
    #[allow(dead_code)]
    pub async fn mount(dev: Box<dyn BlockDevice>, fs_id: u64) -> Result<Self> {
        Self::mount_arc(Arc::from(dev), fs_id).await
    }

    /// Reads and validates the XFS superblock from a shared [`BlockDevice`] handle.
    pub async fn mount_arc(dev: Arc<dyn BlockDevice>, fs_id: u64) -> Result<Self> {
        let blk_sz = dev.block_size();
        if blk_sz == 0 {
            return Err(KernelError::InvalidValue);
        }
        let read_len = core::cmp::max(blk_sz, 512).next_multiple_of(blk_sz);
        let mut buf = vec![0u8; read_len];
        dev.read(0, &mut buf).await?;
        let sb = XfsSuperblock::parse_and_verify(&buf).map_err(map_xfs_err)?;
        Ok(Self { dev, sb, fs_id })
    }

    /// Reads raw bytes spanning `[byte_off, byte_off + out.len())` from the
    /// underlying block device using aligned block reads.
    async fn read_bytes(&self, byte_off: u64, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let blk_sz = self.dev.block_size() as u64;
        let first_blk = byte_off / blk_sz;
        let end_byte = byte_off
            .checked_add(out.len() as u64)
            .ok_or(KernelError::InvalidValue)?;
        let last_blk = end_byte.div_ceil(blk_sz);
        let num_blks = last_blk.saturating_sub(first_blk);
        let aligned_len = usize::try_from(
            num_blks
                .checked_mul(blk_sz)
                .ok_or(KernelError::InvalidValue)?,
        )
        .map_err(|_| KernelError::InvalidValue)?;

        let mut tmp = vec![0u8; aligned_len];
        self.dev.read(first_blk, &mut tmp).await?;
        let rel_start = usize::try_from(byte_off - first_blk * blk_sz)
            .map_err(|_| KernelError::InvalidValue)?;
        out.copy_from_slice(&tmp[rel_start..rel_start + out.len()]);
        Ok(())
    }

    /// Reads and validates an XFS inode along with its raw sector buffer.
    async fn load_inode(&self, ino: u64) -> Result<(XfsInode, Vec<u8>)> {
        let byte_off = inode_to_byte_offset(&self.sb, ino).ok_or(KernelError::InvalidValue)?;
        let mut raw = vec![0u8; usize::from(self.sb.inode_size)];
        self.read_bytes(byte_off, &mut raw).await?;
        let parsed = XfsInode::parse_and_verify(&raw, &self.sb, ino).map_err(map_xfs_err)?;
        Ok((parsed, raw))
    }

    /// Wraps a loaded inode into a [`XfsVfsInode`] handle.
    fn make_inode_arc(self: &Arc<Self>, inode: XfsInode, raw: Vec<u8>) -> Arc<dyn Inode> {
        Arc::new(XfsVfsInode {
            fs: self.clone(),
            inode,
            raw,
        })
    }

    /// Returns `true` if `XFS_SB_FEAT_INCOMPAT_FTYPE` is active on this volume.
    fn has_ftype(&self) -> bool {
        self.sb.is_v5() && (self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_FTYPE) != 0
    }
}

#[async_trait]
impl Filesystem for XfsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let (inode, raw) = self.load_inode(self.sb.root_ino).await?;
        Ok(Arc::new(XfsVfsInode {
            fs: Arc::new(Self {
                dev: self.dev.clone(),
                sb: self.sb.clone(),
                fs_id: self.fs_id,
            }),
            inode,
            raw,
        }))
    }

    fn id(&self) -> u64 {
        self.fs_id
    }

    fn magic(&self) -> u64 {
        u64::from(XFS_SB_MAGIC)
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        Ok(FilesystemStats {
            magic: u64::from(XFS_SB_MAGIC),
            block_size: u64::from(self.sb.block_size),
            blocks: self.sb.dblocks,
            blocks_free: self.sb.fdblocks,
            blocks_available: self.sb.fdblocks,
            files: self.sb.icount,
            files_free: self.sb.ifree,
            id: self.fs_id,
            name_length: 255,
            fragment_size: u64::from(self.sb.block_size),
            flags: 0,
        })
    }
}

/// Read-only VFS inode wrapper for an XFS v2/v3 inode.
pub struct XfsVfsInode {
    fs: Arc<XfsFilesystem>,
    inode: XfsInode,
    raw: Vec<u8>,
}

struct XfsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for XfsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some(entry) = self.entries.get(self.idx) {
            self.idx += 1;
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }
}

fn xfs_ftype_to_vfs(ftype: u8) -> FileType {
    match ftype {
        1 => FileType::File,
        2 => FileType::Directory,
        7 => FileType::Symlink,
        _ => FileType::File,
    }
}

impl XfsVfsInode {
    fn file_type(&self) -> FileType {
        if self.inode.is_dir() {
            FileType::Directory
        } else if self.inode.is_symlink() {
            FileType::Symlink
        } else {
            FileType::File
        }
    }

    async fn lookup_data_extent(&self, logical_blk: u64) -> Result<Option<(u64, bool)>> {
        let fork = self
            .inode
            .data_fork_slice(&self.raw)
            .ok_or(KernelError::InvalidValue)?;
        match self.inode.format {
            XfsInoFormat::Extents => {
                lookup_extent_in_fork(fork, self.inode.nextents, self.fs.sb.dblocks, logical_blk)
                    .map_err(map_xfs_err)
            }
            XfsInoFormat::Btree => {
                let root = XfsBmdrRoot::parse_and_verify(fork).map_err(map_xfs_err)?;
                let Some(mut cur_fsbno) = root
                    .select_child(fork, logical_blk, self.fs.sb.dblocks)
                    .map_err(map_xfs_err)?
                else {
                    return Ok(None);
                };
                let blk_len = usize::try_from(self.fs.sb.block_size)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut cur_level = root.level - 1;
                let mut depth = 0u32;
                let mut blk_buf = vec![0u8; blk_len];
                loop {
                    if depth >= XFS_BTREE_MAXLEVELS {
                        return Err(KernelError::InvalidValue);
                    }
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, cur_fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    self.fs.read_bytes(phys_byte, &mut blk_buf).await?;
                    let node = XfsBmbtBlock::parse_and_verify(
                        &blk_buf,
                        &self.fs.sb,
                        cur_fsbno,
                        self.inode.ino,
                        cur_level,
                    )
                    .map_err(map_xfs_err)?;
                    if cur_level == 0 {
                        return node
                            .lookup_extent(&blk_buf, self.fs.sb.dblocks, logical_blk)
                            .map_err(map_xfs_err);
                    }
                    let Some(next_fsbno) = node
                        .select_child(&blk_buf, logical_blk, self.fs.sb.dblocks)
                        .map_err(map_xfs_err)?
                    else {
                        return Ok(None);
                    };
                    cur_fsbno = next_fsbno;
                    cur_level -= 1;
                    depth += 1;
                }
            }
            XfsInoFormat::Local => Err(KernelError::NotSupported),
        }
    }

    async fn collect_dir_entries(&self) -> Result<Vec<Dirent>> {
        if !self.inode.is_dir() {
            return Err(FsError::NotADirectory.into());
        }
        match self.inode.format {
            XfsInoFormat::Local => self.collect_sf_entries(),
            XfsInoFormat::Extents | XfsInoFormat::Btree => {
                let blk_sz = u64::from(self.fs.sb.block_size);
                if blk_sz == 0 || !self.inode.size.is_multiple_of(blk_sz) {
                    return Err(KernelError::InvalidValue);
                }
                let mut out = Vec::new();
                let mut next_cookie = 0u64;
                if self.inode.size == blk_sz {
                    let Some((fsbno, false)) = self.lookup_data_extent(0).await? else {
                        return Err(KernelError::InvalidValue);
                    };
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    let mut blk_buf = vec![0u8; blk_sz as usize];
                    self.fs.read_bytes(phys_byte, &mut blk_buf).await?;
                    let iter = BlockDirIter::new(
                        &blk_buf,
                        &self.fs.sb,
                        fsbno,
                        self.inode.ino,
                        self.fs.has_ftype(),
                    )
                    .map_err(map_xfs_err)?;
                    for entry_res in iter {
                        let entry = entry_res.map_err(map_xfs_err)?;
                        let name = core::str::from_utf8(entry.name)
                            .map_err(|_| KernelError::InvalidValue)?;
                        out.push(Dirent::new(
                            String::from(name),
                            InodeId::from_fsid_and_inodeid(self.fs.fs_id, entry.ino),
                            xfs_ftype_to_vfs(entry.ftype),
                            next_cookie,
                        ));
                        next_cookie += 1;
                    }
                    return Ok(out);
                }

                // Multi-block directory (`XD2D` / `XDD3`): scan data blocks
                // below `XFS_DIR2_LEAF_OFFSET`, skipping sparse holes.
                let data_limit = self.inode.size.min(XFS_DIR2_LEAF_OFFSET);
                let num_blocks = data_limit / blk_sz;
                // Bound memory/IO per readdir against corrupt giant directory sizes.
                if num_blocks > 4096 {
                    return Err(KernelError::NotSupported);
                }
                let mut blk_buf = vec![0u8; blk_sz as usize];
                for lblk in 0..num_blocks {
                    let Some((fsbno, unwritten)) = self.lookup_data_extent(lblk).await? else {
                        continue;
                    };
                    if unwritten {
                        continue;
                    }
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    self.fs.read_bytes(phys_byte, &mut blk_buf).await?;
                    let iter = BlockDirIter::new_data_block(
                        &blk_buf,
                        &self.fs.sb,
                        fsbno,
                        self.inode.ino,
                        self.fs.has_ftype(),
                    )
                    .map_err(map_xfs_err)?;
                    for entry_res in iter {
                        let entry = entry_res.map_err(map_xfs_err)?;
                        let name = core::str::from_utf8(entry.name)
                            .map_err(|_| KernelError::InvalidValue)?;
                        out.push(Dirent::new(
                            String::from(name),
                            InodeId::from_fsid_and_inodeid(self.fs.fs_id, entry.ino),
                            xfs_ftype_to_vfs(entry.ftype),
                            next_cookie,
                        ));
                        next_cookie += 1;
                    }
                }
                Ok(out)
            }
        }
    }

    fn collect_sf_entries(&self) -> Result<Vec<Dirent>> {
        if !self.inode.is_dir() {
            return Err(FsError::NotADirectory.into());
        }
        if self.inode.format != XfsInoFormat::Local {
            return Err(KernelError::NotSupported);
        }
        let fork = self
            .inode
            .data_fork_slice(&self.raw)
            .ok_or(KernelError::InvalidValue)?;
        let iter = SfDirIter::new(fork, self.fs.has_ftype()).map_err(map_xfs_err)?;
        let mut out = Vec::new();
        out.push(Dirent::new(
            String::from("."),
            InodeId::from_fsid_and_inodeid(self.fs.fs_id, self.inode.ino),
            FileType::Directory,
            0,
        ));
        out.push(Dirent::new(
            String::from(".."),
            InodeId::from_fsid_and_inodeid(self.fs.fs_id, iter.parent_ino()),
            FileType::Directory,
            1,
        ));
        for (offset, entry_res) in (2u64..).zip(iter) {
            let entry = entry_res.map_err(map_xfs_err)?;
            let name = core::str::from_utf8(entry.name).map_err(|_| KernelError::InvalidValue)?;
            out.push(Dirent::new(
                String::from(name),
                InodeId::from_fsid_and_inodeid(self.fs.fs_id, entry.ino),
                xfs_ftype_to_vfs(entry.ftype),
                offset,
            ));
        }
        Ok(out)
    }
}

#[async_trait]
impl Inode for XfsVfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.fs_id, self.inode.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if !self.inode.is_file() {
            return Err(KernelError::InvalidValue);
        }
        if offset >= self.inode.size || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.inode.size - offset;
        let to_read = usize::try_from(core::cmp::min(avail, buf.len() as u64))
            .map_err(|_| KernelError::InvalidValue)?;
        let blk_sz = u64::from(self.fs.sb.block_size);
        let mut done = 0usize;
        while done < to_read {
            let cur_off = offset + done as u64;
            let logical_blk = cur_off / blk_sz;
            let blk_inner = (cur_off % blk_sz) as usize;
            let chunk = core::cmp::min(to_read - done, (blk_sz as usize) - blk_inner);
            match self.lookup_data_extent(logical_blk).await? {
                None | Some((_, true)) => {
                    // Sparse hole or unwritten preallocated extent reads as zeros.
                    buf[done..done + chunk].fill(0);
                }
                Some((fsbno, false)) => {
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    let read_off = phys_byte
                        .checked_add(blk_inner as u64)
                        .ok_or(KernelError::InvalidValue)?;
                    self.fs
                        .read_bytes(read_off, &mut buf[done..done + chunk])
                        .await?;
                }
            }
            done += chunk;
        }
        Ok(to_read)
    }

    async fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(FsError::ReadOnlyFilesystem.into())
    }

    async fn truncate(&self, _size: u64) -> Result<()> {
        Err(FsError::ReadOnlyFilesystem.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id(),
            size: self.inode.size,
            blocks: self.inode.nblocks,
            block_size: self.fs.sb.block_size,
            permissions: FilePermissions::from_bits_retain(self.inode.mode & 0o7777),
            file_type: self.file_type(),
            nlinks: self.inode.nlink,
            uid: Uid::new(self.inode.uid),
            gid: Gid::new(self.inode.gid),
            atime: Duration::from_secs(u64::try_from(self.inode.atime_sec).unwrap_or(0)),
            mtime: Duration::from_secs(u64::try_from(self.inode.mtime_sec).unwrap_or(0)),
            ctime: Duration::from_secs(u64::try_from(self.inode.ctime_sec).unwrap_or(0)),
            ..Default::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let entries = self.collect_dir_entries().await?;
        let found = entries
            .into_iter()
            .find(|e| e.name == name)
            .ok_or(FsError::NotFound)?;
        let (inode, raw) = self.fs.load_inode(found.id.inode_id()).await?;
        Ok(self.fs.make_inode_arc(inode, raw))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = self.collect_dir_entries().await?;
        let start = usize::try_from(start_offset).unwrap_or(entries.len());
        let slice = if start < entries.len() {
            entries[start..].to_vec()
        } else {
            Vec::new()
        };
        Ok(Box::new(XfsDirStream {
            entries: slice,
            idx: 0,
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let bytes = self
            .inode
            .read_inline_symlink(&self.raw)
            .map_err(map_xfs_err)?;
        let s = core::str::from_utf8(bytes).map_err(|_| KernelError::InvalidValue)?;
        Ok(PathBuf::from(s))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Mounted read/write XFS v5 filesystem wrapper implementing VFS [`Filesystem`].
pub struct XfsRwFilesystem {
    backend: Arc<RwXfsBackend>,
}

#[async_trait]
impl Filesystem for XfsRwFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(XfsRwInode {
            backend: self.backend.clone(),
            ino: self.backend.root_ino,
        }))
    }

    fn id(&self) -> u64 {
        self.backend.fs_id
    }

    fn magic(&self) -> u64 {
        u64::from(XFS_SB_MAGIC)
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let st = self.backend.inner.lock_save_irq().statfs();
        Ok(FilesystemStats {
            magic: u64::from(XFS_SB_MAGIC),
            block_size: u64::from(st.blocksize),
            blocks: st.dblocks,
            blocks_free: st.fdblocks,
            blocks_available: st.fdblocks,
            files: st.icount,
            files_free: st.ifree,
            id: self.backend.fs_id,
            name_length: 255,
            fragment_size: u64::from(st.blocksize),
            flags: 0,
        })
    }
}

/// Read/write VFS inode wrapper backed by [`fs_xfs::disk_fs::DiskXfs`].
pub struct XfsRwInode {
    backend: Arc<RwXfsBackend>,
    ino: u64,
}

#[async_trait]
impl Inode for XfsRwInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.backend.fs_id, self.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let data = self
            .backend
            .inner
            .lock_save_irq()
            .read(self.ino, offset, buf.len())
            .map_err(map_rw_xfs_err)?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let written = self
            .backend
            .inner
            .lock_save_irq()
            .write(self.ino, offset, buf)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await?;
        Ok(written)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        self.backend
            .inner
            .lock_save_irq()
            .truncate(self.ino, size)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let attr = self
            .backend
            .inner
            .lock_save_irq()
            .getattr(self.ino)
            .map_err(map_rw_xfs_err)?;
        Ok(rw_attr_to_vfs(
            self.backend.fs_id,
            self.backend.block_size,
            attr,
        ))
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        self.backend
            .inner
            .lock_save_irq()
            .setattr(
                self.ino,
                Some(attr.permissions.bits()),
                Some(attr.uid.into()),
                Some(attr.gid.into()),
            )
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        self.backend
            .inner
            .lock_save_irq()
            .getxattr(self.ino, name)
            .map_err(map_rw_xfs_err)
    }

    async fn setxattr(&self, name: &str, buf: &[u8], create: bool, replace: bool) -> Result<()> {
        self.backend
            .inner
            .lock_save_irq()
            .setxattr(self.ino, name, buf, create, replace)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn removexattr(&self, name: &str) -> Result<()> {
        self.backend
            .inner
            .lock_save_irq()
            .removexattr(self.ino, name)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        self.backend
            .inner
            .lock_save_irq()
            .listxattr(self.ino)
            .map_err(map_rw_xfs_err)
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let child_ino = self
            .backend
            .inner
            .lock_save_irq()
            .lookup(self.ino, name)
            .map_err(map_rw_xfs_err)?;
        Ok(Arc::new(XfsRwInode {
            backend: self.backend.clone(),
            ino: child_ino,
        }))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let child_ino = {
            let mut guard = self.backend.inner.lock_save_irq();
            match file_type {
                FileType::Directory => guard
                    .mkdir(self.ino, name, permissions.bits())
                    .map_err(map_rw_xfs_err)?,
                FileType::File => guard
                    .create(self.ino, name, permissions.bits())
                    .map_err(map_rw_xfs_err)?,
                _ => return Err(KernelError::NotSupported),
            }
        };
        self.backend.flush_dirty().await?;
        Ok(Arc::new(XfsRwInode {
            backend: self.backend.clone(),
            ino: child_ino,
        }))
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        self.backend
            .inner
            .lock_save_irq()
            .unlink(self.ino, name)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        let target_str = target.as_str();
        self.backend
            .inner
            .lock_save_irq()
            .symlink(self.ino, name, target_str)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let old_xfs = old_parent
            .as_any()
            .downcast_ref::<XfsRwInode>()
            .ok_or(KernelError::Fs(FsError::InvalidInput))?;
        if self.backend.fs_id != old_xfs.backend.fs_id {
            return Err(FsError::InvalidInput.into());
        }
        let old_ino = old_xfs.ino;
        self.backend
            .inner
            .lock_save_irq()
            .rename(old_ino, old_name, self.ino, new_name, no_replace)
            .map_err(map_rw_xfs_err)?;
        self.backend.flush_dirty().await
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let raw_entries = self
            .backend
            .inner
            .lock_save_irq()
            .readdir(self.ino)
            .map_err(map_rw_xfs_err)?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for (idx, e) in raw_entries.into_iter().enumerate() {
            entries.push(Dirent::new(
                e.name,
                InodeId::from_fsid_and_inodeid(self.backend.fs_id, e.ino),
                rw_ftype_to_vfs(e.ftype),
                idx as u64,
            ));
        }
        let start = usize::try_from(start_offset).unwrap_or(entries.len());
        let slice = if start < entries.len() {
            entries[start..].to_vec()
        } else {
            Vec::new()
        };
        Ok(Box::new(XfsDirStream {
            entries: slice,
            idx: 0,
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let s = self
            .backend
            .inner
            .lock_save_irq()
            .readlink(self.ino)
            .map_err(map_rw_xfs_err)?;
        Ok(PathBuf::from(s.as_str()))
    }

    async fn sync(&self) -> Result<()> {
        self.backend.flush_dirty().await
    }

    async fn datasync(&self) -> Result<()> {
        self.sync().await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

trait IntoDirtyDrain {
    fn dirty_drain_mut(&mut self) -> &mut DirtyMirrorDev;
}

impl IntoDirtyDrain for DiskXfs<DirtyMirrorDev> {
    fn dirty_drain_mut(&mut self) -> &mut DirtyMirrorDev {
        self.device_mut()
    }
}
